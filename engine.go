package main

import (
	"context"
	"fmt"
	"log"
	"math"
	"math/rand"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Sample struct {
	T int64   `json:"t"` // unix ms
	V float32 `json:"v"` // ms, <0 = lost
}

type MinuteAgg struct {
	T    int64   `json:"t"` // unix sec, start of minute
	N    int     `json:"n"`
	Lost int     `json:"lost"`
	Avg  float32 `json:"avg"`
	Min  float32 `json:"min"`
	Max  float32 `json:"max"`
	P50  float32 `json:"p50"`
	P95  float32 `json:"p95"`
	Jit  float32 `json:"jit"`
}

type Stats struct {
	N      int     `json:"n"`
	Lost   int     `json:"lost"`
	Loss   float64 `json:"loss"`
	Avg    float64 `json:"avg"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
	P95    float64 `json:"p95"`
	Jitter float64 `json:"jitter"`
	Last   float64 `json:"last"`
}

type TargetState struct {
	T          Target
	ip         net.IP
	resolvedAt time.Time
	inFlight   atomic.Bool

	raw      []Sample
	curMin   int64
	curVals  []float32
	curLost  int
	minutes  []MinuteAgg
	baseline float64
	stats    Stats
	status   string
	detail   string
}

type NetState struct {
	Key       string  `json:"key"`
	Name      string  `json:"name"`
	ASN       string  `json:"asn"`
	ASName    string  `json:"asName"`
	PublicIP  string  `json:"publicIp"`
	Colo      string  `json:"colo"`
	Loc       string  `json:"loc"`
	IPv6      string  `json:"ipv6"`
	IPv6Note  string  `json:"ipv6Note"`
	NAT       NATInfo `json:"nat"`
	MTU       int     `json:"mtu"`
	MTUNote   string  `json:"mtuNote"`
	Hijack    string  `json:"dnsHijack"`
	HijackNt  string  `json:"dnsHijackNote"`
	ISPHop    string  `json:"ispHop"`
	CheckedAt int64   `json:"checkedAt"`
}

type AdapterView struct {
	AdapterInfo
	RxMbps      float64 `json:"rxMbps"`
	TxMbps      float64 `json:"txMbps"`
	ErrPerMin   float64 `json:"errPerMin"`
	LinkChanges int     `json:"linkChanges"`
}

type Engine struct {
	mu       sync.RWMutex
	cfg      *Config
	cfgPath  string
	targets  map[string]*TargetState
	order    []string
	adapter  AdapterView
	net      NetState
	diag     Diagnosis
	issues   map[string]*issueState
	traces   map[string]*TracePair
	tracing  map[string]bool
	paused   bool
	started  time.Time
	store    *Store
	events   *EventLog
	speed    *SpeedTester
	sem      chan struct{}
	cancel   context.CancelFunc
	lastRun  map[string]time.Time
	running  map[string]bool
	bytesDay atomic.Int64
	dayKey   string
	lastNotified map[string]time.Time

	prevAdapter AdapterInfo
	prevAdAt    time.Time
	errHist     []errPoint

	onState func(level, tip string)
	notify  func(title, msg, level string)
}

type errPoint struct {
	t   time.Time
	sum uint64
}

type TracePair struct {
	Current  *TraceResult `json:"current"`
	Previous *TraceResult `json:"previous"`
}

func NewEngine(cfg *Config, cfgPath string, store *Store) *Engine {
	e := &Engine{
		cfg: cfg, cfgPath: cfgPath, store: store,
		targets: map[string]*TargetState{}, issues: map[string]*issueState{},
		traces: map[string]*TracePair{}, tracing: map[string]bool{},
		started: time.Now(), sem: make(chan struct{}, 16),
		lastRun: map[string]time.Time{}, running: map[string]bool{},
		lastNotified: map[string]time.Time{},
		onState: func(string, string) {}, notify: func(string, string, string) {},
	}
	e.events = NewEventLog(store)
	e.speed = &SpeedTester{e: e}
	e.speed.history = store.loadSpeedResults(50)
	for k, v := range store.loadTraces() {
		e.traces[k] = v
	}
	e.syncTargets()
	// seed history so charts/baselines survive restarts
	recent := store.loadRecentMinutes(time.Now().Add(-24 * time.Hour))
	for id, mins := range recent {
		if ts, ok := e.targets[id]; ok {
			ts.minutes = mins
		}
	}
	return e
}

// ---------- target set management ----------

func (e *Engine) autoTargets() []Target {
	var out []Target
	c := e.cfg.Checks
	if c.AutoGateway && e.adapter.Gateway != "" {
		out = append(out, Target{ID: "auto-gw", Name: "Router " + e.adapter.Gateway, Group: "lan", Method: "icmp", Host: e.adapter.Gateway, Enabled: true, Auto: true})
	}
	if c.AutoISPHop && e.net.ISPHop != "" {
		out = append(out, Target{ID: "auto-isp", Name: "ISP first public hop " + e.net.ISPHop, Group: "isp", Method: "icmp", Host: e.net.ISPHop, Enabled: true, Auto: true})
	}
	if c.AutoSysDNS {
		for _, d := range e.adapter.DNS {
			skip := false
			for _, t := range e.cfg.Targets {
				if t.Method == "dns" && t.Host == d {
					skip = true
				}
			}
			if !skip {
				out = append(out, Target{ID: "auto-dns-" + d, Name: "Your DNS " + d, Group: "dns", Method: "dns", Host: d, Enabled: true, Auto: true})
			}
		}
	}
	return out
}

// syncTargets rebuilds the target set from config + auto targets, keeping state. Caller holds no lock.
func (e *Engine) syncTargets() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.syncTargetsLocked()
}

func (e *Engine) syncTargetsLocked() {
	all := append(e.autoTargets(), e.cfg.Targets...)
	seen := map[string]bool{}
	order := make([]string, 0, len(all))
	for _, t := range all {
		seen[t.ID] = true
		order = append(order, t.ID)
		if ts, ok := e.targets[t.ID]; ok {
			if ts.T.Host != t.Host || ts.T.Method != t.Method || ts.T.Port != t.Port {
				ts.ip = nil
				ts.raw = nil
				ts.baseline = 0
				ts.stats = Stats{}
				ts.status = ""
			}
			ts.T = t
			continue
		}
		e.targets[t.ID] = &TargetState{T: t}
	}
	for id := range e.targets {
		if !seen[id] {
			delete(e.targets, id)
		}
	}
	e.order = order
}

// ---------- lifecycle ----------

func (e *Engine) Start() {
	e.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	groups := append([]Group(nil), e.cfg.Groups...)
	e.mu.Unlock()
	for _, g := range groups {
		if g.Enabled {
			go e.runGroup(ctx, g)
		}
	}
}

func (e *Engine) Restart() {
	e.mu.Lock()
	if e.cancel != nil {
		e.cancel()
	}
	e.mu.Unlock()
	e.syncTargets()
	e.Start()
}

func (e *Engine) Run() {
	e.refreshAdapter()
	e.Start()
	go e.housekeeping()
}

func (e *Engine) SetPaused(p bool) {
	e.mu.Lock()
	e.paused = p
	e.mu.Unlock()
	if p {
		e.events.Add("info", "pause", "", "Monitoring paused", "", 0, e.netName())
	} else {
		e.events.Add("info", "pause", "", "Monitoring resumed", "", 0, e.netName())
	}
	e.evaluate()
}

func (e *Engine) Paused() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.paused
}

func (e *Engine) Config() *Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg.clone()
}

func (e *Engine) ApplyConfig(c *Config) error {
	if err := c.validate(); err != nil {
		return err
	}
	if err := saveConfig(e.cfgPath, c); err != nil {
		return err
	}
	e.mu.Lock()
	old := e.cfg
	e.cfg = c
	e.mu.Unlock()
	if old.StartWithWindows != c.StartWithWindows {
		if err := setAutostart(c.StartWithWindows); err != nil {
			log.Printf("autostart: %v", err)
		}
	}
	e.Restart()
	e.events.Add("info", "config", "", "Settings saved", "", 0, e.netName())
	return nil
}

// ---------- probing ----------

func (e *Engine) runGroup(ctx context.Context, g Group) {
	iv := time.Duration(g.IntervalSec * float64(time.Second))
	// stagger groups a little so probes don't burst together, but start quickly
	first := iv
	if first > 3*time.Second {
		first = 3 * time.Second
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(time.Duration(rand.Int63n(int64(first)))):
	}
	tk := time.NewTicker(iv)
	defer tk.Stop()
	for {
		if !e.Paused() {
			e.mu.RLock()
			var list []*TargetState
			for _, id := range e.order {
				ts := e.targets[id]
				if ts != nil && ts.T.Group == g.ID && ts.T.Enabled {
					list = append(list, ts)
				}
			}
			e.mu.RUnlock()
			for i, ts := range list {
				if !ts.inFlight.CompareAndSwap(false, true) {
					continue
				}
				// spread targets of a group across the first part of the interval
				delay := time.Duration(0)
				if len(list) > 1 {
					spread := iv / 2
					if spread > 10*time.Second {
						spread = 10 * time.Second
					}
					delay = time.Duration(float64(spread) * float64(i) / float64(len(list)))
				}
				go func(ts *TargetState, delay time.Duration) {
					defer ts.inFlight.Store(false)
					if delay > 0 {
						select {
						case <-ctx.Done():
							return
						case <-time.After(delay):
						}
					}
					e.sem <- struct{}{}
					defer func() { <-e.sem }()
					e.probe(ts, iv)
				}(ts, delay)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
	}
}

func (e *Engine) resolve(ts *TargetState) (net.IP, error) {
	e.mu.RLock()
	ip, at, t := ts.ip, ts.resolvedAt, ts.T
	e.mu.RUnlock()
	host := t.Host
	if t.Method == "http" {
		return nil, nil
	}
	if p := net.ParseIP(host); p != nil {
		return p, nil
	}
	if ip != nil && time.Since(at) < 30*time.Minute {
		return ip, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		if ip != nil {
			return ip, nil // keep last good IP: DNS trouble must not look like packet loss
		}
		return nil, fmt.Errorf("cannot resolve %s", host)
	}
	e.mu.Lock()
	ts.ip, ts.resolvedAt = ips[0], time.Now()
	e.mu.Unlock()
	return ips[0], nil
}

// approximate bytes on the wire per probe, for the data-usage estimate
func probeBytes(method string) int64 {
	switch method {
	case "icmp":
		return 2 * (32 + 28 + 18)
	case "tcp":
		return 7 * 58
	case "dns":
		return 2 * 100
	case "http":
		return 7000
	}
	return 100
}

func (e *Engine) probe(ts *TargetState, iv time.Duration) {
	e.mu.RLock()
	t := ts.T
	e.mu.RUnlock()
	e.bytesDay.Add(probeBytes(t.Method))
	var v float64 = -1
	detail := ""
	ip, err := e.resolve(ts)
	if err != nil {
		e.record(ts, -1, err.Error())
		return
	}
	switch t.Method {
	case "icmp":
		to := 2 * time.Second
		if iv < to {
			to = iv
		}
		if to < 900*time.Millisecond {
			to = 900 * time.Millisecond
		}
		r := icmpEcho(ip, 0, 32, false, to)
		if r.OK {
			v = float64(r.RTT.Microseconds()) / 1000
		} else {
			detail = icmpStatusText(r.Status)
		}
	case "tcp":
		d, err := tcpProbe(ip, t.Port, 3*time.Second)
		if err == nil {
			v = float64(d.Microseconds()) / 1000
		} else {
			detail = shortErr(err)
		}
	case "dns":
		name := dnsNames[rand.Intn(len(dnsNames))]
		r, err := dnsQuery(ip.String(), name, 2*time.Second)
		switch {
		case err != nil:
			detail = shortErr(err)
		case r.Rcode != 0:
			detail = fmt.Sprintf("DNS error code %d for %s", r.Rcode, name)
		default:
			v = float64(r.RTT.Microseconds()) / 1000
			detail = "resolved " + name
		}
	case "http":
		r, err := httpProbe(t.Host, 10*time.Second)
		if err != nil {
			detail = shortErr(err)
		} else {
			detail = fmt.Sprintf("DNS %s · connect %s · TLS %s · first byte %s · HTTP %d",
				fmtDur(r.DNS), fmtDur(r.Connect), fmtDur(r.TLS), fmtDur(r.TTFB), r.Status)
			if t.Expect != 0 && r.Status != t.Expect {
				detail = fmt.Sprintf("Got HTTP %d instead of %d — redirect, captive portal or interception? (%s)", r.Status, t.Expect, detail)
			} else {
				v = float64(r.TTFB.Microseconds()) / 1000
			}
		}
	}
	e.record(ts, v, detail)
}

func icmpStatusText(s uint32) string {
	switch s {
	case ipReqTimedOut:
		return "timed out"
	case ipDestHostUnreachable:
		return "host unreachable"
	case ipDestNetUnreachable:
		return "network unreachable"
	case ipTTLExpiredTransit:
		return "TTL expired (routing loop?)"
	case ipPacketTooBig:
		return "packet too big"
	}
	return fmt.Sprintf("ICMP error %d", s)
}

func shortErr(err error) string {
	s := err.Error()
	if strings.Contains(s, "timeout") || strings.Contains(s, "deadline exceeded") {
		return "timed out"
	}
	if i := strings.LastIndex(s, ": "); i > 0 && len(s)-i < 80 {
		return s[i+2:]
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func fmtDur(d time.Duration) string {
	if d <= 0 {
		return "–"
	}
	return fmt.Sprintf("%.0fms", float64(d.Microseconds())/1000)
}

func (e *Engine) record(ts *TargetState, v float64, detail string) {
	if e.speed.isRunning() {
		return // the speed test loads the line on purpose; don't let it pollute history/evidence
	}
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	s := Sample{T: now.UnixMilli(), V: float32(v)}
	ts.raw = append(ts.raw, s)
	cut := now.Add(-15 * time.Minute).UnixMilli()
	i := 0
	for i < len(ts.raw) && ts.raw[i].T < cut {
		i++
	}
	if i > 0 {
		ts.raw = append(ts.raw[:0], ts.raw[i:]...)
	}
	if detail != "" || v >= 0 {
		ts.detail = detail
	}
	min := now.Unix() / 60 * 60
	if ts.curMin != 0 && min != ts.curMin {
		e.closeMinuteLocked(ts)
	}
	ts.curMin = min
	if v < 0 {
		ts.curLost++
	} else {
		ts.curVals = append(ts.curVals, float32(v))
	}
	e.computeStatsLocked(ts, now)
}

func (e *Engine) closeMinuteLocked(ts *TargetState) {
	n := len(ts.curVals) + ts.curLost
	if n == 0 {
		return
	}
	a := MinuteAgg{T: ts.curMin, N: n, Lost: ts.curLost}
	if len(ts.curVals) > 0 {
		vals := append([]float32(nil), ts.curVals...)
		var sum, jit float64
		for i, x := range ts.curVals {
			sum += float64(x)
			if i > 0 {
				jit += math.Abs(float64(x - ts.curVals[i-1]))
			}
		}
		sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
		a.Avg = float32(sum / float64(len(vals)))
		a.Min, a.Max = vals[0], vals[len(vals)-1]
		a.P50 = vals[len(vals)/2]
		a.P95 = vals[int(math.Min(float64(len(vals)-1), math.Ceil(0.95*float64(len(vals)))-1))]
		if len(vals) > 1 {
			a.Jit = float32(jit / float64(len(vals)-1))
		}
		// baseline: tracks "normal" latency, falls fast and rises slowly
		if float64(a.Lost)/float64(n) < 0.05 && len(vals) >= 2 {
			p := float64(a.P50)
			switch {
			case ts.baseline == 0:
				ts.baseline = p
			case p < ts.baseline:
				ts.baseline += 0.2 * (p - ts.baseline)
			default:
				ts.baseline += 0.01 * (p - ts.baseline)
			}
		}
	}
	ts.minutes = append(ts.minutes, a)
	if len(ts.minutes) > 1440 {
		ts.minutes = ts.minutes[len(ts.minutes)-1440:]
	}
	ts.curVals = ts.curVals[:0]
	ts.curLost = 0
	if e.store != nil {
		e.store.writeMinute(e.net.Name, ts.T, a)
	}
}

func (e *Engine) windowFor(ts *TargetState) time.Duration {
	w := time.Duration(e.cfg.Thresholds.WindowSec) * time.Second
	if g := e.cfg.group(ts.T.Group); g != nil {
		if min := time.Duration(g.IntervalSec*4) * time.Second; min > w {
			w = min
		}
	}
	return w
}

func (e *Engine) computeStatsLocked(ts *TargetState, now time.Time) {
	from := now.Add(-e.windowFor(ts)).UnixMilli()
	var vals []float64
	st := Stats{}
	prev := -1.0
	var jit float64
	var jn int
	for _, s := range ts.raw {
		if s.T < from {
			continue
		}
		st.N++
		if s.V < 0 {
			st.Lost++
			continue
		}
		x := float64(s.V)
		vals = append(vals, x)
		if prev >= 0 {
			jit += math.Abs(x - prev)
			jn++
		}
		prev = x
	}
	if n := len(ts.raw); n > 0 {
		st.Last = float64(ts.raw[n-1].V)
	}
	if st.N > 0 {
		st.Loss = 100 * float64(st.Lost) / float64(st.N)
	}
	if len(vals) > 0 {
		sort.Float64s(vals)
		var sum float64
		for _, x := range vals {
			sum += x
		}
		st.Avg = sum / float64(len(vals))
		st.Min, st.Max = vals[0], vals[len(vals)-1]
		st.P95 = vals[int(math.Min(float64(len(vals)-1), math.Ceil(0.95*float64(len(vals)))-1))]
	}
	if jn > 0 {
		st.Jitter = jit / float64(jn)
	}
	ts.stats = st
	ts.status = e.statusFor(ts)
}

func (e *Engine) statusFor(ts *TargetState) string {
	st := ts.stats
	th := e.cfg.Thresholds
	if st.N == 0 {
		return "unknown"
	}
	if st.Lost == st.N && (st.N >= 2 || ts.T.Method == "http" || ts.T.Method == "tcp" || ts.T.Method == "dns") {
		return "down"
	}
	level := 0
	raise := func(l int) {
		if l > level {
			level = l
		}
	}
	if st.Loss >= th.LossBad {
		raise(2)
	} else if st.Loss >= th.LossWarn && st.Lost >= 1 && st.N >= 5 {
		raise(1)
	} else if st.Lost >= 1 && st.N < 5 {
		raise(1)
	}
	b := ts.baseline
	if b > 0 && st.Avg > 0 {
		fw, aw, fb, ab := th.LatFactorWarn, th.LatAddWarnMs, th.LatFactorBad, th.LatAddBadMs
		if ts.T.Method == "http" || ts.T.Method == "dns" {
			fw, aw, fb, ab = fw*1.5, aw*3, fb*1.5, ab*3
		}
		if st.Avg > b*fb+ab {
			raise(2)
		} else if st.Avg > b*fw+aw {
			raise(1)
		}
	}
	if ts.T.Method == "icmp" && st.N-st.Lost >= 4 {
		if st.Jitter >= th.JitterBad {
			raise(2)
		} else if st.Jitter >= th.JitterWarn {
			raise(1)
		}
	}
	return []string{"ok", "warn", "bad"}[level]
}

// ---------- housekeeping: adapter, periodic checks, diagnosis ----------

func (e *Engine) housekeeping() {
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	n := 0
	for range tk.C {
		n++
		cfg := e.Config()
		paused := e.Paused()
		if !paused && cfg.Checks.Adapter && n%2 == 0 {
			e.refreshAdapter()
		}
		e.evaluate()
		if paused {
			continue
		}
		c := cfg.Checks
		e.every("publicip", c.PublicIP.Enabled, time.Duration(c.PublicIP.IntervalMin)*time.Minute, 3*time.Second, e.checkPublicIP)
		e.every("ipv6", c.IPv6.Enabled, time.Duration(c.IPv6.IntervalMin)*time.Minute, 8*time.Second, e.checkIPv6)
		e.every("nat", c.NAT.Enabled, time.Duration(c.NAT.IntervalMin)*time.Minute, 15*time.Second, e.checkNAT)
		e.every("mtu", c.MTU.Enabled, time.Duration(c.MTU.IntervalMin)*time.Minute, 20*time.Second, e.checkMTU)
		e.every("hijack", c.DNSHijack.Enabled, time.Duration(c.DNSHijack.IntervalMin)*time.Minute, 25*time.Second, e.checkHijack)
		e.every("isphop", c.AutoISPHop, 6*time.Hour, 5*time.Second, e.discoverISPHop)
		e.every("traces", c.Traceroute.Enabled, time.Duration(c.Traceroute.IntervalMin)*time.Minute, 90*time.Second, e.scheduledTraces)
		e.every("steam", c.SteamUpdate, 24*time.Hour, 40*time.Second, e.refreshSteam)
		e.every("speed", c.SpeedTest.Scheduled, time.Duration(c.SpeedTest.IntervalHours)*time.Hour, time.Duration(c.SpeedTest.IntervalHours)*time.Hour, func() { e.speed.Start("scheduled") })
		e.every("cleanup", true, 24*time.Hour, time.Minute, func() { e.store.cleanup(cfg.RetentionDays) })
		e.every("baselines", true, 5*time.Minute, 5*time.Minute, e.saveBaselines)
		if d := time.Now().Format("2006-01-02"); d != e.dayKey {
			e.dayKey = d
			e.bytesDay.Store(0)
		}
	}
}

// every runs fn at most once per interval, the first time after `first`, never concurrently.
func (e *Engine) every(key string, enabled bool, interval, first time.Duration, fn func()) {
	if !enabled || interval <= 0 {
		return
	}
	e.mu.Lock()
	last, ok := e.lastRun[key]
	if !ok {
		last = e.started.Add(first - interval)
		e.lastRun[key] = last
	}
	if time.Since(last) < interval || e.running[key] {
		e.mu.Unlock()
		return
	}
	e.lastRun[key] = time.Now()
	e.running[key] = true
	e.mu.Unlock()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("task %s panicked: %v", key, r)
			}
			e.mu.Lock()
			e.running[key] = false
			e.mu.Unlock()
		}()
		fn()
	}()
}

func (e *Engine) refreshAdapter() {
	a := readAdapter()
	now := time.Now()
	e.mu.Lock()
	prev, prevAt := e.prevAdapter, e.prevAdAt
	v := AdapterView{AdapterInfo: a, LinkChanges: e.adapter.LinkChanges}
	if prev.Found && a.Found && prev.IfIndex == a.IfIndex && !prevAt.IsZero() {
		dt := now.Sub(prevAt).Seconds()
		if dt > 0 && a.InOctets >= prev.InOctets && a.OutOctets >= prev.OutOctets {
			v.RxMbps = float64(a.InOctets-prev.InOctets) * 8 / dt / 1e6
			v.TxMbps = float64(a.OutOctets-prev.OutOctets) * 8 / dt / 1e6
		}
	}
	sum := a.InErrors + a.OutErrors + a.InDiscards
	e.errHist = append(e.errHist, errPoint{now, sum})
	for len(e.errHist) > 0 && now.Sub(e.errHist[0].t) > 70*time.Second {
		e.errHist = e.errHist[1:]
	}
	if len(e.errHist) > 1 && e.errHist[0].sum <= sum {
		span := now.Sub(e.errHist[0].t).Minutes()
		if span > 0.25 {
			v.ErrPerMin = float64(sum-e.errHist[0].sum) / span
		}
	}
	gwChanged := prev.Found && prev.Gateway != a.Gateway
	dnsChanged := prev.Found && strings.Join(prev.DNS, ",") != strings.Join(a.DNS, ",")
	needSync := !prev.Found || gwChanged || dnsChanged
	var evs [][3]string
	if prev.Found {
		if prev.Up && !a.Up {
			v.LinkChanges++
			evs = append(evs, [3]string{"bad", "Ethernet link went DOWN", a.Name + " lost its connection (cable, switch port or router)."})
		} else if !prev.Up && a.Up {
			v.LinkChanges++
			evs = append(evs, [3]string{"ok", "Ethernet link is back UP", fmt.Sprintf("%s reconnected at %.0f Mbps.", a.Name, a.LinkMbps)})
		} else if a.Up && prev.LinkMbps != a.LinkMbps && prev.LinkMbps > 0 && a.LinkMbps > 0 {
			lvl := "info"
			if a.LinkMbps < prev.LinkMbps {
				lvl = "warn"
			}
			evs = append(evs, [3]string{lvl, fmt.Sprintf("Link speed changed %.0f → %.0f Mbps", prev.LinkMbps, a.LinkMbps), "A drop to 100 Mbps or 10 Mbps usually means a damaged cable or bad port."})
		}
		if gwChanged {
			evs = append(evs, [3]string{"info", "Router/gateway changed", fmt.Sprintf("%s → %s (different network?)", orDash(prev.Gateway), orDash(a.Gateway))})
		}
		if prev.VPN != a.VPN || prev.IfIndex != a.IfIndex && a.VPN {
			if a.VPN {
				evs = append(evs, [3]string{"info", "Traffic now goes through a VPN/tunnel", a.Description})
			} else if prev.VPN {
				evs = append(evs, [3]string{"info", "VPN/tunnel no longer in use", "Now using " + a.Name})
			}
		}
	}
	e.adapter = v
	e.prevAdapter, e.prevAdAt = a, now
	if needSync {
		e.syncTargetsLocked()
	}
	name := e.net.Name
	e.mu.Unlock()
	for _, ev := range evs {
		e.events.Add(ev[0], "change", "", ev[1], ev[2], 0, name)
		if ev[0] == "warn" {
			e.maybeNotify("linkspeed", "local", ev[1], ev[2], ev[0])
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}

func (e *Engine) netName() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.net.Name
}

func (e *Engine) checkPublicIP() {
	t, err := cfTrace("https://www.cloudflare.com/cdn-cgi/trace", 8*time.Second)
	if err != nil {
		t, err = cfTrace("https://1.1.1.1/cdn-cgi/trace", 8*time.Second)
		if err != nil {
			return
		}
	}
	asn := lookupASN(net.ParseIP(t.IP))
	e.mu.Lock()
	prev := e.net
	e.net.PublicIP, e.net.Colo, e.net.Loc = t.IP, t.Colo, t.Loc
	e.net.CheckedAt = time.Now().UnixMilli()
	if asn.ASN != "" {
		e.net.ASN, e.net.ASName = asn.ASN, asn.Name
	}
	key := "unknown"
	if e.net.ASN != "" {
		key = "AS" + e.net.ASN
	}
	switchedNet := prev.Key != "" && prev.Key != key
	firstTime := prev.Key == ""
	e.net.Key = key
	if alias := e.cfg.NetworkAliases[key]; alias != "" {
		e.net.Name = alias
	} else if e.net.ASName != "" {
		n := e.net.ASName
		if i := strings.Index(n, ","); i > 0 {
			n = n[:i]
		}
		e.net.Name = n
	} else {
		e.net.Name = key
	}
	cur := e.net
	if switchedNet || firstTime {
		e.loadBaselinesLocked(key)
	}
	e.mu.Unlock()
	if switchedNet {
		e.events.Add("info", "change", "", "Switched network: "+prev.Name+" → "+cur.Name, fmt.Sprintf("Public IP %s (AS%s %s)", cur.PublicIP, cur.ASN, cur.ASName), 0, cur.Name)
		e.maybeNotify("net", "changes", "Network changed", prev.Name+" → "+cur.Name, "info")
		go e.checkNAT()
	} else if prev.PublicIP != "" && prev.PublicIP != cur.PublicIP {
		e.events.Add("info", "change", "", "Public IP changed", prev.PublicIP+" → "+cur.PublicIP+" (router reconnected or ISP reassigned)", 0, cur.Name)
		e.maybeNotify("ip", "changes", "Public IP changed", prev.PublicIP+" → "+cur.PublicIP, "info")
	}
	if prev.Colo != "" && prev.Colo != cur.Colo && !switchedNet {
		e.events.Add("warn", "change", "", "Cloudflare edge changed "+prev.Colo+" → "+cur.Colo,
			"Your traffic to Cloudflare-hosted sites now enters at "+cur.Colo+". A move away from a local (DAC) edge usually means slower sites — an ISP peering/routing change.", 0, cur.Name)
		e.maybeNotify("colo", "changes", "Routing change", "Cloudflare edge "+prev.Colo+" → "+cur.Colo, "warn")
	}
}

func (e *Engine) checkIPv6() {
	e.mu.RLock()
	hasAddr := len(e.adapter.IPv6Global) > 0
	e.mu.RUnlock()
	status, note := "", ""
	if !hasAddr {
		status, note = "not offered", "No public IPv6 address on this connection. Not a problem — everything works over IPv4."
	} else {
		ok := 0
		for _, h := range []string{"2606:4700:4700::1111", "2001:4860:4860::8888"} {
			if _, err := tcpProbe(net.ParseIP(h), 443, 3*time.Second); err == nil {
				ok++
			}
		}
		if ok > 0 {
			status, note = "working", "IPv6 connectivity is working."
		} else {
			status, note = "broken", "This PC has an IPv6 address but IPv6 traffic doesn't get out. Apps may stall for seconds before falling back to IPv4. Fix at the router/ISP or disable IPv6 on the adapter."
		}
	}
	e.mu.Lock()
	prev := e.net.IPv6
	e.net.IPv6, e.net.IPv6Note = status, note
	name := e.net.Name
	e.mu.Unlock()
	if prev != "" && prev != status && (status == "broken" || prev == "broken") {
		lvl := "warn"
		if status != "broken" {
			lvl = "ok"
		}
		e.events.Add(lvl, "change", "", "IPv6 is now "+status, note, 0, name)
	}
}

func (e *Engine) checkNAT() {
	e.mu.RLock()
	local := append([]string(nil), e.adapter.IPv4...)
	e.mu.RUnlock()
	n := detectNAT(local)
	e.mu.Lock()
	prev := e.net.NAT
	if n.CGNAT == "unknown" || n.CGNAT == "" {
		n.CGNAT, n.CGNATNote = prev.CGNAT, prev.CGNATNote
	}
	e.net.NAT = n
	name := e.net.Name
	e.mu.Unlock()
	if prev.Checked && prev.Type != n.Type {
		e.events.Add("info", "change", "", "NAT type changed: "+n.Type, n.Detail, 0, name)
	}
}

func (e *Engine) checkMTU() {
	dst := net.IPv4(1, 1, 1, 1)
	if icmpEcho(dst, 0, 32, false, 2*time.Second).Status != ipSuccess {
		return // can't test while offline
	}
	ok := func(size int) bool {
		for i := 0; i < 2; i++ {
			if icmpEcho(dst, 0, size, true, 2*time.Second).OK {
				return true
			}
		}
		return false
	}
	mtu, note := 0, ""
	if ok(1472) {
		mtu, note = 1500, "Full 1500-byte packets pass. No fragmentation problems."
	} else {
		lo, hi := 1000, 1472
		for lo < hi {
			mid := (lo + hi + 1) / 2
			if ok(mid) {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		mtu = lo + 28
		switch {
		case mtu >= 1480:
			note = fmt.Sprintf("Path MTU %d (typical for PPPoE fibre). Fine.", mtu)
		case mtu >= 1400:
			note = fmt.Sprintf("Path MTU %d — a tunnel or VPN in the path. Usually fine.", mtu)
		default:
			note = fmt.Sprintf("Path MTU only %d — may cause some sites, VPNs or uploads to hang. Ask your ISP/check router MTU.", mtu)
		}
	}
	e.mu.Lock()
	prev := e.net.MTU
	e.net.MTU, e.net.MTUNote = mtu, note
	name := e.net.Name
	e.mu.Unlock()
	if prev != 0 && prev != mtu {
		e.events.Add("info", "change", "", fmt.Sprintf("Path MTU changed %d → %d", prev, mtu), note, 0, name)
	}
}

func (e *Engine) checkHijack() {
	e.mu.RLock()
	servers := append([]string(nil), e.adapter.DNS...)
	e.mu.RUnlock()
	if len(servers) == 0 {
		return
	}
	name := "netpulse-" + randomLabel(12) + ".example.com"
	status, note := "clean", "Your DNS correctly says non-existent sites don't exist."
	answered := false
	for _, s := range servers {
		r, err := dnsQuery(s, name, 3*time.Second)
		if err != nil {
			continue
		}
		answered = true
		if r.Rcode == 0 && len(r.IPs) > 0 {
			status = "hijacking"
			note = fmt.Sprintf("DNS server %s returned %s for a non-existent name. Your ISP redirects typos to its own pages — harmless for browsing but can break some apps. Consider 1.1.1.1 or 8.8.8.8.", s, r.IPs[0])
			break
		}
	}
	if !answered {
		return
	}
	e.mu.Lock()
	prev := e.net.Hijack
	e.net.Hijack, e.net.HijackNt = status, note
	nn := e.net.Name
	e.mu.Unlock()
	if prev != "" && prev != status {
		e.events.Add("warn", "change", "", "DNS behaviour changed: "+status, note, 0, nn)
	}
}

func (e *Engine) discoverISPHop() {
	t := traceroute(net.IPv4(1, 1, 1, 1), 10, 1, time.Second)
	hop := ""
	for i, h := range t.Hops {
		if i == 0 || h.IP == "" {
			continue
		}
		ip := net.ParseIP(h.IP)
		if !isPrivateOrCGNAT(ip) && h.IP != "1.1.1.1" {
			if icmpEcho(ip, 0, 32, false, time.Second).OK {
				hop = h.IP
				break
			}
		}
	}
	cg, note := traceCGNAT(t)
	e.mu.Lock()
	if hop != "" {
		e.net.ISPHop = hop
	}
	if e.net.NAT.CGNAT != "yes" {
		e.net.NAT.CGNAT, e.net.NAT.CGNATNote = cg, note
	}
	e.syncTargetsLocked()
	e.mu.Unlock()
}

func (e *Engine) refreshSteam() {
	pops, err := fetchSteamPops()
	if err != nil {
		return
	}
	e.mu.Lock()
	changed := false
	for i := range e.cfg.Targets {
		t := &e.cfg.Targets[i]
		if t.SteamPop == "" {
			continue
		}
		if ip, ok := pops[t.SteamPop]; ok && ip != t.Host {
			t.Host = ip
			changed = true
		}
	}
	var c *Config
	if changed {
		c = e.cfg.clone()
		e.syncTargetsLocked()
	}
	e.mu.Unlock()
	if changed {
		saveConfig(e.cfgPath, c)
	}
}

func (e *Engine) loadBaselinesLocked(key string) {
	b := e.store.loadBaselines()[key]
	for id, ts := range e.targets {
		if v, ok := b[id]; ok {
			ts.baseline = v
		} else if key != "" {
			ts.baseline = 0
		}
	}
}

func (e *Engine) saveBaselines() {
	e.mu.RLock()
	key := e.net.Key
	m := map[string]float64{}
	for id, ts := range e.targets {
		if ts.baseline > 0 {
			m[id] = ts.baseline
		}
	}
	e.mu.RUnlock()
	if key == "" {
		return
	}
	e.store.saveBaselines(key, m)
}
