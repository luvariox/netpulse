package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html"
	"math"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed web/index.html
var indexHTML []byte

const appVersion = "1.0.0"

type targetView struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Method   string     `json:"method"`
	Host     string     `json:"host"`
	Port     int        `json:"port,omitempty"`
	IP       string     `json:"ip"`
	Enabled  bool       `json:"enabled"`
	Auto     bool       `json:"auto"`
	Status   string     `json:"status"`
	Stats    Stats      `json:"stats"`
	Baseline float64    `json:"baseline"`
	Detail   string     `json:"detail"`
	Spark    [][2]any   `json:"spark"`
	Hour     hourSummary `json:"hour"`
}

type hourSummary struct {
	Avg  float64 `json:"avg"`
	Loss float64 `json:"loss"`
	P95  float64 `json:"p95"`
}

type groupView struct {
	Group
	Layer   LayerStatus  `json:"layer"`
	Targets []targetView `json:"targets"`
}

type stateView struct {
	Now      int64        `json:"now"`
	Started  int64        `json:"started"`
	Version  string       `json:"version"`
	Paused   bool         `json:"paused"`
	Net      NetState     `json:"net"`
	Adapter  AdapterView  `json:"adapter"`
	Diag     Diagnosis    `json:"diag"`
	Groups   []groupView  `json:"groups"`
	Events   []Event      `json:"events"`
	Speed    SpeedView    `json:"speed"`
	Traffic  trafficView  `json:"traffic"`
	Tracing  []string     `json:"tracing"`
	Outages  outageView   `json:"outages"`
	DataDir  string       `json:"dataDir"`
	Proc     procView     `json:"proc"`
}

type procView struct {
	HeapMB     float64 `json:"heapMB"`
	SysMB      float64 `json:"sysMB"`
	Goroutines int     `json:"goroutines"`
}

func procStats() procView {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return procView{HeapMB: float64(m.HeapAlloc) / 1e6, SysMB: float64(m.Sys-m.HeapReleased) / 1e6, Goroutines: runtime.NumGoroutine()}
}

type trafficView struct {
	EstMonthlyMB float64 `json:"estMonthlyMB"`
	EstBps       float64 `json:"estBps"`
	TodayMB      float64 `json:"todayMB"`
}

type outageView struct {
	Count24h  int   `json:"count24h"`
	DownMs24h int64 `json:"downMs24h"`
	Count7d   int   `json:"count7d"`
	DownMs7d  int64 `json:"downMs7d"`
}

// spark: last 10 minutes in 10-second buckets → [avgMs|null, lossFraction]
func sparkOf(raw []Sample, now time.Time) [][2]any {
	const buckets, width = 60, int64(10000)
	start := now.UnixMilli() - buckets*width
	sum := make([]float64, buckets)
	cnt := make([]int, buckets)
	lost := make([]int, buckets)
	for _, s := range raw {
		if s.T < start {
			continue
		}
		i := int((s.T - start) / width)
		if i >= buckets {
			i = buckets - 1
		}
		if s.V < 0 {
			lost[i]++
		} else {
			sum[i] += float64(s.V)
			cnt[i]++
		}
	}
	out := make([][2]any, buckets)
	for i := range out {
		var v any
		if cnt[i] > 0 {
			v = math.Round(sum[i]/float64(cnt[i])*10) / 10
		}
		l := 0.0
		if t := cnt[i] + lost[i]; t > 0 {
			l = float64(lost[i]) / float64(t)
		}
		out[i] = [2]any{v, l}
	}
	return out
}

func hourOf(mins []MinuteAgg, now time.Time) hourSummary {
	from := now.Add(-time.Hour).Unix()
	var n, lost int
	var sum, p95 float64
	var k int
	for _, m := range mins {
		if m.T < from {
			continue
		}
		n += m.N
		lost += m.Lost
		if m.N > m.Lost {
			sum += float64(m.Avg) * float64(m.N-m.Lost)
			k += m.N - m.Lost
			if float64(m.P95) > p95 {
				p95 = float64(m.P95)
			}
		}
	}
	h := hourSummary{P95: p95}
	if k > 0 {
		h.Avg = sum / float64(k)
	}
	if n > 0 {
		h.Loss = 100 * float64(lost) / float64(n)
	}
	return h
}

func (e *Engine) estTraffic() trafficView {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var bps float64
	for _, id := range e.order {
		ts := e.targets[id]
		g := e.cfg.group(ts.T.Group)
		if g == nil || !g.Enabled || !ts.T.Enabled || g.Role == "lan" { // router pings never leave the LAN
			continue
		}
		bps += float64(probeBytes(ts.T.Method)) / g.IntervalSec
	}
	c := e.cfg.Checks
	if c.Traceroute.Enabled {
		bps += 8 * 30 * 3 * 120 / float64(c.Traceroute.IntervalMin*60)
	}
	if c.PublicIP.Enabled {
		bps += 6000 / float64(c.PublicIP.IntervalMin*60)
	}
	return trafficView{EstBps: bps, EstMonthlyMB: bps * 86400 * 30 / 1e6, TodayMB: float64(e.bytesDay.Load()) / 1e6}
}

func (e *Engine) outageStats() outageView {
	var o outageView
	now := time.Now().UnixMilli()
	for _, ev := range e.events.Recent(1000) {
		if ev.Kind != "outage-end" {
			continue
		}
		if now-ev.T < 24*3600*1000 {
			o.Count24h++
			o.DownMs24h += ev.DurMs
		}
		if now-ev.T < 7*24*3600*1000 {
			o.Count7d++
			o.DownMs7d += ev.DurMs
		}
	}
	return o
}

func (e *Engine) State() stateView {
	now := time.Now()
	traffic := e.estTraffic()
	outages := e.outageStats()
	e.mu.RLock()
	v := stateView{
		Now: now.UnixMilli(), Started: e.started.UnixMilli(), Version: appVersion, Paused: e.paused,
		Net: e.net, Adapter: e.adapter, Diag: e.diag, Traffic: traffic, Outages: outages,
		DataDir: e.store.dir,
	}
	layers := map[string]LayerStatus{}
	for _, l := range e.diag.Layers {
		layers[l.ID] = l
	}
	for _, g := range e.cfg.Groups {
		gv := groupView{Group: g, Layer: layers[g.ID]}
		for _, id := range e.order {
			ts := e.targets[id]
			if ts.T.Group != g.ID {
				continue
			}
			tv := targetView{ID: id, Name: ts.T.Name, Method: ts.T.Method, Host: ts.T.Host, Port: ts.T.Port,
				Enabled: ts.T.Enabled, Auto: ts.T.Auto, Status: ts.status, Stats: ts.stats,
				Baseline: math.Round(ts.baseline*10) / 10, Detail: ts.detail, Spark: sparkOf(ts.raw, now), Hour: hourOf(ts.minutes, now)}
			if ts.ip != nil {
				tv.IP = ts.ip.String()
			}
			if !ts.T.Enabled {
				tv.Status = "off"
				tv.Spark = nil
			}
			gv.Targets = append(gv.Targets, tv)
		}
		v.Groups = append(v.Groups, gv)
	}
	for id := range e.tracing {
		v.Tracing = append(v.Tracing, id)
	}
	e.mu.RUnlock()
	v.Events = e.events.Recent(150)
	v.Speed = e.speed.View()
	v.Proc = procStats()
	return v
}

// ---------- HTTP server ----------

func (e *Engine) Handler(port int) http.Handler {
	mux := http.NewServeMux()
	allowedHosts := map[string]bool{fmt.Sprintf("127.0.0.1:%d", port): true, fmt.Sprintf("localhost:%d", port): true}
	guard := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			// block DNS-rebinding and cross-site requests: only our own origin may talk to us
			if !allowedHosts[r.Host] {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if r.Method != http.MethodGet && r.Header.Get("X-NetPulse") != "1" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			h(w, r)
		}
	}
	post := func(h http.HandlerFunc) http.HandlerFunc {
		return guard(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "POST required", http.StatusMethodNotAllowed)
				return
			}
			h(w, r)
		})
	}
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/", guard(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
		w.Write(indexHTML)
	}))
	mux.HandleFunc("/api/state", guard(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, e.State()) }))
	mux.HandleFunc("/api/config", guard(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			c := &Config{}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(c); err != nil {
				http.Error(w, "bad JSON: "+err.Error(), 400)
				return
			}
			if err := e.ApplyConfig(c); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
		}
		writeJSON(w, e.Config())
	}))
	mux.HandleFunc("/api/defaults", guard(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, defaultConfig()) }))
	mux.HandleFunc("/api/pause", post(func(w http.ResponseWriter, r *http.Request) {
		e.SetPaused(r.URL.Query().Get("on") == "1")
		writeJSON(w, map[string]bool{"paused": e.Paused()})
	}))
	mux.HandleFunc("/api/notify-test", post(func(w http.ResponseWriter, r *http.Request) {
		e.notify("NetPulse test notification", "Notifications are working. You'll see alerts like this when your connection has a problem.", "info")
		writeJSON(w, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("/api/speedtest", post(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"started": e.speed.Start("manual")})
	}))
	mux.HandleFunc("/api/trace", guard(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("target")
		if r.Method == http.MethodPost {
			go e.traceTarget(id, "manual")
			writeJSON(w, map[string]bool{"started": true})
			return
		}
		e.mu.RLock()
		out := map[string]*TracePair{}
		for k, v := range e.traces {
			out[k] = v
		}
		e.mu.RUnlock()
		writeJSON(w, out)
	}))
	mux.HandleFunc("/api/network/alias", post(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Name string }
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
		c := e.Config()
		key := e.State().Net.Key
		if key == "" {
			http.Error(w, "network not identified yet", 400)
			return
		}
		name := strings.TrimSpace(body.Name)
		if name == "" {
			delete(c.NetworkAliases, key)
		} else {
			c.NetworkAliases[key] = name
		}
		if err := e.ApplyConfig(c); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		go e.checkPublicIP()
		writeJSON(w, map[string]string{"ok": "1"})
	}))
	mux.HandleFunc("/api/history", guard(func(w http.ResponseWriter, r *http.Request) {
		ids := strings.Split(r.URL.Query().Get("targets"), ",")
		hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
		if hours <= 0 {
			hours = 1
		}
		if hours > 24*90 {
			hours = 24 * 90
		}
		writeJSON(w, e.history(ids, time.Duration(hours)*time.Hour))
	}))
	mux.HandleFunc("/api/export.csv", guard(func(w http.ResponseWriter, r *http.Request) {
		days, _ := strconv.Atoi(r.URL.Query().Get("days"))
		if days <= 0 {
			days = 7
		}
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=netpulse-%dd.csv", days))
		fmt.Fprintln(w, "time,network,target_id,target_name,group,probes,lost,loss_pct,avg_ms,p95_ms,jitter_ms")
		e.store.readHistory(time.Now().AddDate(0, 0, -days), time.Now(), func(m minuteRec) {
			loss := 0.0
			if m.A.N > 0 {
				loss = 100 * float64(m.A.Lost) / float64(m.A.N)
			}
			fmt.Fprintf(w, "%s,%s,%s,%s,%s,%d,%d,%.1f,%.1f,%.1f,%.1f\n", time.Unix(m.A.T, 0).Format("2006-01-02 15:04"),
				m.Network, m.ID, m.Name, m.Group, m.A.N, m.A.Lost, loss, m.A.Avg, m.A.P95, m.A.Jit)
		})
	}))
	mux.HandleFunc("/report", guard(func(w http.ResponseWriter, r *http.Request) {
		days, _ := strconv.Atoi(r.URL.Query().Get("days"))
		if days <= 0 {
			days = 7
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		e.writeReport(w, days)
	}))
	return mux
}

type histSeries struct {
	ID     string     `json:"id"`
	Name   string     `json:"name"`
	Points [][4]float64 `json:"points"` // t(ms), avg, p95, loss%
}

func (e *Engine) history(ids []string, span time.Duration) []histSeries {
	now := time.Now()
	from := now.Add(-span)
	want := map[string]bool{}
	for _, id := range ids {
		if id != "" {
			want[id] = true
		}
	}
	data := map[string][]MinuteAgg{}
	names := map[string]string{}
	e.mu.RLock()
	for id := range want {
		if ts, ok := e.targets[id]; ok {
			names[id] = ts.T.Name
			if span <= 24*time.Hour {
				for _, m := range ts.minutes {
					if m.T >= from.Unix() {
						data[id] = append(data[id], m)
					}
				}
			}
		}
	}
	e.mu.RUnlock()
	if span > 24*time.Hour {
		e.store.readHistory(from, now, func(m minuteRec) {
			if want[m.ID] {
				data[m.ID] = append(data[m.ID], m.A)
				if names[m.ID] == "" {
					names[m.ID] = m.Name
				}
			}
		})
	}
	bucket := int64(span.Seconds()) / 600 // ≤ 600 points per series
	if bucket < 60 {
		bucket = 60
	}
	bucket = (bucket + 59) / 60 * 60
	var out []histSeries
	for id := range want {
		mins := data[id]
		sort.Slice(mins, func(i, j int) bool { return mins[i].T < mins[j].T })
		s := histSeries{ID: id, Name: names[id]}
		var cur int64 = -1
		var n, lost, k int
		var sum, p95 float64
		emit := func() {
			if cur < 0 || n == 0 {
				return
			}
			avg := -1.0
			if k > 0 {
				avg = sum / float64(k)
			}
			s.Points = append(s.Points, [4]float64{float64(cur * 1000), round1(avg), round1(p95), round1(100 * float64(lost) / float64(n))})
		}
		for _, m := range mins {
			b := m.T / bucket * bucket
			if b != cur {
				emit()
				cur, n, lost, k, sum, p95 = b, 0, 0, 0, 0, 0
			}
			n += m.N
			lost += m.Lost
			if m.N > m.Lost {
				sum += float64(m.Avg) * float64(m.N-m.Lost)
				k += m.N - m.Lost
				if float64(m.P95) > p95 {
					p95 = float64(m.P95)
				}
			}
		}
		emit()
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

// writeReport renders a printable evidence report (outages, daily quality per group).
func (e *Engine) writeReport(w http.ResponseWriter, days int) {
	from := time.Now().AddDate(0, 0, -days)
	evs := e.store.allEventsSince(from)
	st := e.State()
	type agg struct {
		n, lost, k int
		sum        float64
		p95s       []float64
	}
	daily := map[string]map[string]*agg{} // day -> group -> agg
	groupName := map[string]string{}
	for _, g := range st.Groups {
		groupName[g.ID] = g.Name
	}
	e.store.readHistory(from, time.Now(), func(m minuteRec) {
		day := time.Unix(m.A.T, 0).Format("2006-01-02 Mon")
		if daily[day] == nil {
			daily[day] = map[string]*agg{}
		}
		a := daily[day][m.Group]
		if a == nil {
			a = &agg{}
			daily[day][m.Group] = a
		}
		a.n += m.A.N
		a.lost += m.A.Lost
		if m.A.N > m.A.Lost {
			a.sum += float64(m.A.Avg) * float64(m.A.N-m.A.Lost)
			a.k += m.A.N - m.A.Lost
			a.p95s = append(a.p95s, float64(m.A.P95))
		}
	})
	esc := html.EscapeString
	fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>NetPulse report</title><style>
body{font:14px/1.45 system-ui,Segoe UI,sans-serif;margin:32px;color:#1a1d21;background:#fff}h1{margin:0 0 4px}h2{margin-top:28px;border-bottom:1px solid #ddd;padding-bottom:4px}
table{border-collapse:collapse;width:100%%;margin-top:8px}td,th{border-bottom:1px solid #eee;padding:5px 8px;text-align:left;font-variant-numeric:tabular-nums}th{background:#f6f7f9}
.bad{color:#b42318}.warn{color:#b54708}.ok{color:#067647}.muted{color:#667085}@media print{body{margin:10mm}}</style></head><body>`)
	fmt.Fprintf(w, "<h1>Internet quality report — last %d days</h1><div class=muted>Generated %s by NetPulse %s · Network now: %s (AS%s %s) · Public IP %s · Adapter %s %.0f Mbps</div>",
		days, time.Now().Format("2006-01-02 15:04"), appVersion, esc(st.Net.Name), esc(st.Net.ASN), esc(st.Net.ASName), esc(st.Net.PublicIP), esc(st.Adapter.Kind), st.Adapter.LinkMbps)

	fmt.Fprint(w, "<h2>Outages (router reachable, internet not)</h2><table><tr><th>Ended</th><th>Duration</th><th>Network</th><th>Details</th></tr>")
	var total int64
	cnt := 0
	for _, ev := range evs {
		if ev.Kind == "outage-end" {
			cnt++
			total += ev.DurMs
			fmt.Fprintf(w, "<tr><td>%s</td><td class=bad>%s</td><td>%s</td><td>%s</td></tr>", time.UnixMilli(ev.T).Format("2006-01-02 15:04:05"), humanDur(time.Duration(ev.DurMs)*time.Millisecond), esc(ev.Network), esc(ev.Detail))
		}
	}
	if cnt == 0 {
		fmt.Fprint(w, "<tr><td colspan=4 class=ok>No outages recorded.</td></tr>")
	}
	fmt.Fprintf(w, "</table><p><b>%d outages, %s total downtime.</b></p>", cnt, humanDur(time.Duration(total)*time.Millisecond))

	fmt.Fprint(w, "<h2>Daily quality by path</h2><table><tr><th>Day</th><th>Path</th><th>Avg latency</th><th>95th pct (worst minute)</th><th>Packet loss</th></tr>")
	var dayKeys []string
	for d := range daily {
		dayKeys = append(dayKeys, d)
	}
	sort.Strings(dayKeys)
	for _, d := range dayKeys {
		var gids []string
		for g := range daily[d] {
			gids = append(gids, g)
		}
		sort.Slice(gids, func(i, j int) bool { return groupOrder(st.Groups, gids[i]) < groupOrder(st.Groups, gids[j]) })
		for _, g := range gids {
			a := daily[d][g]
			avg := 0.0
			if a.k > 0 {
				avg = a.sum / float64(a.k)
			}
			sort.Float64s(a.p95s)
			p := 0.0
			if len(a.p95s) > 0 {
				p = a.p95s[int(float64(len(a.p95s)-1)*0.95)]
			}
			loss := 0.0
			if a.n > 0 {
				loss = 100 * float64(a.lost) / float64(a.n)
			}
			cls := "ok"
			if loss >= 1 {
				cls = "warn"
			}
			if loss >= 5 {
				cls = "bad"
			}
			name := groupName[g]
			if name == "" {
				name = g
			}
			fmt.Fprintf(w, "<tr><td>%s</td><td>%s</td><td>%.1f ms</td><td>%.0f ms</td><td class=%s>%.2f%%</td></tr>", d, esc(name), avg, p, cls, loss)
		}
	}
	fmt.Fprint(w, "</table>")

	fmt.Fprint(w, "<h2>Issues and changes</h2><table><tr><th>Time</th><th>Event</th><th>Details</th></tr>")
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Kind == "config" || ev.Kind == "pause" {
			continue
		}
		fmt.Fprintf(w, "<tr><td>%s</td><td class=%s>%s</td><td>%s</td></tr>", time.UnixMilli(ev.T).Format("01-02 15:04:05"), esc(ev.Level), esc(ev.Title), strings.ReplaceAll(esc(ev.Detail), "\n", "<br>"))
	}
	fmt.Fprint(w, "</table><p class=muted>Use your browser's Print → Save as PDF to attach this to an ISP complaint.</p></body></html>")
}

func groupOrder(gs []groupView, id string) int {
	for i, g := range gs {
		if g.ID == id {
			return i
		}
	}
	return 999
}

func listen(port int) (net.Listener, error) {
	return net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
}
