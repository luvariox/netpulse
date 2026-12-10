package main

import (
	"fmt"
	"net"
	"strings"
	"time"
)

type LayerStatus struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Role    string  `json:"role"`
	Level   string  `json:"level"` // ok | warn | bad | down | unknown | off
	Summary string  `json:"summary"`
	Avg     float64 `json:"avg"`
	Loss    float64 `json:"loss"`
	Jitter  float64 `json:"jitter"`
	Count   int     `json:"count"`
	Bad     int     `json:"bad"`
}

type Diagnosis struct {
	Level    string        `json:"level"`
	Headline string        `json:"headline"`
	Detail   string        `json:"detail"`
	Also     []string      `json:"also"`
	Layers   []LayerStatus `json:"layers"`
	Link     LayerStatus   `json:"link"`
}

func rank(l string) int {
	switch l {
	case "warn":
		return 1
	case "bad":
		return 2
	case "down":
		return 3
	}
	return 0
}

func worse(a, b string) string {
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func (e *Engine) layerLocked(g Group) LayerStatus {
	ls := LayerStatus{ID: g.ID, Name: g.Name, Role: g.Role, Level: "unknown"}
	if !g.Enabled {
		ls.Level = "off"
		return ls
	}
	var down, bad, warn, n int
	var sumAvg, sumLoss, sumJit float64
	var avgN int
	var badNames []string
	for _, id := range e.order {
		ts := e.targets[id]
		if ts == nil || ts.T.Group != g.ID || !ts.T.Enabled || ts.status == "" || ts.status == "unknown" {
			continue
		}
		n++
		switch ts.status {
		case "down":
			down++
			badNames = append(badNames, ts.T.Name+" unreachable")
		case "bad":
			bad++
			badNames = append(badNames, ts.T.Name+" "+describeStats(ts))
		case "warn":
			warn++
			badNames = append(badNames, ts.T.Name+" "+describeStats(ts))
		}
		sumLoss += ts.stats.Loss
		if ts.stats.Avg > 0 {
			sumAvg += ts.stats.Avg
			sumJit += ts.stats.Jitter
			avgN++
		}
	}
	ls.Count, ls.Bad = n, down+bad+warn
	if n == 0 {
		return ls
	}
	ls.Loss = sumLoss / float64(n)
	if avgN > 0 {
		ls.Avg = sumAvg / float64(avgN)
		ls.Jitter = sumJit / float64(avgN)
	}
	fBad := float64(down+bad) / float64(n)
	fAny := float64(down+bad+warn) / float64(n)
	switch {
	case down == n:
		ls.Level = "down"
	case fBad >= 0.5:
		ls.Level = "bad"
	case fAny >= 0.5:
		ls.Level = "warn"
	default:
		ls.Level = "ok"
	}
	if len(badNames) > 0 {
		if ls.Level == "ok" {
			ls.Summary = fmt.Sprintf("%d of %d degraded (likely that server's own issue): %s", len(badNames), n, strings.Join(badNames, "; "))
		} else {
			ls.Summary = strings.Join(badNames, "; ")
		}
	} else {
		ls.Summary = fmt.Sprintf("%d of %d healthy", n, n)
	}
	return ls
}

func describeStats(ts *TargetState) string {
	s := ts.stats
	var p []string
	if s.Loss > 0 {
		p = append(p, fmt.Sprintf("loss %.0f%%", s.Loss))
	}
	if s.Avg > 0 {
		x := fmt.Sprintf("%.0f ms", s.Avg)
		if ts.baseline > 0 && s.Avg > ts.baseline*1.3+5 {
			x += fmt.Sprintf(" (normal %.0f)", ts.baseline)
		}
		p = append(p, x)
	}
	if ts.T.Method == "icmp" && s.Jitter >= 10 {
		p = append(p, fmt.Sprintf("jitter %.0f ms", s.Jitter))
	}
	if len(p) == 0 && ts.detail != "" {
		return "(" + ts.detail + ")"
	}
	return "(" + strings.Join(p, ", ") + ")"
}

func (e *Engine) linkLayerLocked() LayerStatus {
	a := e.adapter
	ls := LayerStatus{ID: "link", Name: "This PC's connection", Role: "link", Level: "unknown"}
	if !e.cfg.Checks.Adapter {
		ls.Level = "off"
		return ls
	}
	if !a.Found {
		ls.Level, ls.Summary = "down", "No active network adapter with a route to the internet."
		return ls
	}
	if !a.Up {
		ls.Level, ls.Summary = "down", a.Name+" is disconnected (cable unplugged, router/switch off, or bad cable)."
		return ls
	}
	ls.Level = "ok"
	ls.Summary = fmt.Sprintf("%s %s at %.0f Mbps", a.Kind, a.Name, a.LinkMbps)
	if a.Kind == "Ethernet" && a.LinkMbps > 0 && a.LinkMbps < 1000 {
		ls.Summary += " — not gigabit; check cable (Cat5e/Cat6) and port if your plan is above 100 Mbps"
		if a.LinkMbps <= 100 {
			ls.Level = "warn"
		}
	}
	if a.ErrPerMin >= 1 {
		ls.Level = worse(ls.Level, "warn")
		ls.Summary += fmt.Sprintf(" — %.0f adapter errors/min (damaged cable or port)", a.ErrPerMin)
	}
	if a.VPN {
		ls.Summary += " — traffic is going through a VPN/tunnel"
	}
	return ls
}

func (e *Engine) diagnoseLocked() Diagnosis {
	d := Diagnosis{Level: "ok"}
	d.Link = e.linkLayerLocked()
	byID := map[string]LayerStatus{}
	var regions, services []LayerStatus
	for _, g := range e.cfg.Groups {
		ls := e.layerLocked(g)
		d.Layers = append(d.Layers, ls)
		byID[g.Role+":"+g.ID] = ls
		switch g.Role {
		case "region":
			regions = append(regions, ls)
		case "service", "game":
			services = append(services, ls)
		}
	}
	role := func(r string) LayerStatus {
		var out LayerStatus
		out.Level = "unknown"
		for _, l := range d.Layers {
			if l.Role == r && l.Level != "off" {
				if out.ID == "" || rank(l.Level) > rank(out.Level) {
					out = l
				}
			}
		}
		return out
	}
	lan, isp, edge, dns, web := role("lan"), role("isp"), role("edge"), role("dns"), role("web")
	set := func(level, head, detail string) {
		if d.Headline == "" {
			d.Level, d.Headline, d.Detail = level, head, detail
		} else if level != "ok" {
			d.Also = append(d.Also, head)
			if rank(level) > rank(d.Level) {
				d.Level = level
			}
		}
	}
	gw := e.adapter.Gateway
	if e.paused {
		d.Level, d.Headline, d.Detail = "unknown", "Monitoring paused", "Resume from the tray icon or the dashboard."
		return d
	}
	switch {
	case d.Link.Level == "down":
		set("down", "Not connected — Ethernet link is down", d.Link.Summary)
	case lan.Level == "down":
		set("down", "Router not responding", fmt.Sprintf("This PC can't reach the router (%s). Check the cable, the router's power and lights.", orDash(gw)))
	case rank(lan.Level) >= 1:
		set(lan.Level, "Problem between this PC and the router", "The router itself is answering slowly or dropping packets: "+lan.Summary+". Causes: bad cable/port, overloaded or overheating router, or heavy traffic on your LAN.")
	case edge.Level == "down" && (isp.Level == "down" || isp.Level == "unknown"):
		set("down", "Internet outage — ISP connection down", "Your router works, but nothing beyond it answers. The link to your ISP is down. Check the router's WAN/PON/LOS light, then call the ISP.")
	case edge.Level == "down":
		set("bad", "ISP upstream problem", "Bangladesh/ISP servers answer, but the wider internet doesn't. Your ISP's upstream link or IIG is having trouble.")
	case rank(isp.Level) >= 1 && rank(edge.Level) >= 1:
		set(worse(isp.Level, edge.Level), "Your ISP's network is degraded", "Both your ISP's local network and the nearest internet edges show trouble: "+isp.Summary+". This is on the ISP's side (congestion or a fault).")
	case rank(edge.Level) >= 1:
		set(edge.Level, "Upstream / CDN edges degraded", "The nearest Cloudflare/Google/Quad9 edges show trouble: "+edge.Summary+". Your ISP's local network looks fine — likely ISP upstream/peering congestion.")
	case rank(isp.Level) >= 1:
		set("warn", "Some ISP/local servers degraded", isp.Summary)
	}
	if rank(dns.Level) >= 1 {
		set(dns.Level, "DNS problem — websites may fail or load slowly", "DNS resolvers: "+dns.Summary+". If only 'Your DNS' is bad, switch your router/PC DNS to 1.1.1.1 or 8.8.8.8.")
	}
	if rank(web.Level) >= 1 {
		set(web.Level, "Websites slow or failing", "HTTPS checks: "+web.Summary+". If ping is fine but these fail, suspect filtering, a captive portal, a proxy or TLS interception.")
	}
	var badRegions []string
	worstRegion := "ok"
	for _, r := range regions {
		if rank(r.Level) >= 1 {
			badRegions = append(badRegions, r.Name)
			worstRegion = worse(worstRegion, r.Level)
		}
	}
	if len(badRegions) > 0 {
		head := "International route problem: " + strings.Join(badRegions, ", ")
		var det []string
		for _, r := range regions {
			if rank(r.Level) >= 1 {
				det = append(det, r.Name+": "+r.Summary)
			}
		}
		lvl := worstRegion
		if lvl == "down" {
			lvl = "bad"
		}
		set(lvl, head, "Local internet is fine but traffic to these regions is degraded — an ISP/IIG routing or submarine-cable path issue. "+strings.Join(det, " | ")+". See the Routes tab for where it starts.")
	}
	// services matter individually: one unreachable app (e.g. Teams) is worth saying
	var badSvc []string
	for _, s := range services {
		for _, id := range e.order {
			ts := e.targets[id]
			if ts == nil || ts.T.Group != s.ID || !ts.T.Enabled {
				continue
			}
			if ts.status == "down" || ts.status == "bad" {
				badSvc = append(badSvc, ts.T.Name+" "+describeStats(ts))
			}
		}
	}
	if len(badSvc) > 0 {
		set("warn", "Some services/game servers degraded", strings.Join(badSvc, "; "))
	}
	a := e.adapter
	if a.RxMbps+a.TxMbps > 20 && (rank(lan.Level) >= 1 || rank(edge.Level) >= 1) {
		d.Also = append(d.Also, fmt.Sprintf("This PC is moving %.0f↓ / %.0f↑ Mbps right now — your own downloads/uploads may be causing the lag (bufferbloat). Run a speed & bufferbloat test.", a.RxMbps, a.TxMbps))
	}
	if d.Link.Level == "warn" {
		d.Also = append(d.Also, d.Link.Summary)
	}
	if d.Headline == "" {
		if lan.Level == "unknown" && edge.Level == "unknown" {
			d.Level, d.Headline, d.Detail = "unknown", "Starting up…", "Collecting the first measurements."
		} else {
			d.Level, d.Headline = "ok", "All good"
			d.Detail = fmt.Sprintf("Router %s, ISP %s, nearest edge %s.", fmtMs(lan.Avg), fmtMs(isp.Avg), fmtMs(edge.Avg))
		}
	}
	return d
}

func fmtMs(v float64) string {
	if v <= 0 {
		return "–"
	}
	if v < 10 {
		return fmt.Sprintf("%.1f ms", v)
	}
	return fmt.Sprintf("%.0f ms", v)
}

// ---------- issue tracking, events and notifications ----------

type issueState struct {
	active       bool
	pendingSince time.Time
	okSince      time.Time
	startedAt    time.Time
	level        string
	title        string
	detail       string
	notified     bool
}

func categoryFor(role string) string {
	switch role {
	case "link", "lan":
		return "local"
	case "isp", "edge", "dns", "web":
		return "isp"
	case "region":
		return "regions"
	case "service", "game":
		return "services"
	case "outage":
		return "outage"
	}
	return "changes"
}

var upstreamOrder = map[string]int{"outage": 0, "link": 1, "lan": 2, "isp": 3, "edge": 3, "dns": 4, "web": 4, "region": 5, "service": 6, "game": 6}

func (e *Engine) evaluate() {
	e.mu.Lock()
	d := e.diagnoseLocked()
	th := e.cfg.Thresholds
	paused := e.paused
	// the speed test saturates the line on purpose: don't raise alerts until its
	// effect has left the measurement window
	speedRunning := e.speed.affecting(time.Duration(th.WindowSec+10) * time.Second)
	if speedRunning && d.Level != "ok" && d.Level != "unknown" {
		d.Detail = "(Measurements are temporarily affected by the speed test, which loads the line on purpose — alerts are held.) " + d.Detail
		if d.Level == "down" {
			d.Level = "bad"
		}
	}
	e.diag = d
	netName := e.net.Name
	// candidate issues
	type cand struct {
		key, role, level, title, detail string
		traceGroup                     string
	}
	var cands []cand
	if !paused {
		linkLevel := d.Link.Level
		if linkLevel == "down" {
			linkLevel = "ok" // a dead link is reported as the outage itself
		}
		cands = append(cands, cand{"link", "link", linkLevel, "Ethernet / adapter problem", d.Link.Summary, ""})
		outageLevel := "ok"
		if d.Level == "down" {
			outageLevel = "down"
		}
		cands = append(cands, cand{"outage", "outage", outageLevel, d.Headline, d.Detail, ""})
		for _, l := range d.Layers {
			if l.Level == "off" {
				continue
			}
			title := l.Name + ": "
			switch l.Level {
			case "down":
				title += "unreachable"
			case "bad":
				title += "serious latency / packet loss"
			default:
				title += "degraded"
			}
			cands = append(cands, cand{"layer:" + l.ID, l.Role, l.Level, title, l.Summary, l.ID})
		}
	}
	now := time.Now()
	type fire struct {
		raise           bool
		key, role       string
		level, title    string
		detail          string
		dur             time.Duration
		notify          bool
		traceGroup      string
	}
	var fires []fire
	activeUpstream := func(role string) bool {
		my := upstreamOrder[role]
		for k, is := range e.issues {
			if !is.active {
				continue
			}
			r := strings.TrimPrefix(k, "layer:")
			rr := "outage"
			if k == "link" {
				rr = "link"
			} else if k != "outage" {
				if g := e.cfg.group(r); g != nil {
					rr = g.Role
				}
			}
			if upstreamOrder[rr] < my {
				return true
			}
		}
		return false
	}
	seen := map[string]bool{}
	for _, c := range cands {
		seen[c.key] = true
		is := e.issues[c.key]
		if is == nil {
			is = &issueState{}
			e.issues[c.key] = is
		}
		bad := rank(c.level) >= 1
		if bad {
			is.okSince = time.Time{}
			if is.pendingSince.IsZero() {
				is.pendingSince = now
			}
			persist := time.Duration(th.PersistSec) * time.Second
			if c.role == "outage" || c.role == "link" {
				persist = 5 * time.Second
			}
			if !is.active && now.Sub(is.pendingSince) >= persist && !speedRunning {
				is.active, is.startedAt, is.level, is.title, is.detail = true, is.pendingSince, c.level, c.title, c.detail
				suppressed := activeUpstream(c.role)
				is.notified = !suppressed
				fires = append(fires, fire{raise: true, key: c.key, role: c.role, level: c.level, title: c.title, detail: c.detail, notify: !suppressed, traceGroup: c.traceGroup})
			} else if is.active && rank(c.level) > rank(is.level) {
				is.level, is.title, is.detail = c.level, c.title, c.detail
			}
		} else {
			is.pendingSince = time.Time{}
			if is.active {
				if is.okSince.IsZero() {
					is.okSince = now
				}
				if now.Sub(is.okSince) >= time.Duration(th.ClearSec)*time.Second {
					is.active = false
					dur := is.okSince.Sub(is.startedAt)
					fires = append(fires, fire{raise: false, key: c.key, role: c.role, level: "ok", title: is.title, dur: dur, notify: is.notified})
				}
			}
		}
	}
	for k, is := range e.issues {
		if !seen[k] && is.active && !paused {
			is.active = false
		}
	}
	level, tip := d.Level, d.Headline
	e.mu.Unlock()

	for _, f := range fires {
		cat := categoryFor(f.role)
		if f.raise {
			lvl := f.level
			if lvl == "down" {
				lvl = "bad"
			}
			kind := "issue"
			if f.role == "outage" {
				kind = "outage"
			}
			e.events.Add(lvl, kind, f.key, f.title, f.detail, 0, netName)
			if f.notify {
				e.maybeNotify(f.key, cat, f.title, f.detail, lvl)
			}
			if f.traceGroup != "" && (f.role == "region" || f.role == "edge" || f.role == "isp" || f.role == "game") {
				go e.anomalyTrace(f.traceGroup, f.title)
			}
		} else {
			kind := "recovered"
			title := "Recovered: " + f.title
			if f.role == "outage" {
				kind = "outage-end"
				title = "Internet is back"
			}
			e.events.Add("ok", kind, f.key, title, "Lasted "+humanDur(f.dur), f.dur.Milliseconds(), netName)
			if f.notify && e.Config().Notify.OnRecovery {
				e.maybeNotify(f.key+":ok", cat, title, "Lasted "+humanDur(f.dur), "ok")
			}
		}
	}
	e.onState(level, trayTip(level, tip, d))
}

func trayTip(level, head string, d Diagnosis) string {
	s := "NetPulse — " + head
	for _, l := range d.Layers {
		if (l.Role == "lan" || l.Role == "edge") && l.Avg > 0 {
			s += fmt.Sprintf("\n%s %s, loss %.0f%%", strings.Split(l.Name, " (")[0], fmtMs(l.Avg), l.Loss)
		}
	}
	if len([]rune(s)) > 127 {
		s = string([]rune(s)[:127])
	}
	return s
}

func humanDur(d time.Duration) string {
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm %ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
}

func inQuietHours(start, end string, now time.Time) bool {
	ps, e1 := time.Parse("15:04", start)
	pe, e2 := time.Parse("15:04", end)
	if e1 != nil || e2 != nil {
		return false
	}
	m := now.Hour()*60 + now.Minute()
	s, en := ps.Hour()*60+ps.Minute(), pe.Hour()*60+pe.Minute()
	if s <= en {
		return m >= s && m < en
	}
	return m >= s || m < en
}

func (e *Engine) maybeNotify(key, cat, title, msg, level string) {
	e.mu.Lock()
	n := e.cfg.Notify
	if !n.Enabled {
		e.mu.Unlock()
		return
	}
	allowed := map[string]bool{"local": n.OnLocal, "isp": n.OnISP, "regions": n.OnRegions, "services": n.OnServices, "outage": n.OnOutage, "changes": n.OnChanges}[cat]
	if !allowed || (n.QuietHours && inQuietHours(n.QuietStart, n.QuietEnd, time.Now())) {
		e.mu.Unlock()
		return
	}
	if last, ok := e.lastNotified[key]; ok && time.Since(last) < time.Duration(n.CooldownMin)*time.Minute {
		e.mu.Unlock()
		return
	}
	e.lastNotified[key] = time.Now()
	e.mu.Unlock()
	if len([]rune(msg)) > 250 {
		msg = string([]rune(msg)[:247]) + "…"
	}
	e.notify(title, msg, level)
}

// ---------- traceroutes ----------

func (e *Engine) traceTarget(id, reason string) *TraceResult {
	e.mu.Lock()
	ts := e.targets[id]
	if ts == nil || e.tracing[id] {
		e.mu.Unlock()
		return nil
	}
	e.tracing[id] = true
	t := ts.T
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.tracing, id)
		e.mu.Unlock()
	}()
	var ip net.IP
	if t.Method == "http" {
		host := strings.TrimPrefix(strings.TrimPrefix(t.Host, "https://"), "http://")
		host = strings.Split(strings.Split(host, "/")[0], ":")[0]
		ips, err := net.LookupIP(host)
		if err != nil {
			return nil
		}
		for _, x := range ips {
			if x.To4() != nil {
				ip = x
				break
			}
		}
	} else {
		var err error
		ip, err = e.resolve(ts)
		if err != nil {
			return nil
		}
	}
	if ip == nil {
		return nil
	}
	r := traceroute(ip, 30, 3, 1200*time.Millisecond)
	r.TargetID, r.TargetName, r.Reason = id, t.Name, reason
	e.mu.Lock()
	pair := e.traces[id]
	if pair == nil {
		pair = &TracePair{}
		e.traces[id] = pair
	}
	var prev *TraceResult
	if pair.Current != nil {
		prev = pair.Current
		pair.Previous = pair.Current
	}
	pair.Current = &r
	netName := e.net.Name
	snapshot := map[string]*TracePair{}
	for k, v := range e.traces {
		snapshot[k] = v
	}
	e.mu.Unlock()
	e.store.saveTraces(snapshot)
	if prev != nil && r.Reached && prev.Reached && len(prev.ASPath) > 0 && len(r.ASPath) > 0 &&
		strings.Join(prev.ASPath, ">") != strings.Join(r.ASPath, ">") {
		e.events.Add("info", "route", id, "Route to "+t.Name+" changed",
			"Was: "+strings.Join(prev.ASPath, " → ")+"\nNow: "+strings.Join(r.ASPath, " → ")+
				fmt.Sprintf("\nDestination latency %s → %s", fmtMs(lastAvg(prev)), fmtMs(lastAvg(&r))), 0, netName)
		if lastAvg(&r) > lastAvg(prev)+20 {
			e.maybeNotify("route:"+id, "changes", "Route to "+t.Name+" changed", fmt.Sprintf("Latency %s → %s. New path: %s", fmtMs(lastAvg(prev)), fmtMs(lastAvg(&r)), strings.Join(r.ASPath, " → ")), "warn")
		}
	}
	return &r
}

func lastAvg(t *TraceResult) float64 {
	if t == nil || len(t.Hops) == 0 {
		return 0
	}
	return t.Hops[len(t.Hops)-1].Avg
}

// representative target of a group: first enabled ICMP target (fallback: any enabled)
func (e *Engine) repTarget(groupID string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	fallback := ""
	for _, id := range e.order {
		ts := e.targets[id]
		if ts.T.Group != groupID || !ts.T.Enabled {
			continue
		}
		if ts.T.Method == "icmp" && !strings.HasPrefix(id, "auto-") {
			return id
		}
		if fallback == "" && ts.T.Method != "dns" {
			fallback = id
		}
	}
	return fallback
}

func (e *Engine) scheduledTraces() {
	cfg := e.Config()
	for _, g := range cfg.Groups {
		if !g.Enabled || (g.Role != "region" && g.Role != "edge" && g.Role != "isp") {
			continue
		}
		if id := e.repTarget(g.ID); id != "" {
			e.traceTarget(id, "scheduled")
		}
	}
}

func (e *Engine) anomalyTrace(groupID, why string) {
	if !e.Config().Checks.Traceroute.OnAnomaly {
		return
	}
	id := e.repTarget(groupID)
	if id == "" {
		return
	}
	r := e.traceTarget(id, "during issue: "+why)
	if r != nil {
		e.events.Add("info", "trace", id, "Traceroute to "+r.TargetName+" during the issue", r.Summary+"\nPath: "+strings.Join(r.ASPath, " → "), 0, e.netName())
	}
}
