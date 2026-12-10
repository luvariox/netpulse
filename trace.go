package main

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

type Hop struct {
	TTL    int     `json:"ttl"`
	IP     string  `json:"ip"`
	Host   string  `json:"host"`
	ASN    string  `json:"asn"`
	ASName string  `json:"asName"`
	CC     string  `json:"cc"`
	Sent   int     `json:"sent"`
	Recv   int     `json:"recv"`
	Loss   float64 `json:"loss"`
	Avg    float64 `json:"avg"`
	Best   float64 `json:"best"`
	Worst  float64 `json:"worst"`
}

type TraceResult struct {
	TargetID   string   `json:"targetId"`
	TargetName string   `json:"targetName"`
	Dest       string   `json:"dest"`
	At         int64    `json:"at"`
	Reason     string   `json:"reason"`
	Reached    bool     `json:"reached"`
	Hops       []Hop    `json:"hops"`
	ASPath     []string `json:"asPath"`
	Summary    string   `json:"summary"`
	DurationMs int64    `json:"durationMs"`
}

func traceroute(dst net.IP, maxHops, probes int, timeout time.Duration) TraceResult {
	start := time.Now()
	res := TraceResult{Dest: dst.String(), At: start.UnixMilli()}
	hops := make([]Hop, maxHops)
	reachedAt := make([]bool, maxHops)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for ttl := 1; ttl <= maxHops; ttl++ {
		wg.Add(1)
		go func(ttl int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			h := Hop{TTL: ttl, Best: -1}
			var sum float64
			for p := 0; p < probes; p++ {
				h.Sent++
				r := icmpEcho(dst, ttl, 32, false, timeout)
				if r.Status == ipTTLExpiredTransit || r.OK || r.Status == ipDestHostUnreachable || r.Status == ipDestNetUnreachable {
					if r.From != nil && !r.From.Equal(net.IPv4zero) {
						h.IP = r.From.String()
					}
					ms := float64(r.RTT.Microseconds()) / 1000
					h.Recv++
					sum += ms
					if h.Best < 0 || ms < h.Best {
						h.Best = ms
					}
					if ms > h.Worst {
						h.Worst = ms
					}
					if r.OK {
						reachedAt[ttl-1] = true
					}
				}
			}
			if h.Recv > 0 {
				h.Avg = sum / float64(h.Recv)
			} else {
				h.Best = 0
			}
			h.Loss = 100 * float64(h.Sent-h.Recv) / float64(h.Sent)
			hops[ttl-1] = h
		}(ttl)
	}
	wg.Wait()
	end := maxHops
	for i := 0; i < maxHops; i++ {
		if reachedAt[i] {
			end = i + 1
			res.Reached = true
			break
		}
	}
	hops = hops[:end]
	// trim trailing silent hops if not reached
	if !res.Reached {
		for len(hops) > 0 && hops[len(hops)-1].Recv == 0 {
			hops = hops[:len(hops)-1]
		}
	}
	// annotate (ASN + reverse DNS) concurrently
	var aw sync.WaitGroup
	for i := range hops {
		if hops[i].IP == "" {
			continue
		}
		aw.Add(1)
		go func(h *Hop) {
			defer aw.Done()
			ip := net.ParseIP(h.IP)
			a := lookupASN(ip)
			h.ASN, h.ASName, h.CC = a.ASN, a.Name, a.Country
			h.Host = reverseName(ip)
		}(&hops[i])
	}
	aw.Wait()
	res.Hops = hops
	res.ASPath = asPath(hops)
	res.Summary = analyzeTrace(res)
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func asPath(hops []Hop) []string {
	var p []string
	for _, h := range hops {
		if h.ASN == "" {
			continue
		}
		label := "AS" + h.ASN
		if h.ASName != "" {
			n := h.ASName
			if i := strings.Index(n, ","); i > 0 {
				n = n[:i]
			}
			label += " " + n
		}
		if h.CC != "" {
			label += " (" + h.CC + ")"
		}
		if len(p) == 0 || p[len(p)-1] != label {
			p = append(p, label)
		}
	}
	return p
}

func hopLabel(h Hop) string {
	s := fmt.Sprintf("hop %d (%s", h.TTL, h.IP)
	if h.ASN != "" {
		n := h.ASName
		if i := strings.Index(n, ","); i > 0 {
			n = n[:i]
		}
		s += ", AS" + h.ASN + " " + n
	}
	if h.CC != "" {
		s += ", " + h.CC
	}
	return s + ")"
}

// analyzeTrace finds loss that persists to the destination (real loss, not ICMP
// rate-limiting on a single router) and the largest persistent latency jump.
func analyzeTrace(t TraceResult) string {
	hops := t.Hops
	if len(hops) == 0 {
		return "No hops answered."
	}
	var parts []string
	lossStart := -1
	for i := range hops {
		if hops[i].Recv == 0 && hops[i].IP == "" {
			continue
		}
		if hops[i].Loss < 20 {
			continue
		}
		persist := true
		for j := i + 1; j < len(hops); j++ {
			if hops[j].IP != "" && hops[j].Loss < 20 {
				persist = false
				break
			}
		}
		if persist {
			lossStart = i
			break
		}
	}
	if !t.Reached {
		last := hops[len(hops)-1]
		parts = append(parts, "Destination not reached; last answering "+hopLabel(last)+".")
	}
	if lossStart >= 0 && t.Reached {
		parts = append(parts, fmt.Sprintf("Packet loss starts at %s and continues to the destination.", hopLabel(hops[lossStart])))
	}
	dest := hops[len(hops)-1]
	type jump struct {
		i  int
		ms float64
	}
	var jumps []jump
	prev := 0.0
	for i, h := range hops {
		if h.Recv == 0 {
			continue
		}
		if d := h.Avg - prev; d > 25 && (!t.Reached || dest.Avg >= h.Avg-15) {
			jumps = append(jumps, jump{i, d})
		}
		prev = h.Avg
	}
	sort.Slice(jumps, func(a, b int) bool { return jumps[a].ms > jumps[b].ms })
	if len(jumps) > 0 {
		j := jumps[0]
		parts = append(parts, fmt.Sprintf("Biggest latency step: +%.0f ms at %s.", j.ms, hopLabel(hops[j.i])))
	}
	if len(parts) == 0 {
		parts = append(parts, "Path looks clean.")
	}
	return strings.Join(parts, " ")
}

func traceCGNAT(t TraceResult) (string, string) {
	privBeyond := ""
	for i, h := range t.Hops {
		if i == 0 || i > 4 || h.IP == "" {
			continue
		}
		ip := net.ParseIP(h.IP)
		if cgnatNet.Contains(ip) {
			return "yes", fmt.Sprintf("Hop %d is %s (100.64.0.0/10, the carrier-grade NAT range).", h.TTL, h.IP)
		}
		if ip.IsPrivate() && privBeyond == "" {
			privBeyond = fmt.Sprintf("Hop %d is a private address (%s). Your ISP may share public IPs (CGNAT) or just uses private addresses internally.", h.TTL, h.IP)
		}
	}
	if privBeyond != "" {
		return "possible", privBeyond
	}
	return "no", "No carrier-NAT addresses seen on the first hops."
}
