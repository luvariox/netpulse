package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Speed + bufferbloat test against Cloudflare's speed endpoints, while pinging the
// nearest Cloudflare edge to see how much latency rises under load.

type SpeedResult struct {
	At       int64   `json:"at"`
	Network  string  `json:"network"`
	DownMbps float64 `json:"downMbps"`
	UpMbps   float64 `json:"upMbps"`
	IdleMs   float64 `json:"idleMs"`
	DownLoad float64 `json:"downLoadedMs"`
	UpLoad   float64 `json:"upLoadedMs"`
	BloatMs  float64 `json:"bloatMs"`
	Grade    string  `json:"grade"`
	DataMB   float64 `json:"dataMB"`
	Trigger  string  `json:"trigger"`
	Error    string  `json:"error,omitempty"`
}

type SpeedTester struct {
	e        *Engine
	mu       sync.Mutex
	running  bool
	phase    string
	progress float64
	liveMbps float64
	liveMs   float64
	history  []SpeedResult
	endedAt  time.Time
}

type SpeedView struct {
	Running  bool          `json:"running"`
	Phase    string        `json:"phase"`
	Progress float64       `json:"progress"`
	LiveMbps float64       `json:"liveMbps"`
	LiveMs   float64       `json:"liveMs"`
	History  []SpeedResult `json:"history"`
}

func (s *SpeedTester) isRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// affecting reports whether the speed test is running or ended so recently that its
// self-inflicted load is still inside the measurement window.
func (s *SpeedTester) affecting(window time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running || (!s.endedAt.IsZero() && time.Since(s.endedAt) < window)
}

func (s *SpeedTester) View() SpeedView {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := make([]SpeedResult, len(s.history))
	for i := range s.history {
		h[i] = s.history[len(s.history)-1-i]
	}
	return SpeedView{s.running, s.phase, s.progress, s.liveMbps, s.liveMs, h}
}

func (s *SpeedTester) set(phase string, p float64) {
	s.mu.Lock()
	s.phase, s.progress = phase, p
	s.mu.Unlock()
}

func (s *SpeedTester) Start(trigger string) bool {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return false
	}
	s.running = true
	s.phase, s.progress, s.liveMbps, s.liveMs = "starting", 0, 0, 0
	s.mu.Unlock()
	go s.run(trigger)
	return true
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	c := append([]float64(nil), v...)
	sort.Float64s(c)
	return c[len(c)/2]
}

func grade(bloat float64) string {
	switch {
	case bloat < 5:
		return "A+"
	case bloat < 30:
		return "A"
	case bloat < 60:
		return "B"
	case bloat < 200:
		return "C"
	case bloat < 400:
		return "D"
	}
	return "F"
}

type countingReader struct {
	n   *atomic.Int64
	ctx context.Context
	buf []byte
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, io.EOF
	}
	n := copy(p, c.buf)
	c.n.Add(int64(n))
	return n, nil
}

func (s *SpeedTester) run(trigger string) {
	cfg := s.e.Config().Checks.SpeedTest
	dur := time.Duration(cfg.DurationSec) * time.Second
	res := SpeedResult{At: time.Now().UnixMilli(), Network: s.e.netName(), Trigger: trigger}
	defer func() {
		s.mu.Lock()
		s.running = false
		s.endedAt = time.Now()
		s.phase = "done"
		s.progress = 1
		s.history = append(s.history, res)
		if len(s.history) > 50 {
			s.history = s.history[len(s.history)-50:]
		}
		s.mu.Unlock()
		s.e.store.appendJSONL("speedtests.jsonl", res)
		if res.Error == "" {
			s.e.events.Add("info", "speed", "", fmt.Sprintf("Speed test: %.0f↓ / %.0f↑ Mbps, bufferbloat %s", res.DownMbps, res.UpMbps, res.Grade),
				fmt.Sprintf("Idle %.1f ms → %.0f ms while downloading, %.0f ms while uploading (+%.0f ms). %.0f MB used.", res.IdleMs, res.DownLoad, res.UpLoad, res.BloatMs, res.DataMB), 0, res.Network)
		} else {
			s.e.events.Add("warn", "speed", "", "Speed test failed", res.Error, 0, res.Network)
		}
	}()
	pingDst := net.IPv4(1, 1, 1, 1)
	var pmu sync.Mutex
	var pings []float64
	stopPing := make(chan struct{})
	pingDone := make(chan struct{})
	go func() {
		defer close(pingDone)
		tk := time.NewTicker(200 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopPing:
				return
			case <-tk.C:
				r := icmpEcho(pingDst, 0, 32, false, time.Second)
				pmu.Lock()
				if r.OK {
					ms := float64(r.RTT.Microseconds()) / 1000
					pings = append(pings, ms)
					s.mu.Lock()
					s.liveMs = ms
					s.mu.Unlock()
				}
				pmu.Unlock()
			}
		}
	}()
	takePings := func() []float64 {
		pmu.Lock()
		defer pmu.Unlock()
		p := pings
		pings = nil
		return p
	}
	// 1) idle latency
	s.set("measuring idle latency", 0.02)
	time.Sleep(2500 * time.Millisecond)
	res.IdleMs = median(takePings())

	client := &http.Client{Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 32, ForceAttemptHTTP2: false}}
	var total atomic.Int64

	phase := func(name string, base float64, upload bool) (float64, float64) {
		var n atomic.Int64
		ctx, cancel := context.WithTimeout(context.Background(), dur)
		defer cancel()
		var wg sync.WaitGroup
		for i := 0; i < cfg.Streams; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				chunk := make([]byte, 64<<10)
				rand.Read(chunk)
				for ctx.Err() == nil {
					var req *http.Request
					if upload {
						body := io.LimitReader(&countingReader{n: &n, ctx: ctx, buf: chunk}, 25<<20)
						req, _ = http.NewRequestWithContext(ctx, "POST", "https://speed.cloudflare.com/__up", body)
						req.Header.Set("Content-Type", "application/octet-stream")
					} else {
						req, _ = http.NewRequestWithContext(ctx, "GET", "https://speed.cloudflare.com/__down?bytes=50000000", nil)
					}
					req.Header.Set("User-Agent", "NetPulse/1.0")
					resp, err := client.Do(req)
					if err != nil {
						if ctx.Err() == nil {
							time.Sleep(300 * time.Millisecond)
						}
						continue
					}
					if !upload {
						buf := make([]byte, 64<<10)
						for {
							m, err := resp.Body.Read(buf)
							n.Add(int64(m))
							if err != nil {
								break
							}
						}
					} else {
						io.Copy(io.Discard, resp.Body)
					}
					resp.Body.Close()
				}
			}()
		}
		start := time.Now()
		var warmBytes int64
		var warmAt time.Time
		tk := time.NewTicker(250 * time.Millisecond)
		last, lastAt := int64(0), start
		for ctx.Err() == nil {
			<-tk.C
			now := time.Now()
			cur := n.Load()
			if warmAt.IsZero() && now.Sub(start) >= time.Second {
				warmBytes, warmAt = cur, now
			}
			s.mu.Lock()
			s.liveMbps = float64(cur-last) * 8 / now.Sub(lastAt).Seconds() / 1e6
			s.phase = name
			s.progress = base + 0.45*float64(now.Sub(start))/float64(dur)
			s.mu.Unlock()
			last, lastAt = cur, now
		}
		tk.Stop()
		wg.Wait()
		end := time.Now()
		total.Add(n.Load())
		mbps := 0.0
		if !warmAt.IsZero() && end.Sub(warmAt) > 0 {
			mbps = float64(n.Load()-warmBytes) * 8 / end.Sub(warmAt).Seconds() / 1e6
		}
		return mbps, median(takePings())
	}
	res.DownMbps, res.DownLoad = phase("download", 0.05, false)
	time.Sleep(time.Second)
	takePings()
	res.UpMbps, res.UpLoad = phase("upload", 0.52, true)
	close(stopPing)
	<-pingDone
	res.DataMB = float64(total.Load()) / 1e6
	if res.DownMbps == 0 && res.UpMbps == 0 {
		res.Error = "Could not reach speed.cloudflare.com"
		return
	}
	loaded := res.DownLoad
	if res.UpLoad > loaded {
		loaded = res.UpLoad
	}
	if res.IdleMs > 0 && loaded > 0 {
		res.BloatMs = loaded - res.IdleMs
		if res.BloatMs < 0 {
			res.BloatMs = 0
		}
	}
	res.Grade = grade(res.BloatMs)
}

// ---------- Steam relay list (keeps game-server IPs current) ----------

func fetchSteamPops() (map[string]string, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get("https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=730")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var cfg struct {
		Pops map[string]struct {
			Relays []struct {
				IPv4 string `json:"ipv4"`
			} `json:"relays"`
		} `json:"pops"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&cfg); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, p := range cfg.Pops {
		if len(p.Relays) > 0 && net.ParseIP(p.Relays[0].IPv4) != nil {
			out[k] = p.Relays[0].IPv4
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty relay list")
	}
	return out, nil
}
