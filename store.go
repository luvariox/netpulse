package main

import (
	"bufio"
	"errors"
	"io"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Store keeps everything as small plain files in data/ so the user can open them in Excel.
//   min-YYYY-MM-DD.csv  one row per target per minute
//   events.jsonl        alerts and changes
//   speedtests.jsonl    speed / bufferbloat results
//   baselines.json      "normal" latency per network
//   traces.json         latest traceroutes
type Store struct {
	dir    string
	mu     sync.Mutex
	ch     chan minuteRow
	file   *os.File
	w      *bufio.Writer
	fileDay string
}

type minuteRow struct {
	network string
	t       Target
	a       MinuteAgg
}

func NewStore(dir string) *Store {
	os.MkdirAll(dir, 0o755)
	s := &Store{dir: dir, ch: make(chan minuteRow, 4096)}
	go s.writer()
	return s
}

func (s *Store) writeMinute(network string, t Target, a MinuteAgg) {
	select {
	case s.ch <- minuteRow{network, t, a}:
	default:
	}
}

func (s *Store) writer() {
	flush := time.NewTicker(20 * time.Second)
	for {
		select {
		case r := <-s.ch:
			s.mu.Lock()
			day := time.Unix(r.a.T, 0).Format("2006-01-02")
			if day != s.fileDay || s.file == nil {
				s.closeLocked()
				p := filepath.Join(s.dir, "min-"+day+".csv")
				_, statErr := os.Stat(p)
				f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
				if err == nil {
					s.file, s.w, s.fileDay = f, bufio.NewWriter(f), day
					if os.IsNotExist(statErr) {
						s.w.WriteString("time,network,target_id,target_name,group,method,probes,lost,avg_ms,min_ms,max_ms,p50_ms,p95_ms,jitter_ms\n")
					}
				}
			}
			if s.w != nil {
				a := r.a
				fmt.Fprintf(s.w, "%s,%s,%s,%s,%s,%s,%d,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f\n",
					time.Unix(a.T, 0).Format("2006-01-02 15:04"), csvSafe(r.network), r.t.ID, csvSafe(r.t.Name), r.t.Group, r.t.Method,
					a.N, a.Lost, a.Avg, a.Min, a.Max, a.P50, a.P95, a.Jit)
			}
			s.mu.Unlock()
		case <-flush.C:
			s.Flush()
		}
	}
}

func csvSafe(v string) string {
	v = strings.NewReplacer(",", " ", "\n", " ", "\"", "'").Replace(v)
	if v != "" && strings.ContainsAny(v[:1], "=+-@") {
		v = "'" + v
	}
	return v
}

func (s *Store) closeLocked() {
	if s.w != nil {
		s.w.Flush()
	}
	if s.file != nil {
		s.file.Close()
	}
	s.file, s.w = nil, nil
}

func (s *Store) Flush() {
	s.mu.Lock()
	if s.w != nil {
		s.w.Flush()
	}
	s.mu.Unlock()
}

func (s *Store) Close() {
	s.mu.Lock()
	s.closeLocked()
	s.mu.Unlock()
}

type minuteRec struct {
	ID      string
	Name    string
	Group   string
	Network string
	A       MinuteAgg
}

func parseMinuteFile(path string, fn func(minuteRec)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	r := csv.NewReader(bufio.NewReader(f))
	r.FieldsPerRecord = -1
	first := true
	for {
		rec, err := r.Read()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			continue
		}
		if first {
			first = false
			if rec[0] == "time" {
				continue
			}
		}
		if len(rec) < 14 {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02 15:04", rec[0], time.Local)
		if err != nil {
			continue
		}
		pf := func(i int) float32 { v, _ := strconv.ParseFloat(rec[i], 32); return float32(v) }
		pi := func(i int) int { v, _ := strconv.Atoi(rec[i]); return v }
		fn(minuteRec{ID: rec[2], Name: rec[3], Group: rec[4], Network: rec[1], A: MinuteAgg{
			T: t.Unix(), N: pi(6), Lost: pi(7), Avg: pf(8), Min: pf(9), Max: pf(10), P50: pf(11), P95: pf(12), Jit: pf(13),
		}})
	}
}

func (s *Store) daysBetween(from, to time.Time) []string {
	var out []string
	for d := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, time.Local); !d.After(to); d = d.AddDate(0, 0, 1) {
		out = append(out, filepath.Join(s.dir, "min-"+d.Format("2006-01-02")+".csv"))
	}
	return out
}

func (s *Store) loadRecentMinutes(since time.Time) map[string][]MinuteAgg {
	s.Flush()
	out := map[string][]MinuteAgg{}
	for _, p := range s.daysBetween(since, time.Now()) {
		parseMinuteFile(p, func(r minuteRec) {
			if r.A.T >= since.Unix() {
				out[r.ID] = append(out[r.ID], r.A)
			}
		})
	}
	return out
}

func (s *Store) readHistory(from, to time.Time, fn func(minuteRec)) {
	s.Flush()
	for _, p := range s.daysBetween(from, to) {
		parseMinuteFile(p, func(r minuteRec) {
			if r.A.T >= from.Unix() && r.A.T <= to.Unix() {
				fn(r)
			}
		})
	}
}

func (s *Store) cleanup(days int) {
	cut := time.Now().AddDate(0, 0, -days).Format("2006-01-02")
	files, _ := filepath.Glob(filepath.Join(s.dir, "min-*.csv"))
	for _, f := range files {
		d := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "min-"), ".csv")
		if d < cut {
			os.Remove(f)
		}
	}
	// keep events file bounded
	p := filepath.Join(s.dir, "events.jsonl")
	if st, err := os.Stat(p); err == nil && st.Size() > 4<<20 {
		evs := s.loadEvents(5000)
		var b strings.Builder
		for _, e := range evs {
			j, _ := json.Marshal(e)
			b.Write(j)
			b.WriteByte('\n')
		}
		os.WriteFile(p, []byte(b.String()), 0o644)
	}
}

// ---------- events ----------

type Event struct {
	ID      int64  `json:"id"`
	T       int64  `json:"t"`
	Level   string `json:"level"` // info | ok | warn | bad
	Kind    string `json:"kind"`  // issue | recovered | outage | outage-end | change | route | trace | speed | config | pause
	Key     string `json:"key,omitempty"`
	Title   string `json:"title"`
	Detail  string `json:"detail,omitempty"`
	DurMs   int64  `json:"durMs,omitempty"`
	Network string `json:"network,omitempty"`
}

type EventLog struct {
	mu    sync.Mutex
	list  []Event
	next  int64
	store *Store
}

func NewEventLog(s *Store) *EventLog {
	l := &EventLog{store: s}
	l.list = s.loadEvents(1000)
	for _, e := range l.list {
		if e.ID >= l.next {
			l.next = e.ID + 1
		}
	}
	if l.next == 0 {
		l.next = time.Now().UnixMilli()
	}
	return l
}

func (l *EventLog) Add(level, kind, key, title, detail string, durMs int64, network string) {
	l.mu.Lock()
	e := Event{ID: l.next, T: time.Now().UnixMilli(), Level: level, Kind: kind, Key: key, Title: title, Detail: detail, DurMs: durMs, Network: network}
	l.next++
	l.list = append(l.list, e)
	if len(l.list) > 1000 {
		l.list = l.list[len(l.list)-1000:]
	}
	l.mu.Unlock()
	l.store.appendJSONL("events.jsonl", e)
}

func (l *EventLog) Recent(n int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > len(l.list) {
		n = len(l.list)
	}
	out := make([]Event, n)
	for i := 0; i < n; i++ {
		out[i] = l.list[len(l.list)-1-i]
	}
	return out
}

func (s *Store) appendJSONL(name string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(filepath.Join(s.dir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	f.Write(append(b, '\n'))
	f.Close()
}

func (s *Store) loadEvents(max int) []Event {
	var out []Event
	readJSONL(filepath.Join(s.dir, "events.jsonl"), func(b []byte) {
		var e Event
		if json.Unmarshal(b, &e) == nil {
			out = append(out, e)
		}
	})
	if len(out) > max {
		out = out[len(out)-max:]
	}
	return out
}

func (s *Store) allEventsSince(t time.Time) []Event {
	var out []Event
	readJSONL(filepath.Join(s.dir, "events.jsonl"), func(b []byte) {
		var e Event
		if json.Unmarshal(b, &e) == nil && e.T >= t.UnixMilli() {
			out = append(out, e)
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].T < out[j].T })
	return out
}

func readJSONL(path string, fn func([]byte)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		fn(sc.Bytes())
	}
}

// ---------- small JSON state files ----------

func (s *Store) loadBaselines() map[string]map[string]float64 {
	m := map[string]map[string]float64{}
	b, err := os.ReadFile(filepath.Join(s.dir, "baselines.json"))
	if err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

func (s *Store) saveBaselines(key string, v map[string]float64) {
	m := s.loadBaselines()
	m[key] = v
	b, _ := json.MarshalIndent(m, "", " ")
	os.WriteFile(filepath.Join(s.dir, "baselines.json"), b, 0o644)
}

func (s *Store) saveTraces(m map[string]*TracePair) {
	b, err := json.Marshal(m)
	if err != nil {
		return
	}
	os.WriteFile(filepath.Join(s.dir, "traces.json"), b, 0o644)
}

func (s *Store) loadTraces() map[string]*TracePair {
	m := map[string]*TracePair{}
	if b, err := os.ReadFile(filepath.Join(s.dir, "traces.json")); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

func (s *Store) loadSpeedResults(max int) []SpeedResult {
	var out []SpeedResult
	readJSONL(filepath.Join(s.dir, "speedtests.jsonl"), func(b []byte) {
		var r SpeedResult
		if json.Unmarshal(b, &r) == nil {
			out = append(out, r)
		}
	})
	if len(out) > max {
		out = out[len(out)-max:]
	}
	return out
}
