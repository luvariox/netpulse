package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- TCP connect timing ----------

func tcpProbe(ip net.IP, port int, timeout time.Duration) (time.Duration, error) {
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	c, err := d.Dial("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	el := time.Since(start)
	if err != nil {
		// A refusal (RST) still proves the host answered: that's a valid round trip.
		if strings.Contains(strings.ToLower(err.Error()), "refused") && el < timeout {
			return el, nil
		}
		return 0, err
	}
	c.Close()
	return el, nil
}

// ---------- DNS (hand-built query so we time the server itself, not the OS cache) ----------

func randUint16() uint16 {
	var b [2]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func buildDNSQuery(id uint16, name string, qtype uint16) []byte {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return b
}

func skipDNSName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errors.New("short")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0:
			return off + 2, nil
		default:
			off += 1 + l
		}
	}
}

type DNSResult struct {
	RTT   time.Duration
	Rcode int
	IPs   []net.IP
}

func dnsQuery(server string, name string, timeout time.Duration) (DNSResult, error) {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(server, "53"), timeout)
	if err != nil {
		return DNSResult{}, err
	}
	defer conn.Close()
	id := randUint16()
	q := buildDNSQuery(id, name, 1)
	conn.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := conn.Write(q); err != nil {
		return DNSResult{}, err
	}
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return DNSResult{}, err
		}
		if n < 12 || binary.BigEndian.Uint16(buf[0:]) != id {
			continue
		}
		res := DNSResult{RTT: time.Since(start), Rcode: int(buf[3] & 0x0F)}
		msg := buf[:n]
		qd := int(binary.BigEndian.Uint16(msg[4:]))
		an := int(binary.BigEndian.Uint16(msg[6:]))
		off := 12
		for i := 0; i < qd; i++ {
			if off, err = skipDNSName(msg, off); err != nil {
				return res, nil
			}
			off += 4
		}
		for i := 0; i < an; i++ {
			if off, err = skipDNSName(msg, off); err != nil || off+10 > len(msg) {
				break
			}
			typ := binary.BigEndian.Uint16(msg[off:])
			rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
			off += 10
			if off+rdlen > len(msg) {
				break
			}
			if typ == 1 && rdlen == 4 {
				res.IPs = append(res.IPs, net.IP(append([]byte(nil), msg[off:off+4]...)))
			}
			off += rdlen
		}
		return res, nil
	}
}

var dnsNames = []string{"www.google.com", "www.facebook.com", "www.youtube.com", "www.microsoft.com", "www.cloudflare.com", "www.wikipedia.org"}

func randomLabel(n int) string {
	const a = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		v, _ := rand.Int(rand.Reader, big.NewInt(int64(len(a))))
		b[i] = a[v.Int64()]
	}
	return string(b)
}

// ---------- HTTP(S) phase timing ----------

type HTTPResult struct {
	Total   time.Duration
	DNS     time.Duration
	Connect time.Duration
	TLS     time.Duration
	TTFB    time.Duration
	Status  int
	Detail  string
}

var httpTransport = &http.Transport{
	Proxy:               nil,
	DisableKeepAlives:   true,
	TLSHandshakeTimeout: 8 * time.Second,
	TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	ForceAttemptHTTP2:   false,
}

func httpProbe(url string, timeout time.Duration) (HTTPResult, error) {
	var r HTTPResult
	var dnsStart, conStart, tlsStart time.Time
	tr := &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone:           func(httptrace.DNSDoneInfo) { r.DNS = time.Since(dnsStart) },
		ConnectStart:      func(string, string) { conStart = time.Now() },
		ConnectDone:       func(string, string, error) { r.Connect = time.Since(conStart) },
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone:  func(tls.ConnectionState, error) { r.TLS = time.Since(tlsStart) },
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, tr), "GET", url, nil)
	if err != nil {
		return r, err
	}
	req.Header.Set("User-Agent", "NetPulse/1.0 (network health monitor)")
	client := &http.Client{Transport: httpTransport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return r, err
	}
	r.TTFB = time.Since(start)
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	r.Total = time.Since(start)
	r.Status = resp.StatusCode
	return r, nil
}

// ---------- Cloudflare trace: public IP + which Cloudflare PoP serves us ----------

type CFTrace struct {
	IP   string `json:"ip"`
	Colo string `json:"colo"`
	Loc  string `json:"loc"`
	Warp string `json:"warp"`
}

func cfTrace(url string, timeout time.Duration) (CFTrace, error) {
	var t CFTrace
	client := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	resp, err := client.Get(url)
	if err != nil {
		return t, err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 8<<10))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			t.IP = v
		case "colo":
			t.Colo = v
		case "loc":
			t.Loc = v
		case "warp":
			t.Warp = v
		}
	}
	if t.IP == "" {
		return t, errors.New("no ip in trace")
	}
	return t, nil
}

// ---------- ASN lookup via Team Cymru DNS (no API key, cached) ----------

type ASNInfo struct {
	ASN     string `json:"asn"`
	Name    string `json:"name"`
	Country string `json:"cc"`
}

var asnCache = struct {
	sync.Mutex
	m map[string]asnEntry
}{m: map[string]asnEntry{}}

type asnEntry struct {
	info ASNInfo
	at   time.Time
}

func lookupASN(ip net.IP) ASNInfo {
	ip4 := ip.To4()
	if ip4 == nil || isPrivateOrCGNAT(ip4) {
		return ASNInfo{}
	}
	key := ip4.String()
	asnCache.Lock()
	if e, ok := asnCache.m[key]; ok && time.Since(e.at) < 24*time.Hour {
		asnCache.Unlock()
		return e.info
	}
	asnCache.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	q := fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", ip4[3], ip4[2], ip4[1], ip4[0])
	var info ASNInfo
	if txt, err := net.DefaultResolver.LookupTXT(ctx, q); err == nil && len(txt) > 0 {
		f := strings.Split(txt[0], "|")
		if len(f) >= 3 {
			info.ASN = strings.Fields(strings.TrimSpace(f[0]))[0]
			info.Country = strings.TrimSpace(f[2])
		}
	}
	if info.ASN != "" {
		info.Name = asnName(ctx, info.ASN)
	}
	asnCache.Lock()
	asnCache.m[key] = asnEntry{info, time.Now()}
	asnCache.Unlock()
	return info
}

var asnNames sync.Map

func asnName(ctx context.Context, asn string) string {
	if v, ok := asnNames.Load(asn); ok {
		return v.(string)
	}
	txt, err := net.DefaultResolver.LookupTXT(ctx, "AS"+asn+".asn.cymru.com")
	if err != nil || len(txt) == 0 {
		return ""
	}
	f := strings.Split(txt[0], "|")
	name := strings.TrimSpace(f[len(f)-1])
	asnNames.Store(asn, name)
	return name
}

func reverseName(ip net.IP) string {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

// ---------- STUN (NAT behaviour) ----------

func stunMapped(conn *net.UDPConn, server string, timeout time.Duration) (*net.UDPAddr, error) {
	raddr, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return nil, err
	}
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:], 0x0001)
	binary.BigEndian.PutUint32(req[4:], 0x2112A442)
	rand.Read(req[8:20])
	buf := make([]byte, 1024)
	for attempt := 0; attempt < 2; attempt++ {
		conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.WriteToUDP(req, raddr); err != nil {
			return nil, err
		}
		for {
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				break
			}
			if n < 20 || string(buf[8:20]) != string(req[8:20]) {
				continue
			}
			msg := buf[:n]
			off := 20
			for off+4 <= len(msg) {
				typ := binary.BigEndian.Uint16(msg[off:])
				l := int(binary.BigEndian.Uint16(msg[off+2:]))
				v := msg[off+4:]
				if len(v) < l {
					break
				}
				v = v[:l]
				if (typ == 0x0020 || typ == 0x0001) && l >= 8 && v[1] == 1 {
					port := binary.BigEndian.Uint16(v[2:])
					ip := net.IP(append([]byte(nil), v[4:8]...))
					if typ == 0x0020 {
						port ^= 0x2112
						for i := 0; i < 4; i++ {
							ip[i] ^= msg[4+i]
						}
					}
					return &net.UDPAddr{IP: ip, Port: int(port)}, nil
				}
				off += 4 + (l+3)&^3
			}
			return nil, errors.New("no mapped address")
		}
	}
	return nil, errors.New("stun timeout")
}

type NATInfo struct {
	Checked   bool   `json:"checked"`
	Type      string `json:"type"`
	Detail    string `json:"detail"`
	MappedIP  string `json:"mappedIp"`
	CGNAT     string `json:"cgnat"` // yes | likely | no | unknown
	CGNATNote string `json:"cgnatNote"`
}

func detectNAT(localIPs []string) NATInfo {
	n := NATInfo{Checked: true, CGNAT: "unknown"}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		n.Type = "unknown"
		n.Detail = err.Error()
		return n
	}
	defer conn.Close()
	a, err1 := stunMapped(conn, "stun.l.google.com:19302", 2*time.Second)
	b, err2 := stunMapped(conn, "stun.cloudflare.com:3478", 2*time.Second)
	switch {
	case err1 != nil && err2 != nil:
		n.Type = "UDP blocked?"
		n.Detail = "No STUN reply on UDP. Voice/video calls and games may fall back to slower relays."
		return n
	case a == nil:
		a = b
		fallthrough
	case b == nil:
		n.MappedIP = a.IP.String()
		n.Type = "Unknown (one STUN server)"
		return n
	}
	n.MappedIP = a.IP.String()
	for _, l := range localIPs {
		if l == n.MappedIP {
			n.Type = "No NAT (public IP on this PC)"
			n.Detail = "Best case for gaming and calls."
			return n
		}
	}
	if a.IP.Equal(b.IP) && a.Port == b.Port {
		n.Type = "Cone NAT (endpoint-independent)"
		n.Detail = "Good: peer-to-peer calls, voice chat and game matchmaking should connect directly."
	} else {
		n.Type = "Symmetric NAT"
		n.Detail = "Peer-to-peer (game hosting, some voice chat, torrents) may struggle and use relays — higher latency."
	}
	if cgnatNet.Contains(a.IP) {
		n.CGNAT = "yes"
	}
	return n
}
