package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Group is a set of targets probed on the same interval. Role drives diagnosis.
type Group struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Role        string  `json:"role"` // lan | isp | edge | dns | web | region | service | game
	Enabled     bool    `json:"enabled"`
	IntervalSec float64 `json:"intervalSec"`
}

// Target is one thing we measure.
type Target struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Group    string `json:"group"`
	Method   string `json:"method"` // icmp | tcp | dns | http
	Host     string `json:"host"`   // hostname/IP, URL for http, "auto:gateway" etc.
	Port     int    `json:"port,omitempty"`
	Expect   int    `json:"expect,omitempty"` // http: expected status code
	Enabled  bool   `json:"enabled"`
	SteamPop string `json:"steamPop,omitempty"`
	Auto     bool   `json:"auto,omitempty"` // generated at runtime, not saved
}

type PeriodicCheck struct {
	Enabled     bool `json:"enabled"`
	IntervalMin int  `json:"intervalMin"`
}

type TraceCfg struct {
	Enabled     bool `json:"enabled"`
	IntervalMin int  `json:"intervalMin"`
	OnAnomaly   bool `json:"onAnomaly"`
}

type SpeedCfg struct {
	Scheduled     bool `json:"scheduled"`
	IntervalHours int  `json:"intervalHours"`
	DurationSec   int  `json:"durationSec"`
	Streams       int  `json:"streams"`
}

type ChecksCfg struct {
	Adapter     bool          `json:"adapter"`
	PublicIP    PeriodicCheck `json:"publicIP"`
	NAT         PeriodicCheck `json:"nat"`
	MTU         PeriodicCheck `json:"mtu"`
	IPv6        PeriodicCheck `json:"ipv6"`
	DNSHijack   PeriodicCheck `json:"dnsHijack"`
	Traceroute  TraceCfg      `json:"traceroute"`
	AutoGateway bool          `json:"autoGateway"`
	AutoISPHop  bool          `json:"autoIspHop"`
	AutoSysDNS  bool          `json:"autoSystemDns"`
	SteamUpdate bool          `json:"steamUpdate"`
	SpeedTest   SpeedCfg      `json:"speedTest"`
}

type Thresholds struct {
	WindowSec     int     `json:"windowSec"`
	LossWarn      float64 `json:"lossWarn"`
	LossBad       float64 `json:"lossBad"`
	JitterWarn    float64 `json:"jitterWarn"`
	JitterBad     float64 `json:"jitterBad"`
	LatFactorWarn float64 `json:"latFactorWarn"`
	LatAddWarnMs  float64 `json:"latAddWarnMs"`
	LatFactorBad  float64 `json:"latFactorBad"`
	LatAddBadMs   float64 `json:"latAddBadMs"`
	PersistSec    int     `json:"persistSec"`
	ClearSec      int     `json:"clearSec"`
}

type NotifyCfg struct {
	Enabled     bool   `json:"enabled"`
	OnRecovery  bool   `json:"onRecovery"`
	OnOutage    bool   `json:"onOutage"`
	OnLocal     bool   `json:"onLocal"`    // adapter / router
	OnISP       bool   `json:"onIsp"`      // ISP, edge, DNS, web
	OnRegions   bool   `json:"onRegions"`  // international routes
	OnServices  bool   `json:"onServices"` // services & games
	OnChanges   bool   `json:"onChanges"`  // IP / route / network changes
	QuietHours  bool   `json:"quietHours"`
	QuietStart  string `json:"quietStart"`
	QuietEnd    string `json:"quietEnd"`
	CooldownMin int    `json:"cooldownMin"`
}

type Config struct {
	Version              int               `json:"version"`
	DashboardPort        int               `json:"dashboardPort"`
	OpenDashboardOnStart bool              `json:"openDashboardOnStart"`
	StartWithWindows     bool              `json:"startWithWindows"`
	RetentionDays        int               `json:"retentionDays"`
	Notify               NotifyCfg         `json:"notify"`
	Thresholds           Thresholds        `json:"thresholds"`
	Checks               ChecksCfg         `json:"checks"`
	Groups               []Group           `json:"groups"`
	Targets              []Target          `json:"targets"`
	NetworkAliases       map[string]string `json:"networkAliases"`
}

func defaultConfig() *Config {
	c := &Config{
		Version:              1,
		DashboardPort:        8642,
		OpenDashboardOnStart: false,
		StartWithWindows:     false,
		RetentionDays:        30,
		Notify: NotifyCfg{
			Enabled: true, OnRecovery: true, OnOutage: true, OnLocal: true, OnISP: true,
			OnRegions: true, OnServices: false, OnChanges: true,
			QuietHours: false, QuietStart: "23:30", QuietEnd: "07:30", CooldownMin: 10,
		},
		Thresholds: Thresholds{
			WindowSec: 60, LossWarn: 1, LossBad: 5, JitterWarn: 20, JitterBad: 50,
			LatFactorWarn: 1.5, LatAddWarnMs: 20, LatFactorBad: 2.5, LatAddBadMs: 60,
			PersistSec: 20, ClearSec: 60,
		},
		Checks: ChecksCfg{
			Adapter:     true,
			PublicIP:    PeriodicCheck{true, 5},
			NAT:         PeriodicCheck{true, 30},
			MTU:         PeriodicCheck{true, 60},
			IPv6:        PeriodicCheck{true, 10},
			DNSHijack:   PeriodicCheck{true, 30},
			Traceroute:  TraceCfg{true, 30, true},
			AutoGateway: true, AutoISPHop: true, AutoSysDNS: true, SteamUpdate: true,
			SpeedTest: SpeedCfg{Scheduled: false, IntervalHours: 6, DurationSec: 8, Streams: 4},
		},
		NetworkAliases: map[string]string{},
	}
	c.Groups = []Group{
		{"lan", "Your router (LAN)", "lan", true, 1},
		{"isp", "ISP & Bangladesh", "isp", true, 3},
		{"edge", "Nearest edges (CDN/DNS)", "edge", true, 3},
		{"dns", "DNS resolvers", "dns", true, 30},
		{"web", "Web checks (HTTPS)", "web", true, 300},
		{"india", "India", "region", true, 5},
		{"sg", "Singapore", "region", true, 5},
		{"asia", "East Asia", "region", true, 10},
		{"eu", "Europe", "region", true, 5},
		{"us", "United States", "region", true, 5},
		{"services", "Work & streaming services", "service", true, 60},
		{"games", "Game servers", "game", true, 20},
	}
	t := func(id, name, group, method, host string, port int, en bool) Target {
		return Target{ID: id, Name: name, Group: group, Method: method, Host: host, Port: port, Enabled: en}
	}
	c.Targets = []Target{
		// ISP & Bangladesh
		t("bd-amber", "Amber IT speedtest (BD)", "isp", "icmp", "speedtest.amberit.com.bd", 0, true),
		t("bd-dot", "DOT Internet speedtest (BD)", "isp", "icmp", "speedtest.dotinternetbd.com", 0, true),
		// Edges
		t("edge-cf", "Cloudflare 1.1.1.1", "edge", "icmp", "1.1.1.1", 0, true),
		t("edge-google", "Google 8.8.8.8", "edge", "icmp", "8.8.8.8", 0, true),
		t("edge-quad9", "Quad9 9.9.9.9", "edge", "icmp", "9.9.9.9", 0, true),
		// DNS resolvers
		t("dns-cf", "Cloudflare DNS", "dns", "dns", "1.1.1.1", 53, true),
		t("dns-google", "Google DNS", "dns", "dns", "8.8.8.8", 53, true),
		t("dns-quad9", "Quad9 DNS", "dns", "dns", "9.9.9.9", 53, true),
		// Web
		{ID: "web-google", Name: "Google (HTTPS)", Group: "web", Method: "http", Host: "https://www.google.com/generate_204", Expect: 204, Enabled: true},
		{ID: "web-youtube", Name: "YouTube (HTTPS)", Group: "web", Method: "http", Host: "https://www.youtube.com/generate_204", Expect: 204, Enabled: true},
		{ID: "web-cf", Name: "Cloudflare (HTTPS)", Group: "web", Method: "http", Host: "https://www.cloudflare.com/cdn-cgi/trace", Expect: 200, Enabled: true},
		{ID: "web-captive", Name: "Captive portal / hijack check (HTTP)", Group: "web", Method: "http", Host: "http://connectivitycheck.gstatic.com/generate_204", Expect: 204, Enabled: true},
		// India
		t("in-bom", "Mumbai (Vultr)", "india", "icmp", "bom-in-ping.vultr.com", 0, true),
		t("in-del", "Delhi (Vultr)", "india", "icmp", "del-in-ping.vultr.com", 0, true),
		t("in-blr", "Bangalore (Vultr)", "india", "icmp", "blr-in-ping.vultr.com", 0, false),
		t("in-aws", "AWS Mumbai ap-south-1", "india", "tcp", "dynamodb.ap-south-1.amazonaws.com", 443, true),
		// Singapore
		t("sg-vultr", "Singapore (Vultr)", "sg", "icmp", "sgp-ping.vultr.com", 0, true),
		t("sg-hetzner", "Singapore (Hetzner)", "sg", "icmp", "sin-speed.hetzner.com", 0, true),
		t("sg-aws", "AWS Singapore ap-southeast-1", "sg", "tcp", "dynamodb.ap-southeast-1.amazonaws.com", 443, true),
		// East Asia
		t("jp-vultr", "Tokyo (Vultr)", "asia", "icmp", "hnd-jp-ping.vultr.com", 0, true),
		t("jp-aws", "AWS Tokyo ap-northeast-1", "asia", "tcp", "dynamodb.ap-northeast-1.amazonaws.com", 443, false),
		// Europe
		t("eu-fra", "Frankfurt (Vultr)", "eu", "icmp", "fra-de-ping.vultr.com", 0, true),
		t("eu-lon", "London (Vultr)", "eu", "icmp", "lon-gb-ping.vultr.com", 0, true),
		t("eu-hetzner", "Falkenstein (Hetzner)", "eu", "icmp", "fsn1-speed.hetzner.com", 0, true),
		t("eu-ams", "Amsterdam (Vultr)", "eu", "icmp", "ams-nl-ping.vultr.com", 0, false),
		t("eu-ovh", "Roubaix (OVH)", "eu", "icmp", "proof.ovh.net", 0, false),
		t("eu-aws", "AWS Frankfurt eu-central-1", "eu", "tcp", "dynamodb.eu-central-1.amazonaws.com", 443, true),
		// US
		t("us-nj", "New Jersey (Vultr)", "us", "icmp", "nj-us-ping.vultr.com", 0, true),
		t("us-sjc", "Silicon Valley (Vultr)", "us", "icmp", "sjo-ca-us-ping.vultr.com", 0, true),
		t("us-ash", "Ashburn (Hetzner)", "us", "icmp", "ash-speed.hetzner.com", 0, true),
		t("us-chi", "Chicago (Vultr)", "us", "icmp", "il-us-ping.vultr.com", 0, false),
		t("us-aws", "AWS Virginia us-east-1", "us", "tcp", "dynamodb.us-east-1.amazonaws.com", 443, true),
		// Services (TCP connect)
		t("svc-google", "Google", "services", "tcp", "www.google.com", 443, true),
		t("svc-youtube", "YouTube", "services", "tcp", "www.youtube.com", 443, true),
		t("svc-facebook", "Facebook", "services", "tcp", "www.facebook.com", 443, true),
		t("svc-whatsapp", "WhatsApp", "services", "tcp", "web.whatsapp.com", 443, true),
		t("svc-m365", "Microsoft 365 / Outlook", "services", "tcp", "outlook.office365.com", 443, true),
		t("svc-teams", "Microsoft Teams", "services", "tcp", "teams.microsoft.com", 443, true),
		t("svc-zoom", "Zoom", "services", "tcp", "zoom.us", 443, true),
		t("svc-meet", "Google Meet", "services", "tcp", "meet.google.com", 443, true),
		t("svc-github", "GitHub", "services", "tcp", "github.com", 443, true),
		t("svc-discord", "Discord", "services", "tcp", "discord.com", 443, true),
		t("svc-ytlive", "YouTube Live ingest (RTMP)", "services", "tcp", "a.rtmp.youtube.com", 1935, true),
		t("svc-twitch", "Twitch ingest", "services", "tcp", "ingest.global-contribute.live-video.net", 443, true),
		t("svc-netflix", "Netflix", "services", "tcp", "www.netflix.com", 443, false),
		t("svc-slack", "Slack", "services", "tcp", "slack.com", 443, false),
		// Games: Steam Datagram Relay (CS2, Dota 2, other Valve/Steam games)
		{ID: "game-steam-sgp", Name: "Steam (CS2/Dota 2) Singapore", Group: "games", Method: "icmp", Host: "103.10.124.116", SteamPop: "sgp", Enabled: true},
		{ID: "game-steam-bom", Name: "Steam (CS2/Dota 2) Mumbai", Group: "games", Method: "icmp", Host: "155.133.224.20", SteamPop: "bom2", Enabled: true},
		{ID: "game-steam-maa", Name: "Steam (CS2/Dota 2) Chennai", Group: "games", Method: "icmp", Host: "155.133.225.18", SteamPop: "maa2", Enabled: true},
		{ID: "game-steam-hkg", Name: "Steam (CS2/Dota 2) Hong Kong", Group: "games", Method: "icmp", Host: "103.28.54.163", SteamPop: "hkg", Enabled: true},
		{ID: "game-steam-dxb", Name: "Steam (CS2/Dota 2) Dubai", Group: "games", Method: "icmp", Host: "185.25.183.163", SteamPop: "dxb", Enabled: false},
		{ID: "game-steam-fra", Name: "Steam (CS2/Dota 2) Frankfurt", Group: "games", Method: "icmp", Host: "155.133.226.68", SteamPop: "fra", Enabled: false},
		t("game-aws-sg", "AWS Singapore game region (PUBG, Fortnite, Apex…)", "games", "tcp", "dynamodb.ap-southeast-1.amazonaws.com", 443, false),
	}
	return c
}

// validate fixes up invalid values so the engine never sees nonsense.
func (c *Config) validate() error {
	if c.DashboardPort < 1024 || c.DashboardPort > 65535 {
		return fmt.Errorf("dashboard port must be 1024–65535")
	}
	clampI := func(v *int, lo, hi int) {
		if *v < lo {
			*v = lo
		}
		if *v > hi {
			*v = hi
		}
	}
	clampF := func(v *float64, lo, hi float64) {
		if *v < lo {
			*v = lo
		}
		if *v > hi {
			*v = hi
		}
	}
	clampI(&c.RetentionDays, 1, 3650)
	th := &c.Thresholds
	clampI(&th.WindowSec, 10, 600)
	clampI(&th.PersistSec, 0, 3600)
	clampI(&th.ClearSec, 5, 3600)
	clampF(&th.LatFactorWarn, 1, 20)
	clampF(&th.LatFactorBad, 1, 50)
	clampI(&c.Notify.CooldownMin, 0, 1440)
	for _, p := range []*PeriodicCheck{&c.Checks.PublicIP, &c.Checks.NAT, &c.Checks.MTU, &c.Checks.IPv6, &c.Checks.DNSHijack} {
		clampI(&p.IntervalMin, 1, 1440)
	}
	clampI(&c.Checks.Traceroute.IntervalMin, 5, 1440)
	clampI(&c.Checks.SpeedTest.IntervalHours, 1, 168)
	clampI(&c.Checks.SpeedTest.DurationSec, 3, 30)
	clampI(&c.Checks.SpeedTest.Streams, 1, 16)
	gids := map[string]bool{}
	for i := range c.Groups {
		g := &c.Groups[i]
		if g.ID == "" {
			return fmt.Errorf("group without id")
		}
		gids[g.ID] = true
		min := 0.5
		if g.Role == "web" {
			min = 10
		}
		clampF(&g.IntervalSec, min, 3600)
	}
	ids := map[string]bool{}
	out := c.Targets[:0]
	for _, t := range c.Targets {
		if t.Auto {
			continue
		}
		t.Host = strings.TrimSpace(t.Host)
		t.Name = strings.TrimSpace(t.Name)
		if t.ID == "" || ids[t.ID] {
			return fmt.Errorf("duplicate or empty target id %q", t.ID)
		}
		if !gids[t.Group] {
			return fmt.Errorf("target %q has unknown group %q", t.Name, t.Group)
		}
		switch t.Method {
		case "icmp", "dns":
		case "tcp":
			if t.Port <= 0 || t.Port > 65535 {
				return fmt.Errorf("target %q needs a TCP port", t.Name)
			}
		case "http":
			if !strings.HasPrefix(t.Host, "http://") && !strings.HasPrefix(t.Host, "https://") {
				return fmt.Errorf("target %q: URL must start with http:// or https://", t.Name)
			}
		default:
			return fmt.Errorf("target %q has unknown method %q", t.Name, t.Method)
		}
		if t.Host == "" {
			return fmt.Errorf("target %q has no host", t.Name)
		}
		if t.Name == "" {
			t.Name = t.Host
		}
		ids[t.ID] = true
		out = append(out, t)
	}
	c.Targets = out
	if c.NetworkAliases == nil {
		c.NetworkAliases = map[string]string{}
	}
	return nil
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		c := defaultConfig()
		return c, saveConfig(path, c)
	}
	if err != nil {
		return nil, err
	}
	c := defaultConfig()
	// start from defaults so new fields get sensible values, but take lists from file
	c.Groups, c.Targets = nil, nil
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("config.json is not valid JSON: %w", err)
	}
	if len(c.Groups) == 0 {
		c.Groups = defaultConfig().Groups
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func saveConfig(path string, c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (c *Config) clone() *Config {
	b, _ := json.Marshal(c)
	n := &Config{}
	_ = json.Unmarshal(b, n)
	return n
}

func (c *Config) group(id string) *Group {
	for i := range c.Groups {
		if c.Groups[i].ID == id {
			return &c.Groups[i]
		}
	}
	return nil
}

// baseDir is where config.json and data/ live: next to the exe if writable (portable),
// otherwise %LOCALAPPDATA%\NetPulse.
func baseDir() string {
	exe, err := os.Executable()
	if err == nil {
		d := filepath.Dir(exe)
		test := filepath.Join(d, ".netpulse-write-test")
		if f, err := os.Create(test); err == nil {
			f.Close()
			os.Remove(test)
			return d
		}
	}
	d := filepath.Join(os.Getenv("LOCALAPPDATA"), "NetPulse")
	os.MkdirAll(d, 0o755)
	return d
}
