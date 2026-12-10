# NetPulse — review & roadmap

Review date: 2026-12-10 (v1.0.0, ~6,500 lines of Go + one embedded HTML dashboard).

## What's already strong

- **Layered diagnosis**: link → router → ISP → edge → DNS/web → regions → services. The "most upstream problem wins" logic (with notification suppression for downstream layers) is better than most open-source monitors, which just alert per target.
- **Per-network learned baselines** ("worse than usual for you") instead of fixed thresholds.
- **No admin, no installer, no deps** (ICMP via `IcmpSendEcho`, hand-rolled DNS/STUN/traceroute).
- **Evidence-grade output**: per-minute CSV, outage log, printable ISP report.
- **Sensible security**: listens on 127.0.0.1, Host-header check (DNS-rebinding), custom header required on writes (CSRF), CSP, CSV-injection escaping.
- Speed test is excluded from history/alerts so it doesn't pollute evidence.

## Bugs & robustness fixes (do first)

| # | Where | Issue | Fix |
|---|---|---|---|
| 1 | `store.go` `Close()` | Rows still queued in `s.ch` (and each target's in-progress minute) are lost on Quit. | On shutdown: close every target's current minute, drain the channel, then flush. |
| 2 | `store.go` `cleanup()` | Rewrites `events.jsonl` without holding `s.mu`; an event appended between read and write is lost. | Hold the lock; write to `.tmp` and rename. |
| 3 | `store.go` `writeMinute()` | Silently drops rows when the channel is full. | Log a counter, or block briefly. |
| 4 | `store.go` `saveBaselines()` | Read-modify-write without a lock; periodic save and shutdown save can race. Non-atomic write. | Mutex + tmp/rename (same as `saveConfig`). |
| 5 | `engine.go` `checkPublicIP()` | Networks are keyed by ASN only, so office and home on the same ISP share baselines and name. | Key by ASN + gateway MAC (or gateway IP + SSID). |
| 6 | `server.go` `/api/history` | For >24 h it re-parses up to 30 days of CSV (~100 MB) on every request. | Keep hourly roll-up files, or move storage to SQLite (`modernc.org/sqlite`, pure Go, no cgo). |
| 7 | `evaluate()` | Issues for removed/disabled groups are silently set inactive, with no "recovered" event. That leaves open incidents in the report. | Emit a closing event. |
| 8 | Strings | "Bangladesh", "IIG", "DAC" are hard-coded in diagnosis text. | Make the region wording come from config/locale. |
| 9 | `main.go` | Dead line `_ = unsafe.Pointer(nil)`; HTTP server never shut down gracefully. | Clean up; `srv.Shutdown` on quit. |
| 10 | Project | No tests at all. | Unit-test `statusFor`, `diagnoseLocked`, `closeMinuteLocked`, `inQuietHours`, the DNS/STUN parsers (fuzz them), and `parseMinuteFile`. |

## Feature ideas (inspired by similar projects)

### Tier 1: high value, fits the current design
1. **Push alerts beyond Windows toasts**: Telegram, Discord, ntfy, email, generic webhook. Toasts are missed when you're away; a phone ping during an outage is the #1 ask in this category. *(Gatus, Uptime Kuma, Netronome)*. Note that the alert must be queued and sent **after** the outage ends, since the internet is down when it fires.
2. **Continuous MTR-style per-hop loss** for the region targets (not just every 30 min). It shows exactly which hop/AS starts dropping. *(Trippy, mtr, Netronome)*
3. **SmokePing-style latency-distribution chart**: a shaded band of min/p50/p95 per bucket. It shows jitter and congestion patterns (e.g. every evening 8–11 pm) far better than averages. *(SmokePing)*
4. **"Time-of-day" heatmap** (hour × weekday) of loss/latency per layer. It's great ISP evidence ("congested every evening").
5. **SLA / uptime %** per layer and per month, plus an "ISP report card" against the advertised plan speed. *(Speedtest Tracker)*
6. **Speed-test providers**: add LibreSpeed / iperf3 / Ookla-CLI options and a "local BD server" option, since Cloudflare-only can mislead when international transit is the bottleneck. *(Netronome, Speedtest Tracker)*
7. **Auto-update check** against GitHub Releases (notify only, no silent install).

### Tier 2: broadens who can use it
8. **Prometheus `/metrics` endpoint** so power users can graph it in Grafana. *(geerlingguy internet-monitoring, smokeping_prober)*
9. **Headless / cross-platform mode** (Linux/macOS/Raspberry Pi, Docker). Today it's Windows-only because of ICMP, tray and adapter code. Put those behind interfaces. Then one box can monitor the whole house 24/7, even when the PC is off. *(PlexSheep/netpulse daemon, BadPing)*
10. **Wi-Fi awareness**: RSSI, channel, band, and roaming events. Right now the link layer is Ethernet-centric, and Wi-Fi is the most common "it's my side" cause.
11. **LAN device watch**: is another device saturating the line? Use router UPnP/IGD byte counters (no admin needed) to show total WAN usage, not just this PC's. *(BadPing, NetAlertX)*
12. **Public status page / shareable read-only link** of the report. *(Gatus, Uptime Kuma, Upptime)*

### Tier 3: polish
13. Dark/light theme toggle, mobile-friendly dashboard, keyboard shortcuts.
14. Import/export settings; target presets per country/ISP.
15. Annotate events ("router rebooted", "called ISP, ticket #123") so they show up in the report.
16. Signed release binary + winget/Scoop manifest. Unsigned exes trigger SmartScreen.
17. GitHub Actions: `go vet`, `staticcheck`, tests, and build `NetPulse.exe` on tag → Release.

## Name clash
"netpulse" is already used on GitHub and crates.io (PlexSheep/netpulse, also an internet-connectivity daemon; shellrow/netpulse). Consider a distinct repo name or tagline (e.g. `netpulse-windows`) to avoid confusion in search.

## Similar projects referenced
- Speedtest Tracker: https://github.com/alexjustesen/speedtest-tracker
- Netronome: https://github.com/autobrr/netronome
- Trippy: https://github.com/fujiapple852/trippy
- Gatus: https://github.com/TwiN/gatus
- Uptime Kuma: https://github.com/louislam/uptime-kuma
- Gateway Monitor: https://github.com/Humorme2003/gateway_monitor
- PlexSheep/netpulse: https://docs.rs/crate/netpulse/
- BadPing: https://github.com/LL0rd/BadPing
- icm: https://github.com/nathanwray/icm
- Monitrix: https://github.com/rexlow/monitrix
