# NetPulse — always-on internet health monitor

A single small Windows program (`NetPulse.exe`, ~8 MB, ~25–30 MB RAM, ~0.2% CPU) that sits in the
system tray, checks your connection layer by layer around the clock, and tells you **where** a
problem is: your cable, your router, your ISP, the international route, DNS, or one service.

No installer, no admin rights, no internet libraries. The dashboard works even while the internet is down.

## Start

1. Put the `NetPulse` folder somewhere permanent, e.g. `C:\Tools\NetPulse` (it keeps its settings and history next to the exe).
2. Double-click `NetPulse.exe`. A coloured dot appears in the tray (check the `^` overflow area and drag it onto the taskbar to keep it visible).
3. Click the dot to open the dashboard: <http://127.0.0.1:8642/>
4. Optional: right-click the dot and tick **Start with Windows**.

Tray colours: **green** all good · **amber** degraded · **red** bad/outage · **grey** starting/paused.
Right-click for: open dashboard, speed test, pause, notifications on/off, start with Windows, data folder, quit.

## What it checks

| Layer | How | Catches |
|---|---|---|
| This PC | Ethernet adapter counters (no traffic) | unplugged cable, link dropping to 100/10 Mbps, cable/port errors, VPN in use |
| Router | ping every 1 s | LAN/cable/router overload problems |
| ISP & Bangladesh | ISP's first public router (auto-found), Amber IT and DOT speedtest servers | ISP congestion/faults |
| Nearest edges | Cloudflare 1.1.1.1, Google 8.8.8.8, Quad9 9.9.9.9 | upstream/IIG problems |
| DNS | your ISP's DNS servers (auto) + Cloudflare/Google/Quad9, real queries | slow or failing DNS |
| Web | HTTPS timing (DNS, connect, TLS, first byte) to Google, YouTube, Cloudflare + plain-HTTP check | captive portals, filtering, TLS interception |
| India, Singapore, East Asia, Europe, US | **fixed-location** servers (Vultr, Hetzner, OVH, AWS) | international routing, submarine cable and peering problems |
| Services | Google, YouTube, Facebook, WhatsApp, Microsoft 365, Teams, Zoom, Meet, GitHub, Discord, YouTube Live and Twitch ingest | one app unreachable |
| Games | Steam relays (CS2/Dota 2) in Singapore, Mumbai, Chennai, Hong Kong (+ Dubai, Frankfurt, AWS game region off by default); addresses refreshed daily | game-server latency/loss |
| Periodic | public IP and ISP (ASN), Cloudflare edge (DAC = Dhaka), NAT type (STUN), carrier-grade NAT, IPv6 health, path MTU, DNS hijacking | changes and hidden misconfigurations |
| Routes | traceroute to each region every 30 min **and automatically when a problem starts** | where loss/latency begins (hop, network, country), route changes |
| On demand | speed + **bufferbloat** test (Cloudflare) | lag when the line is busy |

Each target learns its own "normal" latency, separately for each network (office vs home), so
"degraded" means *worse than usual for you*, not some generic number.

## Reading the verdict

The banner names the most upstream problem, for example:

* **Problem between this PC and the router**: cable, port, router overload.
* **Internet outage — ISP connection down**: router fine, nothing beyond. Logged with exact start/end.
* **Your ISP's network is degraded**: local ISP hops and edges both bad.
* **International route problem: Singapore**: local internet fine; see **Routes** for the hop where it starts.
* **DNS problem** / **Websites slow or failing**: pings fine, but name lookups or HTTPS aren't.

Only the most upstream problem sends a Windows notification (an outage won't also spam every region).

## Evidence for your ISP

**Events & reports → ISP report (7/30 days)** opens a printable page with every outage (start, end,
duration), daily latency/loss per path and all incidents. Print → Save as PDF and attach it to a
complaint. **Export CSV** gives raw per-minute data.

## Customising (no code needed)

Dashboard → **Settings**: every check on/off, intervals, sensitivity thresholds, notification
categories, quiet hours, history retention, start with Windows, and the full target list (add,
remove, rename, switch ping/TCP/DNS/HTTP). Changes apply immediately. The bar at the bottom shows
how much internet data your settings will use.

Click **rename** next to the network name in the header to call your networks "Office" and "Home".

Everything is also in `config.json` (plain JSON) if you prefer. If it's ever broken, NetPulse
renames it and starts with defaults.

## Resource use

* **Internet data:** about 3 GB/month with the defaults (~1.2 KB/s, roughly an hour of HD video a month).
  To halve it, set the regions to every 10 s in Settings. Speed tests are extra and only run when
  you click (or if you enable the schedule).
* **Disk:** about 2–4 MB per day of per-minute history, kept 30 days by default.
* **Memory/CPU:** ~25–30 MB RAM, well under 1% CPU.

## Files (next to the exe)

```
NetPulse.exe
config.json              settings
data/min-YYYY-MM-DD.csv  per-minute stats for every target (opens in Excel)
data/events.jsonl        alerts, outages, changes
data/speedtests.jsonl    speed/bufferbloat results
data/traces.json         latest traceroutes
data/baselines.json      learned "normal" latency per network
data/netpulse.log        errors only
```

## Notes and limits

* Some routers deprioritise pings to themselves, so a single ISP router hop can look noisy. NetPulse
  judges a layer by the majority of its targets for that reason.
* Per-application bandwidth isn't shown; total adapter throughput is, and the verdict mentions it when your own traffic is likely causing lag.
* Only one copy runs at a time. Starting it again just opens the dashboard.
* The dashboard listens only on 127.0.0.1 (not reachable from other devices) and rejects requests from other websites.

## Rebuilding from source

Requires Go 1.27+. In this folder:

```
go build -trimpath -ldflags "-H windowsgui -s -w" -o NetPulse.exe .
```

## License

[MIT](LICENSE)
