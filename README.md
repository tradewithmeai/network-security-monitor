# Network Security Monitor

Passive network security monitor for Windows. Captures traffic on a local interface, runs detection rules, and serves a real-time web dashboard. Runs as a Windows service with a system tray companion.

## Features

- **Packet capture** — live capture via Npcap (promiscuous mode, BPF filter support, optional pcap export)
- **Suricata-compatible rule engine** — load `.rules` files with content matching, thresholds, flow direction, and rule variables
- **Port scan detection** — independent SYN, connect-scan, and UDP scan detectors with configurable thresholds
- **Connection tracking** — tracks active TCP/UDP sessions with state and duration
- **Device security** — per-MAC device profiling, DNS analysis, rogue DNS server detection, IP change alerts
- **GeoIP** — country lookup on external IPs (requires MaxMind GeoLite2-City database)
- **Web dashboard** — real-time SPA with live packet feed, alerts, connections, DNS, devices, and rules pages
- **WebSocket push** — live stats, alerts, and packet events pushed to the dashboard
- **Webhook notifications** — push alerts to Slack, Discord, or any HTTP endpoint
- **AI alert analysis** — enriches alerts with plain-English descriptions via Claude API, includes user activity context from [Little Brother](https://github.com/your-org/little-brother-v4) if configured
- **Betty Sentinel integration** — reports health and stats to a Sentinel agent over HTTP
- **Windows service** — installs into SCM with automatic restart on failure, daily rolling logs
- **System tray companion** — passive status display, opens dashboard, no service control authority

---

## Requirements

- Windows 10/11 (x64)
- [Npcap](https://npcap.com/) installed with **WinPcap API-compatible mode** enabled
- [Rust toolchain](https://rustup.rs/) (for building from source)

---

## Install

Run from an **Administrator** PowerShell or cmd prompt in the project directory:

```
powershell -ExecutionPolicy Bypass -File install.ps1
```

This will:
1. Build a release binary (`cargo build --release`)
2. Copy `nsm.exe`, `config.toml`, and `rules\` to `%LOCALAPPDATA%\nsm\`
3. Add that directory to your user PATH
4. Install and start the Windows service (SCM, auto-restart on failure)
5. Create a tray companion shortcut in your Startup folder

Open a new terminal after installation — `nsm` will then work from anywhere.

### Options

```
.\install.ps1 -NoService    # Skip service install (run manually with 'nsm run')
.\install.ps1 -NoTray       # Skip tray autostart
.\install.ps1 -Uninstall    # Stop service, remove files, clean PATH
```

### Updating

Re-run `install.ps1` from the project directory. The binary is replaced and the service is restarted. Your `config.toml` is never overwritten.

---

## Running manually

```
nsm run                          # Start the monitor (console mode, Ctrl+C to stop)
nsm run --device "Ethernet"      # Override capture device
nsm devices                      # List available capture devices
nsm tray                         # Start the tray companion only
nsm install                      # Install Windows service (requires Administrator)
nsm uninstall                    # Remove Windows service (requires Administrator)
nsm --install-autostart          # Add tray to Windows Startup folder
nsm --remove-autostart           # Remove tray from Windows Startup folder
```

---

## Dashboard

Open **http://127.0.0.1:8080** in a browser.

| Page | Description |
|---|---|
| Dashboard | Live stats, recent alerts, traffic summary |
| Alerts | Full alert history with acknowledge and AI analysis |
| Traffic | Real-time packet feed |
| Connections | Active and recent TCP/UDP sessions |
| Devices | Per-device security profiles and DNS activity |
| DNS | DNS query log and rogue server alerts |
| Security | Device security events and anomalies |
| Rules | Loaded detection rules |

---

## Configuration

Config file is at `%LOCALAPPDATA%\nsm\config.toml` (installed) or `config.toml` next to the binary (manual run).

### Key sections

```toml
[capture]
device = "Wi-Fi"          # Interface name — use 'nsm devices' to list
promiscuous = true
bpf_filter = ""           # Optional BPF filter expression
pcap_export = false       # Write raw packets to pcap files
pcap_dir = "captures"

[detection]
port_scan_enabled = true
port_scan_syn_threshold = 15      # SYN packets to distinct ports in time window
port_scan_time_window_secs = 60
rule_engine_enabled = true
rule_files = ["rules/*.rules"]
geoip_database = ""               # Path to GeoLite2-City.mmdb

[detection.rule_vars]
HOME_NET = "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12"
EXTERNAL_NET = "!$HOME_NET"

[web]
listen_addr = "127.0.0.1"
listen_port = 8080
api_keys = []             # Empty = no auth (fine for local use)

[alerting]
dedup_window_secs = 300   # Suppress duplicate alerts within this window

[ai]
enabled = false
api_key = ""              # Anthropic API key
model = "claude-haiku-4-5-20251001"
little_brother_url = ""   # Optional: http://127.0.0.1:5000 for activity context

[betty]
enabled = false
url = "http://127.0.0.1:8400"
agent_id = "nsm-desktop"
secret_hex = ""
```

### Webhooks

```toml
[[webhooks]]
name = "slack-alerts"
url = "https://hooks.slack.com/services/XXX/YYY/ZZZ"
min_severity = "high"
format = "slack"          # slack | discord | json

[[webhooks]]
name = "discord-alerts"
url = "https://discord.com/api/webhooks/XXX/YYY"
format = "discord"
```

---

## Detection Rules

Rules use Suricata syntax and live in `rules/*.rules`. Six default rules are included:

| SID | Description |
|---|---|
| 1000001 | SSH brute force (5+ SYN to port 22 in 60s) |
| 1000002 | DNS zone transfer attempt (AXFR) |
| 1000003 | ICMP ping sweep (10+ pings in 30s) |
| 1000004 | HTTP on non-standard port |
| 1000005 | Telnet connection attempt |
| 1000006 | TCP port scan (20+ SYN in 60s) |

Add your own `.rules` files to the `rules\` directory and restart the service. Rules support: `alert`, `content`, `offset`, `depth`, `nocase`, `flow`, `flags`, `threshold`, `classtype`, `priority`, `sid`, `rev`.

---

## AI Alert Analysis

When an Anthropic API key is configured, each alert row in the dashboard shows an **AI** button. Clicking it sends the alert details to Claude and returns a plain-English description, likely cause, and suggested action. Results are cached — subsequent clicks are instant.

If a [Little Brother](https://github.com/your-org/little-brother-v4) instance is running locally, the active application and browser tabs at the time of the alert are included in the prompt, improving context for developer workstations.

```toml
[ai]
enabled = true
api_key = "sk-ant-..."
model = "claude-haiku-4-5-20251001"
little_brother_url = "http://127.0.0.1:5000"   # optional
context_window_minutes = 3
```

---

## GeoIP Setup

1. Create a free account at [maxmind.com](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data)
2. Download **GeoLite2-City.mmdb**
3. Set the path in config:
   ```toml
   [detection]
   geoip_database = "C:/path/to/GeoLite2-City.mmdb"
   ```

---

## Service Management

```
sc start nsm          # Start
sc stop nsm           # Stop
sc query nsm          # Status
```

Logs are written to `%LOCALAPPDATA%\nsm\logs\` as daily rolling JSON files.

The service is configured with SCM failure actions: restart after 10s, 30s, 60s on consecutive failures.

---

## Tray Companion

`nsm tray` shows a system tray icon with live status polled from the running service. It is a passive display only — it has no authority to start, stop, or restart the service (that is the job of the Windows service manager).

**Menu items:**
- Capture device and current alert counts
- **Open Dashboard** — opens http://127.0.0.1:8080 in the default browser
- **Start with Windows** — toggles the tray shortcut in the Startup folder
- **Quit** — closes the tray companion; the service keeps running

The tray companion starts without a console window and can be launched at login via `nsm --install-autostart`.

---

## Project Structure

```
src/
  ai/          Claude API integration and alert enrichment
  alert/       Alert types and management
  betty/       Betty Sentinel agent (HTTP heartbeat and health reporting)
  capture/     Packet capture (pcap + etherparse), pcap export
  config.rs    Configuration structs and TOML loading
  detection/   Port scan detector, rule engine, device profiler, GeoIP
  service.rs   Windows SCM integration
  storage/     SQLite schema, queries, batched writer, pruning
  tray.rs      System tray companion
  autostart.rs Windows Startup folder shortcut management
  web/         Axum REST API, WebSocket, webhook delivery, static assets
rules/
  default.rules   Built-in detection rules
web/
  index.html      Dashboard shell
  js/             Frontend SPA (vanilla JS)
  css/            Styles
install.ps1       Windows installer script
config.toml       Default configuration
```
