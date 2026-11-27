# AERION Sentinel

**A cross-platform terminal network visibility and diagnostics tool.** Sentinel provides a compact view of local system networking — interfaces, addresses, routes, Wi-Fi state, counters, and the OS neighbor cache — and adds opt-in tools for packet capture and local network discovery.

![AERION Sentinel terminal preview](assets/terminal-preview.svg)

> The image is a mockup. Live values and available commands vary by OS, privileges, and installed utilities.

## Features

- Rich black-and-red terminal interface with grouped command help
- Local state: system summary, interfaces, routes, Wi-Fi, traffic counters, neighbor cache
- **Capture:** local pcap recording via `tshark`/`tcpdump`, with optional BPF filters
- **Discovery:** passive mDNS listening and nmap ping sweeps of private ranges
- Offline pcap summaries (protocol hierarchy and IPv4 conversations)
- Exportable plain-text diagnostics reports
- SQLite event/authorization history, local-only storage
- Linux (including Kali) and Windows support with graceful fallbacks
- No packet injection, spoofing, flooding, port scanning, or device disruption

## Requirements

- Python 3.10 or newer
- Linux/Kali or Windows 10/11
- Optional system commands: `ip`, `nmcli`, `tshark`, `tcpdump`, `nmap` on Linux; `netsh`, `arp` on Windows
- Raw packet capture requires root/admin (Linux: `sudo` or `CAP_NET_RAW`; Windows: Npcap installed as admin)

## Install

### Kali Linux / Linux

```bash
git clone https://github.com/nastylex/aerion-sentinel.git
cd aerion-sentinel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Windows PowerShell

```powershell
git clone https://github.com/nastylex/aerion-sentinel.git
cd aerion-sentinel
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Alternatively, use the included setup scripts: `./install.sh` on Linux or `./install.ps1` on Windows (PowerShell).

## Run

```bash
python sentinel.py            # interactive shell
python sentinel.py -c status  # one read-only command, then exit
python sentinel.py --help     # CLI options
```

## Commands

Commands marked **⚠** prompt for typed `AUTHORIZE` confirmation before doing anything. In one-shot mode, the equivalent explicit opt-in is `--authorize`.

| Command | Purpose |
| --- | --- |
| `help` | List commands by group |
| `about` | Project summary and operating scope |
| `status` | System and interface overview |
| `interfaces` | Interface names, state, speed, local IPs |
| `netinfo` | Host, local addresses, route overview |
| `routes` | System routing table |
| `wifi` | Wireless status (when supported) |
| `traffic` | RX/TX bytes, packets, errors, drops |
| `neighbors` | Read the OS neighbor cache (ARP/NDP) |
| `tools` | Show which optional system tools are installed |
| `mdns [seconds]` | **⚠** Passively listen for mDNS devices (no queries sent) |
| `scan <network>` | **⚠** nmap ping sweep of a private range (no port scan) |
| `sniff [iface] [secs] [filter]` | **⚠** Capture packets to `data/captures/` |
| `captures` | List saved capture files |
| `analyze <file>` | Summarize a saved pcap offline |
| `report` | Write a local text diagnostics report |
| `history` | Recent Sentinel events and authorizations |
| `clear` | Clear terminal |
| `exit` / `quit` | Exit |

### Capture examples

```text
SENTINEL> tools
SENTINEL> sniff any 10
SENTINEL> sniff eth0 15 "tcp port 443"
SENTINEL> captures
SENTINEL> analyze capture-20261127T141500Z.pcap
```

Captures are limited to 60 seconds and 5000 packets per run. BPF filters are passed directly to `tshark`/`tcpdump` as a single argument — no shell interpolation.

### Discovery example

```text
SENTINEL> scan 192.168.1.0/24
```

Only private, loopback, and link-local targets are accepted, and ranges larger than `/16` are rejected. Scanning uses `-sn` (ping/ARP discovery only); it does not probe ports or services.

## Safety and authorization

- Sentinel is intended for devices and networks you own or are authorized to administer.
- Capture and discovery commands require explicit typed confirmation (`AUTHORIZE`) or the one-shot `--authorize` flag.
- No packet injection, ARP spoofing, deauthentication, flooding, or traffic relaying is implemented.
- All captures, reports, and history files stay on the local filesystem; Sentinel sends nothing anywhere.
- Consent decisions are written to the local event database for auditability.

## Project layout

```text
AERION-Sentinel/
├── sentinel.py
├── requirements.txt
├── install.sh
├── install.ps1
├── README.md
├── assets/
│   └── terminal-preview.svg
├── sentinel/
│   ├── __init__.py
│   ├── capture.py
│   ├── commands.py
│   ├── database.py
│   ├── diagnostics.py
│   ├── discovery.py
│   ├── display.py
│   ├── monitor.py
│   └── platform_info.py
└── tests/
    ├── test_capture.py
    ├── test_commands.py
    ├── test_discovery.py
    └── test_monitor.py
```

## Testing

Run unit tests from the project directory. Tests are fully offline and never start captures, scans, or listeners:

```bash
python -m unittest discover -s tests -v
```

## Data and privacy

The event database is stored locally at `data/sentinel.db`; captures go to `data/captures/` and reports to `data/reports/`. Neighbor-cache, mDNS, and capture output can contain IP addresses, MAC addresses, and hostnames. Treat these files as sensitive and review them before sharing.

## Roadmap

- [x] Phase 1: Terminal shell and system/interface status
- [x] Phase 2: Network information, routes, Wi-Fi, counters, neighbor cache
- [x] Phase 3: Local event history and authorization logging
- [x] Phase 4: Exportable diagnostics reports
- [x] Phase 5: Offline capture-file analysis
- [ ] Device change notifications and time-series traffic views
- [ ] Additional capture formats and filters

## Credits

Built under the AERION project. Author attribution in source files: **nastylex**.
