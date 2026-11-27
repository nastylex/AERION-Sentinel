# AERION Sentinel

**A cross-platform terminal network visibility and diagnostics tool.** Sentinel provides a compact view of local system networking: interface status, address information, route tables, Wi-Fi connection state, traffic counters, and the operating system's neighbor cache.


![AERION Sentinel terminal preview](assets/terminal-preview.svg)

> The image is a mockup. Live values and available commands vary by OS, privileges, and installed utilities.


## Features

- Rich black-and-red terminal interface
- Phase 1: command shell, help, system status, interfaces, command/event history
- Phase 2: network info, routes, Wi-Fi status, RX/TX counters, neighbor cache view
- Linux (including Kali) and Windows support with graceful fallbacks
- SQLite event history
- No packet injection, device disconnection, flooding, or active probing

## Requirements

- Python 3.10 or newer
- Linux/Kali or Windows 10/11
- Optional system commands: `ip` and `nmcli` on Linux; `netsh` on Windows

## Install

### Kali Linux / Linux

```bash
git clone https://github.com/nastylex/open-networks.git
cd open-networks
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

If you are working from the Sentinel project files/branch rather than the original repository checkout, use the same steps in the Sentinel folder.

### Windows PowerShell

```powershell
git clone https://github.com/nastylex/open-networks.git
cd open-networks
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Alternatively, use the included setup scripts: `./install.sh` on Linux or `./install.ps1` on Windows (PowerShell).

## Run

```bash
python sentinel.py
```

## Commands

| Command | Purpose |
| --- | --- |
| `help` | List commands |
| `about` | Project summary and operating scope |
| `status` | System and interface overview |
| `interfaces` | Interface names, state, speed, and local IPs |
| `netinfo` | Host, local IPv4 addresses, and route overview |
| `routes` | System routing table |
| `wifi` | Wireless status (when supported) |
| `traffic` | RX/TX bytes, packets, errors, and drops since system counters started |
| `neighbors` | Read local OS neighbor cache (ARP/NDP) |
| `history` | Recent Sentinel events |
| `clear` | Clear terminal |
| `exit` / `quit` | Exit |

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
│   ├── commands.py
│   ├── database.py
│   ├── diagnostics.py
│   ├── discovery.py
│   ├── display.py
│   ├── monitor.py
│   └── platform_info.py
└── tests/
    └── test_monitor.py
```

## Testing

Run unit tests from the project directory:


```bash
python -m unittest discover -s tests
```

## Data and privacy

The event database is stored locally at `data/sentinel.db`. Sentinel reads system networking metadata. Neighbor-cache output can contain IP and MAC addresses; treat it as sensitive and do not share it publicly without checking it first.

## Scope

Use Sentinel on devices and networks you own or are authorized to administer. This release is designed for diagnostics and passive visibility. It does not attempt to transmit crafted packets, scan remote hosts, or interrupt other devices.

## Roadmap

- [x] Phase 1: Terminal shell and system/interface status
- [x] Phase 2: Network information, routes, Wi-Fi status, counters, and neighbor cache view
- [ ] Phase 3: Passive device history and change notifications
- [ ] Phase 4: Exportable diagnostics reports
- [ ] Phase 5: Optional offline capture-file analysis

## Credits

Built under the AERION project. Author attribution in source files: **nastylex**.
