<div align="center">

# OSINT Intelligence WiFi Profile Auditor

**Cross-platform Wi-Fi auditing and recon toolkit for Windows, macOS, and Linux.**

[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-0078D6?style=for-the-badge&logo=windows)](https://github.com/xdrew87/wifi-auditor)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Attribution-blue?style=for-the-badge)](./LICENSE)
[![Status](https://img.shields.io/badge/status-active-00A86B?style=for-the-badge)](#features)

*Developed by [xdrew87](https://github.com/xdrew87) · OSINT Intelligence*

</div>

---

## Overview

Native Wi-Fi tools on every platform are powerful but painful to use interactively. This tool wraps `netsh` (Windows), `airport` + `networksetup` (macOS), and `nmcli` (Linux) into a single operator-friendly terminal workflow for auditing, recon, export, and local Wi-Fi administration.

The platform is detected automatically at startup — no configuration needed.

---

## Features

| Category | Capabilities |
|---|---|
| **Profiles** | List, view, search, copy password, connect, delete |
| **Scanning** | Nearby networks with BSSID, signal, channel, band, radio type |
| **Connection** | Live current connection status |
| **Audit** | Risk scoring for weak saved configurations |
| **Compare** | Saved-vs-nearby side-by-side view |
| **Export** | JSON, CSV, TXT — profiles, scans, and full reports |
| **Logging** | Runtime logs written to `logs/` |

---

## Requirements

- Python `3.10+`
- A wireless adapter

| Platform | Backend | Extra requirement |
|---|---|---|
| **Windows** | `netsh wlan` | None |
| **macOS** | `airport`, `networksetup`, `security` | None (bundled with macOS) |
| **Linux** | `nmcli` | NetworkManager (`sudo apt install network-manager`) |

---

## Quick Start

**Windows**
```powershell
git clone https://github.com/xdrew87/wifi-auditor.git
cd wifi-auditor
py main.py
```

**macOS**
```bash
git clone https://github.com/xdrew87/wifi-auditor.git
cd wifi-auditor
python3 main.py
```

**Linux**
```bash
git clone https://github.com/xdrew87/wifi-auditor.git
cd wifi-auditor
sudo python3 main.py
```

> On Linux, `sudo` is recommended for full password retrieval and connection management. Requires `nmcli` and optionally `xclip` for clipboard support.

---

## Menu

```
+------------------------------------------------------------------+
|                            MAIN MENU                             |
+------------------------------------------------------------------+
|  [1]  List Saved Profiles        [9]  Export Saved Profiles      |
|  [2]  View Profile Details       [10] Export Scan Results        |
|  [3]  Search Profiles            [11] Export Full Report         |
|  [4]  Scan Nearby Networks       [12] Copy Saved Password        |
|  [5]  Current Connection         [13] Connect to Profile         |
|  [6]  Compare Saved vs Nearby    [14] Disconnect Wi-Fi           |
|  [7]  Security Audit             [15] Delete Saved Profile       |
|  [8]  System Information         [16] Exit                       |
+------------------------------------------------------------------+
```

---

## Security Audit

Saved profiles are scored using local heuristics and assigned a risk level:

| Flag | Risk Added |
|---|---|
| Open authentication | +90 |
| WEP encryption | +80 |
| Unknown/uncommon auth | +50 |
| WPA2 | +25 |
| No recoverable password | +15 |
| Password under 12 chars | +20 |
| TKIP cipher | +20 |
| WPA3 | +10 |

> **Score ≥ 70** → High · **Score ≥ 40** → Medium · **Score < 40** → Low

This is a local triage aid, not a formal wireless security assessment framework.

---

## Exports

All output is written to the `exports/` folder.

| Type | Formats |
|---|---|
| Saved profiles | `JSON`, `CSV`, `TXT` |
| Nearby scan results | `JSON`, `CSV`, `TXT` |
| Full environment snapshot | `JSON` |

---

## Notes

- **Windows** — parser expects English `netsh` output labels. Non-English Windows locales may produce unexpected results.
- **macOS** — password retrieval reads from the system Keychain; a prompt for your login password may appear.
- **Linux** — requires NetworkManager (`nmcli`). Password retrieval may require `sudo`. `xclip` must be installed for clipboard support.
- Connect, disconnect, and delete operations affect the local machine immediately on all platforms.

---

## Repository Structure

```
wifi-auditor/
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.md
│   │   └── feature_request.md
│   └── PULL_REQUEST_TEMPLATE.md
├── exports/
├── logs/
├── .gitattributes
├── .gitignore
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── LICENSE
├── README.md
├── SECURITY.md
└── main.py
```

---

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the local workflow and contribution expectations.

## Security

See [SECURITY.md](./SECURITY.md) for vulnerability reporting guidance.

## License

Licensed under a custom [Attribution License](./LICENSE) — you may use, clone, and modify this project freely, but you must keep the original author credit intact and may not claim this work as your own.
