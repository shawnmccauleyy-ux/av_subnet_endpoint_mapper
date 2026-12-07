# AV Subnet & Endpoint Mapper

A single-file, dependency-free Python CLI that helps AV/IT field technicians answer one question fast: **"What's actually on this network?"**

Plug into a switch, run one command, and get a table of live devices with hostnames, likely vendor/role, and the AV/IT control and streaming ports they expose, plus a timestamped CSV you can attach to a commissioning report.

```
$ python av_subnet_mapper.py

[*] Auto-detected local subnet: 192.168.10.0/24
[*] Phase 1/3: discovering hosts on 192.168.10.0/24 (254 addresses)
    9 live host(s) (8 via ping, 1 ARP-only)
[*] Phase 2/3: scanning 12 TCP port(s) per host
[*] Phase 3/3: resolving hostnames (reverse DNS / mDNS)

AV Subnet & Endpoint Mapper - 192.168.10.0/24 - 2026-12-07T09:14:02
+---------------+--------------------+-----------------------------------------+--------------------+
| IP Address    | Hostname           | Detected Vendor/Role                    | Open Ports         |
+---------------+--------------------+-----------------------------------------+--------------------+
| 192.168.10.1  | gateway.local      | Web-Managed Device; SSH/Telnet Managed  | 22, 80, 443        |
| 192.168.10.20 | CP4-00107FAB12CD   | Crestron - Crestron Control; Web-Man... | 80, 443, 41794     |
| 192.168.10.31 | cam-lobby          | Axis - IP Camera / RTSP Stream          | 80, 443, 554       |
| 192.168.10.44 | -                  | Extron - SSH/Telnet Managed             | 23, 80             |
+---------------+--------------------+-----------------------------------------+--------------------+
4 device(s) found in 6.3s
CSV audit saved to: C:\Audits\av_network_audit_20261207_091402.csv
```

*(Example output is illustrative.)*

---

## Features

- **Auto-detects your subnet** (IP + netmask) or accepts a manual CIDR via `-s`.
- **Fast multithreaded discovery**: parallel ping sweep, then merged with the OS ARP table so devices that block ICMP but answer ARP are still found.
- **AV/IT port scan** across the ports that matter in the field (see below).
- **Hostname resolution** via reverse DNS with an automatic **mDNS** fallback for `.local` devices.
- **Vendor/role identification** from MAC OUI, hostname patterns, and open-port signatures.
- **Clean terminal table** and an automatic **timestamped CSV** export (Excel-friendly UTF-8).
- **Zero third-party dependencies**: standard library plus the OS `ping` and `arp` commands.

## Field use cases

- **Commissioning:** confirm every processor, DSP, camera, and encoder came up at the expected address.
- **Troubleshooting:** find a device that lost its static IP, a rogue DHCP lease, or an IP conflict.
- **Handover documentation:** export a point-in-time device inventory for the client or project file.
- **Site surveys:** quickly characterize an unfamiliar AV VLAN before touching anything.
- **Change verification:** run before and after a switch or VLAN change and compare the CSVs.

## Requirements

- **Python 3.9+**
- OS `ping` and `arp` commands (present by default on Windows, macOS, and most Linux distros)
- Network access to the target subnet (same VLAN/segment gives the best results)

No `pip install` needed.

## Quick start

```bash
git clone https://github.com/<your-org>/av-subnet-mapper.git
cd av-subnet-mapper

# Scan the subnet your machine is on
python3 av_subnet_mapper.py

# Scan a specific subnet
python3 av_subnet_mapper.py -s 10.0.10.0/24
```

### Windows

1. Install Python 3.9+ from [python.org](https://www.python.org/downloads/) (tick **Add python.exe to PATH**).
2. Open **PowerShell** or **Command Prompt** in the project folder.
3. Run:
   ```powershell
   py -3 av_subnet_mapper.py -s 10.0.10.0/24
   ```
4. If Windows Defender Firewall prompts for network access, allow it on **Private** networks.

> Running as Administrator is **not** required.

### macOS

1. Python 3 ships with the Xcode Command Line Tools (`xcode-select --install`) or can be installed from [python.org](https://www.python.org/downloads/) or Homebrew (`brew install python`).
2. In Terminal, run:
   ```bash
   python3 av_subnet_mapper.py -s 10.0.10.0/24
   ```
3. On macOS 15 and later you may be asked to allow **Local Network** access for Terminal (or your terminal app). Approve it, or the scan will find nothing. It can be changed under **System Settings → Privacy & Security → Local Network**.

### Linux

```bash
python3 av_subnet_mapper.py -s 10.0.10.0/24
```

## Command-line arguments

| Argument | Description | Default |
|---|---|---|
| `-s`, `--subnet` | CIDR subnet to scan, e.g. `10.0.10.0/24`. | Auto-detect local subnet |
| `-t`, `--threads` | Maximum concurrent workers. Lower this on slow laptops or fragile networks. | `100` |
| `--timeout` | TCP connect timeout per port, in seconds. Raise for slow or congested links. | `0.6` |
| `-p`, `--ports` | Comma-separated TCP ports that replace the default list, e.g. `80,443,5900`. | AV/IT default list |
| `-o`, `--output` | CSV file path or output directory. | `./av_network_audit_<timestamp>.csv` |
| `--no-csv` | Don't write a CSV file. | off |
| `--no-dns` | Skip hostname resolution (faster). | off |
| `--max-hosts` | Safety limit on the number of addresses scanned. | `1024` |
| `-V`, `--version` | Show version and exit. | |
| `-h`, `--help` | Show help and exit. | |

### Examples

```bash
# Scan an AV VLAN and save the CSV into a project folder
python3 av_subnet_mapper.py -s 10.20.30.0/24 -o ./site-audits/

# Fast scan, no name lookups, 200 workers
python3 av_subnet_mapper.py -s 172.16.5.0/24 --no-dns -t 200

# Only check Crestron and RTSP ports
python3 av_subnet_mapper.py -s 10.0.10.0/24 -p 41794,41795,554

# Display only, no CSV
python3 av_subnet_mapper.py --no-csv
```

## What it scans

| Port(s) | Service | Typical devices |
|---|---|---|
| 80 / 443 | HTTP / HTTPS | Web admin UIs, IP cameras, network gear |
| 22 / 23 | SSH / Telnet | Control processors, switchers, network gear |
| 41794 / 41795 | Crestron CIP / CTP | Crestron processors and touch panels |
| 4321 / 319 / 320 | Dante / PTP | Dante audio devices and PTP clocking |
| 554 | RTSP | IP cameras and video encoders |
| 8000 / 8080 | Alt web / video-over-IP | Video-over-IP endpoints, secondary web UIs |

## How identification works

The **Detected Vendor/Role** column combines two signals:

1. **Vendor**, from the MAC address OUI (via the ARP table), falling back to hostname patterns (e.g. `TSW-…`, `CP4-…`, `axis-…`).
2. **Role**, from the open-port signature (e.g. 41794 → *Crestron Control*, 554 → *IP Camera / RTSP Stream*).

Results are **hints, not proof**. Always confirm critical devices through their own management interface.

The built-in OUI table is a small starter list. To add your own vendors, edit the `OUI_VENDORS` dictionary near the top of `av_subnet_mapper.py` (format `"AA:BB:CC": "Vendor"`) and check prefixes against the [IEEE OUI registry](https://standards-oui.ieee.org/).

## CSV output

Each run writes `av_network_audit_<YYYYMMDD_HHMMSS>.csv` with these columns:

`IP Address`, `Hostname`, `MAC Address`, `Detected Vendor/Role`, `Open Ports`, `Discovery`, `Subnet`, `Scanned At`

`Discovery` shows how the host was found: `ping`, `arp`, or `ping+arp`.

## Limitations

- **TCP only.** PTP (319/320) is normally **UDP**, and much Dante traffic is UDP/multicast, so a TCP connect scan will often **not** show these ports as open even on healthy Dante devices. Treat the Dante/PTP role as a bonus signal, not a guarantee, and use Dante Controller for authoritative discovery.
- **Same-segment works best.** MAC addresses and ARP-based discovery only work on the local Layer 2 segment. Scanning a routed subnet relies on ICMP alone and will show no MAC/vendor data.
- **Hosts that block ICMP** and sit on a different subnet won't be found.
- **ARP-only hosts** come from the system ARP cache and could occasionally be stale. The `Discovery` column flags them.
- **Multiple network adapters.** Auto-detect follows the default route, which may be Wi-Fi rather than the Ethernet port you plugged into the AV VLAN. In that case pass `-s` explicitly.
- **Mixed-language / unusual OS output** is parsed best-effort. If the netmask can't be read, the tool assumes `/24` and tells you; use `-s` to be certain.

## Responsible use

Only scan networks you own or have **written authorization** to test. Port scanning on corporate, campus, or client networks can trigger security alerts or violate policy. Get sign-off first, and keep `--threads` modest on fragile or production AV networks.

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| "No live hosts found" | Wrong subnet/VLAN, firewall blocking ICMP, or (macOS) Local Network permission not granted. |
| Wrong subnet auto-detected | Multiple adapters active. Use `-s`. |
| Hostnames all `-` | No DNS/mDNS on the segment. This is normal on isolated AV VLANs. |
| Scan is slow | Lower the subnet size, raise `-t`, or add `--no-dns`. |
| CSV not written | Check that the output path is writable. |

## License

Released under the MIT License. Add a `LICENSE` file to your repository before publishing.
