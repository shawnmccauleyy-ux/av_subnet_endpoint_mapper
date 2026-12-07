#!/usr/bin/env python3
"""
AV Subnet & Endpoint Mapper
===========================

A dependency-free CLI tool for AV/IT field technicians. It discovers live hosts
on an IPv4 subnet, probes common AV/IT control and streaming ports, resolves
hostnames (reverse DNS, then mDNS), guesses the device vendor/role, prints a
terminal table and exports a timestamped CSV audit.

Only scan networks you own or are explicitly authorized to test.

Requires Python 3.9+. Uses only the standard library plus the OS ``ping`` and
``arp`` commands.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import os
import platform
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Dict, Iterable, List, Optional, Tuple

__version__ = "1.0.0"

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

# TCP ports probed on every live host.
DEFAULT_PORTS: Dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    319: "PTP Event",
    320: "PTP General",
    443: "HTTPS",
    554: "RTSP",
    4321: "Dante",
    8000: "Video-over-IP",
    8080: "HTTP-Alt",
    41794: "Crestron CIP",
    41795: "Crestron CTP",
}

# First rule whose port set intersects the open ports wins a slot in the role
# list; roles are reported in this priority order.
ROLE_RULES: List[Tuple[frozenset, str]] = [
    (frozenset({41794, 41795}), "Crestron Control"),
    (frozenset({554}), "IP Camera / RTSP Stream"),
    (frozenset({4321, 319, 320}), "Dante / PTP Audio"),
    (frozenset({8000, 8080}), "Video-over-IP / Alt Web UI"),
    (frozenset({80, 443}), "Web-Managed Device"),
    (frozenset({22, 23}), "SSH/Telnet Managed"),
]

# Small starter OUI table (MAC prefix -> vendor). Extend it for your own fleet.
# Verify against the IEEE registry before relying on any entry.
OUI_VENDORS: Dict[str, str] = {
    "00:10:7F": "Crestron",
    "00:05:A6": "Extron",
    "00:60:74": "QSC (Q-SYS)",
    "00:0E:DD": "Shure",
    "00:1D:C1": "Audinate (Dante)",
    "00:40:8C": "Axis",
    "AC:CC:8E": "Axis",
    "B8:A4:4F": "Axis",
    "00:60:9F": "AMX",
    "00:90:5E": "Biamp",
}

# Hostname fallbacks used only when the OUI is unknown.
# (substring or prefix, vendor, match_prefix_only)
HOSTNAME_HINTS: List[Tuple[str, str, bool]] = [
    ("crestron", "Crestron", False),
    ("dm-nvx", "Crestron", False),
    ("tsw-", "Crestron", True),
    ("cp4-", "Crestron", True),
    ("cp3-", "Crestron", True),
    ("extron", "Extron", False),
    ("qsys", "QSC (Q-SYS)", False),
    ("q-sys", "QSC (Q-SYS)", False),
    ("tesira", "Biamp", False),
    ("biamp", "Biamp", False),
    ("shure", "Shure", False),
    ("dante", "Audinate (Dante)", False),
    ("axis", "Axis", True),
    ("polycom", "Polycom", False),
    ("lutron", "Lutron", False),
]

MAX_COLUMN_WIDTH = {"Hostname": 40, "Detected Vendor/Role": 58, "Open Ports": 42}


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #

@dataclass
class Device:
    ip: str
    hostname: str
    mac: str
    vendor_role: str
    open_ports: List[int]
    discovery: str  # "ping", "arp" or "ping+arp"


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def run_command(cmd: List[str], timeout: float = 10.0) -> str:
    """Run a command and return stdout, or '' if it is missing or fails."""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, errors="replace"
        )
        return proc.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def run_parallel(
    func: Callable,
    items: Iterable,
    workers: int,
    label: str = "",
) -> Dict:
    """Run func(item) across a thread pool and return {item: result}.

    Exceptions inside a task yield None for that item. Ctrl+C cancels pending work.
    """
    items = list(items)
    results: Dict = {}
    if not items:
        return results

    show_progress = bool(label) and sys.stderr.isatty()
    executor = ThreadPoolExecutor(max_workers=max(1, min(workers, len(items))))
    try:
        futures = {executor.submit(func, item): item for item in items}
        done = 0
        for future in as_completed(futures):
            item = futures[future]
            try:
                results[item] = future.result()
            except Exception:  # noqa: BLE001 - one bad host must not kill the scan
                results[item] = None
            done += 1
            if show_progress and (done % 8 == 0 or done == len(items)):
                print(f"\r  {label}: {done}/{len(items)}", end="", file=sys.stderr, flush=True)
        if show_progress:
            print(file=sys.stderr)
        executor.shutdown(wait=True)
    except KeyboardInterrupt:
        executor.shutdown(wait=False, cancel_futures=True)
        raise
    return results


# --------------------------------------------------------------------------- #
# Subnet detection
# --------------------------------------------------------------------------- #

def get_local_ip() -> Optional[str]:
    """Return the IPv4 address of the interface used for the default route."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))  # TEST-NET address; no packet is sent
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()

    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return None


def _mask_to_prefix(mask: str) -> Optional[int]:
    try:
        if mask.lower().startswith("0x"):
            mask = str(ipaddress.IPv4Address(int(mask, 16)))
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None


def find_prefix_length(ip: str) -> Optional[int]:
    """Best-effort lookup of the prefix length for a local IPv4 address."""
    system = platform.system().lower()
    escaped = re.escape(ip)

    if system == "windows":
        out = run_command(["ipconfig"])
        # The subnet mask is on the line after the IPv4 line; match by layout
        # (not label text) so localized Windows installs work too.
        match = re.search(
            escaped + r"(?:\(\w+\))?[ \t]*\r?\n[^\r\n:]*:\s*(\d+\.\d+\.\d+\.\d+)", out
        )
        return _mask_to_prefix(match.group(1)) if match else None

    out = run_command(["ifconfig"])
    match = re.search(
        r"inet\s+(?:addr:)?" + escaped
        + r"\b[^\n]*?(?:netmask\s+|Mask:)(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)",
        out,
        re.IGNORECASE,
    )
    if match:
        return _mask_to_prefix(match.group(1))

    out = run_command(["ip", "-o", "-f", "inet", "addr", "show"])
    match = re.search(r"inet\s+" + escaped + r"/(\d+)", out)
    if match:
        return int(match.group(1))
    return None


def detect_local_network() -> ipaddress.IPv4Network:
    ip = get_local_ip()
    if not ip:
        raise RuntimeError(
            "Could not determine the local IPv4 address. Specify a subnet with -s, e.g. -s 192.168.1.0/24"
        )
    prefix = find_prefix_length(ip)
    if prefix is None:
        log(f"[!] Could not read the netmask for {ip}; assuming /24. Use -s to override.")
        prefix = 24
    return ipaddress.ip_interface(f"{ip}/{prefix}").network  # type: ignore[return-value]


# --------------------------------------------------------------------------- #
# Discovery (ping sweep + ARP)
# --------------------------------------------------------------------------- #

def ping_command(ip: str) -> List[str]:
    system = platform.system().lower()
    if system == "windows":
        return ["ping", "-n", "1", "-w", "1000", ip]  # -w in milliseconds
    if system == "darwin":
        return ["ping", "-c", "1", "-W", "1000", ip]  # macOS -W in milliseconds
    return ["ping", "-c", "1", "-W", "1", ip]  # Linux -W in seconds


def is_alive(ip: str) -> bool:
    try:
        proc = subprocess.run(
            ping_command(ip), capture_output=True, text=True, timeout=6, errors="replace"
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if platform.system().lower() == "windows":
        # Windows returns 0 even for "Destination host unreachable"; require a TTL.
        return "TTL=" in proc.stdout.upper()
    return proc.returncode == 0


def normalize_mac(mac: str) -> str:
    parts = re.split(r"[:-]", mac)
    return ":".join(p.zfill(2) for p in parts).lower()


_MAC_RE = re.compile(r"\b((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})\b")
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def read_arp_table() -> Dict[str, str]:
    """Parse `arp -a` (Windows/macOS/Linux) into {ip: mac}."""
    table: Dict[str, str] = {}
    for line in run_command(["arp", "-a"]).splitlines():
        ip_match, mac_match = _IP_RE.search(line), _MAC_RE.search(line)
        if not ip_match or not mac_match:
            continue
        mac = normalize_mac(mac_match.group(1))
        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or mac.startswith("01:00:5e"):
            continue
        table[ip_match.group(1)] = mac
    return table


# --------------------------------------------------------------------------- #
# Port scanning
# --------------------------------------------------------------------------- #

def tcp_open(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


# --------------------------------------------------------------------------- #
# Hostname resolution (reverse DNS, then mDNS)
# --------------------------------------------------------------------------- #

def reverse_dns(ip: str, timeout: float = 2.0) -> str:
    """Reverse DNS lookup with a hard timeout (gethostbyaddr has none)."""
    result: List[str] = []

    def worker() -> None:
        try:
            result.append(socket.gethostbyaddr(ip)[0])
        except (socket.herror, socket.gaierror, OSError):
            pass

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(timeout)
    name = result[0] if result else ""
    return "" if name == ip else name


def _read_dns_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    end: Optional[int] = None
    hops = 0
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if end is None:
                end = offset + 2
            offset = pointer
            hops += 1
            if hops > 20:
                raise ValueError("DNS compression loop")
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), (end if end is not None else offset)


def _parse_ptr_response(data: bytes) -> str:
    try:
        qdcount, ancount = struct.unpack(">HH", data[4:8])
        offset = 12
        for _ in range(qdcount):
            _, offset = _read_dns_name(data, offset)
            offset += 4
        for _ in range(ancount):
            _, offset = _read_dns_name(data, offset)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[offset:offset + 10])
            offset += 10
            if rtype == 12:  # PTR
                name, _ = _read_dns_name(data, offset)
                return name
            offset += rdlen
    except (struct.error, ValueError, IndexError):
        pass
    return ""


def mdns_reverse(ip: str, timeout: float = 1.0) -> str:
    """Ask the host directly (UDP 5353) for its own reverse-lookup PTR name."""
    qname = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    packet = struct.pack(">HHHHHH", random.randint(1, 65535), 0, 1, 0, 0, 0)
    for label in qname.split("."):
        packet += bytes([len(label)]) + label.encode("ascii")
    packet += b"\x00" + struct.pack(">HH", 12, 1)  # QTYPE=PTR, QCLASS=IN

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    deadline = time.monotonic() + timeout
    try:
        sock.sendto(packet, (ip, 5353))
        while time.monotonic() < deadline:
            data, addr = sock.recvfrom(4096)
            if addr[0] == ip:
                return _parse_ptr_response(data)
    except OSError:
        pass
    finally:
        sock.close()
    return ""


def resolve_hostname(ip: str) -> str:
    return reverse_dns(ip) or mdns_reverse(ip)


# --------------------------------------------------------------------------- #
# Classification
# --------------------------------------------------------------------------- #

def lookup_vendor(mac: str, hostname: str) -> str:
    if mac:
        vendor = OUI_VENDORS.get(mac[:8].upper())
        if vendor:
            return vendor
    name = hostname.lower()
    if name:
        for needle, vendor, prefix_only in HOSTNAME_HINTS:
            if (name.startswith(needle) if prefix_only else needle in name):
                return vendor
    return ""


def describe(vendor: str, open_ports: List[int]) -> str:
    ports = set(open_ports)
    roles = [role for rule_ports, role in ROLE_RULES if ports & rule_ports]
    role_text = "; ".join(roles) if roles else "Unidentified Host"
    return f"{vendor} - {role_text}" if vendor else role_text


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

def truncate(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def render_table(devices: List[Device]) -> str:
    headers = ["IP Address", "Hostname", "Detected Vendor/Role", "Open Ports"]
    rows = []
    for d in devices:
        rows.append(
            [
                d.ip,
                truncate(d.hostname or "-", MAX_COLUMN_WIDTH["Hostname"]),
                truncate(d.vendor_role, MAX_COLUMN_WIDTH["Detected Vendor/Role"]),
                truncate(", ".join(map(str, d.open_ports)) or "-", MAX_COLUMN_WIDTH["Open Ports"]),
            ]
        )
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    border = "+-" + "-+-".join("-" * w for w in widths) + "-+"

    def fmt(cells: List[str]) -> str:
        return "| " + " | ".join(c.ljust(w) for c, w in zip(cells, widths)) + " |"

    lines = [border, fmt(headers), border]
    lines += [fmt(r) for r in rows]
    lines.append(border)
    return "\n".join(lines)


def resolve_output_path(output: Optional[str]) -> str:
    default_name = f"av_network_audit_{datetime.now():%Y%m%d_%H%M%S}.csv"
    if not output:
        return default_name
    if os.path.isdir(output) or output.endswith(("/", "\\")):
        return os.path.join(output, default_name)
    return output


def write_csv(path: str, devices: List[Device], subnet: str, scanned_at: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:  # BOM: Excel-friendly
        writer = csv.writer(handle)
        writer.writerow(
            [
                "IP Address", "Hostname", "MAC Address", "Detected Vendor/Role",
                "Open Ports", "Discovery", "Subnet", "Scanned At",
            ]
        )
        for d in devices:
            writer.writerow(
                [
                    d.ip, d.hostname, d.mac, d.vendor_role,
                    " ".join(map(str, d.open_ports)), d.discovery, subnet, scanned_at,
                ]
            )


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def parse_ports(value: str) -> List[int]:
    ports = set()
    for chunk in value.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            port = int(chunk)
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid port: {chunk!r}")
        if not 1 <= port <= 65535:
            raise argparse.ArgumentTypeError(f"port out of range: {port}")
        ports.add(port)
    if not ports:
        raise argparse.ArgumentTypeError("no ports given")
    return sorted(ports)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="av_subnet_mapper",
        description="Discover live hosts on an IPv4 subnet and identify AV/IT devices by open ports, "
                    "MAC vendor and hostname. Exports a timestamped CSV audit.",
        epilog="Only scan networks you own or are authorized to test.",
    )
    parser.add_argument("-s", "--subnet", help="CIDR subnet to scan (default: auto-detect local subnet), e.g. 10.0.10.0/24")
    parser.add_argument("-t", "--threads", type=int, default=100, help="max concurrent workers (default: 100)")
    parser.add_argument("--timeout", type=float, default=0.6, help="TCP connect timeout in seconds (default: 0.6)")
    parser.add_argument("-p", "--ports", type=parse_ports, help="comma-separated TCP ports overriding the default AV/IT list")
    parser.add_argument("-o", "--output", help="CSV output file or directory (default: ./av_network_audit_<timestamp>.csv)")
    parser.add_argument("--no-csv", action="store_true", help="do not write a CSV file")
    parser.add_argument("--no-dns", action="store_true", help="skip hostname resolution (faster)")
    parser.add_argument("--max-hosts", type=int, default=1024, help="refuse to scan more hosts than this (default: 1024)")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    if sys.version_info < (3, 9):
        print("Python 3.9 or newer is required.", file=sys.stderr)
        return 2

    args = build_parser().parse_args(argv)
    if args.threads < 1:
        print("error: --threads must be at least 1", file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print("error: --timeout must be greater than 0", file=sys.stderr)
        return 2

    if not shutil.which("ping"):
        print("error: the 'ping' command was not found on this system.", file=sys.stderr)
        return 2

    # --- Determine the target network ---------------------------------------
    try:
        if args.subnet:
            network = ipaddress.ip_network(args.subnet, strict=False)
            if network.version != 4:
                raise ValueError("only IPv4 subnets are supported")
        else:
            network = detect_local_network()
            log(f"[*] Auto-detected local subnet: {network}")
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    hosts = [str(h) for h in network.hosts()]
    if not hosts:
        print("error: the subnet contains no usable host addresses.", file=sys.stderr)
        return 2
    if len(hosts) > args.max_hosts:
        print(
            f"error: {network} has {len(hosts)} hosts (limit {args.max_hosts}). "
            "Use a smaller subnet or raise --max-hosts.",
            file=sys.stderr,
        )
        return 2

    ports = args.ports or sorted(DEFAULT_PORTS)
    started = time.monotonic()
    scanned_at = datetime.now().isoformat(timespec="seconds")

    try:
        # --- Phase 1: discovery --------------------------------------------
        log(f"[*] Phase 1/3: discovering hosts on {network} ({len(hosts)} addresses)")
        ping_results = run_parallel(is_alive, hosts, args.threads, "Ping sweep")
        pinged = {ip for ip, ok in ping_results.items() if ok}

        arp_table = read_arp_table()
        host_set = set(hosts)
        arp_hosts = {ip for ip in arp_table if ip in host_set}
        live = sorted(pinged | arp_hosts, key=lambda s: int(ipaddress.IPv4Address(s)))

        if not live:
            log("[!] No live hosts found. Check the subnet, cabling/VLAN, and firewall settings.")
            return 1
        log(f"    {len(live)} live host(s) ({len(pinged)} via ping, {len(arp_hosts - pinged)} ARP-only)")

        # --- Phase 2: port scan --------------------------------------------
        log(f"[*] Phase 2/3: scanning {len(ports)} TCP port(s) per host")
        tasks = [(ip, port) for ip in live for port in ports]
        port_results = run_parallel(
            lambda t: tcp_open(t[0], t[1], args.timeout), tasks, args.threads, "Port scan"
        )
        open_ports: Dict[str, List[int]] = {ip: [] for ip in live}
        for (ip, port), is_open in port_results.items():
            if is_open:
                open_ports[ip].append(port)
        for ip in open_ports:
            open_ports[ip].sort()

        # --- Phase 3: names -------------------------------------------------
        if args.no_dns:
            names: Dict[str, Optional[str]] = {ip: "" for ip in live}
        else:
            log("[*] Phase 3/3: resolving hostnames (reverse DNS / mDNS)")
            names = run_parallel(resolve_hostname, live, min(args.threads, 50), "Name lookup")
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130

    # --- Assemble results ---------------------------------------------------
    devices: List[Device] = []
    for ip in live:
        hostname = names.get(ip) or ""
        mac = arp_table.get(ip, "")
        vendor = lookup_vendor(mac, hostname)
        if ip in pinged and ip in arp_hosts:
            discovery = "ping+arp"
        elif ip in pinged:
            discovery = "ping"
        else:
            discovery = "arp"
        devices.append(
            Device(
                ip=ip,
                hostname=hostname,
                mac=mac,
                vendor_role=describe(vendor, open_ports[ip]),
                open_ports=open_ports[ip],
                discovery=discovery,
            )
        )

    print()
    print(f"AV Subnet & Endpoint Mapper - {network} - {scanned_at}")
    print(render_table(devices))
    print(f"{len(devices)} device(s) found in {time.monotonic() - started:.1f}s")

    if not args.no_csv:
        path = resolve_output_path(args.output)
        try:
            write_csv(path, devices, str(network), scanned_at)
            print(f"CSV audit saved to: {os.path.abspath(path)}")
        except OSError as exc:
            print(f"error: could not write CSV: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
