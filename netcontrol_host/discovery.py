"""Read-only discovery of neighbors already known by the local operating system.

No subnet probing, port scanning, packet injection, or configuration changes.
"""
from __future__ import annotations
import ipaddress
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

# Small offline OUI hints only; unknown prefixes remain explicitly unknown.
# This is not a complete IEEE registry and must not be treated as identity proof.
_OUI_HINTS = {
    "00:1B:54": "Cisco", "00:E0:FC": "Huawei", "3C:22:FB": "Apple",
    "8C:71:F8": "Samsung", "50:C7:BF": "TP-Link", "24:A4:3C": "Ubiquiti",
    "2C:C8:1B": "MikroTik", "DC:2C:6E": "Xiaomi", "F4:F5:D8": "Google",
    "00:17:88": "Signify/Philips Hue", "B8:27:EB": "Raspberry Pi Foundation",
}

def lookup_mac_vendor(mac_address: str) -> str | None:
    """Return a conservative offline OUI hint, or None when unknown/local."""
    normalized = mac_address.upper().replace("-", ":")
    if not _MAC.fullmatch(normalized):
        return None
    first_octet = int(normalized[:2], 16)
    # Multicast and locally administered MACs do not identify a reliable vendor.
    if first_octet & 0x03:
        return None
    return _OUI_HINTS.get(normalized[:8])

_MAC = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")

def parse_proc_net_arp(content: str) -> list[dict]:
    devices = []
    for line in content.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 6:
            continue
        ip, _, flags, mac, _, interface = fields[:6]
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if flags == "0x0" or not _MAC.fullmatch(mac) or mac.lower() == "00:00:00:00:00:00":
            continue
        devices.append({"ip_address": str(address), "mac_address": mac.lower(),
                        "interface": interface[:32], "source": "arp_table"})
    return devices

def parse_ip_neigh_json(content: str) -> list[dict]:
    """Parse `ip -j neigh show` output without trusting arbitrary fields."""
    try:
        rows = json.loads(content)
    except (TypeError, json.JSONDecodeError):
        return []
    if not isinstance(rows, list):
        return []
    devices: dict[tuple[str, str], dict] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        state = row.get("state", [])
        states = {str(v).upper() for v in (state if isinstance(state, list) else [state])}
        if states.intersection({"FAILED", "INCOMPLETE"}):
            continue
        try:
            address = str(ipaddress.ip_address(str(row.get("dst", ""))))
        except ValueError:
            continue
        mac_raw = row.get("lladdr")
        if not isinstance(mac_raw, str) or not _MAC.fullmatch(mac_raw):
            continue
        mac = mac_raw.lower()
        interface = str(row.get("dev") or "unknown")[:32]
        key = (address, mac)
        devices[key] = {"ip_address": address, "mac_address": mac,
                        "interface": interface, "source": "ip_neigh"}
    return sorted(devices.values(), key=lambda item: (item["ip_address"], item["mac_address"]))



def parse_windows_arp(content: str) -> list[dict]:
    """Parse the localized-independent rows of Windows `arp -a` output."""
    devices: dict[tuple[str, str], dict] = {}
    interface = "unknown"
    for line in content.splitlines():
        header = re.search(r"Interface\s*:\s*([0-9.]+)", line, re.IGNORECASE)
        if header:
            try:
                interface = str(ipaddress.ip_address(header.group(1)))
            except ValueError:
                interface = "unknown"
            continue
        fields = line.split()
        if len(fields) < 3:
            continue
        try:
            address = ipaddress.ip_address(fields[0])
        except ValueError:
            continue
        mac_raw = fields[1].replace("-", ":")
        if not _MAC.fullmatch(mac_raw):
            continue
        mac = mac_raw.lower()
        if mac == "ff:ff:ff:ff:ff:ff" or address.is_multicast or address.is_unspecified:
            continue
        if mac == "00:00:00:00:00:00":
            continue
        key = (str(address), mac)
        devices[key] = {
            "ip_address": str(address),
            "mac_address": mac,
            "interface": interface[:32],
            "source": "windows_arp_table",
        }
    return sorted(devices.values(), key=lambda item: (item["ip_address"], item["mac_address"]))


def discover_neighbors(arp_path: str = "/proc/net/arp", *, prefer_ip_command: bool = True) -> list[dict]:
    """Read cached OS neighbors; never probes the network or changes device state.

    On Windows, parse the built-in `arp -a` cache. On Linux, when `ip` is installed, its JSON neighbor table provides
    IPv4 and IPv6 entries. The proc ARP table is retained as a compatibility fallback.
    """
    if sys.platform == "win32":
        try:
            result = subprocess.run(
                ["arp", "-a"], capture_output=True, text=True, errors="replace",
                timeout=3, check=False, shell=False,
            )
            if result.returncode == 0:
                return parse_windows_arp(result.stdout)
        except (OSError, subprocess.TimeoutExpired):
            return []
        return []
    if prefer_ip_command and shutil.which("ip"):
        try:
            result = subprocess.run(
                ["ip", "-j", "neigh", "show"], capture_output=True, text=True,
                timeout=3, check=False, shell=False,
            )
            if result.returncode == 0:
                parsed = parse_ip_neigh_json(result.stdout)
                if parsed:
                    return parsed
        except (OSError, subprocess.TimeoutExpired):
            pass
    try:
        return parse_proc_net_arp(Path(arp_path).read_text(encoding="ascii", errors="ignore"))
    except OSError:
        return []
