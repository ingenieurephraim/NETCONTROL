"""Read-only diagnostics for the machine running a NETCONTROL LAN agent.

Only local OS metadata and kernel routing/neighbor caches are read. No network
probes, port scans, credentials, packet injection, or configuration writes.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import platform
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any


def _run_ip_json(args: list[str]) -> list[dict[str, Any]]:
    """Run a fixed `ip -j ...` command; return [] on unsupported systems."""
    if not shutil.which("ip"):
        return []
    try:
        result = subprocess.run(["ip", "-j", *args], capture_output=True,
                               text=True, timeout=3, check=False, shell=False)
        if result.returncode != 0:
            return []
        parsed = json.loads(result.stdout)
        return parsed if isinstance(parsed, list) else []
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return []


def _interfaces() -> list[dict[str, Any]]:
    rows = _run_ip_json(["address", "show"])
    output: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("ifname") or "")[:32]
        if not name:
            continue
        addresses = []
        for info in row.get("addr_info", []) if isinstance(row.get("addr_info"), list) else []:
            if not isinstance(info, dict) or info.get("scope") == "host":
                continue
            try:
                address = ipaddress.ip_interface(f"{info['local']}/{info['prefixlen']}")
            except (KeyError, ValueError, TypeError):
                continue
            addresses.append({"address": str(address.ip), "prefix_length": address.network.prefixlen,
                              "family": "ipv6" if address.version == 6 else "ipv4"})
        output.append({"name": name, "operstate": str(row.get("operstate") or "unknown")[:16],
                       "addresses": addresses})
    return output


def _default_gateways() -> list[dict[str, str]]:
    rows = _run_ip_json(["route", "show", "default"])
    gateways = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        via = row.get("gateway")
        try:
            address = str(ipaddress.ip_address(str(via)))
        except ValueError:
            continue
        gateways.append({"address": address, "interface": str(row.get("dev") or "unknown")[:32],
                         "family": "ipv6" if ":" in address else "ipv4"})
    return gateways


def _dns_servers(resolv_conf: str = "/etc/resolv.conf") -> list[str]:
    servers: list[str] = []
    try:
        for line in Path(resolv_conf).read_text(encoding="utf-8", errors="ignore").splitlines():
            fields = line.split("#", 1)[0].split()
            if len(fields) >= 2 and fields[0] == "nameserver":
                try:
                    address = str(ipaddress.ip_address(fields[1]))
                except ValueError:
                    continue
                if address not in servers:
                    servers.append(address)
    except OSError:
        pass
    return servers[:8]


def collect_host_diagnostics(*, resolv_conf: str = "/etc/resolv.conf") -> dict[str, Any]:
    """Return a bounded, credential-free snapshot of the agent host network."""
    try:
        hostname = socket.gethostname()[:128]
    except OSError:
        hostname = "unknown"
    interfaces = _interfaces()
    gateways = _default_gateways()
    # Use existing kernel cache only. This call does not transmit packets.
    from .discovery import discover_neighbors
    neighbors = discover_neighbors()
    return {
        "schema_version": 1,
        "hostname": hostname,
        "platform": {"system": platform.system()[:32], "release": platform.release()[:64],
                     "machine": platform.machine()[:32]},
        "interfaces": interfaces[:32],
        "default_gateways": gateways[:8],
        "dns_servers": _dns_servers(resolv_conf),
        "neighbor_cache_entries": len(neighbors),
        "neighbor_cache_source": "kernel_cache_only",
        "collection_mode": "read_only_local_metadata",
        "network_probes_performed": False,
        "credentials_collected": False,
        "configuration_changed": False,
        "limitations": [
            "La table des voisins ne contient que les appareils récemment connus du noyau.",
            "Les informations d'interface et de route dépendent des droits et outils du système.",
            "Cette collecte ne prouve pas que la passerelle ou Internet sont joignables.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Diagnostic réseau local NETCONTROL (lecture seule)")
    parser.add_argument("--json", action="store_true", help="Afficher le résultat en JSON")
    args = parser.parse_args()
    result = collect_host_diagnostics()
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print("NETCONTROL — diagnostic local (lecture seule)")
        print(f"Hôte : {result['hostname']} ({result['platform']['system']})")
        print("Passerelles :", ", ".join(x["address"] for x in result["default_gateways"]) or "non détectées")
        print("DNS :", ", ".join(result["dns_servers"]) or "non détectés")
        print("Interfaces :", len(result["interfaces"]))
        print("Voisins déjà en cache :", result["neighbor_cache_entries"])
        print("Aucun scan réseau, aucune modification de configuration.")


if __name__ == "__main__":
    main()
