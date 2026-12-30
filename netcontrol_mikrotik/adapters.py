"""Vendor-neutral router adapter contracts and conservative model catalog.

Only MikroTik RouterOS v7 has an operational connector in this release. Other
vendors are catalogued as discovery targets, never advertised as manageable.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from typing import Any, Mapping, Protocol, runtime_checkable


@dataclass(frozen=True)
class RouterCapabilities:
    health: bool = False
    device_discovery: bool = False
    traffic_counters: bool = False
    block_device: bool = False
    bandwidth_limit: bool = False
    hotspot: bool = False
    reboot: bool = False

    def to_dict(self) -> dict[str, bool]:
        return asdict(self)


@dataclass(frozen=True)
class VendorModel:
    vendor: str
    family: str
    model_pattern: str
    protocol: str
    verified: bool
    notes: str


# Unverified entries support identification only. A family name is not proof
# that a particular firmware exposes a safe/usable management API.
MODEL_CATALOG: tuple[VendorModel, ...] = (
    VendorModel("MikroTik", "RouterOS", r"^(RB|CCR|CRS|hAP|cAP|LHG|wAP|Audience)",
                "routeros-rest", True, "Operational connector requires RouterOS v7 REST and admin setup."),
    VendorModel("Ubiquiti", "EdgeRouter", r"^(ER-|EdgeRouter)", "unknown", False,
                "Identification only; no operational connector validated."),
    VendorModel("Ubiquiti", "UniFi", r"^(UDM|UDR|USG|UXG|Cloud Key)", "unknown", False,
                "Identification only; controller/API compatibility not validated."),
    VendorModel("TP-Link", "Omada", r"^(ER[0-9]+|OC[0-9]+|Omada)", "unknown", False,
                "Identification only; controller/API compatibility not validated."),
    VendorModel("Huawei", "CPE/Router", r"^(B[0-9]{3,}|HN[0-9]+|Huawei)", "unknown", False,
                "Identification only; exact model and firmware must be checked."),
    VendorModel("ZTE", "ZXHN F670L GPON ONT", r"^(ZXHN\s*)?F670L$", "http-local-admin", False,
                "CanalBox-labelled ZTE ZXHN F670L target. Identification only: local Web UI access, credentials, firmware permissions and control APIs are not verified. No management commands are enabled."),
    VendorModel("ZTE", "CPE/Router", r"^(F[0-9]{3,}|ZXHN|ZTE)", "unknown", False,
                "Identification only; exact model and firmware must be checked."),
    VendorModel("Generic", "SNMP", r".*", "snmp", False,
                "No SNMP polling connector enabled in this release."),
)


@runtime_checkable
class RouterAdapter(Protocol):
    """Minimum adapter contract expected by orchestration services."""
    provider_id: str

    def health(self) -> Mapping[str, Any]: ...
    def capabilities(self) -> Mapping[str, bool]: ...


def normalize_mac(value: Any) -> str | None:
    """Return canonical uppercase colon MAC, or None for invalid input."""
    if value is None:
        return None
    raw = re.sub(r"[^0-9A-Fa-f]", "", str(value))
    if len(raw) != 12 or not re.fullmatch(r"[0-9A-Fa-f]{12}", raw):
        return None
    return ":".join(raw[i:i + 2] for i in range(0, 12, 2)).upper()


def normalize_ip(value: Any) -> str | None:
    if value is None or str(value).strip() == "":
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def normalize_device(record: Mapping[str, Any], *, source: str = "unknown") -> dict[str, Any] | None:
    """Normalize common DHCP/ARP/SNMP field aliases without inventing data."""
    mac = normalize_mac(record.get("mac") or record.get("mac-address") or record.get("mac_address")
                        or record.get("hardware_address"))
    ip = normalize_ip(record.get("ip") or record.get("address") or record.get("ip_address"))
    if not mac and not ip:
        return None
    hostname = (record.get("hostname") or record.get("host-name") or record.get("host_name")
                or record.get("name"))
    return {
        "mac": mac,
        "ip": ip,
        "hostname": str(hostname).strip()[:255] if hostname else None,
        "interface": record.get("interface") or record.get("ifname"),
        "vendor": record.get("vendor") or record.get("manufacturer"),
        "source": source,
    }


def identify_model(model: str | None, *, vendor_hint: str | None = None) -> dict[str, Any]:
    """Conservative model identification; unknown models remain unsupported."""
    candidate = (model or "").strip()
    if not candidate:
        return {"vendor": vendor_hint or "Unknown", "family": "Unknown", "model": None,
                "verified": False, "management_supported": False, "protocol": None,
                "capabilities": RouterCapabilities().to_dict(),
                "notes": "Model not provided; inspect the hardware label and firmware."}
    for item in MODEL_CATALOG:
        if item.vendor == "Generic":
            continue
        if (vendor_hint is None or item.vendor.casefold() == vendor_hint.casefold()) and re.search(
                item.model_pattern, candidate, flags=re.IGNORECASE):
            operational = item.verified and item.vendor == "MikroTik"
            return {"vendor": item.vendor, "family": item.family, "model": candidate,
                    "verified": item.verified, "management_supported": operational,
                    "protocol": item.protocol if operational else None,
                    "capabilities": ({"health": True, "device_discovery": True,
                                      "traffic_counters": True, "block_device": True,
                                      "bandwidth_limit": True, "hotspot": False, "reboot": False}
                                     if operational else RouterCapabilities().to_dict()),
                    "notes": item.notes}
    return {"vendor": vendor_hint or "Unknown", "family": "Unknown", "model": candidate,
            "verified": False, "management_supported": False, "protocol": None,
            "capabilities": RouterCapabilities().to_dict(),
            "notes": "Unrecognized model. Do not send management commands until compatibility is validated."}
