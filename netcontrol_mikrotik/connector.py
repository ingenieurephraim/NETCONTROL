from __future__ import annotations

import hashlib
import ipaddress
import logging
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("netcontrol.mikrotik")


class RouterOSAPIError(RuntimeError):
    """RouterOS rejected a request or returned an unexpected response."""


class CapabilityError(RouterOSAPIError):
    """The router is missing a required, explicitly configured capability."""


@dataclass(frozen=True)
class RouterOSConfig:
    base_url: str
    username: str
    password: str
    verify_tls: bool | str = True
    timeout_seconds: float = 8.0
    blocked_list: str = "NETCONTROL_BLOCKED"
    queue_name_prefix: str = "nc-"

    def __post_init__(self) -> None:
        parsed = urlparse(self.base_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("RouterOS REST endpoint must be an HTTPS URL")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("base_url must not contain credentials, query, or fragment")
        if not self.username or not self.password:
            raise ValueError("RouterOS username and password are required")
        if self.verify_tls is False:
            raise ValueError("TLS verification cannot be disabled for NETCONTROL")
        if not self.blocked_list or not self.queue_name_prefix:
            raise ValueError("Managed list and queue prefix cannot be empty")


class MikroTikConnector:
    """Safe, server-side RouterOS v7 REST operations.

    Blocking relies on a firewall raw/prerouting drop rule pre-created by an
    administrator. The connector intentionally never creates firewall rules.
    """

    provider_id = "mikrotik-routeros"

    def __init__(
        self,
        config: RouterOSConfig,
        *,
        client: httpx.Client | None = None,
        audit: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.config = config
        self._client = client or httpx.Client(
            base_url=config.base_url.rstrip("/"),
            auth=(config.username, config.password),
            verify=config.verify_tls,
            timeout=config.timeout_seconds,
            headers={"Accept": "application/json", "Content-Type": "application/json"},
        )
        self._owns_client = client is None
        self._audit = audit or self._default_audit

    @staticmethod
    def _default_audit(event: dict[str, Any]) -> None:
        logger.info("NETCONTROL router operation", extra={"netcontrol_event": event})

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "MikroTikConnector":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _request(self, method: str, path: str, *, json: dict[str, Any] | None = None) -> Any:
        try:
            response = self._client.request(method, f"/rest/{path.lstrip('/')}", json=json)
        except httpx.HTTPError as exc:
            raise RouterOSAPIError(f"RouterOS connection failed: {exc}") from exc
        if response.status_code >= 400:
            # Do not include response request/auth headers in errors.
            detail = response.text[:500]
            raise RouterOSAPIError(f"RouterOS HTTP {response.status_code}: {detail}")
        if response.status_code == 204 or not response.content:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise RouterOSAPIError("RouterOS returned a non-JSON response") from exc

    def _audit_result(self, action: str, device_ip: str, success: bool, detail: str = "") -> None:
        self._audit({"provider": "mikrotik-routeros", "action": action,
                     "device_ip": device_ip, "success": success, "detail": detail})

    def health(self) -> dict[str, Any]:
        resource = self._request("GET", "system/resource")
        identity = self._request("GET", "system/identity")
        if isinstance(resource, list):
            resource = resource[0] if resource else {}
        if isinstance(identity, list):
            identity = identity[0] if identity else {}
        return {"identity": identity, "resource": resource,
                "rest_api": "available"}

    def verify_connection(self) -> dict[str, Any]:
        """Verify a registered RouterOS endpoint using authenticated GETs only.

        This deliberately does not probe or infer write permissions. The returned
        capability set is limited to the two read endpoints actually verified.
        """
        health = self.health()
        resource = health.get("resource") if isinstance(health, dict) else None
        identity = health.get("identity") if isinstance(health, dict) else None
        if not isinstance(resource, dict) or not isinstance(identity, dict):
            raise RouterOSAPIError("RouterOS returned an invalid identity/resource response")
        version = str(resource.get("version") or "").strip()
        name = str(identity.get("name") or "").strip()
        if not version or not name:
            raise RouterOSAPIError("RouterOS identity or firmware version is missing")
        major = version.split(".", 1)[0].split("-", 1)[0]
        if major != "7":
            raise RouterOSAPIError("Unsupported RouterOS firmware: version 7 is required")
        return {
            "status": "connected",
            "provider": self.provider_id,
            "identity": name,
            "firmware_version": version,
            "board_name": str(resource.get("board-name") or "") or None,
            "architecture_name": str(resource.get("architecture-name") or "") or None,
            "verified_checks": ["system/identity", "system/resource"],
            "capabilities": {
                "rest_api": True,
                "identity_read": True,
                "resource_read": True,
                "device_discovery": False,
                "ipv4_blocking": False,
                "bandwidth_qos": False,
            },
            "write_operations_tested": False,
        }

    def discover_devices(self) -> list[dict[str, Any]]:
        """Read RouterOS ARP and DHCP lease tables and merge by MAC address."""
        arp = self._request("GET", "ip/arp")
        leases = self._request("GET", "ip/dhcp-server/lease")
        merged: dict[str, dict[str, Any]] = {}
        for source, rows in (("arp", arp), ("dhcp", leases)):
            for row in (rows if isinstance(rows, list) else []):
                # RouterOS DHCP lease tables can contain old/non-bound leases.
                # Count explicit bound leases only; ARP entries remain independent.
                if source == "dhcp" and row.get("status") and str(row.get("status")).lower() != "bound":
                    continue
                mac = str(row.get("mac-address") or row.get("mac_address") or "").upper()
                if not mac or len(mac.split(":")) != 6:
                    continue
                item = merged.setdefault(mac, {"mac": mac, "ip": None, "hostname": None,
                                                "interface": None, "sources": []})
                item["ip"] = row.get("address") or item["ip"]
                item["hostname"] = row.get("host-name") or row.get("comment") or item["hostname"]
                item["interface"] = row.get("interface") or item["interface"]
                if source not in item["sources"]: item["sources"].append(source)
        return sorted(merged.values(), key=lambda d: (d["ip"] or "", d["mac"]))

    def capabilities(self) -> dict[str, bool]:
        """Read-only feature check; physical block needs an admin firewall rule."""
        raw_rules = self._request("GET", "ip/firewall/raw")
        rules = raw_rules if isinstance(raw_rules, list) else []
        firewall_drop_ready = any(
            str(r.get("chain", "")) == "prerouting"
            and str(r.get("action", "")) == "drop"
            and str(r.get("src-address-list", "")) == self.config.blocked_list
            and str(r.get("disabled", "false")).lower() not in {"true", "yes"}
            for r in rules
        )
        return {"rest_api": True, "ipv4_blocking": firewall_drop_ready,
                "simple_queues": True}

    @staticmethod
    def _validated_ip(value: str) -> str:
        ip = ipaddress.ip_address(value)
        if ip.version != 4:
            raise ValueError("This connector currently supports IPv4 device policies only")
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
            raise ValueError("This IP address is not valid for a managed device")
        return str(ip)

    def block_device(self, device_ip: str, *, comment: str = "Managed by NETCONTROL") -> dict[str, Any]:
        ip = self._validated_ip(device_ip)
        try:
            if not self.capabilities()["ipv4_blocking"]:
                raise CapabilityError(
                    f"Missing active raw/prerouting drop rule for address-list {self.config.blocked_list}"
                )
            existing = self._request("GET", "ip/firewall/address-list", json=None)
            entries = existing if isinstance(existing, list) else []
            if any(e.get("list") == self.config.blocked_list and e.get("address") == ip for e in entries):
                result = {"status": "already_blocked", "ip": ip}
            else:
                created = self._request("PUT", "ip/firewall/address-list", json={
                    "list": self.config.blocked_list, "address": ip,
                    "comment": comment[:200],
                })
                result = {"status": "blocked", "ip": ip, "router_record": created}
            self._audit_result("block", ip, True, result["status"])
            return result
        except Exception as exc:
            self._audit_result("block", ip, False, str(exc)[:300])
            raise

    def unblock_device(self, device_ip: str) -> dict[str, Any]:
        ip = self._validated_ip(device_ip)
        try:
            entries = self._request("GET", "ip/firewall/address-list")
            matches = [e for e in (entries if isinstance(entries, list) else [])
                       if e.get("list") == self.config.blocked_list and e.get("address") == ip]
            for entry in matches:
                record_id = entry.get(".id")
                if not record_id:
                    raise RouterOSAPIError("RouterOS address-list record has no .id")
                self._request("DELETE", f"ip/firewall/address-list/{record_id}")
            result = {"status": "unblocked" if matches else "not_blocked", "ip": ip,
                      "removed": len(matches)}
            self._audit_result("unblock", ip, True, result["status"])
            return result
        except Exception as exc:
            self._audit_result("unblock", ip, False, str(exc)[:300])
            raise

    @staticmethod
    def _rate(value_mbps: float) -> str:
        if not isinstance(value_mbps, (int, float)) or value_mbps <= 0 or value_mbps > 100000:
            raise ValueError("Bandwidth must be greater than 0 and at most 100000 Mbps")
        # RouterOS accepts e.g. 10M; preserve fractional Mbps as kbit/s.
        kbit = round(value_mbps * 1000)
        return f"{kbit}k" if kbit % 1000 else f"{kbit // 1000}M"

    def set_bandwidth_limit(
        self, device_ip: str, *, download_mbps: float, upload_mbps: float,
        comment: str = "Managed by NETCONTROL",
    ) -> dict[str, Any]:
        ip = self._validated_ip(device_ip)
        down, up = self._rate(download_mbps), self._rate(upload_mbps)
        # Stable opaque queue name avoids leaking customer/device identifiers.
        suffix = hashlib.sha256(ip.encode()).hexdigest()[:12]
        name = f"{self.config.queue_name_prefix}{suffix}"
        try:
            queues = self._request("GET", "queue/simple")
            records = queues if isinstance(queues, list) else []
            named_matches = [q for q in records if q.get("name") == name]
            matches = [q for q in named_matches
                       if str(q.get("target", "")) == f"{ip}/32"
                       and (str(q.get("comment", "")).startswith("NETCONTROL-QOS |")
                            or str(q.get("comment", "")) == "Managed by NETCONTROL")]
            if named_matches and not matches:
                raise RouterOSAPIError("Queue name collision: refusing to modify a queue not owned by NETCONTROL")
            # A stable marker lets NETCONTROL distinguish its own rules from
            # administrator-created Simple Queues with similar names.
            managed_comment = f"NETCONTROL-QOS | {comment[:160]}"
            payload = {"name": name, "target": f"{ip}/32", "max-limit": f"{up}/{down}",
                       "comment": managed_comment}
            if matches:
                record_id = matches[0].get(".id")
                if not record_id:
                    raise RouterOSAPIError("RouterOS simple-queue record has no .id")
                self._request("PATCH", f"queue/simple/{record_id}", json={
                    "target": payload["target"], "max-limit": payload["max-limit"],
                    "comment": payload["comment"],
                })
                status = "updated"
            else:
                self._request("PUT", "queue/simple", json=payload)
                status = "created"
            result = {"status": status, "ip": ip, "download_mbps": download_mbps,
                      "upload_mbps": upload_mbps, "queue_name": name}
            self._audit_result("set_bandwidth", ip, True, status)
            return result
        except Exception as exc:
            self._audit_result("set_bandwidth", ip, False, str(exc)[:300])
            raise

    def list_bandwidth_limits(self) -> list[dict[str, Any]]:
        """List only NETCONTROL-managed IPv4 Simple Queues."""
        queues = self._request("GET", "queue/simple")
        records = queues if isinstance(queues, list) else []
        items: list[dict[str, Any]] = []
        for queue in records:
            name = str(queue.get("name", ""))
            comment = str(queue.get("comment", ""))
            target = str(queue.get("target", ""))
            if not name.startswith(self.config.queue_name_prefix):
                continue
            if not comment.startswith("NETCONTROL-QOS |"):
                continue
            try:
                network = ipaddress.ip_network(target, strict=False)
            except ValueError:
                continue
            if network.version != 4 or network.prefixlen != 32:
                continue
            limits = str(queue.get("max-limit", "")).split("/")
            if len(limits) != 2:
                continue
            items.append({"device_ip": str(network.network_address), "queue_name": name,
                          "max_limit": str(queue.get("max-limit", "")),
                          "upload_limit": limits[0], "download_limit": limits[1],
                          "comment": comment.removeprefix("NETCONTROL-QOS | ").strip(),
                          "disabled": str(queue.get("disabled", "false")).lower() in {"true", "yes"}})
        return sorted(items, key=lambda item: item["device_ip"])

    def remove_bandwidth_limit(self, device_ip: str) -> dict[str, Any]:
        ip = self._validated_ip(device_ip)
        suffix = hashlib.sha256(ip.encode()).hexdigest()[:12]
        name = f"{self.config.queue_name_prefix}{suffix}"
        try:
            queues = self._request("GET", "queue/simple")
            matches = [q for q in (queues if isinstance(queues, list) else [])
                       if q.get("name") == name
                       and str(q.get("target", "")) == f"{ip}/32"
                       and str(q.get("comment", "")).startswith("NETCONTROL-QOS |")]
            for queue in matches:
                record_id = queue.get(".id")
                if not record_id:
                    raise RouterOSAPIError("RouterOS simple-queue record has no .id")
                self._request("DELETE", f"queue/simple/{record_id}")
            result = {"status": "removed" if matches else "not_configured", "ip": ip,
                      "removed": len(matches)}
            self._audit_result("remove_bandwidth", ip, True, result["status"])
            return result
        except Exception as exc:
            self._audit_result("remove_bandwidth", ip, False, str(exc)[:300])
            raise
