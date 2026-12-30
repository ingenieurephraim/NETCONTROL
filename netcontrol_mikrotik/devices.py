"""Tenant/router-scoped device presence inventory for NETCONTROL."""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_MAC_RE = re.compile(r"^[0-9A-F]{12}$")
_ALLOWED_SOURCES = {"arp", "dhcp", "neighbor", "snmp", "agent"}


def normalize_mac(value: Any) -> str | None:
    """Return a canonical colon-separated MAC, or None for malformed input."""
    raw = str(value or "").strip().upper().replace(":", "").replace("-", "").replace(".", "")
    if not _MAC_RE.fullmatch(raw) or raw == "000000000000" or raw == "FFFFFFFFFFFF":
        return None
    return ":".join(raw[i:i + 2] for i in range(0, 12, 2))


def normalize_ip(value: Any) -> str | None:
    if value in (None, ""):
        return None
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        return None
    return str(address)


class DeviceInventoryStore:
    def __init__(self, database_path: str | Path):
        self.database_path = str(database_path)
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init()

    def _connect(self):
        db = sqlite3.connect(self.database_path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def _init(self):
        with self._connect() as db:
            db.executescript("""CREATE TABLE IF NOT EXISTS devices (
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, router_id TEXT NOT NULL,
              mac TEXT NOT NULL, ip TEXT, hostname TEXT, interface TEXT,
              first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, online INTEGER NOT NULL,
              sources TEXT NOT NULL DEFAULT '[]',
              UNIQUE(tenant_id,router_id,mac));
              CREATE INDEX IF NOT EXISTS ix_devices_scope ON devices(tenant_id,router_id,last_seen DESC);
              CREATE TABLE IF NOT EXISTS device_presence (
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, router_id TEXT NOT NULL,
              mac TEXT NOT NULL, ip TEXT, seen_at TEXT NOT NULL, online INTEGER NOT NULL,
              sources TEXT NOT NULL DEFAULT '[]');
              CREATE INDEX IF NOT EXISTS ix_device_presence ON device_presence(tenant_id,router_id,mac,id DESC);
              CREATE TABLE IF NOT EXISTS device_events (
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, router_id TEXT NOT NULL,
              mac TEXT NOT NULL, event_type TEXT NOT NULL, severity TEXT NOT NULL,
              details TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL,
              acknowledged_at TEXT);
              CREATE INDEX IF NOT EXISTS ix_device_events_scope
              ON device_events(tenant_id,router_id,created_at DESC);""")
            # Upgrade databases created by earlier NETCONTROL versions.
            for table in ("devices", "device_presence"):
                columns = {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}
                if "sources" not in columns:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN sources TEXT NOT NULL DEFAULT '[]'")

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _sources(item: dict[str, Any]) -> list[str]:
        raw = item.get("sources", [])
        if isinstance(raw, str):
            raw = [raw]
        if not isinstance(raw, (list, tuple, set)):
            raw = []
        values = sorted({str(x).strip().lower() for x in raw if str(x).strip().lower() in _ALLOWED_SOURCES})
        return values

    def _add_event(self, db, tenant_id: str, router_id: str, mac: str,
                   event_type: str, severity: str, details: dict[str, Any], now: str) -> None:
        db.execute("""INSERT INTO device_events
            (id,tenant_id,router_id,mac,event_type,severity,details,created_at)
            VALUES(?,?,?,?,?,?,?,?)""",
            (str(uuid.uuid4()), tenant_id, router_id, mac, event_type, severity,
             json.dumps(details, separators=(",", ":")), now))

    def record_snapshot(self, tenant_id: str, router_id: str, devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Atomically persist a successful complete snapshot and emit lifecycle events.

        Never call this for a failed discovery. A successful empty snapshot means
        every previously-online device on this router has gone offline.
        """
        if not tenant_id or not router_id:
            raise ValueError("Tenant and router identifiers are required")
        if not isinstance(devices, list):
            raise ValueError("A discovery snapshot must be a list")
        now = self._now()
        with self._lock, self._connect() as db:
            seen_macs: set[str] = set()
            for item in devices:
                if not isinstance(item, dict):
                    continue
                mac = normalize_mac(item.get("mac") or item.get("mac-address"))
                if not mac or mac in seen_macs:
                    continue
                seen_macs.add(mac)
                ip = normalize_ip(item.get("ip") or item.get("address"))
                sources = self._sources(item)
                sources_json = json.dumps(sources, separators=(",", ":"))
                existing = db.execute(
                    "SELECT id,first_seen,last_seen,online,ip,hostname FROM devices WHERE tenant_id=? AND router_id=? AND mac=?",
                    (tenant_id, router_id, mac),
                ).fetchone()
                device_id = existing["id"] if existing else str(uuid.uuid4())
                first_seen = existing["first_seen"] if existing else now
                if existing is None:
                    self._add_event(db, tenant_id, router_id, mac, "device_discovered", "info",
                                    {"ip": ip, "hostname": str(item.get("hostname") or item.get("host-name") or "")[:255] or None}, now)
                else:
                    if not existing["online"]:
                        self._add_event(db, tenant_id, router_id, mac, "device_returned", "warning",
                                        {"ip": ip}, now)
                    if ip and existing["ip"] and ip != existing["ip"]:
                        self._add_event(db, tenant_id, router_id, mac, "ip_changed", "warning",
                                        {"previous_ip": existing["ip"], "new_ip": ip}, now)
                db.execute("""INSERT INTO devices
                    (id,tenant_id,router_id,mac,ip,hostname,interface,first_seen,last_seen,online,sources)
                    VALUES(?,?,?,?,?,?,?,?,?,1,?)
                    ON CONFLICT(tenant_id,router_id,mac) DO UPDATE SET
                    ip=COALESCE(excluded.ip,devices.ip),
                    hostname=COALESCE(excluded.hostname,devices.hostname),
                    interface=COALESCE(excluded.interface,devices.interface),
                    last_seen=excluded.last_seen,online=1,sources=excluded.sources""",
                    (device_id, tenant_id, router_id, mac, ip,
                     str(item.get("hostname") or item.get("host-name") or "")[:255] or None,
                     str(item.get("interface") or "")[:128] or None,
                     first_seen, now, sources_json))
                db.execute("""INSERT INTO device_presence
                    (tenant_id,router_id,mac,ip,seen_at,online,sources) VALUES(?,?,?,?,?,1,?)""",
                    (tenant_id, router_id, mac, ip, now, sources_json))
            # Emit one offline event only on an online -> offline transition.
            online_rows = db.execute(
                "SELECT mac,ip FROM devices WHERE tenant_id=? AND router_id=? AND online=1",
                (tenant_id, router_id),
            ).fetchall()
            for row in online_rows:
                if row["mac"] not in seen_macs:
                    self._add_event(db, tenant_id, router_id, row["mac"], "device_offline", "warning",
                                    {"last_ip": row["ip"]}, now)
            if seen_macs:
                placeholders = ",".join("?" for _ in seen_macs)
                db.execute(f"UPDATE devices SET online=0 WHERE tenant_id=? AND router_id=? AND mac NOT IN ({placeholders})",
                           (tenant_id, router_id, *sorted(seen_macs)))
            else:
                db.execute("UPDATE devices SET online=0 WHERE tenant_id=? AND router_id=?", (tenant_id, router_id))
            rows = db.execute(
                "SELECT * FROM devices WHERE tenant_id=? AND router_id=? ORDER BY online DESC,last_seen DESC",
                (tenant_id, router_id),
            ).fetchall()
        return [self._decode_row(row) for row in rows]

    def list_events(self, tenant_id: str, router_id: str, *, limit: int = 100,
                    unacknowledged_only: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM device_events WHERE tenant_id=? AND router_id=?"
        params: list[Any] = [tenant_id, router_id]
        if unacknowledged_only:
            sql += " AND acknowledged_at IS NULL"
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as db:
            rows = db.execute(sql, params).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            try:
                item["details"] = json.loads(item.get("details") or "{}")
            except (TypeError, ValueError):
                item["details"] = {}
            result.append(item)
        return result

    def acknowledge_event(self, tenant_id: str, router_id: str, event_id: str) -> bool:
        with self._connect() as db:
            cursor = db.execute("""UPDATE device_events SET acknowledged_at=?
                WHERE id=? AND tenant_id=? AND router_id=? AND acknowledged_at IS NULL""",
                (self._now(), event_id, tenant_id, router_id))
            return cursor.rowcount == 1

    @staticmethod
    def _decode_row(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        try:
            result["sources"] = json.loads(result.get("sources") or "[]")
        except (TypeError, ValueError):
            result["sources"] = []
        return result

    def list_devices(self, tenant_id: str, router_id: str, limit: int = 500) -> list[dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT * FROM devices WHERE tenant_id=? AND router_id=? ORDER BY online DESC,last_seen DESC LIMIT ?",
                (tenant_id, router_id, max(1, min(limit, 1000))),
            ).fetchall()
        return [self._decode_row(row) for row in rows]

    def history(self, tenant_id: str, router_id: str, mac: str, limit: int = 100) -> list[dict[str, Any]]:
        normalized = normalize_mac(mac)
        if not normalized:
            raise ValueError("Invalid MAC address")
        with self._connect() as db:
            rows = db.execute(
                "SELECT ip,seen_at,online,sources FROM device_presence WHERE tenant_id=? AND router_id=? AND mac=? ORDER BY id DESC LIMIT ?",
                (tenant_id, router_id, normalized, max(1, min(limit, 500))),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            try:
                item["sources"] = json.loads(item.get("sources") or "[]")
            except (TypeError, ValueError):
                item["sources"] = []
            result.append(item)
        return result
