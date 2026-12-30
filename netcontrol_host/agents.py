"""Minimal secure local-agent registry and heartbeat protocol.

Agents receive a random bearer secret once. Only its SHA-256 digest is stored.
The protocol deliberately exposes heartbeat only: no remote shell or arbitrary
command execution is implemented.
"""
from __future__ import annotations
import csv, hashlib, io, json, os, secrets, sqlite3, time, uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator, model_validator
from .discovery import lookup_mac_vendor
from netcontrol_mikrotik.registry import RouterNotFound

class AgentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=80)
    site_name: str = Field(default="Site principal", min_length=2, max_length=80)

    @field_validator("site_name")
    @classmethod
    def clean_site_name(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 2 or any(ord(char) < 32 for char in value):
            raise ValueError("Invalid site name")
        return value


class AgentSiteUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site_name: str = Field(min_length=2, max_length=80)

    @field_validator("site_name")
    @classmethod
    def clean_site_name(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 2 or any(ord(char) < 32 for char in value):
            raise ValueError("Invalid site name")
        return value


class SiteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=100)
    address: str = Field(default="", max_length=200)
    city: str = Field(default="", max_length=100)
    country: str = Field(default="", max_length=100)
    contact_name: str = Field(default="", max_length=100)
    contact_email: str = Field(default="", max_length=254)
    contact_phone: str = Field(default="", max_length=40)
    notes: str = Field(default="", max_length=1000)

    @field_validator("name")
    @classmethod
    def clean_site_name(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 2 or any(ord(char) < 32 for char in value):
            raise ValueError("Invalid site name")
        return value

    @field_validator("address", "city", "country", "contact_name", "contact_email", "contact_phone", "notes")
    @classmethod
    def clean_site_fields(cls, value: str) -> str:
        value = value.strip()
        if any(ord(char) < 32 and char not in "\n\t" for char in value):
            raise ValueError("Invalid site field")
        return value


class SiteUpdate(SiteCreate):
    pass


class DiscoveredDevice(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ip_address: IPvAnyAddress
    mac_address: str = Field(min_length=17, max_length=17)
    interface: str = Field(default="unknown", min_length=1, max_length=32)
    source: str = Field(default="neighbor_table", min_length=1, max_length=32)
    rx_bytes: int | None = Field(default=None, ge=0, le=2**63 - 1)
    tx_bytes: int | None = Field(default=None, ge=0, le=2**63 - 1)

    @model_validator(mode="after")
    def paired_traffic_counters(self):
        if (self.rx_bytes is None) != (self.tx_bytes is None):
            raise ValueError("rx_bytes and tx_bytes must be supplied together")
        return self

    @field_validator("mac_address")
    @classmethod
    def valid_mac(cls, value: str) -> str:
        import re
        value = value.lower().replace("-", ":")
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", value):
            raise ValueError("Invalid MAC address")
        return value

class DiscoveryReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(min_length=36, max_length=36)
    sequence: int = Field(ge=1)
    sent_at: int = Field(ge=1)
    devices: list[DiscoveredDevice] = Field(max_length=512)

class AgentDiagnosticsReport(BaseModel):
    """Strict bounded snapshot emitted by an authenticated local agent."""
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(min_length=36, max_length=36)
    sequence: int = Field(ge=1)
    sent_at: int = Field(ge=1)
    diagnostics: dict = Field()

    @field_validator("diagnostics")
    @classmethod
    def validate_diagnostics(cls, value: dict) -> dict:
        import ipaddress
        import json
        if not isinstance(value, dict) or len(json.dumps(value, ensure_ascii=False)) > 48_000:
            raise ValueError("Diagnostics payload too large")
        if value.get("schema_version") != 1:
            raise ValueError("Unsupported diagnostics schema")
        if value.get("collection_mode") != "read_only_local_metadata":
            raise ValueError("Unsupported collection mode")
        if value.get("network_probes_performed") is not False or value.get("credentials_collected") is not False or value.get("configuration_changed") is not False:
            raise ValueError("Unsafe diagnostics flags")
        if not isinstance(value.get("interfaces"), list) or len(value["interfaces"]) > 32:
            raise ValueError("Invalid interfaces")
        if not isinstance(value.get("default_gateways"), list) or len(value["default_gateways"]) > 8:
            raise ValueError("Invalid gateways")
        if not isinstance(value.get("dns_servers"), list) or len(value["dns_servers"]) > 8:
            raise ValueError("Invalid DNS servers")
        if not isinstance(value.get("neighbor_cache_entries"), int) or not 0 <= value["neighbor_cache_entries"] <= 4096:
            raise ValueError("Invalid neighbor count")
        # Rebuild a small allow-listed object; never persist arbitrary host data.
        clean_interfaces = []
        for item in value["interfaces"]:
            if not isinstance(item, dict):
                raise ValueError("Invalid interface entry")
            name = str(item.get("name", ""))[:32]
            if not name:
                continue
            addresses = []
            for address in item.get("addresses", [])[:16]:
                try:
                    parsed = ipaddress.ip_address(address["address"])
                    prefix = int(address["prefix_length"])
                    if not 0 <= prefix <= parsed.max_prefixlen:
                        continue
                    addresses.append({"address": str(parsed), "prefix_length": prefix,
                                      "family": "ipv6" if parsed.version == 6 else "ipv4"})
                except (KeyError, TypeError, ValueError):
                    continue
            clean_interfaces.append({"name": name, "operstate": str(item.get("operstate", "unknown"))[:16],
                                     "addresses": addresses})
        def clean_route(item):
            if not isinstance(item, dict):
                raise ValueError("Invalid route entry")
            address = str(ipaddress.ip_address(item.get("address", "")))
            return {"address": address, "interface": str(item.get("interface", "unknown"))[:32],
                    "family": "ipv6" if ":" in address else "ipv4"}
        gateways = [clean_route(x) for x in value["default_gateways"]]
        dns = list(dict.fromkeys(str(ipaddress.ip_address(x)) for x in value["dns_servers"]))
        if len(dns) > 8:
            raise ValueError("Too many DNS servers")
        platform_data = value.get("platform") if isinstance(value.get("platform"), dict) else {}
        return {
            "schema_version": 1,
            "hostname": str(value.get("hostname", "unknown"))[:128],
            "platform": {k: str(platform_data.get(k, "unknown"))[:64]
                         for k in ("system", "release", "machine")},
            "interfaces": clean_interfaces, "default_gateways": gateways,
            "dns_servers": dns, "neighbor_cache_entries": value["neighbor_cache_entries"],
            "neighbor_cache_source": "kernel_cache_only",
            "collection_mode": "read_only_local_metadata",
            "network_probes_performed": False, "credentials_collected": False,
            "configuration_changed": False,
            "limitations": [str(x)[:240] for x in value.get("limitations", [])[:8]
                            if isinstance(x, str)],
        }


class DeviceClassification(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_type: str = Field(min_length=1, max_length=24)

    @field_validator("device_type")
    @classmethod
    def validate_device_type(cls, value: str) -> str:
        allowed = {"unknown", "smartphone", "computer", "tablet", "television",
                   "printer", "camera", "network", "iot", "gaming", "other"}
        value = value.strip().lower()
        if value not in allowed:
            raise ValueError("Unsupported device type")
        return value


class DeviceRouterAssignment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    router_id: str | None = Field(default=None, min_length=36, max_length=36)


class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(min_length=36, max_length=36)
    sequence: int = Field(ge=1)
    sent_at: int = Field(ge=1)
    version: str = Field(default="0.1.0", min_length=1, max_length=32)


def init_agent_db(db_path: str) -> None:
    with sqlite3.connect(db_path) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS local_agents(
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL,
          token_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
          last_seen TEXT, last_sequence INTEGER NOT NULL DEFAULT 0,
          agent_version TEXT, created_at TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'unknown', status_changed_at TEXT,
          site_name TEXT NOT NULL DEFAULT 'Site principal')""")
        agent_columns = {row[1] for row in db.execute("PRAGMA table_info(local_agents)").fetchall()}
        if "status" not in agent_columns:
            db.execute("ALTER TABLE local_agents ADD COLUMN status TEXT NOT NULL DEFAULT 'unknown'")
        if "status_changed_at" not in agent_columns:
            db.execute("ALTER TABLE local_agents ADD COLUMN status_changed_at TEXT")
        if "site_name" not in agent_columns:
            db.execute("ALTER TABLE local_agents ADD COLUMN site_name TEXT NOT NULL DEFAULT 'Site principal'")
        db.execute("""CREATE TABLE IF NOT EXISTS network_sites(
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL,
          address TEXT NOT NULL DEFAULT '', city TEXT NOT NULL DEFAULT '', country TEXT NOT NULL DEFAULT '',
          contact_name TEXT NOT NULL DEFAULT '', contact_email TEXT NOT NULL DEFAULT '',
          contact_phone TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
          active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
          UNIQUE(tenant_id,name COLLATE NOCASE))""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_network_sites_tenant ON network_sites(tenant_id,active,name COLLATE NOCASE)")
        if "site_id" not in agent_columns:
            db.execute("ALTER TABLE local_agents ADD COLUMN site_id TEXT")
        # Backfill a first-class site for every legacy tenant/site-name pair.
        legacy_sites = db.execute("SELECT DISTINCT tenant_id,COALESCE(NULLIF(site_name,''),'Site principal') FROM local_agents").fetchall()
        for tenant_id, site_name in legacy_sites:
            site = db.execute("SELECT id FROM network_sites WHERE tenant_id=? AND name=? COLLATE NOCASE",
                              (tenant_id, site_name)).fetchone()
            if not site:
                site_id, stamp = str(uuid.uuid4()), datetime.now(timezone.utc).isoformat()
                db.execute("INSERT INTO network_sites(id,tenant_id,name,created_at,updated_at) VALUES(?,?,?,?,?)",
                           (site_id, tenant_id, site_name, stamp, stamp))
            else:
                site_id = site[0]
            db.execute("UPDATE local_agents SET site_id=? WHERE tenant_id=? AND COALESCE(NULLIF(site_name,''),'Site principal')=? AND site_id IS NULL",
                       (site_id, tenant_id, site_name))
        db.execute("CREATE INDEX IF NOT EXISTS idx_local_agents_tenant_site ON local_agents(tenant_id,site_id,site_name)")
        db.execute("""CREATE TABLE IF NOT EXISTS agent_status_events(
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
          previous_status TEXT, status TEXT NOT NULL, event_type TEXT NOT NULL,
          occurred_at TEXT NOT NULL,
          FOREIGN KEY(agent_id) REFERENCES local_agents(id))""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_agent_status_events_tenant_time ON agent_status_events(tenant_id,occurred_at DESC)")
        db.execute("""CREATE TABLE IF NOT EXISTS agent_diagnostics_snapshots(
          agent_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, sequence INTEGER NOT NULL,
          collected_at TEXT NOT NULL, payload_json TEXT NOT NULL,
          FOREIGN KEY(agent_id) REFERENCES local_agents(id))""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_agent_diagnostics_tenant_time ON agent_diagnostics_snapshots(tenant_id,collected_at DESC)")
        db.execute("""CREATE TABLE IF NOT EXISTS agent_devices(
          agent_id TEXT NOT NULL, tenant_id TEXT NOT NULL, mac_address TEXT NOT NULL,
          ip_address TEXT NOT NULL, interface TEXT NOT NULL, source TEXT NOT NULL,
          manufacturer TEXT, router_id TEXT, device_type TEXT NOT NULL DEFAULT 'unknown', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
          PRIMARY KEY(agent_id, mac_address),
          FOREIGN KEY(agent_id) REFERENCES local_agents(id))""")
        columns = {row[1] for row in db.execute("PRAGMA table_info(agent_devices)").fetchall()}
        if "manufacturer" not in columns:
            db.execute("ALTER TABLE agent_devices ADD COLUMN manufacturer TEXT")
        if "router_id" not in columns:
            db.execute("ALTER TABLE agent_devices ADD COLUMN router_id TEXT")
        if "device_type" not in columns:
            db.execute("ALTER TABLE agent_devices ADD COLUMN device_type TEXT NOT NULL DEFAULT 'unknown'")
        db.execute("""CREATE TABLE IF NOT EXISTS agent_device_events(
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
          mac_address TEXT NOT NULL, ip_address TEXT NOT NULL, event_type TEXT NOT NULL,
          created_at TEXT NOT NULL,
          UNIQUE(agent_id, mac_address, event_type),
          FOREIGN KEY(agent_id) REFERENCES local_agents(id))""")
        db.execute("""CREATE TABLE IF NOT EXISTS agent_device_ip_history(
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
          mac_address TEXT NOT NULL, previous_ip TEXT, ip_address TEXT NOT NULL,
          interface TEXT NOT NULL, source TEXT NOT NULL, observed_at TEXT NOT NULL,
          FOREIGN KEY(agent_id) REFERENCES local_agents(id))""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_agent_device_ip_history ON agent_device_ip_history(tenant_id,agent_id,mac_address,observed_at DESC)")
        db.execute("""CREATE TABLE IF NOT EXISTS agent_device_traffic_samples(
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
          mac_address TEXT NOT NULL, rx_bytes INTEGER NOT NULL, tx_bytes INTEGER NOT NULL,
          observed_at TEXT NOT NULL,
          FOREIGN KEY(agent_id) REFERENCES local_agents(id))""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_agent_device_traffic_samples ON agent_device_traffic_samples(tenant_id,agent_id,mac_address,observed_at DESC)")
        db.execute("""CREATE TABLE IF NOT EXISTS alerts(
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, source_event_id TEXT,
          category TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
          message TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
          created_at TEXT NOT NULL, acknowledged_at TEXT, acknowledged_by TEXT,
          UNIQUE(source_event_id))""")


def sweep_agent_status_db(db_path: str) -> int:
    """Evaluate heartbeat freshness for every active agent and persist transitions.

    Safe to call repeatedly: alerts are emitted only when an agent changes state.
    """
    try:
        timeout = max(60, min(3600, int(os.getenv("NETCONTROL_AGENT_TIMEOUT_SECONDS", "180"))))
    except ValueError:
        timeout = 180
    now = datetime.now(timezone.utc)
    cutoff = now.timestamp() - timeout
    changed_count = 0
    with sqlite3.connect(db_path, timeout=10) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute(
            "SELECT id,tenant_id,name,last_seen,status FROM local_agents "
            "WHERE active=1 AND last_seen IS NOT NULL"
        ).fetchall()
        for row in rows:
            try:
                seen = datetime.fromisoformat(row["last_seen"])
                if seen.tzinfo is None:
                    seen = seen.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                continue
            target = "offline" if seen.timestamp() < cutoff else "online"
            if row["status"] == target:
                continue
            changed_at = now.isoformat()
            db.execute(
                "UPDATE local_agents SET status=?,status_changed_at=? WHERE id=? AND status=?",
                (target, changed_at, row["id"], row["status"]),
            )
            db.execute("""INSERT INTO agent_status_events
                (id,tenant_id,agent_id,previous_status,status,event_type,occurred_at)
                VALUES(?,?,?,?,?,?,?)""",
                (str(uuid.uuid4()), row["tenant_id"], row["id"], row["status"],
                 target, "connection_lost" if target == "offline" else "connection_restored", changed_at))
            if target == "offline":
                db.execute(
                    "INSERT OR IGNORE INTO alerts "
                    "(id,tenant_id,source_event_id,category,severity,title,message,status,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
                    (str(uuid.uuid4()), row["tenant_id"],
                     f"agent:{row['id']}:offline:{changed_at}", "agent", "warning",
                     "Agent local injoignable",
                     f"L'agent {row['name']} ne transmet plus de heartbeat depuis plus de {timeout} secondes.",
                     "open", changed_at),
                )
            changed_count += 1
    return changed_count


def _agent_availability(agent: dict, events: list[dict], cutoff: datetime, now: datetime) -> dict:
    """Calculate availability only across the event history actually observed.

    The first recorded event is the left edge of coverage; no uptime is
    fabricated before that event. Disabled agents stop contributing at the
    disable event. An outage still open at the end of the window contributes
    downtime but is excluded from MTTR until a recovery is recorded.
    """
    parsed = []
    for event in events:
        try:
            stamp = datetime.fromisoformat(event["occurred_at"])
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            stamp = stamp.astimezone(timezone.utc)
            if stamp <= now:
                parsed.append((stamp, event["event_type"], event["status"]))
        except (TypeError, ValueError, KeyError):
            continue
    parsed.sort(key=lambda item: item[0])
    base = {"agent_id": agent["id"], "agent_name": agent["name"],
            "site_name": agent.get("site_name") or "Site principal",
            "availability_percent": None, "online_seconds": 0, "offline_seconds": 0,
            "observed_seconds": 0, "interruptions": 0, "completed_outages": 0,
            "mttr_seconds": None, "coverage_start": None, "coverage_end": None}
    if not parsed:
        return base

    prior = [item for item in parsed if item[0] <= cutoff]
    later = [item for item in parsed if item[0] > cutoff]
    if prior:
        prior_stamp, prior_type, status = prior[-1]
        cursor = cutoff
    else:
        prior_stamp = None
        prior_type = None
        cursor, _, status = parsed[0]
        later = [item for item in parsed if item[0] > cursor]
    if status not in {"online", "offline"}:
        return base

    coverage_start = cursor
    online = offline = observed = interruptions = 0.0
    outage_durations: list[float] = []
    outage_start = (prior_stamp if prior and status == "offline" and prior_type == "connection_lost"
                    else cursor if status == "offline" and not prior else None)
    coverage_end = now
    for stamp, event_type, next_status in later:
        if stamp < cursor:
            continue
        if status not in {"online", "offline"}:
            break
        duration = max(0.0, (stamp - cursor).total_seconds())
        observed += duration
        if status == "online":
            online += duration
        else:
            offline += duration
        if event_type == "connection_lost" and status != "offline":
            interruptions += 1
            outage_start = stamp
        elif event_type == "connection_restored" and status == "offline":
            if outage_start is not None:
                outage_durations.append(max(0.0, (stamp - outage_start).total_seconds()))
            outage_start = None
        status = next_status
        cursor = stamp
        if status not in {"online", "offline"}:
            coverage_end = stamp
            break

    if status in {"online", "offline"}:
        end = now
        duration = max(0.0, (end - cursor).total_seconds())
        observed += duration
        if status == "online":
            online += duration
        else:
            offline += duration

    base.update({
        "availability_percent": round(online * 100.0 / observed, 2) if observed > 0 else None,
        "online_seconds": round(online), "offline_seconds": round(offline),
        "observed_seconds": round(observed), "interruptions": int(interruptions),
        "completed_outages": len(outage_durations),
        "mttr_seconds": round(sum(outage_durations) / len(outage_durations)) if outage_durations else None,
        "coverage_start": coverage_start.isoformat(), "coverage_end": coverage_end.isoformat(),
    })
    return base


def build_agent_router(db_path: str, get_current_user, router_registry=None, inventory_store=None, monitoring_store=None, traffic_store=None):
    router = APIRouter()
    def admin(user):
        if user["role"] not in {"owner", "admin"}:
            raise HTTPException(403, "Administrator role required")

    def timeout_seconds():
        try:
            return max(60, min(3600, int(os.getenv("NETCONTROL_AGENT_TIMEOUT_SECONDS", "180"))))
        except ValueError:
            return 180

    def add_agent_alert(db, tenant_id, agent_id, event_type, now_iso):
        row = db.execute("SELECT name FROM local_agents WHERE id=?", (agent_id,)).fetchone()
        if not row:
            return
        is_offline = event_type == "offline"
        source = f"agent:{agent_id}:{event_type}:{now_iso}"
        db.execute("""INSERT OR IGNORE INTO alerts
            (id,tenant_id,source_event_id,category,severity,title,message,status,created_at)
            VALUES(?,?,?,?,?,?,?,?,?)""",
            (str(uuid.uuid4()), tenant_id, source, "agent", "warning" if is_offline else "info",
             "Agent local injoignable" if is_offline else "Agent local rétabli",
             (f"L'agent {row['name']} ne transmet plus de heartbeat depuis plus de {timeout_seconds()} secondes."
              if is_offline else f"L'agent {row['name']} transmet de nouveau ses heartbeats."),
             "open", now_iso))

    def sweep_agent_status(db, tenant_id=None):
        now = datetime.now(timezone.utc)
        cutoff = now.timestamp() - timeout_seconds()
        query = "SELECT id,tenant_id,last_seen,status FROM local_agents WHERE active=1 AND last_seen IS NOT NULL"
        params = ()
        if tenant_id is not None:
            query += " AND tenant_id=?"
            params = (tenant_id,)
        rows = db.execute(query, params).fetchall()
        for row in rows:
            try:
                seen = datetime.fromisoformat(row["last_seen"])
                if seen.tzinfo is None:
                    seen = seen.replace(tzinfo=timezone.utc)
                stale = seen.timestamp() < cutoff
            except (TypeError, ValueError):
                continue
            target = "offline" if stale else "online"
            if row["status"] != target:
                changed = now.isoformat()
                db.execute("UPDATE local_agents SET status=?,status_changed_at=? WHERE id=?",
                           (target, changed, row["id"]))
                db.execute("""INSERT INTO agent_status_events
                    (id,tenant_id,agent_id,previous_status,status,event_type,occurred_at)
                    VALUES(?,?,?,?,?,?,?)""",
                    (str(uuid.uuid4()), row["tenant_id"], row["id"], row["status"],
                     target, "connection_lost" if target == "offline" else "connection_restored", changed))
                if target == "offline":
                    add_agent_alert(db, row["tenant_id"], row["id"], "offline", changed)
    @router.get("/admin/sites")
    def list_sites(user=Depends(get_current_user)):
        admin(user)
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                """SELECT s.*,COUNT(a.id) AS agents_total,
                          SUM(CASE WHEN a.active=1 AND a.status='online' THEN 1 ELSE 0 END) AS agents_online,
                          SUM(CASE WHEN a.active=1 AND a.status='offline' THEN 1 ELSE 0 END) AS agents_offline
                   FROM network_sites s LEFT JOIN local_agents a ON a.site_id=s.id AND a.tenant_id=s.tenant_id
                   WHERE s.tenant_id=? GROUP BY s.id ORDER BY s.name COLLATE NOCASE""",
                (user["tenant_id"],)).fetchall()
        return {"items": [dict(row) for row in rows]}

    @router.get("/admin/sites/{site_id}/network")
    def site_network_inventory(site_id: str, user=Depends(get_current_user)):
        admin(user)
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            site = db.execute("SELECT id,name,address,city,country FROM network_sites WHERE id=? AND tenant_id=?",
                              (site_id, user["tenant_id"])).fetchone()
            if not site:
                raise HTTPException(404, "Site not found")
            agents = [dict(row) for row in db.execute(
                "SELECT id,name,status,last_seen,agent_version FROM local_agents WHERE tenant_id=? AND site_id=? ORDER BY name COLLATE NOCASE",
                (user["tenant_id"], site_id)).fetchall()]
        routers = []
        if router_registry is not None:
            for item in router_registry.list_routers(user["tenant_id"]):
                if item.get("site_id") != site_id:
                    continue
                history = monitoring_store.history(user["tenant_id"], item["id"], 1) if monitoring_store else []
                latest = history[0] if history else None
                devices = inventory_store.list_devices(user["tenant_id"], item["id"], 1000) if inventory_store else []
                usage = traffic_store.daily_usage(user["tenant_id"], item["id"]) if traffic_store else {"bytes_total": 0, "gigabytes": 0}
                routers.append({"id": item["id"], "name": item["name"], "host": item["host"],
                    "status": latest.get("status", "unknown") if latest else "unknown",
                    "latency_ms": latest.get("latency_ms") if latest else None,
                    "collected_at": latest.get("collected_at") if latest else None,
                    "devices_total": len(devices), "devices_online": sum(1 for device in devices if device.get("online")),
                    "traffic_bytes_today": usage.get("bytes_total", 0), "traffic_gb_today": usage.get("gigabytes", 0)})
        return {"site": dict(site), "agents": agents, "routers": routers,
                "summary": {"agents_total": len(agents), "routers_total": len(routers),
                    "routers_online": sum(1 for item in routers if item["status"] == "online"),
                    "routers_offline": sum(1 for item in routers if item["status"] == "offline"),
                    "devices_total": sum(item["devices_total"] for item in routers),
                    "devices_online": sum(item["devices_online"] for item in routers),
                    "traffic_bytes_today": sum(item["traffic_bytes_today"] for item in routers)}}

    @router.get("/admin/sites/{site_id}/devices")
    def site_device_inventory(site_id: str, user=Depends(get_current_user)):
        """Return the router-backed device inventory and recent device events for one site."""
        admin(user)
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            site = db.execute("SELECT id,name,address,city,country FROM network_sites WHERE id=? AND tenant_id=?",
                              (site_id, user["tenant_id"])).fetchone()
        if not site:
            raise HTTPException(404, "Site not found")
        routers = []
        devices = []
        events = []
        if router_registry is not None:
            for router_item in router_registry.list_routers(user["tenant_id"]):
                if router_item.get("site_id") != site_id:
                    continue
                router_id = router_item["id"]
                routers.append({"id": router_id, "name": router_item["name"], "host": router_item["host"]})
                if inventory_store is None:
                    continue
                for device in inventory_store.list_devices(user["tenant_id"], router_id, 1000):
                    devices.append({**device, "router_name": router_item["name"], "router_host": router_item["host"]})
                events.extend({**event, "router_name": router_item["name"]}
                              for event in inventory_store.list_events(user["tenant_id"], router_id, limit=100))
        devices.sort(key=lambda item: (not bool(item.get("online")), str(item.get("hostname") or item.get("ip") or item.get("mac") or "").casefold()))
        events.sort(key=lambda item: item.get("created_at") or "", reverse=True)
        return {"site": dict(site), "routers": routers, "devices": devices,
                "events": events[:200], "summary": {
                    "routers_total": len(routers), "devices_total": len(devices),
                    "devices_online": sum(1 for item in devices if item.get("online")),
                    "devices_offline": sum(1 for item in devices if not item.get("online")),
                    "events_open": sum(1 for item in events if not item.get("acknowledged_at"))}}

    @router.get("/admin/sites/{site_id}/devices.csv")
    def export_site_device_inventory(site_id: str, user=Depends(get_current_user)):
        data = site_device_inventory(site_id=site_id, user=user)
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["site", "router", "router_host", "hostname", "ip", "mac", "online",
                         "interface", "first_seen", "last_seen", "sources"])
        def safe_cell(value):
            if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
                return "'" + value
            return value
        for item in data["devices"]:
            writer.writerow([safe_cell(value) for value in (
                data["site"]["name"], item.get("router_name"), item.get("router_host"),
                item.get("hostname"), item.get("ip"), item.get("mac"),
                "online" if item.get("online") else "offline", item.get("interface"),
                item.get("first_seen"), item.get("last_seen"), ",".join(item.get("sources") or []))])
        return Response(content="\ufeff" + output.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="netcontrol-site-{site_id}-devices.csv"'})

    @router.get("/admin/sites/{site_id}/devices/{mac_address}/history")
    def site_device_history(site_id: str, mac_address: str, router_id: str,
                            limit: int = 100, user=Depends(get_current_user)):
        admin(user)
        if limit < 1 or limit > 500:
            raise HTTPException(422, "limit must be between 1 and 500")
        with sqlite3.connect(db_path) as db:
            site = db.execute("SELECT id FROM network_sites WHERE id=? AND tenant_id=?",
                              (site_id, user["tenant_id"])).fetchone()
        if not site:
            raise HTTPException(404, "Site not found")
        if router_registry is None or inventory_store is None:
            raise HTTPException(503, "Device inventory unavailable")
        try:
            router_item = router_registry.get_router(user["tenant_id"], router_id)
        except RouterNotFound as exc:
            raise HTTPException(404, "Router not found") from exc
        if router_item.get("site_id") != site_id:
            raise HTTPException(404, "Device not found in this site")
        try:
            items = inventory_store.history(user["tenant_id"], router_id, mac_address, limit)
        except ValueError as exc:
            raise HTTPException(422, "Invalid MAC address") from exc
        if not items:
            raise HTTPException(404, "Device history not found")
        return {"site_id": site_id, "router_id": router_id, "mac_address": mac_address,
                "items": items, "limit": limit}

    @router.post("/admin/sites", status_code=201)
    def create_site(body: SiteCreate, user=Depends(get_current_user)):
        admin(user)
        site_id, now = str(uuid.uuid4()), datetime.now(timezone.utc).isoformat()
        try:
            with sqlite3.connect(db_path) as db:
                db.execute("""INSERT INTO network_sites
                    (id,tenant_id,name,address,city,country,contact_name,contact_email,contact_phone,notes,created_at,updated_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (site_id,user["tenant_id"],body.name,body.address,body.city,body.country,body.contact_name,
                     body.contact_email,body.contact_phone,body.notes,now,now))
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "A site with this name already exists") from exc
        return {"id": site_id, **body.model_dump(), "active": 1, "created_at": now, "updated_at": now,
                "agents_total": 0, "agents_online": 0, "agents_offline": 0}

    @router.patch("/admin/sites/{site_id}")
    def update_site(site_id: str, body: SiteUpdate, user=Depends(get_current_user)):
        admin(user)
        now = datetime.now(timezone.utc).isoformat()
        try:
            with sqlite3.connect(db_path) as db:
                db.row_factory = sqlite3.Row
                current = db.execute("SELECT id FROM network_sites WHERE id=? AND tenant_id=?",
                                     (site_id,user["tenant_id"])).fetchone()
                if not current:
                    raise HTTPException(404, "Site not found")
                db.execute("""UPDATE network_sites SET name=?,address=?,city=?,country=?,contact_name=?,
                    contact_email=?,contact_phone=?,notes=?,updated_at=? WHERE id=? AND tenant_id=?""",
                    (body.name,body.address,body.city,body.country,body.contact_name,body.contact_email,
                     body.contact_phone,body.notes,now,site_id,user["tenant_id"]))
                db.execute("UPDATE local_agents SET site_name=? WHERE site_id=? AND tenant_id=?",
                           (body.name,site_id,user["tenant_id"]))
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "A site with this name already exists") from exc
        return {"id": site_id, **body.model_dump(), "updated_at": now}

    @router.delete("/admin/sites/{site_id}", status_code=204)
    def delete_site(site_id: str, user=Depends(get_current_user)):
        admin(user)
        with sqlite3.connect(db_path) as db:
            row = db.execute("SELECT id FROM network_sites WHERE id=? AND tenant_id=?",
                             (site_id,user["tenant_id"])).fetchone()
            if not row:
                raise HTTPException(404, "Site not found")
            count = db.execute("SELECT COUNT(*) FROM local_agents WHERE site_id=? AND tenant_id=?",
                               (site_id,user["tenant_id"])).fetchone()[0]
            if count:
                raise HTTPException(409, "Reassign agents before deleting this site")
            if router_registry is not None and any(
                item.get("site_id") == site_id for item in router_registry.list_routers(user["tenant_id"])):
                raise HTTPException(409, "Reassign routers before deleting this site")
            db.execute("DELETE FROM network_sites WHERE id=? AND tenant_id=?", (site_id,user["tenant_id"]))
        return Response(status_code=204)

    @router.post("/admin/agents", status_code=201)
    def create_agent(body: AgentCreate, user=Depends(get_current_user)):
        admin(user)
        agent_id, secret = str(uuid.uuid4()), secrets.token_urlsafe(40)
        now = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            site = db.execute("SELECT id,name FROM network_sites WHERE tenant_id=? AND name=? COLLATE NOCASE",
                              (user["tenant_id"], body.site_name)).fetchone()
            if not site:
                site_id = str(uuid.uuid4())
                db.execute("INSERT INTO network_sites(id,tenant_id,name,created_at,updated_at) VALUES(?,?,?,?,?)",
                           (site_id, user["tenant_id"], body.site_name, now, now))
                site_name = body.site_name
            else:
                site_id, site_name = site["id"], site["name"]
            db.execute("INSERT INTO local_agents(id,tenant_id,name,token_hash,created_at,site_name,site_id) VALUES(?,?,?,?,?,?,?)",
                (agent_id, user["tenant_id"], body.name.strip(), hashlib.sha256(secret.encode()).hexdigest(), now, site_name, site_id))
        return {"id": agent_id, "name": body.name.strip(), "site_name": site_name, "site_id": site_id, "agent_secret": secret,
                "warning": "Copiez ce secret maintenant : il ne sera plus affiché."}
    @router.get("/admin/agents")
    def list_agents(user=Depends(get_current_user)):
        admin(user)
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            sweep_agent_status(db, user["tenant_id"])
            rows = db.execute("SELECT id,name,site_name,site_id,active,last_seen,last_sequence,agent_version,created_at,status,status_changed_at FROM local_agents WHERE tenant_id=? ORDER BY site_name COLLATE NOCASE,name COLLATE NOCASE", (user["tenant_id"],)).fetchall()
        return {"items": [dict(x) for x in rows], "heartbeat_timeout_seconds": timeout_seconds()}
    @router.get("/admin/agents/overview")
    def agents_overview(user=Depends(get_current_user)):
        """Tenant-scoped summary for the local-agent supervision dashboard."""
        admin(user)
        now = datetime.now(timezone.utc)
        timeout = timeout_seconds()
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            sweep_agent_status(db, user["tenant_id"])
            rows = db.execute(
                """SELECT a.id,a.name,a.active,a.last_seen,a.last_sequence,a.agent_version,
                          a.created_at,a.status,a.status_changed_at,a.site_name,a.site_id,
                          COUNT(d.mac_address) AS known_devices
                   FROM local_agents a LEFT JOIN agent_devices d
                     ON d.agent_id=a.id AND d.tenant_id=a.tenant_id
                   WHERE a.tenant_id=? GROUP BY a.id
                   ORDER BY CASE a.status WHEN 'offline' THEN 0 WHEN 'online' THEN 1 ELSE 2 END,
                            a.name COLLATE NOCASE""",
                (user["tenant_id"],),
            ).fetchall()
            open_alerts = db.execute(
                "SELECT COUNT(*) FROM alerts WHERE tenant_id=? AND category='agent' AND status='open'",
                (user["tenant_id"],),
            ).fetchone()[0]
            total_devices = db.execute(
                "SELECT COUNT(*) FROM agent_devices WHERE tenant_id=?", (user["tenant_id"],)
            ).fetchone()[0]
        items = []
        counts = {"online": 0, "offline": 0, "unknown": 0, "inactive": 0}
        for row in rows:
            item = dict(row)
            if not item["active"]:
                counts["inactive"] += 1
            elif item["status"] in counts:
                counts[item["status"]] += 1
            else:
                counts["unknown"] += 1
            age = None
            if item["last_seen"]:
                try:
                    seen = datetime.fromisoformat(item["last_seen"])
                    if seen.tzinfo is None:
                        seen = seen.replace(tzinfo=timezone.utc)
                    age = max(0, int((now - seen).total_seconds()))
                except (TypeError, ValueError):
                    pass
            item["last_seen_age_seconds"] = age
            item["heartbeat_within_timeout"] = bool(item["active"] and age is not None and age <= timeout)
            items.append(item)
        return {
            "summary": {
                "total_agents": len(items), "active_agents": sum(1 for x in items if x["active"]),
                "online_agents": counts["online"], "offline_agents": counts["offline"],
                "unknown_agents": counts["unknown"], "inactive_agents": counts["inactive"],
                "known_devices": total_devices, "open_agent_alerts": open_alerts,
            },
            "heartbeat_timeout_seconds": timeout,
            "generated_at": now.isoformat(),
            "items": items,
        }

    @router.patch("/admin/agents/{agent_id}/site")
    def update_agent_site(agent_id: str, body: AgentSiteUpdate, user=Depends(get_current_user)):
        admin(user)
        now = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            agent = db.execute("SELECT id FROM local_agents WHERE id=? AND tenant_id=?",
                               (agent_id,user["tenant_id"])).fetchone()
            if not agent:
                raise HTTPException(404, "Agent not found")
            site = db.execute("SELECT id,name FROM network_sites WHERE tenant_id=? AND name=? COLLATE NOCASE",
                              (user["tenant_id"],body.site_name)).fetchone()
            if not site:
                site_id = str(uuid.uuid4())
                db.execute("INSERT INTO network_sites(id,tenant_id,name,created_at,updated_at) VALUES(?,?,?,?,?)",
                           (site_id,user["tenant_id"],body.site_name,now,now))
                site_name = body.site_name
            else:
                site_id, site_name = site["id"], site["name"]
            db.execute("UPDATE local_agents SET site_name=?,site_id=? WHERE id=? AND tenant_id=?",
                       (site_name,site_id,agent_id,user["tenant_id"]))
        return {"agent_id": agent_id, "site_name": site_name, "site_id": site_id}

    @router.get("/admin/agents/sites/availability")
    def site_availability(hours: int = 168, user=Depends(get_current_user)):
        admin(user)
        data = agent_availability(hours=hours, user=user)
        grouped = {}
        for item in data["items"]:
            site = item.get("site_name") or "Site principal"
            group = grouped.setdefault(site, {"site_name": site, "agents_total": 0,
                "agents_measured": 0, "online_seconds": 0, "observed_seconds": 0,
                "offline_seconds": 0, "interruptions": 0, "completed_outages": 0,
                "mttr_numerator": 0})
            group["agents_total"] += 1
            if item.get("availability_percent") is not None:
                group["agents_measured"] += 1
                group["online_seconds"] += item["online_seconds"]
                group["observed_seconds"] += item["observed_seconds"]
                group["offline_seconds"] += item["offline_seconds"]
                group["interruptions"] += item["interruptions"]
                group["completed_outages"] += item["completed_outages"]
                if item.get("mttr_seconds") is not None:
                    group["mttr_numerator"] += item["mttr_seconds"] * item["completed_outages"]
        sites = []
        for group in sorted(grouped.values(), key=lambda x: x["site_name"].casefold()):
            observed = group.pop("observed_seconds")
            online = group.pop("online_seconds")
            mttr_numerator = group.pop("mttr_numerator")
            completed = group["completed_outages"]
            group["availability_percent"] = round(online * 100.0 / observed, 2) if observed else None
            group["mttr_seconds"] = round(mttr_numerator / completed) if completed else None
            group["observed_seconds"] = observed
            sites.append(group)
        return {"hours": hours, "sites": sites, "generated_at": data["generated_at"],
                "coverage_note": data["coverage_note"]}

    @router.get("/admin/agents/sites/availability.csv")
    def export_site_availability(hours: int = 168, user=Depends(get_current_user)):
        data = site_availability(hours=hours, user=user)
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["site_name", "agents_total", "agents_measured", "availability_percent",
                         "offline_seconds", "interruptions", "completed_outages", "mttr_seconds", "observed_seconds"])
        def safe_site(value):
            return "'" + value if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")) else value
        for item in data["sites"]:
            writer.writerow([safe_site(item.get(key)) for key in (
                "site_name", "agents_total", "agents_measured", "availability_percent",
                "offline_seconds", "interruptions", "completed_outages", "mttr_seconds", "observed_seconds")])
        return Response(content="\ufeff" + output.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="netcontrol-sites-availability-{hours}h.csv"'})

    @router.get("/admin/agents/status-history")
    def agent_status_history(hours: int = 168, limit: int = 200, agent_id: str | None = None,
                             user=Depends(get_current_user)):
        """Return tenant-scoped connection transitions for the availability timeline."""
        admin(user)
        if hours < 1 or hours > 720:
            raise HTTPException(422, "hours must be between 1 and 720")
        if limit < 1 or limit > 500:
            raise HTTPException(422, "limit must be between 1 and 500")
        cutoff = (datetime.now(timezone.utc).timestamp() - hours * 3600)
        cutoff_iso = datetime.fromtimestamp(cutoff, timezone.utc).isoformat()
        sql = """SELECT e.id,e.agent_id,a.name AS agent_name,e.previous_status,e.status,
                        e.event_type,e.occurred_at
                 FROM agent_status_events e JOIN local_agents a ON a.id=e.agent_id
                 WHERE e.tenant_id=? AND e.occurred_at>=?"""
        params: list[object] = [user["tenant_id"], cutoff_iso]
        if agent_id:
            sql += " AND e.agent_id=?"
            params.append(agent_id)
        sql += " ORDER BY e.occurred_at DESC LIMIT ?"
        params.append(limit)
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(sql, params).fetchall()
        return {"items": [dict(row) for row in rows], "hours": hours,
                "limit": limit, "generated_at": datetime.now(timezone.utc).isoformat()}

    @router.get("/admin/agents/availability")
    def agent_availability(hours: int = 168, agent_id: str | None = None,
                           user=Depends(get_current_user)):
        """Return observed availability, downtime and MTTR for this tenant."""
        admin(user)
        if hours < 1 or hours > 720:
            raise HTTPException(422, "hours must be between 1 and 720")
        now = datetime.now(timezone.utc)
        cutoff = datetime.fromtimestamp(now.timestamp() - hours * 3600, timezone.utc)
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            sweep_agent_status(db, user["tenant_id"])
            sql = "SELECT id,name,site_name,active,status FROM local_agents WHERE tenant_id=?"
            params: list[object] = [user["tenant_id"]]
            if agent_id:
                sql += " AND id=?"
                params.append(agent_id)
            sql += " ORDER BY name COLLATE NOCASE"
            agents = [dict(row) for row in db.execute(sql, params).fetchall()]
            if not agents:
                if agent_id:
                    raise HTTPException(404, "Agent not found")
                return {"hours": hours, "items": [], "generated_at": now.isoformat(),
                        "coverage_note": "Metrics begin at the first recorded event."}
            events = db.execute(
                "SELECT agent_id,event_type,status,occurred_at FROM agent_status_events "
                "WHERE tenant_id=? ORDER BY occurred_at", (user["tenant_id"],)
            ).fetchall()
        grouped: dict[str, list[dict]] = {item["id"]: [] for item in agents}
        for event in events:
            if event["agent_id"] in grouped:
                grouped[event["agent_id"]].append(dict(event))
        items = [_agent_availability(agent, grouped[agent["id"]], cutoff, now)
                 for agent in agents]
        measured = [item for item in items if item["availability_percent"] is not None]
        completed_outages = sum(x["completed_outages"] for x in measured)
        mttr_total = sum((x["mttr_seconds"] or 0) * x["completed_outages"] for x in measured)
        observed_total = sum(x["observed_seconds"] for x in measured)
        summary = {
            "agents_total": len(items), "agents_measured": len(measured),
            "availability_percent": round(sum(x["online_seconds"] for x in measured) * 100.0 /
                                           observed_total, 2) if observed_total else None,
            "offline_seconds": sum(x["offline_seconds"] for x in measured),
            "interruptions": sum(x["interruptions"] for x in measured),
            "completed_outages": completed_outages,
            "mttr_seconds": round(mttr_total / completed_outages) if completed_outages else None,
        }
        return {"hours": hours, "summary": summary, "items": items,
                "generated_at": now.isoformat(),
                "coverage_note": "Coverage starts at the first recorded event; no earlier availability is inferred."}

    @router.get("/admin/agents/availability.csv")
    def export_agent_availability(hours: int = 168, agent_id: str | None = None,
                                  user=Depends(get_current_user)):
        data = agent_availability(hours=hours, agent_id=agent_id, user=user)
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["agent_id", "agent_name", "availability_percent", "online_seconds",
                         "offline_seconds", "observed_seconds", "interruptions",
                         "completed_outages", "mttr_seconds", "coverage_start", "coverage_end"])
        def safe_cell(value):
            if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
                return "'" + value
            return value
        for item in data["items"]:
            writer.writerow([safe_cell(item.get(key)) for key in (
                "agent_id", "agent_name", "availability_percent", "online_seconds",
                "offline_seconds", "observed_seconds", "interruptions",
                "completed_outages", "mttr_seconds", "coverage_start", "coverage_end")])
        return Response(content="\ufeff" + output.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="netcontrol-agent-availability-{hours}h.csv"'})

    @router.get("/admin/agents/{agent_id}/diagnostics")
    def agent_diagnostics(agent_id: str, user=Depends(get_current_user)):
        """Return a tenant-scoped, read-only operational snapshot for one agent."""
        admin(user)
        now = datetime.now(timezone.utc)
        timeout = timeout_seconds()
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            sweep_agent_status(db, user["tenant_id"])
            agent = db.execute(
                """SELECT id,name,active,last_seen,last_sequence,agent_version,created_at,
                   status,status_changed_at FROM local_agents WHERE id=? AND tenant_id=?""",
                (agent_id, user["tenant_id"]),
            ).fetchone()
            if agent is None:
                raise HTTPException(404, "Agent not found")
            device_count = db.execute(
                "SELECT COUNT(*) FROM agent_devices WHERE agent_id=? AND tenant_id=?",
                (agent_id, user["tenant_id"]),
            ).fetchone()[0]
            recent_devices = db.execute(
                """SELECT mac_address,ip_address,interface,manufacturer,last_seen
                   FROM agent_devices WHERE agent_id=? AND tenant_id=?
                   ORDER BY last_seen DESC LIMIT 10""",
                (agent_id, user["tenant_id"]),
            ).fetchall()
            event_count = db.execute(
                "SELECT COUNT(*) FROM agent_device_events WHERE agent_id=? AND tenant_id=?",
                (agent_id, user["tenant_id"]),
            ).fetchone()[0]
            open_alert_count = db.execute(
                "SELECT COUNT(*) FROM alerts WHERE tenant_id=? AND category='agent' AND status='open' AND source_event_id LIKE ?",
                (user["tenant_id"], f"%{agent_id}%"),
            ).fetchone()[0]
        item = dict(agent)
        age_seconds = None
        if item["last_seen"]:
            try:
                seen = datetime.fromisoformat(item["last_seen"])
                if seen.tzinfo is None:
                    seen = seen.replace(tzinfo=timezone.utc)
                age_seconds = max(0, int((now - seen).total_seconds()))
            except (TypeError, ValueError):
                pass
        return {
            "agent": item,
            "heartbeat": {
                "last_seen_age_seconds": age_seconds,
                "timeout_seconds": timeout,
                "within_timeout": age_seconds is not None and age_seconds <= timeout,
                "sequence": item["last_sequence"],
            },
            "inventory": {
                "known_devices": device_count,
                "discovery_events": event_count,
                "recent_devices": [dict(row) for row in recent_devices],
            },
            "alerts": {"open_agent_alerts": open_alert_count},
            "diagnostic_at": now.isoformat(),
        }

    @router.patch("/admin/agents/{agent_id}/revoke")
    def revoke_agent(agent_id: str, user=Depends(get_current_user)):
        admin(user)
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT status FROM local_agents WHERE id=? AND tenant_id=?", (agent_id,user["tenant_id"])).fetchone()
            if not row: raise HTTPException(404, "Agent not found")
            cur = db.execute("UPDATE local_agents SET active=0 WHERE id=? AND tenant_id=?", (agent_id,user["tenant_id"]))
            if cur.rowcount:
                now_iso = datetime.now(timezone.utc).isoformat()
                db.execute("""INSERT INTO agent_status_events
                    (id,tenant_id,agent_id,previous_status,status,event_type,occurred_at)
                    VALUES(?,?,?,?,?,?,?)""",
                    (str(uuid.uuid4()), user["tenant_id"], agent_id, row["status"],
                     "inactive", "agent_disabled", now_iso))
        if not cur.rowcount: raise HTTPException(404, "Agent not found")
        return {"id": agent_id, "active": False}
    @router.post("/agents/heartbeat")
    def heartbeat(body: Heartbeat, authorization: str = Header(default="")):
        if not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "Agent bearer secret required")
        supplied = hashlib.sha256(authorization[7:].strip().encode()).hexdigest()
        now = int(time.time())
        if abs(now - body.sent_at) > 300:
            raise HTTPException(401, "Heartbeat timestamp outside allowed window")
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT id,tenant_id,active,token_hash,last_sequence,status FROM local_agents WHERE id=?", (body.agent_id,)).fetchone()
            if not row or not row["active"] or not secrets.compare_digest(row["token_hash"], supplied):
                raise HTTPException(401, "Invalid or revoked agent credentials")
            if body.sequence <= row["last_sequence"]:
                raise HTTPException(409, "Heartbeat sequence must increase")
            heartbeat_at = datetime.now(timezone.utc).isoformat()
            if row["status"] != "online":
                event_type = "connection_restored" if row["status"] == "offline" else "first_connection"
                db.execute("""INSERT INTO agent_status_events
                    (id,tenant_id,agent_id,previous_status,status,event_type,occurred_at)
                    VALUES(?,?,?,?,?,?,?)""",
                    (str(uuid.uuid4()), row["tenant_id"], body.agent_id, row["status"],
                     "online", event_type, heartbeat_at))
            if row["status"] == "offline":
                add_agent_alert(db, row["tenant_id"], body.agent_id, "recovered", heartbeat_at)
            db.execute("UPDATE local_agents SET last_seen=?,last_sequence=?,agent_version=?,status='online',status_changed_at=? WHERE id=?",
                (heartbeat_at, body.sequence, body.version, heartbeat_at, body.agent_id))
        return {"accepted": True, "agent_id": body.agent_id, "sequence": body.sequence, "status": "online"}
    @router.post("/agents/discovery")
    def discovery(body: DiscoveryReport, authorization: str = Header(default="")):
        if not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "Agent bearer secret required")
        supplied = hashlib.sha256(authorization[7:].strip().encode()).hexdigest()
        now_epoch = int(time.time())
        if abs(now_epoch - body.sent_at) > 300:
            raise HTTPException(401, "Discovery timestamp outside allowed window")
        now_iso = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            agent = db.execute("SELECT tenant_id,active,token_hash,last_sequence,name FROM local_agents WHERE id=?", (body.agent_id,)).fetchone()
            if not agent or not agent["active"] or not secrets.compare_digest(agent["token_hash"], supplied):
                raise HTTPException(401, "Invalid or revoked agent credentials")
            if body.sequence <= agent["last_sequence"]:
                raise HTTPException(409, "Discovery sequence must increase")
            for device in body.devices:
                existing = db.execute(
                    "SELECT ip_address FROM agent_devices WHERE agent_id=? AND mac_address=?",
                    (body.agent_id, device.mac_address)).fetchone()
                current_ip = str(device.ip_address)
                if existing is None or existing["ip_address"] != current_ip:
                    db.execute("""INSERT INTO agent_device_ip_history
                        (id,tenant_id,agent_id,mac_address,previous_ip,ip_address,interface,source,observed_at)
                        VALUES(?,?,?,?,?,?,?,?,?)""",
                        (str(uuid.uuid4()), agent["tenant_id"], body.agent_id, device.mac_address,
                         existing["ip_address"] if existing else None, current_ip,
                         device.interface, device.source, now_iso))
                db.execute("""INSERT INTO agent_devices(agent_id,tenant_id,mac_address,ip_address,interface,source,manufacturer,first_seen,last_seen)
                    VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(agent_id,mac_address) DO UPDATE SET
                    ip_address=excluded.ip_address,interface=excluded.interface,source=excluded.source,
                    manufacturer=excluded.manufacturer,last_seen=excluded.last_seen""",
                    (body.agent_id, agent["tenant_id"], device.mac_address, current_ip, device.interface, device.source, lookup_mac_vendor(device.mac_address), now_iso, now_iso))
                if device.rx_bytes is not None and device.tx_bytes is not None:
                    db.execute("""INSERT INTO agent_device_traffic_samples
                        (id,tenant_id,agent_id,mac_address,rx_bytes,tx_bytes,observed_at)
                        VALUES(?,?,?,?,?,?,?)""",
                        (str(uuid.uuid4()), agent["tenant_id"], body.agent_id, device.mac_address,
                         device.rx_bytes, device.tx_bytes, now_iso))
                if existing is None:
                    event_id = str(uuid.uuid4())
                    db.execute("""INSERT OR IGNORE INTO agent_device_events
                        (id,tenant_id,agent_id,mac_address,ip_address,event_type,created_at)
                        VALUES(?,?,?,?,?,?,?)""",
                        (event_id, agent["tenant_id"], body.agent_id, device.mac_address,
                         current_ip, "new_device", now_iso))
                    db.execute("""INSERT OR IGNORE INTO alerts
                        (id,tenant_id,source_event_id,category,severity,title,message,status,created_at)
                        VALUES(?,?,?,?,?,?,?,?,?)""",
                        (str(uuid.uuid4()), agent["tenant_id"], event_id, "inventory", "info",
                         "Nouvel appareil détecté",
                         f"Un appareil {device.mac_address} ({current_ip}) a été découvert sur l'agent {agent['name']}.",
                         "open", now_iso))
                elif existing["ip_address"] != current_ip:
                    # Each actual address transition gets one alert; repeated reports
                    # of the same address are suppressed by the comparison above.
                    transition_id = str(uuid.uuid4())
                    db.execute("""INSERT INTO alerts
                        (id,tenant_id,source_event_id,category,severity,title,message,status,created_at)
                        VALUES(?,?,?,?,?,?,?,?,?)""",
                        (str(uuid.uuid4()), agent["tenant_id"], transition_id, "inventory", "warning",
                         "Adresse IP modifiée",
                         f"L'appareil {device.mac_address} sur l'agent {agent['name']} est passé de {existing['ip_address']} à {current_ip}.",
                         "open", now_iso))
            db.execute("UPDATE local_agents SET last_seen=?,last_sequence=? WHERE id=?", (now_iso, body.sequence, body.agent_id))
        return {"accepted": True, "agent_id": body.agent_id, "devices_received": len(body.devices)}

    @router.post("/agents/diagnostics")
    def receive_agent_diagnostics(body: AgentDiagnosticsReport, authorization: str = Header(default="")):
        if not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "Agent bearer secret required")
        supplied = hashlib.sha256(authorization[7:].strip().encode()).hexdigest()
        if abs(int(time.time()) - body.sent_at) > 300:
            raise HTTPException(401, "Diagnostics timestamp outside allowed window")
        now_iso = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            agent = db.execute("SELECT tenant_id,active,token_hash,last_sequence FROM local_agents WHERE id=?",
                               (body.agent_id,)).fetchone()
            if not agent or not agent["active"] or not secrets.compare_digest(agent["token_hash"], supplied):
                raise HTTPException(401, "Invalid or revoked agent credentials")
            if body.sequence <= agent["last_sequence"]:
                raise HTTPException(409, "Diagnostics sequence must increase")
            payload = body.diagnostics
            db.execute("""INSERT INTO agent_diagnostics_snapshots(agent_id,tenant_id,sequence,collected_at,payload_json)
                VALUES(?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET tenant_id=excluded.tenant_id,
                sequence=excluded.sequence,collected_at=excluded.collected_at,payload_json=excluded.payload_json""",
                (body.agent_id, agent["tenant_id"], body.sequence, now_iso,
                 json.dumps(payload, ensure_ascii=False, separators=(",", ":"))))
            db.execute("UPDATE local_agents SET last_seen=?,last_sequence=?,status='online',status_changed_at=? WHERE id=?",
                       (now_iso, body.sequence, now_iso, body.agent_id))
        return {"accepted": True, "agent_id": body.agent_id, "sequence": body.sequence,
                "collected_at": now_iso, "stored": True}

    @router.get("/admin/agents/{agent_id}/network-snapshot")
    def get_agent_network_snapshot(agent_id: str, user=Depends(get_current_user)):
        admin(user)
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("""SELECT s.sequence,s.collected_at,s.payload_json,a.name,a.site_name
                FROM agent_diagnostics_snapshots s JOIN local_agents a ON a.id=s.agent_id
                WHERE s.agent_id=? AND s.tenant_id=? AND a.tenant_id=?""",
                (agent_id, user["tenant_id"], user["tenant_id"])).fetchone()
        if row is None:
            # Distinguish an existing agent without a snapshot from an unknown tenant resource.
            with sqlite3.connect(db_path) as db:
                exists = db.execute("SELECT 1 FROM local_agents WHERE id=? AND tenant_id=?",
                                    (agent_id, user["tenant_id"])).fetchone()
            if not exists:
                raise HTTPException(404, "Agent not found")
            return {"agent_id": agent_id, "snapshot": None, "collected_at": None}
        return {"agent_id": agent_id, "agent_name": row["name"], "site_name": row["site_name"],
                "sequence": row["sequence"], "collected_at": row["collected_at"],
                "snapshot": json.loads(row["payload_json"])}

    @router.get("/admin/agents/events")
    def list_device_events(user=Depends(get_current_user)):
        admin(user)
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("""SELECT e.id,e.agent_id,a.name AS agent_name,e.mac_address,
                e.ip_address,e.event_type,e.created_at FROM agent_device_events e
                JOIN local_agents a ON a.id=e.agent_id
                WHERE e.tenant_id=? ORDER BY e.created_at DESC LIMIT 100""",
                (user["tenant_id"],)).fetchall()
        return {"items": [dict(row) for row in rows]}

    @router.get("/admin/alerts")
    def list_alerts(status: str = "all", limit: int = 100, user=Depends(get_current_user)):
        admin(user)
        if status not in {"all", "open", "acknowledged"}:
            raise HTTPException(422, "Invalid alert status")
        if limit < 1 or limit > 200:
            raise HTTPException(422, "limit must be between 1 and 200")
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            sweep_agent_status(db, user["tenant_id"])
            if status == "all":
                rows = db.execute("""SELECT id,category,severity,title,message,status,created_at,
                    acknowledged_at,acknowledged_by FROM alerts WHERE tenant_id=?
                    ORDER BY created_at DESC LIMIT ?""", (user["tenant_id"], limit)).fetchall()
            else:
                rows = db.execute("""SELECT id,category,severity,title,message,status,created_at,
                    acknowledged_at,acknowledged_by FROM alerts WHERE tenant_id=? AND status=?
                    ORDER BY created_at DESC LIMIT ?""", (user["tenant_id"], status, limit)).fetchall()
            total_open = db.execute("SELECT COUNT(*) FROM alerts WHERE tenant_id=? AND status='open'",
                                     (user["tenant_id"],)).fetchone()[0]
        return {"items": [dict(row) for row in rows], "open_count": total_open}

    @router.patch("/admin/alerts/{alert_id}/acknowledge")
    def acknowledge_alert(alert_id: str, user=Depends(get_current_user)):
        admin(user)
        now = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(db_path) as db:
            cur = db.execute("""UPDATE alerts SET status='acknowledged',acknowledged_at=?,
                acknowledged_by=? WHERE id=? AND tenant_id=? AND status='open'""",
                (now, user["id"], alert_id, user["tenant_id"]))
            if cur.rowcount == 0:
                exists = db.execute("SELECT 1 FROM alerts WHERE id=? AND tenant_id=?",
                                    (alert_id, user["tenant_id"])).fetchone()
                if not exists:
                    raise HTTPException(404, "Alert not found")
                return {"id": alert_id, "status": "acknowledged"}
        return {"id": alert_id, "status": "acknowledged", "acknowledged_at": now}

    @router.get("/admin/agents/{agent_id}/devices/{mac_address}/usage")
    def discovered_device_usage(agent_id: str, mac_address: str, hours: int = 24,
                                user=Depends(get_current_user)):
        """Return measured traffic deltas from authenticated agent counter samples.

        Counters are cumulative byte counters supplied by a compatible collector;
        neighbor-table discovery alone does not provide traffic measurements.
        """
        admin(user)
        if hours < 1 or hours > 720:
            raise HTTPException(422, "hours must be between 1 and 720")
        normalized = mac_address.lower().replace("-", ":")
        import re
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", normalized):
            raise HTTPException(422, "Invalid MAC address")
        cutoff = datetime.now(timezone.utc).timestamp() - hours * 3600
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            exists = db.execute("SELECT 1 FROM agent_devices WHERE agent_id=? AND tenant_id=? AND mac_address=?",
                                (agent_id, user["tenant_id"], normalized)).fetchone()
            if not exists:
                raise HTTPException(404, "Discovered device not found")
            rows = db.execute("""SELECT rx_bytes,tx_bytes,observed_at FROM agent_device_traffic_samples
                WHERE agent_id=? AND tenant_id=? AND mac_address=? ORDER BY observed_at ASC""",
                (agent_id, user["tenant_id"], normalized)).fetchall()
        samples = []
        for row in rows:
            try:
                stamp = datetime.fromisoformat(row["observed_at"]).timestamp()
            except (TypeError, ValueError):
                continue
            samples.append((stamp, int(row["rx_bytes"]), int(row["tx_bytes"]), row["observed_at"]))
        received = sent = measured_intervals = 0
        previous = None
        first_in_period = last_in_period = None
        latest_sample = samples[-1] if samples else None
        for sample in samples:
            if sample[0] >= cutoff:
                if first_in_period is None:
                    first_in_period = sample[3]
                last_in_period = sample[3]
                if previous is not None:
                    # A counter reset/wrap is treated as a fresh counter epoch.
                    received += sample[1] - previous[1] if sample[1] >= previous[1] else sample[1]
                    sent += sample[2] - previous[2] if sample[2] >= previous[2] else sample[2]
                    measured_intervals += 1
            previous = sample
        now_epoch = datetime.now(timezone.utc).timestamp()
        latest_sample_age = max(0, int(now_epoch - latest_sample[0])) if latest_sample else None
        freshness = ("unavailable" if latest_sample is None else
                     "fresh" if latest_sample_age <= 300 else "stale")
        return {"agent_id": agent_id, "mac_address": normalized, "period_hours": hours,
                "measurement_status": "measured" if measured_intervals else "insufficient_samples",
                "freshness": freshness, "latest_sample_at": latest_sample[3] if latest_sample else None,
                "latest_sample_age_seconds": latest_sample_age,
                "received_bytes": received, "sent_bytes": sent, "total_bytes": received + sent,
                "samples_in_period": sum(1 for sample in samples if sample[0] >= cutoff),
                "measured_intervals": measured_intervals, "measured_from": first_in_period,
                "measured_to": last_in_period,
                "note": "Traffic is calculated from cumulative counters reported by a compatible collector; neighbor discovery alone does not measure usage. Sample freshness is fresh up to 300 seconds; older samples are stale."}

    @router.get("/admin/agents/{agent_id}/devices/{mac_address}/ip-history")
    def discovered_device_ip_history(agent_id: str, mac_address: str, limit: int = 100,
                                     user=Depends(get_current_user)):
        admin(user)
        if limit < 1 or limit > 500:
            raise HTTPException(422, "limit must be between 1 and 500")
        normalized = mac_address.lower().replace("-", ":")
        import re
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", normalized):
            raise HTTPException(422, "Invalid MAC address")
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            exists = db.execute("SELECT 1 FROM agent_devices WHERE agent_id=? AND tenant_id=? AND mac_address=?",
                                (agent_id, user["tenant_id"], normalized)).fetchone()
            if not exists:
                raise HTTPException(404, "Discovered device not found")
            rows = db.execute("""SELECT previous_ip,ip_address,interface,source,observed_at
                FROM agent_device_ip_history WHERE agent_id=? AND tenant_id=? AND mac_address=?
                ORDER BY observed_at DESC LIMIT ?""",
                (agent_id, user["tenant_id"], normalized, limit)).fetchall()
        return {"agent_id": agent_id, "mac_address": normalized,
                "items": [dict(row) for row in rows]}

    @router.get("/admin/agents/devices")
    def list_discovered_devices(user=Depends(get_current_user)):
        admin(user)
        with sqlite3.connect(db_path) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("""SELECT d.agent_id,a.name AS agent_name,d.mac_address,d.ip_address,d.interface,
                d.source,d.manufacturer,d.router_id,d.device_type,d.first_seen,d.last_seen FROM agent_devices d JOIN local_agents a ON a.id=d.agent_id
                WHERE d.tenant_id=? AND a.active=1 ORDER BY d.last_seen DESC""", (user["tenant_id"],)).fetchall()
        now = datetime.now(timezone.utc)
        items = []
        for row in rows:
            item = dict(row)
            try:
                last_seen = datetime.fromisoformat(item["last_seen"])
                if last_seen.tzinfo is None:
                    last_seen = last_seen.replace(tzinfo=timezone.utc)
                item["presence_state"] = "recent" if (now - last_seen).total_seconds() <= 300 else "not_seen_recently"
            except (TypeError, ValueError):
                item["presence_state"] = "unknown"
            items.append(item)
        router_options = []
        if router_registry is not None:
            router_options = [{"id": r["id"], "name": r["name"], "host": r.get("host", "")}
                              for r in router_registry.list_routers(user["tenant_id"])]
        return {"items": items, "routers": router_options,
                "presence_note": "not_seen_recently signifie uniquement que l'agent ne l'a pas rapporté depuis 5 minutes ; cela ne prouve pas une déconnexion."}

    @router.patch("/admin/agents/{agent_id}/devices/{mac_address}/classification")
    def classify_discovered_device(agent_id: str, mac_address: str, body: DeviceClassification,
                                   user=Depends(get_current_user)):
        """Save an explicit administrator classification; never infer device type from OUI."""
        admin(user)
        normalized = mac_address.lower().replace("-", ":")
        import re
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", normalized):
            raise HTTPException(422, "Invalid MAC address")
        with sqlite3.connect(db_path) as db:
            cur = db.execute("UPDATE agent_devices SET device_type=? WHERE agent_id=? AND tenant_id=? AND mac_address=?",
                             (body.device_type, agent_id, user["tenant_id"], normalized))
        if not cur.rowcount:
            raise HTTPException(404, "Discovered device not found")
        return {"agent_id": agent_id, "mac_address": normalized, "device_type": body.device_type,
                "classification_source": "administrator"}

    @router.patch("/admin/agents/{agent_id}/devices/{mac_address}/router")
    def assign_device_router(agent_id: str, mac_address: str, body: DeviceRouterAssignment,
                             user=Depends(get_current_user)):
        """Assign a router to exactly one agent/MAC inventory record."""
        admin(user)
        normalized = mac_address.lower().replace("-", ":")
        import re
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", normalized):
            raise HTTPException(422, "Invalid MAC address")
        if body.router_id is not None:
            if router_registry is None:
                raise HTTPException(503, "Router registry unavailable")
            try:
                router_registry.get_router(user["tenant_id"], body.router_id)
            except RouterNotFound:
                raise HTTPException(404, "Router not found in this organization")
        with sqlite3.connect(db_path) as db:
            cur = db.execute("""UPDATE agent_devices SET router_id=?
                WHERE agent_id=? AND tenant_id=? AND mac_address=?""",
                (body.router_id, agent_id, user["tenant_id"], normalized))
        if not cur.rowcount:
            raise HTTPException(404, "Discovered device not found")
        return {"agent_id": agent_id, "mac_address": normalized, "router_id": body.router_id}

    return router
