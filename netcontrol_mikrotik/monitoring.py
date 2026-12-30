"""Tenant-scoped RouterOS monitoring snapshots and history."""
from __future__ import annotations
import json, socket, sqlite3, time, ipaddress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from .connector import MikroTikConnector, RouterOSConfig
from .registry import RouterRegistry, RouterNotFound


class MonitoringStore:
    def __init__(self, database_path: str | Path):
        self.database_path = str(database_path)
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS monitoring_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
                router_id TEXT NOT NULL, status TEXT NOT NULL, latency_ms REAL,
                identity TEXT, version TEXT, uptime TEXT, cpu_load REAL,
                free_memory INTEGER, total_memory INTEGER, interfaces_json TEXT NOT NULL,
                error TEXT, collected_at TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS ix_monitoring_tenant_router ON monitoring_samples(tenant_id,router_id,id DESC)")

    def _connect(self):
        db=sqlite3.connect(self.database_path, timeout=10); db.row_factory=sqlite3.Row; return db

    def save(self, sample: dict[str, Any]) -> int:
        with self._connect() as db:
            cur=db.execute("""INSERT INTO monitoring_samples
              (tenant_id,router_id,status,latency_ms,identity,version,uptime,cpu_load,free_memory,total_memory,interfaces_json,error,collected_at)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
              sample['tenant_id'],sample['router_id'],sample['status'],sample.get('latency_ms'),
              sample.get('identity'),sample.get('version'),sample.get('uptime'),sample.get('cpu_load'),
              sample.get('free_memory'),sample.get('total_memory'),json.dumps(sample.get('interfaces',[])),
              sample.get('error'),sample['collected_at']))
            return int(cur.lastrowid)

    def history(self, tenant_id: str, router_id: str, limit: int=100) -> list[dict[str,Any]]:
        limit=max(1,min(int(limit),500))
        with self._connect() as db:
            rows=db.execute("SELECT * FROM monitoring_samples WHERE tenant_id=? AND router_id=? ORDER BY id DESC LIMIT ?",(tenant_id,router_id,limit)).fetchall()
        out=[]
        for row in rows:
            item=dict(row); item['interfaces']=json.loads(item.pop('interfaces_json')); out.append(item)
        return out


def _first(value):
    if isinstance(value,list): return value[0] if value else {}
    return value if isinstance(value,dict) else {}


def collect_router_sample(*, tenant_id: str, router: dict[str,Any], password: str,
                          connector_factory: Callable[...,Any]=MikroTikConnector,
                          socket_create_connection: Callable[...,Any]=socket.create_connection) -> dict[str,Any]:
    """Collect read-only RouterOS metrics. Failures are stored as offline samples."""
    sample={'tenant_id':tenant_id,'router_id':router['id'],'status':'offline','latency_ms':None,
            'identity':None,'version':None,'uptime':None,'cpu_load':None,'free_memory':None,
            'total_memory':None,'interfaces':[],'device_queues':[],'error':None,
            'collected_at':datetime.now(timezone.utc).isoformat()}
    started=time.perf_counter()
    try:
        with socket_create_connection((router['host'],int(router['port'])),timeout=3): pass
        sample['latency_ms']=round((time.perf_counter()-started)*1000,2)
        config=RouterOSConfig(base_url=f"https://{router['host']}:{router['port']}",
            username=router['username'],password=password,
            verify_tls=router.get('tls_ca_file') or True)
        with connector_factory(config) as connector:
            health=connector.health()
            resource=_first(health.get('resource')); identity=_first(health.get('identity'))
            interfaces=connector._request('GET','interface')
            try:
                queues=connector._request('GET','queue/simple')
            except Exception:
                # Queue accounting is optional; interface monitoring remains available.
                queues=[]
            sample.update(status='online', identity=identity.get('name'),
                version=resource.get('version'), uptime=resource.get('uptime'),
                cpu_load=_number(resource.get('cpu-load')),
                free_memory=_integer(resource.get('free-memory')),
                total_memory=_integer(resource.get('total-memory')),
                interfaces=_normalize_interfaces(interfaces),
                device_queues=_normalize_device_queues(queues))
    except Exception as exc:
        # Never persist credentials or raw request headers in monitoring errors.
        sample['error']=str(exc).replace(password,'[REDACTED]')[:300]
    return sample


def _number(value):
    try: return float(value) if value is not None else None
    except (TypeError,ValueError): return None

def _integer(value):
    try: return int(value) if value is not None else None
    except (TypeError,ValueError): return None

def _normalize_interfaces(value):
    if not isinstance(value,list): return []
    result=[]
    for row in value[:256]:
        if not isinstance(row,dict): continue
        result.append({k:row.get(k) for k in ('name','type','running','disabled','mac-address','rx-byte','tx-byte') if k in row})
    return result


def _normalize_device_queues(value):
    """Normalize existing RouterOS simple-queue counters; never create queues."""
    if not isinstance(value, list):
        return []
    result = []
    for row in value[:1000]:
        if not isinstance(row, dict):
            continue
        name = str(row.get('name') or '')[:128]
        target = str(row.get('target') or '')[:128]
        raw = row.get('bytes')
        rx = tx = None
        try:
            if isinstance(raw, (list, tuple)) and len(raw) >= 2:
                rx, tx = int(raw[0]), int(raw[1])
            elif isinstance(raw, dict):
                rx, tx = int(raw.get('rx', 0)), int(raw.get('tx', 0))
            elif isinstance(raw, str) and '/' in raw:
                left, right = raw.split('/', 1)
                rx, tx = int(left.strip()), int(right.strip())
        except (TypeError, ValueError):
            continue
        try:
            network = ipaddress.ip_network(target, strict=False)
            if network.num_addresses != 1:
                continue  # A queue covering multiple hosts is not per-device accounting.
            target = str(network.network_address)
        except ValueError:
            continue
        if not name or rx < 0 or tx < 0:
            continue
        result.append({'name': name, 'target': target, 'rx_bytes': rx, 'tx_bytes': tx})
    return result
