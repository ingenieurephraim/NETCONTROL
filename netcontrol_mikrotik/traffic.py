"""Traffic rate derivation and tenant-scoped monitoring alerts."""
from __future__ import annotations
import json, sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

class TrafficAlertStore:
    def __init__(self, database_path: str | Path):
        self.path=str(database_path); Path(self.path).parent.mkdir(parents=True,exist_ok=True)
        with self._db() as db:
            db.executescript('''
            CREATE TABLE IF NOT EXISTS monitoring_alert_rules (
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, router_id TEXT NOT NULL,
              metric TEXT NOT NULL, operator TEXT NOT NULL, threshold REAL NOT NULL,
              enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_alert_rules ON monitoring_alert_rules(tenant_id,router_id,enabled);
            CREATE TABLE IF NOT EXISTS monitoring_alert_events (
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, router_id TEXT NOT NULL,
              rule_id INTEGER, metric TEXT NOT NULL, observed REAL, threshold REAL NOT NULL,
              message TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_alert_events ON monitoring_alert_events(tenant_id,router_id,id DESC);
            CREATE TABLE IF NOT EXISTS monitoring_daily_traffic (
              tenant_id TEXT NOT NULL, router_id TEXT NOT NULL, usage_date TEXT NOT NULL,
              bytes_total INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL,
              PRIMARY KEY(tenant_id,router_id,usage_date));
            CREATE TABLE IF NOT EXISTS monitoring_interface_counters (
              tenant_id TEXT NOT NULL, router_id TEXT NOT NULL, usage_date TEXT NOT NULL,
              interface TEXT NOT NULL, rx_bytes INTEGER NOT NULL, tx_bytes INTEGER NOT NULL,
              PRIMARY KEY(tenant_id,router_id,usage_date,interface));
            CREATE TABLE IF NOT EXISTS monitoring_device_daily_traffic (
              tenant_id TEXT NOT NULL, router_id TEXT NOT NULL, usage_date TEXT NOT NULL,
              queue_name TEXT NOT NULL, target TEXT NOT NULL, bytes_total INTEGER NOT NULL DEFAULT 0,
              updated_at TEXT NOT NULL, PRIMARY KEY(tenant_id,router_id,usage_date,queue_name));
            CREATE TABLE IF NOT EXISTS monitoring_device_queue_counters (
              tenant_id TEXT NOT NULL, router_id TEXT NOT NULL, usage_date TEXT NOT NULL,
              queue_name TEXT NOT NULL, rx_bytes INTEGER NOT NULL, tx_bytes INTEGER NOT NULL,
              PRIMARY KEY(tenant_id,router_id,usage_date,queue_name));
            CREATE TABLE IF NOT EXISTS monitoring_alert_state (
              tenant_id TEXT NOT NULL, router_id TEXT NOT NULL, rule_key INTEGER NOT NULL,
              active INTEGER NOT NULL DEFAULT 0, last_event_id INTEGER,
              updated_at TEXT NOT NULL, PRIMARY KEY(tenant_id,router_id,rule_key));
            ''')
    def _db(self):
        db=sqlite3.connect(self.path,timeout=10); db.row_factory=sqlite3.Row; return db
    def create_rule(self, tenant_id:str, router_id:str, metric:str, operator:str, threshold:float)->dict[str,Any]:
        if metric not in {'cpu_load','latency_ms','offline','daily_traffic_bytes'}: raise ValueError('Unsupported alert metric')
        if operator not in {'gt','gte','lt','lte','eq'}: raise ValueError('Unsupported operator')
        if metric=='offline' and operator not in {'eq'}: raise ValueError('offline supports eq only')
        if metric!='offline' and (threshold<0 or threshold>(1_000_000_000_000_000 if metric=='daily_traffic_bytes' else 1_000_000)): raise ValueError('Invalid threshold')
        now=datetime.now(timezone.utc).isoformat()
        with self._db() as db:
            cur=db.execute('INSERT INTO monitoring_alert_rules(tenant_id,router_id,metric,operator,threshold,created_at) VALUES(?,?,?,?,?,?)',(tenant_id,router_id,metric,operator,float(threshold),now))
            row=db.execute('SELECT * FROM monitoring_alert_rules WHERE id=?',(cur.lastrowid,)).fetchone(); return dict(row)
    def evaluate(self, tenant_id:str, router_id:str, sample:dict[str,Any])->list[dict[str,Any]]:
        """Create alerts on state transitions, not on every polling cycle.

        Router connectivity is monitored automatically. User-defined metric rules
        are edge-triggered and re-arm after the metric returns to normal.
        """
        now_dt=datetime.now(timezone.utc)
        now=now_dt.isoformat()
        with self._db() as db:
            usage = self._update_daily_traffic(db, tenant_id, router_id, sample, now_dt.date().isoformat())
            self._update_device_daily_traffic(db, tenant_id, router_id, sample, now_dt.date().isoformat(), now)
            rules=db.execute('SELECT * FROM monitoring_alert_rules WHERE tenant_id=? AND router_id=? AND enabled=1',(tenant_id,router_id)).fetchall()
            candidates=[] if any(r['metric']=='offline' for r in rules) else [{'id':-1,'metric':'offline','operator':'eq','threshold':1.0,'automatic':True}]
            candidates.extend(dict(r) for r in rules)
            events=[]
            for rule in candidates:
                metric=rule['metric']
                observed=(1.0 if sample.get('status')!='online' else 0.0) if metric=='offline' else (usage if metric=='daily_traffic_bytes' else sample.get(metric))
                if observed is None: continue
                threshold=float(rule['threshold']); op=rule['operator']
                hit={'gt':observed>threshold,'gte':observed>=threshold,'lt':observed<threshold,'lte':observed<=threshold,'eq':observed==threshold}[op]
                key=int(rule['id'])
                state=db.execute('SELECT active FROM monitoring_alert_state WHERE tenant_id=? AND router_id=? AND rule_key=?',(tenant_id,router_id,key)).fetchone()
                was_active=bool(state['active']) if state else False
                db.execute('INSERT INTO monitoring_alert_state(tenant_id,router_id,rule_key,active,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,router_id,rule_key) DO UPDATE SET active=excluded.active,updated_at=excluded.updated_at',(tenant_id,router_id,key,int(hit),now))
                if hit and not was_active:
                    msg=(f"Routeur indisponible: {sample.get('error') or 'aucune réponse'}"[:500] if metric=='offline' else f"{metric} {op} {threshold}; observed={observed}")
                    cur=db.execute('INSERT INTO monitoring_alert_events(tenant_id,router_id,rule_id,metric,observed,threshold,message,created_at) VALUES(?,?,?,?,?,?,?,?)',(tenant_id,router_id,None if rule.get('automatic') else key,metric,float(observed),threshold,msg,now))
                    row=db.execute('SELECT * FROM monitoring_alert_events WHERE id=?',(cur.lastrowid,)).fetchone()
                    events.append(dict(row))
            return events
    def _update_daily_traffic(self, db, tenant_id: str, router_id: str, sample: dict[str, Any], usage_date: str) -> int:
        """Accumulate RX+TX byte deltas from cumulative RouterOS interface counters.

        The first observation establishes a baseline. Counter resets are ignored rather
        than interpreted as negative traffic. Usage is UTC-calendar-day, per router.
        """
        if sample.get('status') != 'online':
            row = db.execute('SELECT bytes_total FROM monitoring_daily_traffic WHERE tenant_id=? AND router_id=? AND usage_date=?',
                             (tenant_id, router_id, usage_date)).fetchone()
            return int(row['bytes_total']) if row else 0
        delta_total = 0
        for iface in sample.get('interfaces', [])[:256]:
            name = str(iface.get('name') or '')[:128]
            if not name:
                continue
            try:
                rx, tx = max(0, int(iface.get('rx-byte', 0))), max(0, int(iface.get('tx-byte', 0)))
            except (TypeError, ValueError):
                continue
            previous = db.execute('SELECT rx_bytes,tx_bytes FROM monitoring_interface_counters WHERE tenant_id=? AND router_id=? AND usage_date=? AND interface=?',
                                  (tenant_id, router_id, usage_date, name)).fetchone()
            if previous:
                delta_total += max(0, rx-int(previous['rx_bytes'])) + max(0, tx-int(previous['tx_bytes']))
            db.execute('INSERT INTO monitoring_interface_counters(tenant_id,router_id,usage_date,interface,rx_bytes,tx_bytes) VALUES(?,?,?,?,?,?) '
                       'ON CONFLICT(tenant_id,router_id,usage_date,interface) DO UPDATE SET rx_bytes=excluded.rx_bytes,tx_bytes=excluded.tx_bytes',
                       (tenant_id, router_id, usage_date, name, rx, tx))
        db.execute('INSERT INTO monitoring_daily_traffic(tenant_id,router_id,usage_date,bytes_total,updated_at) VALUES(?,?,?,?,?) '
                   'ON CONFLICT(tenant_id,router_id,usage_date) DO UPDATE SET bytes_total=bytes_total+excluded.bytes_total,updated_at=excluded.updated_at',
                   (tenant_id, router_id, usage_date, delta_total, sample.get('collected_at') or datetime.now(timezone.utc).isoformat()))
        row=db.execute('SELECT bytes_total FROM monitoring_daily_traffic WHERE tenant_id=? AND router_id=? AND usage_date=?',
                       (tenant_id, router_id, usage_date)).fetchone()
        return int(row['bytes_total'])


    def _update_device_daily_traffic(self, db, tenant_id: str, router_id: str, sample: dict[str, Any], usage_date: str, now: str) -> None:
        """Accumulate per-existing-simple-queue counters, keyed by queue name and target."""
        if sample.get('status') != 'online':
            return
        for queue in sample.get('device_queues', [])[:1000]:
            name = str(queue.get('name') or '')[:128]
            target = str(queue.get('target') or '')[:128]
            try:
                rx, tx = max(0, int(queue.get('rx_bytes', 0))), max(0, int(queue.get('tx_bytes', 0)))
            except (TypeError, ValueError):
                continue
            if not name or not target:
                continue
            previous = db.execute('SELECT rx_bytes,tx_bytes FROM monitoring_device_queue_counters WHERE tenant_id=? AND router_id=? AND usage_date=? AND queue_name=?',
                                  (tenant_id, router_id, usage_date, name)).fetchone()
            delta = (max(0, rx-int(previous['rx_bytes'])) + max(0, tx-int(previous['tx_bytes']))) if previous else 0
            old_target = db.execute('SELECT target FROM monitoring_device_daily_traffic WHERE tenant_id=? AND router_id=? AND usage_date=? AND queue_name=?',
                                    (tenant_id, router_id, usage_date, name)).fetchone()
            if old_target and old_target['target'] != target:
                delta = 0
            db.execute('INSERT INTO monitoring_device_queue_counters(tenant_id,router_id,usage_date,queue_name,rx_bytes,tx_bytes) VALUES(?,?,?,?,?,?) '
                       'ON CONFLICT(tenant_id,router_id,usage_date,queue_name) DO UPDATE SET rx_bytes=excluded.rx_bytes,tx_bytes=excluded.tx_bytes',
                       (tenant_id, router_id, usage_date, name, rx, tx))
            db.execute('INSERT INTO monitoring_device_daily_traffic(tenant_id,router_id,usage_date,queue_name,target,bytes_total,updated_at) VALUES(?,?,?,?,?,?,?) '
                       'ON CONFLICT(tenant_id,router_id,usage_date,queue_name) DO UPDATE SET target=excluded.target,bytes_total=bytes_total+excluded.bytes_total,updated_at=excluded.updated_at',
                       (tenant_id, router_id, usage_date, name, target, delta, now))

    def device_daily_usage(self, tenant_id: str, router_id: str, usage_date: str | None = None) -> list[dict[str, Any]]:
        day = usage_date or datetime.now(timezone.utc).date().isoformat()
        with self._db() as db:
            rows = db.execute('SELECT queue_name,target,bytes_total,updated_at FROM monitoring_device_daily_traffic WHERE tenant_id=? AND router_id=? AND usage_date=? ORDER BY bytes_total DESC,queue_name',
                              (tenant_id, router_id, day)).fetchall()
        return [{'queue_name': r['queue_name'], 'target': r['target'], 'bytes_total': int(r['bytes_total']),
                 'megabytes': round(int(r['bytes_total'])/1024**2, 3),
                 'gigabytes': round(int(r['bytes_total'])/1024**3, 6), 'date': day, 'updated_at': r['updated_at']} for r in rows]

    def daily_usage(self, tenant_id: str, router_id: str, usage_date: str | None = None) -> dict[str, Any]:
        day = usage_date or datetime.now(timezone.utc).date().isoformat()
        with self._db() as db:
            row=db.execute('SELECT bytes_total,updated_at FROM monitoring_daily_traffic WHERE tenant_id=? AND router_id=? AND usage_date=?',
                           (tenant_id, router_id, day)).fetchone()
        return {'tenant_id': tenant_id, 'router_id': router_id, 'date': day,
                'bytes_total': int(row['bytes_total']) if row else 0,
                'megabytes': round((int(row['bytes_total']) if row else 0)/1024**2, 3),
                'gigabytes': round((int(row['bytes_total']) if row else 0)/1024**3, 6),
                'updated_at': row['updated_at'] if row else None}

    def list_events(self,tenant_id:str,router_id:str,limit:int=100)->list[dict[str,Any]]:
        with self._db() as db:
            return [dict(r) for r in db.execute('SELECT * FROM monitoring_alert_events WHERE tenant_id=? AND router_id=? ORDER BY id DESC LIMIT ?', (tenant_id,router_id,max(1,min(limit,500))))]

def derive_interface_rates(samples:list[dict[str,Any]])->list[dict[str,Any]]:
    """Return bps for each interface using adjacent counter snapshots; resets yield null."""
    ordered=sorted(samples,key=lambda x:x.get('collected_at',''))
    result=[]
    for prev,cur in zip(ordered,ordered[1:]):
        try: elapsed=(datetime.fromisoformat(cur['collected_at'])-datetime.fromisoformat(prev['collected_at'])).total_seconds()
        except (ValueError,TypeError,KeyError): continue
        if elapsed<=0: continue
        old={i.get('name'):i for i in prev.get('interfaces',[]) if i.get('name')}
        for iface in cur.get('interfaces',[]):
            name=iface.get('name'); before=old.get(name)
            if not before: continue
            row={'collected_at':cur['collected_at'],'interface':name}
            for key,label in [('rx-byte','rx_bps'),('tx-byte','tx_bps')]:
                try:
                    delta=int(iface[key])-int(before[key]); row[label]=round(delta*8/elapsed,2) if delta>=0 else None
                except (KeyError,TypeError,ValueError): row[label]=None
            result.append(row)
    return result
