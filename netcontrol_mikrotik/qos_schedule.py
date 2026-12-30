"""Tenant-scoped recurring QoS schedules and their background executor."""
from __future__ import annotations
import inspect, sqlite3, uuid
from datetime import datetime, timezone
from typing import Any, Callable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator
from starlette.concurrency import run_in_threadpool


def _valid_ip(value):
    if value.version != 4 or value.is_loopback or value.is_multicast or value.is_unspecified:
        raise ValueError("A valid unicast IPv4 address is required")
    return str(value)

class ScheduleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_ip: IPvAnyAddress
    days: list[int] = Field(min_length=1, max_length=7)
    start_time: str = Field(pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    end_time: str = Field(pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    timezone: str = Field(default="Africa/Kinshasa", min_length=1, max_length=64)
    active_download_mbps: float = Field(gt=0, le=100000)
    active_upload_mbps: float = Field(gt=0, le=100000)
    fallback_download_mbps: float = Field(gt=0, le=100000)
    fallback_upload_mbps: float = Field(gt=0, le=100000)

    @field_validator("device_ip")
    @classmethod
    def ip4(cls, v): return _valid_ip(v)

    @field_validator("days")
    @classmethod
    def valid_days(cls, v):
        if len(set(v)) != len(v) or any(day < 0 or day > 6 for day in v):
            raise ValueError("days must contain unique weekdays from 0 (Monday) to 6 (Sunday)")
        return sorted(v)

    @field_validator("timezone")
    @classmethod
    def valid_timezone(cls, v):
        try: ZoneInfo(v)
        except (ZoneInfoNotFoundError, ValueError) as exc: raise ValueError("Unknown IANA timezone") from exc
        return v

    @field_validator("end_time")
    @classmethod
    def daytime_only(cls, v, info):
        start = info.data.get("start_time")
        if start and v <= start: raise ValueError("end_time must be later than start_time; overnight schedules are not supported")
        return v

class QosScheduleStore:
    def __init__(self, db_path: str):
        self.db_path = str(db_path)
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS qos_schedules (
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, router_id TEXT NOT NULL,
              device_ip TEXT NOT NULL, days_json TEXT NOT NULL, start_time TEXT NOT NULL,
              end_time TEXT NOT NULL, timezone TEXT NOT NULL,
              active_down REAL NOT NULL, active_up REAL NOT NULL,
              fallback_down REAL NOT NULL, fallback_up REAL NOT NULL,
              enabled INTEGER NOT NULL DEFAULT 1, last_state TEXT, created_at TEXT NOT NULL,
              UNIQUE(tenant_id,router_id,device_ip))""")

    def _connect(self):
        db = sqlite3.connect(self.db_path, timeout=15); db.row_factory = sqlite3.Row
        return db

    def create(self, tenant_id: str, router_id: str, data: dict[str, Any]):
        sid = str(uuid.uuid4()); now = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            try:
                db.execute("""INSERT INTO qos_schedules(id,tenant_id,router_id,device_ip,days_json,start_time,end_time,timezone,active_down,active_up,fallback_down,fallback_up,created_at)
                  VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""", (sid,tenant_id,router_id,data["device_ip"],__import__('json').dumps(data["days"]),data["start_time"],data["end_time"],data["timezone"],data["active_download_mbps"],data["active_upload_mbps"],data["fallback_download_mbps"],data["fallback_upload_mbps"],now))
            except sqlite3.IntegrityError as exc: raise ValueError("A QoS schedule already exists for this device and router") from exc
        return self.get(tenant_id, sid)

    def get(self, tenant_id: str, schedule_id: str):
        with self._connect() as db: row = db.execute("SELECT * FROM qos_schedules WHERE tenant_id=? AND id=?",(tenant_id,schedule_id)).fetchone()
        return self._public(row) if row else None

    def list(self, tenant_id: str, router_id: str):
        with self._connect() as db: rows=db.execute("SELECT * FROM qos_schedules WHERE tenant_id=? AND router_id=? ORDER BY device_ip",(tenant_id,router_id)).fetchall()
        return [self._public(r) for r in rows]

    def delete(self, tenant_id: str, schedule_id: str):
        with self._connect() as db: cur=db.execute("DELETE FROM qos_schedules WHERE tenant_id=? AND id=?",(tenant_id,schedule_id))
        return cur.rowcount == 1

    def set_enabled(self, tenant_id: str, schedule_id: str, enabled: bool):
        with self._connect() as db: cur=db.execute("UPDATE qos_schedules SET enabled=?,last_state=NULL WHERE tenant_id=? AND id=?",(int(enabled),tenant_id,schedule_id))
        return cur.rowcount == 1

    def due(self):
        with self._connect() as db: rows=db.execute("SELECT * FROM qos_schedules WHERE enabled=1 ORDER BY tenant_id,router_id").fetchall()
        return [self._public(r) for r in rows]

    def record_state(self, schedule_id: str, state: str):
        with self._connect() as db: db.execute("UPDATE qos_schedules SET last_state=? WHERE id=?",(state,schedule_id))

    @staticmethod
    def _public(r):
        import json
        d=dict(r); d["days"]=json.loads(d.pop("days_json")); d["enabled"]=bool(d["enabled"])
        return d


def desired_state(schedule: dict[str, Any], now: datetime | None = None):
    local = (now or datetime.now(ZoneInfo(schedule["timezone"]))).astimezone(ZoneInfo(schedule["timezone"]))
    active = local.weekday() in schedule["days"] and schedule["start_time"] <= local.strftime("%H:%M") < schedule["end_time"]
    return ("active", schedule.get("active_down", schedule.get("active_download_mbps")), schedule.get("active_up", schedule.get("active_upload_mbps"))) if active else ("fallback", schedule.get("fallback_down", schedule.get("fallback_download_mbps")), schedule.get("fallback_up", schedule.get("fallback_upload_mbps")))

class QosScheduleWorker:
    def __init__(self, store: QosScheduleStore, resolve_connector: Callable, interval_seconds: int = 30):
        self.store=store; self.resolve_connector=resolve_connector; self.interval_seconds=max(15,int(interval_seconds)); self._task=None; self._stopping=False

    async def run_once(self, now: datetime | None = None):
        outcomes=[]
        for item in self.store.due():
            state, down, up = desired_state(item, now)
            if item.get("last_state") == state: continue
            connector = self.resolve_connector(item["tenant_id"], item["router_id"])
            if inspect.isawaitable(connector): connector=await connector
            if connector is None: outcomes.append({"id":item["id"],"success":False,"error":"router_unavailable"}); continue
            try:
                await run_in_threadpool(connector.set_bandwidth_limit,item["device_ip"],download_mbps=down,upload_mbps=up,comment=f"Scheduled QoS {state}")
                self.store.record_state(item["id"],state); outcomes.append({"id":item["id"],"success":True,"state":state})
            except Exception as exc:
                outcomes.append({"id":item["id"],"success":False,"error":str(exc)[:180]})
        return outcomes

    async def start(self):
        import asyncio
        if self._task is None: self._stopping=False; self._task=asyncio.create_task(self._loop())

    async def _loop(self):
        import asyncio
        while not self._stopping:
            try: await self.run_once()
            except Exception: pass
            await asyncio.sleep(self.interval_seconds)

    async def stop(self):
        if self._task:
            import asyncio
            self._stopping=True; self._task.cancel()
            try: await self._task
            except asyncio.CancelledError: pass
            self._task=None


def build_qos_schedule_router(*, store, get_tenant_context, get_current_user, authorize_action):
    import inspect
    router=APIRouter(prefix="/routers/{router_id}/qos/schedules",tags=["QoS schedules"])
    async def auth(router_id, tenant, user):
        tid=tenant.get("tenant_id") if isinstance(tenant,dict) else getattr(tenant,"tenant_id",None)
        if not tid: raise HTTPException(401,"Tenant context is missing")
        allowed=authorize_action(str(tid),router_id,"device.qos.manage",user)
        if inspect.isawaitable(allowed): allowed=await allowed
        if allowed is False: raise HTTPException(403,"Insufficient permission")
        return str(tid)
    @router.get("")
    async def list_schedules(router_id:str,tenant=Depends(get_tenant_context),user=Depends(get_current_user)):
        tid=await auth(router_id,tenant,user); return {"items":store.list(tid,router_id)}
    @router.post("",status_code=201)
    async def create_schedule(router_id:str,payload:ScheduleInput,tenant=Depends(get_tenant_context),user=Depends(get_current_user)):
        tid=await auth(router_id,tenant,user)
        try: return store.create(tid,router_id,payload.model_dump())
        except ValueError as exc: raise HTTPException(409,str(exc)) from exc
    @router.patch("/{schedule_id}/enabled")
    async def enable_schedule(router_id:str,schedule_id:str,enabled:bool,tenant=Depends(get_tenant_context),user=Depends(get_current_user)):
        tid=await auth(router_id,tenant,user)
        if not store.set_enabled(tid,schedule_id,enabled): raise HTTPException(404,"Schedule not found")
        return {"id":schedule_id,"enabled":enabled}
    @router.delete("/{schedule_id}",status_code=204)
    async def delete_schedule(router_id:str,schedule_id:str,tenant=Depends(get_tenant_context),user=Depends(get_current_user)):
        tid=await auth(router_id,tenant,user)
        if not store.delete(tid,schedule_id): raise HTTPException(404,"Schedule not found")
    return router
