"""Simple async polling loop; embed in the host app lifespan or run as a worker."""
from __future__ import annotations
import asyncio, logging
from typing import Any, Callable
from .monitoring import collect_router_sample

log=logging.getLogger(__name__)
class MonitoringWorker:
    def __init__(self, *, registry, sample_store, alert_store, interval_seconds:int=60,
                 collector:Callable[...,dict]=collect_router_sample,
                 agent_sweeper:Callable[[],int] | None=None):
        if interval_seconds<15: raise ValueError('Polling interval must be at least 15 seconds')
        self.registry=registry; self.samples=sample_store; self.alerts=alert_store
        self.interval=interval_seconds; self.collector=collector; self.agent_sweeper=agent_sweeper
        self._task=None; self._stopping=asyncio.Event()
    async def poll_once(self)->int:
        count=0
        if self.agent_sweeper is not None:
            try:
                await asyncio.to_thread(self.agent_sweeper)
            except Exception:
                log.exception('Agent heartbeat sweep failed')
        # Registry enumeration is explicit per tenant; host application should supply tenant IDs.
        try:
            tenants=getattr(self.registry,'list_tenant_ids',lambda:[])()
        except Exception:
            log.exception('Unable to enumerate tenants for monitoring')
            return count
        for tenant_id in tenants:
            try:
                routers=self.registry.list_routers(tenant_id)
            except Exception:
                log.exception('Unable to enumerate routers for tenant %s',tenant_id)
                continue
            for public_router in routers:
                try:
                    router=self.registry.get_router(tenant_id,public_router['id'],include_secret=True)
                    sample=await asyncio.to_thread(self.collector,tenant_id=tenant_id,router=router,password=router['password'])
                    self.samples.save(sample); self.alerts.evaluate(tenant_id,router['id'],sample); count+=1
                except Exception:
                    log.exception('Monitoring poll failed for router %s',public_router.get('id'))
        return count
    async def run(self):
        self._stopping.clear()
        while not self._stopping.is_set():
            await self.poll_once()
            try: await asyncio.wait_for(self._stopping.wait(),timeout=self.interval)
            except asyncio.TimeoutError: pass
    async def start(self):
        if self._task is None or self._task.done(): self._task=asyncio.create_task(self.run())
    async def stop(self):
        self._stopping.set()
        if self._task: await self._task; self._task=None
