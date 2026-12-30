"""FastAPI endpoints for tenant-scoped MikroTik monitoring."""
from __future__ import annotations
import inspect
from typing import Any, Callable
from fastapi import APIRouter, Depends, HTTPException, Query
from .registry import RouterRegistry, RouterNotFound
from .monitoring import MonitoringStore, collect_router_sample
from .traffic import TrafficAlertStore, derive_interface_rates

async def _resolve(value): return await value if inspect.isawaitable(value) else value

from pydantic import BaseModel, Field

class AlertRuleInput(BaseModel):
    metric: str
    operator: str
    threshold: float = Field(default=0, ge=0, le=1000000000000000)

def _tenant(ctx):
    value=ctx.get('tenant_id') if isinstance(ctx,dict) else getattr(ctx,'tenant_id',None)
    if not value: raise HTTPException(401,'Tenant context is missing')
    return str(value)

def _actor(user):
    if isinstance(user,dict): return str(user.get('id') or user.get('user_id') or '') or None
    return str(getattr(user,'id','') or '') or None

def build_monitoring_router(*, registry: RouterRegistry, store: MonitoringStore,
    get_tenant_context: Callable[...,Any], get_current_user: Callable[...,Any],
    authorize_action: Callable[[str,str,str,Any],Any], collector: Callable[...,dict]=collect_router_sample,
    alert_store: TrafficAlertStore | None = None):
    api=APIRouter(prefix='/routers',tags=['Router monitoring'])
    async def context(tenant, router_id, action, user):
        tid=_tenant(tenant)
        allowed=await _resolve(authorize_action(tid,router_id,action,user))
        if allowed is False: raise HTTPException(403,'Insufficient permission')
        try: router=registry.get_router(tid,router_id,include_secret=True)
        except RouterNotFound as exc: raise HTTPException(404,'Router not found') from exc
        return tid,router

    @api.post('/{router_id}/monitoring/poll')
    async def poll(router_id:str, tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        tid,router=await context(tenant,router_id,'router.monitor',user)
        sample=collector(tenant_id=tid,router=router,password=router['password'])
        store.save(sample)
        if alert_store: alert_store.evaluate(tid,router_id,sample)
        registry.record_audit(tenant_id=tid,router_id=router_id,actor_id=_actor(user),
            action='router.monitor',target=None,success=sample['status']=='online',
            detail='Monitoring sample collected' if sample['status']=='online' else 'Monitoring failed: '+str(sample.get('error') or 'unknown')[:250])
        return sample

    @api.get('/{router_id}/monitoring/history')
    async def history(router_id:str, limit:int=Query(100,ge=1,le=500),
        tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        tid,router=await context(tenant,router_id,'router.monitor.read',user)
        return {'items':store.history(tid,router_id,limit)}

    @api.get('/{router_id}/monitoring/traffic/usage')
    async def traffic_usage(router_id:str, date:str | None=None,
        tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        tid,_=await context(tenant,router_id,'router.monitor.read',user)
        if alert_store is None:
            raise HTTPException(503,'Traffic usage tracking is unavailable')
        if date is not None:
            from datetime import date as date_type
            try: date_type.fromisoformat(date)
            except ValueError as exc: raise HTTPException(422,'date must use YYYY-MM-DD') from exc
        return alert_store.daily_usage(tid,router_id,date)

    @api.get('/{router_id}/monitoring/traffic/devices/usage')
    async def device_traffic_usage(router_id:str, date:str | None=None,
        tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        tid,_=await context(tenant,router_id,'router.monitor.read',user)
        if alert_store is None:
            raise HTTPException(503,'Traffic usage tracking is unavailable')
        if date is not None:
            from datetime import date as date_type
            try: date_type.fromisoformat(date)
            except ValueError as exc: raise HTTPException(422,'date must use YYYY-MM-DD') from exc
        return {'date': date, 'items': alert_store.device_daily_usage(tid,router_id,date),
                'source': 'existing_routeros_simple_queues'}

    @api.get('/{router_id}/monitoring/traffic')
    async def traffic(router_id:str, limit:int=Query(100,ge=2,le=500),
        tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        tid,_=await context(tenant,router_id,'router.monitor.read',user)
        return {'items':derive_interface_rates(list(reversed(store.history(tid,router_id,limit))))}

    if alert_store is not None:
        @api.post('/{router_id}/monitoring/alerts/rules')
        async def create_alert_rule(router_id:str, body:AlertRuleInput,
            tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
            tid,_=await context(tenant,router_id,'router.monitor.configure',user)
            try: return alert_store.create_rule(tid,router_id,body.metric,body.operator,body.threshold)
            except ValueError as exc: raise HTTPException(422,str(exc)) from exc
        @api.get('/{router_id}/monitoring/alerts')
        async def alert_events(router_id:str, limit:int=Query(100,ge=1,le=500),
            tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
            tid,_=await context(tenant,router_id,'router.monitor.read',user)
            return {'items':alert_store.list_events(tid,router_id,limit)}
    return api
