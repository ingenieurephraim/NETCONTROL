"""Tenant-scoped dashboard aggregation endpoints for NETCONTROL."""
from __future__ import annotations
import inspect
from datetime import datetime
from typing import Any, Callable
from fastapi import APIRouter, Depends, HTTPException, Query
from .registry import RouterRegistry
from .monitoring import MonitoringStore
from .traffic import TrafficAlertStore

async def _resolve(value):
    return await value if inspect.isawaitable(value) else value

def _tenant(ctx):
    value = ctx.get('tenant_id') if isinstance(ctx, dict) else getattr(ctx, 'tenant_id', None)
    if not value:
        raise HTTPException(401, 'Tenant context is missing')
    return str(value)

def build_dashboard_router(*, registry: RouterRegistry, store: MonitoringStore,
    get_tenant_context: Callable[..., Any], get_current_user: Callable[..., Any],
    authorize_action: Callable[[str, str, str, Any], Any],
    alert_store: TrafficAlertStore | None = None):
    api = APIRouter(prefix='/dashboard', tags=['Dashboard'])

    async def visible_routers(tid, user):
        visible = []
        for router in registry.list_routers(tid):
            allowed = await _resolve(authorize_action(tid, router['id'], 'dashboard.read', user))
            if allowed is not False:
                visible.append(router)
        return visible

    @api.get('/overview')
    async def overview(tenant=Depends(get_tenant_context), user=Depends(get_current_user),
                       alert_limit: int = Query(10, ge=1, le=100)):
        tid = _tenant(tenant)
        routers = await visible_routers(tid, user)
        cards, alerts, latencies, cpus = [], [], [], []
        for router in routers:
            history = store.history(tid, router['id'], 1)
            latest = history[0] if history else None
            status = latest.get('status', 'unknown') if latest else 'unknown'
            if latest and status == 'online':
                if latest.get('latency_ms') is not None: latencies.append(float(latest['latency_ms']))
                if latest.get('cpu_load') is not None: cpus.append(float(latest['cpu_load']))
            cards.append({
                'id': router['id'], 'name': router['name'], 'host': router['host'],
                'status': status, 'latency_ms': latest.get('latency_ms') if latest else None,
                'cpu_load': latest.get('cpu_load') if latest else None,
                'identity': latest.get('identity') if latest else None,
                'version': latest.get('version') if latest else None,
                'uptime': latest.get('uptime') if latest else None,
                'collected_at': latest.get('collected_at') if latest else None,
                'error': latest.get('error') if latest else None,
            })
            if alert_store:
                alerts.extend(alert_store.list_events(tid, router['id'], alert_limit))
        alerts.sort(key=lambda e: e.get('created_at', ''), reverse=True)
        online = sum(1 for c in cards if c['status'] == 'online')
        offline = sum(1 for c in cards if c['status'] == 'offline')
        return {
            'tenant_id': tid,
            'generated_at': datetime.now().astimezone().isoformat(),
            'summary': {
                'routers_total': len(cards), 'routers_online': online,
                'routers_offline': offline,
                'routers_unknown': len(cards) - online - offline,
                'average_latency_ms': round(sum(latencies) / len(latencies), 2) if latencies else None,
                'average_cpu_load': round(sum(cpus) / len(cpus), 2) if cpus else None,
                'recent_alerts': len(alerts),
            },
            'routers': cards,
            'alerts': alerts[:alert_limit],
        }

    @api.get('/routers')
    async def router_cards(tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        data = await overview(tenant, user, 10)
        return {'items': data['routers']}

    @api.get('/alerts')
    async def recent_alerts(limit: int = Query(50, ge=1, le=200),
        tenant=Depends(get_tenant_context), user=Depends(get_current_user)):
        data = await overview(tenant, user, limit)
        return {'items': data['alerts']}

    return api
