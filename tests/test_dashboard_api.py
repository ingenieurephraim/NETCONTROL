import asyncio
from datetime import datetime, timezone
from fastapi import FastAPI
from fastapi.testclient import TestClient
from cryptography.fernet import Fernet
from netcontrol_mikrotik.registry import RouterRegistry
from netcontrol_mikrotik.monitoring import MonitoringStore
from netcontrol_mikrotik.traffic import TrafficAlertStore
from netcontrol_mikrotik.dashboard_api import build_dashboard_router


def test_dashboard_overview_is_tenant_scoped_and_permission_filtered(tmp_path):
    key = Fernet.generate_key()
    registry = RouterRegistry(tmp_path/'routers.db', key)
    store = MonitoringStore(tmp_path/'monitor.db')
    alerts = TrafficAlertStore(tmp_path/'alerts.db')
    a = registry.create_router(tenant_id='tenant-a', name='Edge A', host='10.0.0.1', port=8729, username='api', password='secret')
    registry.create_router(tenant_id='tenant-a', name='Hidden', host='10.0.0.2', port=8729, username='api', password='secret')
    registry.create_router(tenant_id='tenant-b', name='Other tenant', host='10.1.0.1', port=8729, username='api', password='secret')
    store.save({'tenant_id':'tenant-a','router_id':a['id'],'status':'online','latency_ms':12.5,'cpu_load':22,
        'interfaces':[],'collected_at':datetime.now(timezone.utc).isoformat()})
    alerts.create_rule('tenant-a', a['id'], 'cpu_load', 'gt', 10)
    alerts.evaluate('tenant-a', a['id'], {'status':'online','cpu_load':22})
    async def tenant(): return {'tenant_id':'tenant-a'}
    async def user(): return {'id':'u1'}
    async def authorize(tid, rid, action, usr): return rid != next(x['id'] for x in registry.list_routers(tid) if x['name']=='Hidden')
    app=FastAPI(); app.include_router(build_dashboard_router(registry=registry,store=store,alert_store=alerts,
        get_tenant_context=tenant,get_current_user=user,authorize_action=authorize))
    data=TestClient(app).get('/dashboard/overview').json()
    assert data['summary']['routers_total']==1
    assert data['summary']['routers_online']==1
    assert data['summary']['average_latency_ms']==12.5
    assert len(data['routers'])==1 and data['routers'][0]['name']=='Edge A'
    assert len(data['alerts'])==1
    assert data['alerts'][0]['tenant_id']=='tenant-a'


def test_dashboard_empty_tenant_has_null_averages(tmp_path):
    registry=RouterRegistry(tmp_path/'r.db',Fernet.generate_key()); store=MonitoringStore(tmp_path/'m.db')
    async def tenant(): return {'tenant_id':'empty'}
    async def user(): return {'id':'u'}
    async def allow(*args): return True
    app=FastAPI(); app.include_router(build_dashboard_router(registry=registry,store=store,
        get_tenant_context=tenant,get_current_user=user,authorize_action=allow))
    result=TestClient(app).get('/dashboard/overview').json()
    assert result['summary']['routers_total']==0
    assert result['summary']['average_latency_ms'] is None
