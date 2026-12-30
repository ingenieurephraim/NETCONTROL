from datetime import datetime, timezone
from fastapi import FastAPI
from fastapi.testclient import TestClient
from cryptography.fernet import Fernet
from netcontrol_mikrotik.registry import RouterRegistry
from netcontrol_mikrotik.monitoring import MonitoringStore
from netcontrol_mikrotik.traffic import TrafficAlertStore
from netcontrol_mikrotik.monitoring_api import build_monitoring_router


def test_daily_traffic_usage_endpoint_is_tenant_scoped(tmp_path):
    registry=RouterRegistry(tmp_path/'routers.db',Fernet.generate_key())
    router=registry.create_router(tenant_id='tenant-a',name='Edge',host='10.0.0.1',port=8729,username='api',password='secret')
    alerts=TrafficAlertStore(tmp_path/'alerts.db')
    now=datetime.now(timezone.utc)
    alerts.evaluate('tenant-a',router['id'],{'status':'online','collected_at':now.isoformat(),
        'interfaces':[{'name':'ether1','rx-byte':0,'tx-byte':0}]})
    alerts.evaluate('tenant-a',router['id'],{'status':'online','collected_at':now.isoformat(),
        'interfaces':[{'name':'ether1','rx-byte':2048,'tx-byte':2048}]})
    async def tenant(): return {'tenant_id':'tenant-a'}
    async def user(): return {'id':'admin'}
    async def allow(*args): return True
    app=FastAPI()
    app.include_router(build_monitoring_router(registry=registry,store=MonitoringStore(tmp_path/'samples.db'),
        alert_store=alerts,get_tenant_context=tenant,get_current_user=user,authorize_action=allow))
    client=TestClient(app)
    response=client.get(f"/routers/{router['id']}/monitoring/traffic/usage")
    assert response.status_code==200
    assert response.json()['bytes_total']==4096
    assert response.json()['tenant_id']=='tenant-a'
    assert client.get(f"/routers/{router['id']}/monitoring/traffic/usage?date=not-a-date").status_code==422


def test_per_device_traffic_usage_endpoint_is_tenant_scoped(tmp_path):
    registry=RouterRegistry(tmp_path/'routers.db',Fernet.generate_key())
    router=registry.create_router(tenant_id='tenant-a',name='Edge',host='10.0.0.1',port=8729,username='api',password='secret')
    alerts=TrafficAlertStore(tmp_path/'alerts.db')
    now=datetime.now(timezone.utc).isoformat()
    alerts.evaluate('tenant-a',router['id'],{'status':'online','collected_at':now,'device_queues':[
        {'name':'client-1','target':'192.0.2.10','rx_bytes':100,'tx_bytes':200}]})
    alerts.evaluate('tenant-a',router['id'],{'status':'online','collected_at':now,'device_queues':[
        {'name':'client-1','target':'192.0.2.10','rx_bytes':1100,'tx_bytes':700}]})
    async def tenant(): return {'tenant_id':'tenant-a'}
    async def user(): return {'id':'admin'}
    async def allow(*args): return True
    app=FastAPI()
    app.include_router(build_monitoring_router(registry=registry,store=MonitoringStore(tmp_path/'samples.db'),
        alert_store=alerts,get_tenant_context=tenant,get_current_user=user,authorize_action=allow))
    response=TestClient(app).get(f"/routers/{router['id']}/monitoring/traffic/devices/usage")
    assert response.status_code==200
    assert response.json()['items'][0]['target']=='192.0.2.10'
    assert response.json()['items'][0]['bytes_total']==1500
    assert response.json()['source']=='existing_routeros_simple_queues'
