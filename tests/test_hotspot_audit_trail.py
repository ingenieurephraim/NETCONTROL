import sqlite3
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from netcontrol_hotspot.store import HotspotStore
from netcontrol_hotspot.api import build_hotspot_router


def test_audit_events_are_append_only_and_tenant_scoped(tmp_path):
    store=HotspotStore(tmp_path/'audit.sqlite3')
    event=store.record_audit_event('tenant-a','admin@example.test','sale.created','sale','sale-1',
        {'quantity':2,'total_minor':500,'currency':'USD'})
    assert event['action']=='sale.created'
    assert len(store.list_audit_events('tenant-a')['items'])==1
    assert store.list_audit_events('tenant-b')['items']==[]
    with sqlite3.connect(store.path) as db:
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE hotspot_audit_events SET actor='changed' WHERE id=?",(event['id'],))
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("DELETE FROM hotspot_audit_events WHERE id=?",(event['id'],))


def test_audit_rejects_unknown_events_and_limits(tmp_path):
    store=HotspotStore(tmp_path/'audit-validation.sqlite3')
    with pytest.raises(ValueError):
        store.record_audit_event('t','actor','user.password.changed','sale','1',{})
    with pytest.raises(ValueError):
        store.list_audit_events('t',limit=501)
    with pytest.raises(ValueError):
        store.list_audit_events('t',start_date='2026-02-30')


def test_audit_api_requires_admin_and_is_tenant_scoped(tmp_path):
    store=HotspotStore(tmp_path/'audit-api.sqlite3')
    store.record_audit_event('tenant-a','admin','cash.register.opened','cash_register','reg-1',{'currency':'USD'})
    app=FastAPI()
    async def admin(): return {'tenant_id':'tenant-a','role':'admin','email':'admin'}
    app.include_router(build_hotspot_router(store,admin))
    client=TestClient(app)
    response=client.get('/hotspot/audit/events')
    assert response.status_code==200 and len(response.json()['items'])==1
    async def operator(): return {'tenant_id':'tenant-a','role':'operator'}
    app2=FastAPI(); app2.include_router(build_hotspot_router(store,operator))
    assert TestClient(app2).get('/hotspot/audit/events').status_code==403


def test_financial_mutation_is_recorded_with_actor(tmp_path):
    store=HotspotStore(tmp_path/'audit-write-api.sqlite3')
    app=FastAPI()
    async def admin(): return {'tenant_id':'tenant-a','role':'admin','email':'owner@example.test'}
    app.include_router(build_hotspot_router(store,admin))
    client=TestClient(app)
    plan=client.post('/hotspot/plans',json={'name':'Pass audit','duration_seconds':3600,'price_minor':250,'currency':'USD'})
    assert plan.status_code==201
    sale=client.post('/hotspot/sales',json={'plan_id':plan.json()['id'],'quantity':1,'payment_status':'paid'})
    assert sale.status_code==201
    events=client.get('/hotspot/audit/events').json()['items']
    assert len(events)==1
    assert events[0]['action']=='sale.created'
    assert events[0]['resource_id']==sale.json()['id']
    assert events[0]['actor']=='owner@example.test'
    assert events[0]['details']['total_minor']==250
