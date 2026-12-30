import sqlite3
from fastapi import FastAPI
from fastapi.testclient import TestClient
from netcontrol_host.notifications import NotificationCenter, build_notification_router


def setup_sources(tmp_path):
    auth, network = tmp_path/'auth.sqlite3', tmp_path/'network.sqlite3'
    with sqlite3.connect(auth) as db:
        db.executescript('''
        CREATE TABLE alerts(id TEXT,tenant_id TEXT,category TEXT,severity TEXT,title TEXT,message TEXT,status TEXT,created_at TEXT);
        CREATE TABLE saas_lifecycle_events(id TEXT,tenant_id TEXT,event_type TEXT,message TEXT,created_at TEXT,period_end TEXT);
        ''')
        db.execute("INSERT INTO alerts VALUES('a1','tenant-a','agent','warning','Agent offline','Agent down','open','2026-12-25T10:00:00+00:00')")
        db.execute("INSERT INTO alerts VALUES('a2','tenant-b','agent','warning','Other tenant','Hidden','open','2026-12-25T11:00:00+00:00')")
        db.execute("INSERT INTO saas_lifecycle_events VALUES('b1','tenant-a','past_due','Payment overdue','2026-12-25T12:00:00+00:00',NULL)")
    with sqlite3.connect(network) as db:
        db.executescript('''
        CREATE TABLE monitoring_alert_events(id INTEGER,tenant_id TEXT,router_id TEXT,metric TEXT,message TEXT,created_at TEXT);
        CREATE TABLE hotspot_audit_events(id TEXT,tenant_id TEXT,actor TEXT,action TEXT,resource_type TEXT,resource_id TEXT,occurred_at TEXT);
        ''')
        db.execute("INSERT INTO monitoring_alert_events VALUES(1,'tenant-a','router-1','offline','Router down','2026-12-25T09:00:00+00:00')")
        db.execute("INSERT INTO hotspot_audit_events VALUES('h1','tenant-a','seller','sale.created','sale','sale-1','2026-12-25T08:00:00+00:00')")
    return str(auth), str(network)


def test_center_merges_sources_and_isolates_tenants(tmp_path):
    auth, network = setup_sources(tmp_path)
    center = NotificationCenter(auth, network)
    result = center.list('tenant-a', 'user-a')
    assert {x['source'] for x in result['items']} == {'agent', 'billing', 'network', 'hotspot'}
    assert all('Other tenant' not in x['title'] for x in result['items'])
    assert result['unread_count'] == 4


def test_read_state_and_preferences_are_per_user(tmp_path):
    auth, network = setup_sources(tmp_path)
    center = NotificationCenter(auth, network)
    center.mark_read_for_tenant('tenant-a', 'user-a', 'agent', 'a1')
    assert center.list('tenant-a', 'user-a')['unread_count'] == 3
    assert center.list('tenant-a', 'user-b')['unread_count'] == 4
    center.set_preference('user-a', 'hotspot', False)
    data = center.list('tenant-a', 'user-a')
    assert len(data['items']) == 3
    assert data['preferences']['hotspot'] is False


def test_api_permissions_are_user_scoped_and_unknown_events_hidden(tmp_path):
    auth, network = setup_sources(tmp_path)
    center = NotificationCenter(auth, network)
    app = FastAPI()
    async def current_user(): return {'id':'user-a','tenant_id':'tenant-a','role':'viewer'}
    app.include_router(build_notification_router(center, current_user))
    client = TestClient(app)
    assert client.get('/notifications').status_code == 200
    assert client.patch('/notifications/agent/a2/read').status_code == 404
    assert client.patch('/notifications/agent/a1/read').status_code == 200
    assert client.put('/notifications/preferences', json={'category':'unknown','enabled':False}).status_code == 422
    assert client.get('/notifications?limit=201').status_code == 422
