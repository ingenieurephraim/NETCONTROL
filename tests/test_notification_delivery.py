import sqlite3
from fastapi import FastAPI
from fastapi.testclient import TestClient
from netcontrol_host.notification_delivery import DeliveryOutbox, build_delivery_router


def test_enqueue_and_list_are_tenant_scoped(tmp_path):
    outbox = DeliveryOutbox(str(tmp_path / 'auth.sqlite3'))
    queued = outbox.enqueue('tenant-a', 'telegram', 'chat-123', 'Router offline', 'Router 1 is offline')
    assert queued['status'] == 'pending'
    assert len(outbox.list('tenant-a')) == 1
    assert outbox.list('tenant-b') == []
    assert 'message' not in outbox.list('tenant-a')[0]


def test_delivery_success_and_retry_on_provider_error(tmp_path):
    outbox = DeliveryOutbox(str(tmp_path / 'auth.sqlite3'))
    item = outbox.enqueue('tenant-a', 'email', 'ops@example.test', 'Subject', 'Body')
    result = outbox.dispatch_due(sender=lambda row: None)
    assert result == {'processed': 1, 'results': [{'id': item['id'], 'status': 'sent'}]}
    assert outbox.list('tenant-a')[0]['status'] == 'sent'

    retry = outbox.enqueue('tenant-a', 'telegram', '123', 'Subject', 'Body')
    result = outbox.dispatch_due(sender=lambda row: (_ for _ in ()).throw(RuntimeError('provider unavailable')))
    assert result['results'][0]['status'] == 'retry'
    with sqlite3.connect(outbox.database) as db:
        db.execute("UPDATE notification_delivery_outbox SET next_attempt_at='2000-01-01T00:00:00+00:00' WHERE id=?", (retry['id'],))
    for _ in range(4):
        outbox.dispatch_due(sender=lambda row: (_ for _ in ()).throw(RuntimeError('provider unavailable')))
        with sqlite3.connect(outbox.database) as db:
            db.execute("UPDATE notification_delivery_outbox SET next_attempt_at='2000-01-01T00:00:00+00:00' WHERE id=?", (retry['id'],))
    assert next(x for x in outbox.list('tenant-a') if x['id'] == retry['id'])['status'] == 'failed'


def test_delivery_validation_and_api_admin_guard(tmp_path):
    outbox = DeliveryOutbox(str(tmp_path / 'auth.sqlite3'))
    app = FastAPI()
    async def viewer(): return {'id': 'u1', 'tenant_id': 't1', 'role': 'viewer'}
    app.include_router(build_delivery_router(outbox, viewer))
    client = TestClient(app)
    body = {'channel':'telegram','recipient':'chat-1','subject':'Alert','message':'Router down'}
    assert client.post('/notifications/deliveries', json=body).status_code == 403
    assert client.get('/notifications/deliveries').status_code == 403
    assert outbox.list('t1') == []
    for channel in ('sms', 'unknown', ''):
        try:
            outbox.enqueue('t1', channel, 'x', 's', 'm')
        except ValueError:
            pass
        else:
            raise AssertionError('invalid channel accepted')


def test_delivery_api_accepts_admin_and_lists_status(tmp_path):
    outbox = DeliveryOutbox(str(tmp_path / 'auth.sqlite3'))
    app = FastAPI()
    async def admin(): return {'id': 'u1', 'tenant_id': 't1', 'role': 'admin'}
    app.include_router(build_delivery_router(outbox, admin))
    client = TestClient(app)
    response = client.post('/notifications/deliveries', json={
        'channel':'whatsapp','recipient':'243810000000','subject':'Network alert','message':'Router offline'})
    assert response.status_code == 202
    assert response.json()['status'] == 'pending'
    assert client.get('/notifications/deliveries').json()['items'][0]['status'] == 'pending'


def test_automatic_routing_is_idempotent_and_tenant_scoped(tmp_path):
    from datetime import datetime, timezone
    auth_db, network_db = tmp_path / 'auth.sqlite3', tmp_path / 'network.sqlite3'
    outbox = DeliveryOutbox(str(auth_db))
    with sqlite3.connect(network_db) as db:
        db.execute('''CREATE TABLE monitoring_alert_events(id INTEGER PRIMARY KEY,tenant_id TEXT,router_id TEXT,metric TEXT,message TEXT,created_at TEXT)''')
    rule = outbox.create_rule('tenant-a', 'network', 'telegram', 'chat-a')
    event_time = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(network_db) as db:
        db.execute('INSERT INTO monitoring_alert_events(tenant_id,router_id,metric,message,created_at) VALUES(?,?,?,?,?)',
                   ('tenant-a', 'router-1', 'latency', 'Router latency is high', event_time))
        db.execute('INSERT INTO monitoring_alert_events(tenant_id,router_id,metric,message,created_at) VALUES(?,?,?,?,?)',
                   ('tenant-b', 'router-2', 'latency', 'Other tenant event', event_time))
    first = outbox.automate_events(str(auth_db), str(network_db))
    second = outbox.automate_events(str(auth_db), str(network_db))
    assert first == {'queued': 1, 'rules_checked': 1}
    assert second == {'queued': 0, 'rules_checked': 1}
    rows = outbox.list('tenant-a')
    assert len(rows) == 1 and rows[0]['recipient'] == 'chat-a'
    assert outbox.list('tenant-b') == []


def test_delivery_rule_api_admin_guard_and_tenant_delete(tmp_path):
    outbox = DeliveryOutbox(str(tmp_path / 'auth.sqlite3'))
    app = FastAPI()
    async def viewer(): return {'id': 'u1', 'tenant_id': 't1', 'role': 'viewer'}
    app.include_router(build_delivery_router(outbox, viewer))
    client = TestClient(app)
    body = {'category':'network','channel':'telegram','recipient':'chat-1'}
    assert client.post('/notifications/delivery-rules', json=body).status_code == 403
    assert client.get('/notifications/delivery-rules').status_code == 403

    app2 = FastAPI()
    async def admin(): return {'id': 'u2', 'tenant_id': 't2', 'role': 'admin'}
    app2.include_router(build_delivery_router(outbox, admin))
    client2 = TestClient(app2)
    created = client2.post('/notifications/delivery-rules', json=body)
    assert created.status_code == 201
    rule_id = created.json()['id']
    assert client2.get('/notifications/delivery-rules').json()['items'][0]['id'] == rule_id
    assert client2.delete(f'/notifications/delivery-rules/{rule_id}').status_code == 204
    assert client2.delete(f'/notifications/delivery-rules/{rule_id}').status_code == 404


def test_automatic_routing_rejects_invalid_rule_category(tmp_path):
    outbox = DeliveryOutbox(str(tmp_path / 'auth.sqlite3'))
    for category in ('unknown', '', 'billing;network'):
        try:
            outbox.create_rule('t1', category, 'email', 'ops@example.test')
        except ValueError:
            pass
        else:
            raise AssertionError('invalid notification category accepted')
