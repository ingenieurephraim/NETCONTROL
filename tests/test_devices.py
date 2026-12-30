import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from netcontrol_mikrotik import DeviceInventoryStore, MikroTikConnector, RouterOSConfig
from netcontrol_mikrotik.api import build_routeros_router


def test_inventory_tracks_presence_and_tenant_scope(tmp_path):
    store=DeviceInventoryStore(tmp_path/'devices.db')
    first=store.record_snapshot('tenant-a','r1',[{'mac':'AA:BB:CC:DD:EE:01','ip':'192.168.1.10'}])
    assert first[0]['online']==1
    store.record_snapshot('tenant-a','r1',[])
    assert store.list_devices('tenant-a','r1')[0]['online']==0
    store.record_snapshot('tenant-b','r1',[{'mac':'AA:BB:CC:DD:EE:01','ip':'10.0.0.2'}])
    assert len(store.list_devices('tenant-a','r1'))==1
    assert store.list_devices('tenant-a','r1')[0]['ip']=='192.168.1.10'
    assert store.history('tenant-a','r1','AA:BB:CC:DD:EE:01')


def test_discovery_merges_arp_and_dhcp_by_mac():
    def handler(req):
        if req.url.path.endswith('/ip/arp'):
            return httpx.Response(200,json=[{'mac-address':'AA:BB:CC:DD:EE:01','address':'192.168.1.10','interface':'bridge1'}])
        if req.url.path.endswith('/ip/dhcp-server/lease'):
            return httpx.Response(200,json=[{'mac-address':'AA:BB:CC:DD:EE:01','address':'192.168.1.10','host-name':'laptop'}, {'mac-address':'AA:BB:CC:DD:EE:02','address':'192.168.1.11','host-name':'phone'}])
        return httpx.Response(200,json=[])
    client=httpx.Client(transport=httpx.MockTransport(handler),base_url='https://router.local')
    connector=MikroTikConnector(RouterOSConfig('https://router.local','nc','secret'),client=client)
    devices=connector.discover_devices()
    assert len(devices)==2
    laptop=next(d for d in devices if d['mac'].endswith('01'))
    assert laptop['hostname']=='laptop' and set(laptop['sources'])=={'arp','dhcp'}


def test_discovery_api_is_permission_gated_and_persists(tmp_path):
    def handler(req):
        if req.url.path.endswith('/ip/arp'):
            return httpx.Response(200,json=[{'mac-address':'AA:BB:CC:DD:EE:03','address':'192.168.1.20'}])
        return httpx.Response(200,json=[])
    http=httpx.Client(transport=httpx.MockTransport(handler),base_url='https://router.local')
    connector=MikroTikConnector(RouterOSConfig('https://router.local','nc','secret'),client=http)
    store=DeviceInventoryStore(tmp_path/'devices.db')
    app=FastAPI(); app.include_router(build_routeros_router(
        get_tenant_context=lambda:{'tenant_id':'tenant-a'},get_current_user=lambda:{'id':'u1'},
        resolve_connector=lambda tid,rid:connector if tid=='tenant-a' and rid=='r1' else None,
        authorize_action=lambda tid,rid,action,user: action=='device.read',inventory_store=store))
    response=TestClient(app).get('/routers/r1/mikrotik/devices/discover')
    assert response.status_code==200 and response.json()['discovered']==1
    assert TestClient(app).get('/routers/r1/mikrotik/devices').json()['items'][0]['mac']=='AA:BB:CC:DD:EE:03'


def test_inventory_normalizes_addresses_and_keeps_source_provenance(tmp_path):
    store = DeviceInventoryStore(tmp_path / 'inventory.db')
    rows = store.record_snapshot('tenant-x', 'router-x', [
        {'mac': 'aa-bb-cc-dd-ee-11', 'ip': '192.168.10.4', 'sources': ['arp', 'dhcp']},
        {'mac': 'not-a-mac', 'ip': '192.168.10.5', 'sources': ['arp']},
        {'mac': 'AA:BB:CC:DD:EE:12', 'ip': '127.0.0.1', 'sources': ['unknown']},
    ])
    assert len(rows) == 2
    first = next(row for row in rows if row['mac'].endswith('11'))
    second = next(row for row in rows if row['mac'].endswith('12'))
    assert first['mac'] == 'AA:BB:CC:DD:EE:11'
    assert first['ip'] == '192.168.10.4'
    assert first['sources'] == ['arp', 'dhcp']
    assert second['ip'] is None
    assert second['sources'] == []
    history = store.history('tenant-x', 'router-x', 'aa-bb-cc-dd-ee-11')
    assert history[0]['sources'] == ['arp', 'dhcp']


def test_inventory_empty_successful_snapshot_marks_router_devices_offline(tmp_path):
    store = DeviceInventoryStore(tmp_path / 'inventory.db')
    store.record_snapshot('tenant-x', 'router-x', [
        {'mac': 'AA:BB:CC:DD:EE:21', 'ip': '10.0.0.21', 'sources': ['arp']},
    ])
    rows = store.record_snapshot('tenant-x', 'router-x', [])
    assert rows[0]['online'] == 0


def test_inventory_rejects_invalid_history_mac(tmp_path):
    import pytest
    store = DeviceInventoryStore(tmp_path / 'inventory.db')
    with pytest.raises(ValueError):
        store.history('tenant-x', 'router-x', 'invalid')


def test_inventory_upgrades_legacy_schema(tmp_path):
    import sqlite3
    path = tmp_path / 'legacy.db'
    with sqlite3.connect(path) as db:
        db.executescript('''CREATE TABLE devices (
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, router_id TEXT NOT NULL,
          mac TEXT NOT NULL, ip TEXT, hostname TEXT, interface TEXT,
          first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, online INTEGER NOT NULL,
          UNIQUE(tenant_id,router_id,mac));
          CREATE TABLE device_presence (
          id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, router_id TEXT NOT NULL,
          mac TEXT NOT NULL, ip TEXT, seen_at TEXT NOT NULL, online INTEGER NOT NULL);''')
        db.execute("INSERT INTO devices VALUES('d1','t1','r1','AA:BB:CC:DD:EE:31','10.0.0.31',NULL,NULL,'2026-01-01','2026-01-01',1)")
    store = DeviceInventoryStore(path)
    row = store.list_devices('t1', 'r1')[0]
    assert row['mac'] == 'AA:BB:CC:DD:EE:31' and row['sources'] == []


def test_device_lifecycle_events_discovery_ip_change_offline_and_return(tmp_path):
    store = DeviceInventoryStore(tmp_path / 'events.db')
    mac = 'AA:BB:CC:DD:EE:41'
    store.record_snapshot('tenant-a', 'router-a', [{'mac': mac, 'ip': '10.0.0.41'}])
    store.record_snapshot('tenant-a', 'router-a', [{'mac': mac, 'ip': '10.0.0.42'}])
    store.record_snapshot('tenant-a', 'router-a', [])
    store.record_snapshot('tenant-a', 'router-a', [{'mac': mac, 'ip': '10.0.0.42'}])
    events = store.list_events('tenant-a', 'router-a')
    types = [event['event_type'] for event in events]
    assert types.count('device_discovered') == 1
    assert types.count('ip_changed') == 1
    assert types.count('device_offline') == 1
    assert types.count('device_returned') == 1
    changed = next(event for event in events if event['event_type'] == 'ip_changed')
    assert changed['details'] == {'previous_ip': '10.0.0.41', 'new_ip': '10.0.0.42'}
    assert len(store.list_events('tenant-b', 'router-a')) == 0


def test_events_can_be_acknowledged_only_inside_tenant_router_scope(tmp_path):
    store = DeviceInventoryStore(tmp_path / 'events.db')
    store.record_snapshot('tenant-a', 'router-a', [{'mac': 'AA:BB:CC:DD:EE:51'}])
    event = store.list_events('tenant-a', 'router-a')[0]
    assert store.acknowledge_event('tenant-b', 'router-a', event['id']) is False
    assert store.acknowledge_event('tenant-a', 'router-a', event['id']) is True
    assert store.acknowledge_event('tenant-a', 'router-a', event['id']) is False
    assert store.list_events('tenant-a', 'router-a', unacknowledged_only=True) == []


def test_events_api_requires_acknowledge_permission(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from netcontrol_mikrotik.api import build_routeros_router
    from netcontrol_mikrotik import DeviceInventoryStore, MikroTikConnector, RouterOSConfig
    import httpx
    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json=[])),
                         base_url='https://router.local')
    connector = MikroTikConnector(RouterOSConfig('https://router.local', 'nc', 'secret'), client=client)
    store = DeviceInventoryStore(tmp_path / 'api-events.db')
    store.record_snapshot('tenant-a', 'r1', [{'mac': 'AA:BB:CC:DD:EE:61'}])
    app = FastAPI()
    app.include_router(build_routeros_router(
        get_tenant_context=lambda: {'tenant_id': 'tenant-a'}, get_current_user=lambda: {'id': 'u1'},
        resolve_connector=lambda tid, rid: connector,
        authorize_action=lambda tid, rid, action, user: action in {'device.read', 'alerts.acknowledge'},
        inventory_store=store))
    response = TestClient(app).get('/routers/r1/mikrotik/events')
    assert response.status_code == 200 and response.json()['count'] == 1
    event_id = response.json()['items'][0]['id']
    ack = TestClient(app).post(f'/routers/r1/mikrotik/events/{event_id}/acknowledge')
    assert ack.status_code == 200 and ack.json()['acknowledged'] is True
