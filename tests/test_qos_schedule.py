from datetime import datetime
from zoneinfo import ZoneInfo
from fastapi import FastAPI
from fastapi.testclient import TestClient

from netcontrol_mikrotik.qos_schedule import QosScheduleStore, QosScheduleWorker, ScheduleInput, desired_state, build_qos_schedule_router


def sample(**overrides):
    data=dict(device_ip='192.0.2.10',days=[0,1,2,3,4,5,6],start_time='08:00',end_time='18:00',timezone='Africa/Kinshasa',active_download_mbps=20,active_upload_mbps=5,fallback_download_mbps=2,fallback_upload_mbps=1)
    data.update(overrides)
    return data


def test_schedule_input_validation():
    assert ScheduleInput(**sample()).device_ip == '192.0.2.10'
    for change in ({'days':[0,0]}, {'timezone':'Mars/Olympus'}, {'end_time':'07:00'}, {'device_ip':'224.0.0.1'}):
        try: ScheduleInput(**sample(**change))
        except Exception: pass
        else: raise AssertionError(f'expected invalid schedule: {change}')


def test_desired_state_uses_schedule_timezone():
    s=sample(days=[0])
    assert desired_state(s, datetime(2026,12,21,9,0,tzinfo=ZoneInfo('Africa/Kinshasa')))[0]=='active'
    assert desired_state(s, datetime(2026,12,21,19,0,tzinfo=ZoneInfo('Africa/Kinshasa')))[0]=='fallback'
    assert desired_state(s, datetime(2026,12,22,9,0,tzinfo=ZoneInfo('Africa/Kinshasa')))[0]=='fallback'


def test_store_is_tenant_scoped_and_unique(tmp_path):
    store=QosScheduleStore(tmp_path/'qos.db')
    item=store.create('tenant-a','router-1',sample())
    assert len(store.list('tenant-a','router-1'))==1
    assert store.list('tenant-b','router-1')==[]
    assert store.get('tenant-b',item['id']) is None
    try: store.create('tenant-a','router-1',sample())
    except ValueError: pass
    else: raise AssertionError('duplicate device schedule should be rejected')
    assert store.set_enabled('tenant-a',item['id'],False)
    assert store.due()==[]
    assert not store.delete('tenant-b',item['id'])


def test_worker_applies_only_state_transitions(tmp_path):
    store=QosScheduleStore(tmp_path/'qos.db'); item=store.create('t','r',sample())
    class Connector:
        def __init__(self): self.calls=[]
        def set_bandwidth_limit(self, ip, **kw): self.calls.append((ip,kw))
    c=Connector(); worker=QosScheduleWorker(store,lambda tenant,router:c)
    now=datetime(2026,12,21,9,0,tzinfo=ZoneInfo('Africa/Kinshasa'))
    first=__import__('asyncio').run(worker.run_once(now)); assert first[0]['state']=='active'
    assert len(c.calls)==1
    assert __import__('asyncio').run(worker.run_once(now))==[]
    later=datetime(2026,12,21,19,0,tzinfo=ZoneInfo('Africa/Kinshasa'))
    second=__import__('asyncio').run(worker.run_once(later)); assert second[0]['state']=='fallback'
    assert len(c.calls)==2


def test_schedule_api_permissions_and_tenant_isolation(tmp_path):
    store=QosScheduleStore(tmp_path/'qos.db'); app=FastAPI()
    app.include_router(build_qos_schedule_router(store=store,get_tenant_context=lambda:{'tenant_id':'t1'},get_current_user=lambda:{'id':'u'},authorize_action=lambda *args:True))
    client=TestClient(app)
    created=client.post('/routers/r1/qos/schedules',json=sample())
    assert created.status_code==201
    sid=created.json()['id']
    assert len(client.get('/routers/r1/qos/schedules').json()['items'])==1
    assert client.patch(f'/routers/r1/qos/schedules/{sid}/enabled?enabled=false').json()['enabled'] is False
    assert client.delete(f'/routers/r1/qos/schedules/{sid}').status_code==204


def test_schedule_api_denies_without_permission(tmp_path):
    store=QosScheduleStore(tmp_path/'qos.db'); app=FastAPI()
    app.include_router(build_qos_schedule_router(store=store,get_tenant_context=lambda:{'tenant_id':'t1'},get_current_user=lambda:{'id':'u'},authorize_action=lambda *args:False))
    assert TestClient(app).get('/routers/r1/qos/schedules').status_code==403
