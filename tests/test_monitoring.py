from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from netcontrol_mikrotik.registry import RouterRegistry
from netcontrol_mikrotik.monitoring import MonitoringStore
from netcontrol_mikrotik.monitoring_api import build_monitoring_router


def test_monitoring_history_is_tenant_scoped(tmp_path):
    reg=RouterRegistry(tmp_path/'registry.db',Fernet.generate_key())
    store=MonitoringStore(tmp_path/'monitor.db')
    router=reg.create_router(tenant_id='tenant-a',name='HQ',host='192.0.2.10',port=443,username='api',password='secret')
    def collector(**kwargs):
        assert kwargs['password']=='secret'
        return {'tenant_id':kwargs['tenant_id'],'router_id':kwargs['router']['id'],'status':'online',
          'latency_ms':2.5,'identity':'HQ','version':'7.16','uptime':'1d','cpu_load':3.0,
          'free_memory':100,'total_memory':200,'interfaces':[{'name':'ether1','running':True}],
          'error':None,'collected_at':'2026-01-01T00:00:00+00:00'}
    app=FastAPI(); app.include_router(build_monitoring_router(registry=reg,store=store,
      get_tenant_context=lambda:{'tenant_id':'tenant-a'},get_current_user=lambda:{'id':'u1'},
      authorize_action=lambda *args:True,collector=collector))
    client=TestClient(app)
    response=client.post(f"/routers/{router['id']}/monitoring/poll")
    assert response.status_code==200 and response.json()['status']=='online'
    assert len(client.get(f"/routers/{router['id']}/monitoring/history").json()['items'])==1


def test_monitoring_forbidden_and_missing_router(tmp_path):
    reg=RouterRegistry(tmp_path/'registry.db',Fernet.generate_key()); store=MonitoringStore(tmp_path/'monitor.db')
    app=FastAPI(); app.include_router(build_monitoring_router(registry=reg,store=store,
      get_tenant_context=lambda:{'tenant_id':'tenant-a'},get_current_user=lambda:{'id':'u1'},
      authorize_action=lambda *args:False))
    client=TestClient(app)
    assert client.get('/routers/not-found/monitoring/history').status_code==403


def test_collector_builds_read_only_snapshot():
    from netcontrol_mikrotik.monitoring import collect_router_sample
    class FakeSocket:
        def __enter__(self): return self
        def __exit__(self,*args): return False
    class FakeConnector:
        def __init__(self,config): self.config=config
        def __enter__(self): return self
        def __exit__(self,*args): return False
        def health(self):
            return {'identity':{'name':'Branch'},'resource':{'version':'7.16','uptime':'2d','cpu-load':'7','free-memory':'1000','total-memory':'2000'}}
        def _request(self,method,path):
            if path=='interface':
                return [{'name':'ether1','type':'ether','running':'true','rx-byte':'1024','tx-byte':'2048'}]
            assert (method,path)==('GET','queue/simple')
            return [{'name':'nc-client1','target':'192.0.2.20','bytes':'4096/2048'}]
    router={'id':'r1','host':'192.0.2.1','port':443,'username':'api','tls_ca_file':None}
    sample=collect_router_sample(tenant_id='t1',router=router,password='p',connector_factory=FakeConnector,
      socket_create_connection=lambda *a,**k:FakeSocket())
    assert sample['status']=='online'
    assert sample['identity']=='Branch' and sample['cpu_load']==7.0
    assert sample['interfaces'][0]['name']=='ether1'
    assert sample['device_queues']==[{'name':'nc-client1','target':'192.0.2.20','rx_bytes':4096,'tx_bytes':2048}]


def test_collector_redacts_password_on_failure():
    from netcontrol_mikrotik.monitoring import collect_router_sample
    def fail(*args,**kwargs): raise OSError('failed to connect')
    router={'id':'r1','host':'192.0.2.1','port':443,'username':'api','tls_ca_file':None}
    sample=collect_router_sample(tenant_id='t1',router=router,password='supersecret',socket_create_connection=fail)
    assert sample['status']=='offline'
    assert 'supersecret' not in (sample['error'] or '')


def test_device_queue_normalization_rejects_multi_host_targets():
    from netcontrol_mikrotik.monitoring import _normalize_device_queues
    rows=_normalize_device_queues([
        {'name':'single','target':'192.0.2.10/32','bytes':'10/20'},
        {'name':'subnet','target':'192.0.2.0/24','bytes':'100/200'},
        {'name':'invalid','target':'not-an-ip','bytes':'1/2'},
    ])
    assert rows==[{'name':'single','target':'192.0.2.10','rx_bytes':10,'tx_bytes':20}]
