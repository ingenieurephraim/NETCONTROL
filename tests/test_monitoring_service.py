import asyncio
import pytest
from netcontrol_mikrotik.monitoring_service import MonitoringWorker

class Registry:
    def list_tenant_ids(self): return ['t1']
    def list_routers(self,tenant): return [{'id':'r1'}]
    def get_router(self,tenant,rid,include_secret=False): return {'id':rid,'password':'secret'}
class Store:
    def __init__(self): self.rows=[]
    def save(self,s): self.rows.append(s)
class Alerts:
    def __init__(self): self.rows=[]
    def evaluate(self,t,r,s): self.rows.append((t,r,s))

def collector(**kwargs): return {'tenant_id':kwargs['tenant_id'],'router_id':kwargs['router']['id'],'status':'online'}

def test_worker_poll_once_uses_secret_server_side():
    store,alerts=Store(),Alerts()
    worker=MonitoringWorker(registry=Registry(),sample_store=store,alert_store=alerts,collector=collector)
    assert asyncio.run(worker.poll_once())==1
    assert store.rows[0]['router_id']=='r1' and alerts.rows[0][:2]==('t1','r1')

def test_worker_rejects_too_fast_interval():
    with pytest.raises(ValueError): MonitoringWorker(registry=Registry(),sample_store=Store(),alert_store=Alerts(),interval_seconds=5)


class BrokenRegistry:
    def list_tenant_ids(self): raise RuntimeError("temporary database issue")

def test_worker_survives_tenant_enumeration_failure(caplog):
    worker=MonitoringWorker(registry=BrokenRegistry(),sample_store=Store(),alert_store=Alerts(),collector=collector)
    assert asyncio.run(worker.poll_once()) == 0
    assert "Unable to enumerate tenants" in caplog.text


def test_worker_runs_agent_sweeper_even_when_router_poll_fails():
    calls = []
    worker = MonitoringWorker(
        registry=BrokenRegistry(), sample_store=Store(), alert_store=Alerts(),
        agent_sweeper=lambda: calls.append("swept") or 1,
    )
    assert asyncio.run(worker.poll_once()) == 0
    assert calls == ["swept"]
