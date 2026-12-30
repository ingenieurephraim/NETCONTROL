from datetime import datetime, timezone, timedelta
import pytest
from netcontrol_mikrotik.traffic import TrafficAlertStore, derive_interface_rates

def sample(at, rx, tx, cpu=20, status='online'):
    return {'collected_at':at.isoformat(),'status':status,'cpu_load':cpu,'interfaces':[{'name':'ether1','rx-byte':rx,'tx-byte':tx}]}

def test_rate_derivation_bits_per_second_and_counter_reset():
    t=datetime(2026,1,1,tzinfo=timezone.utc)
    rows=derive_interface_rates([sample(t,100,200),sample(t+timedelta(seconds=2),1100,700)])
    assert rows==[{'collected_at':(t+timedelta(seconds=2)).isoformat(),'interface':'ether1','rx_bps':4000.0,'tx_bps':2000.0}]
    reset=derive_interface_rates([sample(t,1000,2000),sample(t+timedelta(seconds=1),10,30)])
    assert reset[0]['rx_bps'] is None and reset[0]['tx_bps'] is None

def test_alert_rule_is_tenant_scoped_and_records_event(tmp_path):
    store=TrafficAlertStore(tmp_path/'alerts.db')
    rule=store.create_rule('tenant-a','router-1','cpu_load','gte',80)
    assert rule['tenant_id']=='tenant-a'
    assert store.evaluate('tenant-a','router-1',{'cpu_load':91,'status':'online'})[0]['observed']==91
    assert store.list_events('tenant-b','router-1')==[]
    assert store.list_events('tenant-a','router-1')[0]['rule_id']==rule['id']

def test_offline_alert_and_invalid_metric(tmp_path):
    store=TrafficAlertStore(tmp_path/'alerts.db')
    store.create_rule('t','r','offline','eq',1)
    assert len(store.evaluate('t','r',{'status':'offline'}))==1
    with pytest.raises(ValueError): store.create_rule('t','r','password','eq',1)
    with pytest.raises(ValueError): store.create_rule('t','r','offline','gt',1)


def test_automatic_offline_alert_is_not_repeated_and_rearms_after_recovery(tmp_path):
    store=TrafficAlertStore(tmp_path/'alerts.db')
    first=store.evaluate('tenant-a','router-1',{'status':'offline','error':'timeout'})
    assert len(first)==1 and first[0]['metric']=='offline'
    assert store.evaluate('tenant-a','router-1',{'status':'offline','error':'timeout'})==[]
    assert store.evaluate('tenant-a','router-1',{'status':'online'})==[]
    recovered=store.evaluate('tenant-a','router-1',{'status':'offline','error':'timeout'})
    assert len(recovered)==1


def test_metric_rule_alerts_only_on_threshold_transition(tmp_path):
    store=TrafficAlertStore(tmp_path/'alerts.db')
    store.create_rule('tenant-a','router-1','cpu_load','gte',80)
    assert len(store.evaluate('tenant-a','router-1',{'status':'online','cpu_load':90}))==1
    assert store.evaluate('tenant-a','router-1',{'status':'online','cpu_load':95})==[]
    assert store.evaluate('tenant-a','router-1',{'status':'online','cpu_load':40})==[]
    assert len(store.evaluate('tenant-a','router-1',{'status':'online','cpu_load':90}))==1


def test_daily_router_traffic_accumulates_deltas_and_triggers_threshold(tmp_path):
    store=TrafficAlertStore(tmp_path/'alerts.db')
    store.create_rule('tenant-a','router-1','daily_traffic_bytes','gte',1000)
    first={'status':'online','collected_at':datetime.now(timezone.utc).isoformat(),
           'interfaces':[{'name':'ether1','rx-byte':500,'tx-byte':500}]}
    assert store.evaluate('tenant-a','router-1',first)==[]  # first sample is baseline
    assert store.daily_usage('tenant-a','router-1')['bytes_total']==0
    second={'status':'online','collected_at':datetime.now(timezone.utc).isoformat(),
            'interfaces':[{'name':'ether1','rx-byte':1000,'tx-byte':1000}]}
    events=store.evaluate('tenant-a','router-1',second)
    assert len(events)==1 and events[0]['metric']=='daily_traffic_bytes'
    assert events[0]['observed']==1000
    assert store.daily_usage('tenant-a','router-1')['bytes_total']==1000
    assert store.daily_usage('tenant-b','router-1')['bytes_total']==0
    assert store.evaluate('tenant-a','router-1',second)==[]


def test_daily_traffic_counter_reset_does_not_subtract_usage(tmp_path):
    store=TrafficAlertStore(tmp_path/'alerts.db')
    t=datetime.now(timezone.utc).isoformat()
    store.evaluate('t','r',{'status':'online','collected_at':t,'interfaces':[{'name':'e1','rx-byte':900,'tx-byte':900}]})
    store.evaluate('t','r',{'status':'online','collected_at':t,'interfaces':[{'name':'e1','rx-byte':10,'tx-byte':20}]})
    assert store.daily_usage('t','r')['bytes_total']==0


def test_per_device_daily_usage_from_existing_queue_counters_and_tenant_isolation(tmp_path):
    store=TrafficAlertStore(tmp_path/'alerts.db')
    t=datetime.now(timezone.utc).isoformat()
    first={'status':'online','collected_at':t,'device_queues':[
        {'name':'client-a','target':'192.0.2.10/32','rx_bytes':100,'tx_bytes':200},
        {'name':'client-b','target':'192.0.2.11/32','rx_bytes':500,'tx_bytes':500}]}
    store.evaluate('tenant-a','router-1',first)
    second={'status':'online','collected_at':t,'device_queues':[
        {'name':'client-a','target':'192.0.2.10/32','rx_bytes':1100,'tx_bytes':700},
        {'name':'client-b','target':'192.0.2.11/32','rx_bytes':700,'tx_bytes':900}]}
    store.evaluate('tenant-a','router-1',second)
    rows=store.device_daily_usage('tenant-a','router-1')
    assert rows[0]['queue_name']=='client-a' and rows[0]['bytes_total']==1500
    assert rows[1]['queue_name']=='client-b' and rows[1]['bytes_total']==600
    assert store.device_daily_usage('tenant-b','router-1')==[]


def test_per_device_queue_counter_reset_does_not_subtract_usage(tmp_path):
    store=TrafficAlertStore(tmp_path/'alerts.db')
    t=datetime.now(timezone.utc).isoformat()
    store.evaluate('t','r',{'status':'online','collected_at':t,'device_queues':[{'name':'q1','target':'192.0.2.5/32','rx_bytes':1000,'tx_bytes':1000}]})
    store.evaluate('t','r',{'status':'online','collected_at':t,'device_queues':[{'name':'q1','target':'192.0.2.5/32','rx_bytes':10,'tx_bytes':20}]})
    assert store.device_daily_usage('t','r')[0]['bytes_total']==0
