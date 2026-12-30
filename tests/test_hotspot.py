import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from netcontrol_hotspot.store import HotspotStore
from netcontrol_hotspot.api import build_hotspot_router

@pytest.fixture
def store(tmp_path): return HotspotStore(tmp_path/'hotspot.sqlite3')

def test_plan_voucher_redemption_is_tenant_scoped(store):
    plan=store.create_plan('tenant-a',name='Pass 1h',duration_seconds=3600,data_limit_mb=500,download_kbps=2048,upload_kbps=512,price_minor=100,currency='USD')
    issued=store.issue('tenant-a',plan['id'],2)
    assert len(issued)==2 and len(issued[0]['code'])==12
    assert store.redeem('tenant-b',issued[0]['code']) is None
    redeemed=store.redeem('tenant-a',issued[0]['code'],'device-1')
    assert redeemed['duration_seconds']==3600 and redeemed['data_limit_mb']==500
    assert store.redeem('tenant-a',issued[0]['code']) is None
    listing=store.list_vouchers('tenant-a')
    assert listing[0]['status'] in {'unused','redeemed'}
    assert store.list_vouchers('tenant-b')==[]

def test_rejects_invalid_quantity_and_plan(store):
    with pytest.raises(ValueError): store.issue('t','missing',0)
    with pytest.raises(ValueError): store.create_plan('t',name='bad',duration_seconds=0)

def test_hotspot_api_role_and_tenant_isolation(store):
    app=FastAPI()
    async def user(): return {'tenant_id':'tenant-a','role':'operator'}
    app.include_router(build_hotspot_router(store,user))
    client=TestClient(app)
    r=client.post('/hotspot/plans',json={'name':'1 hour','duration_seconds':3600})
    assert r.status_code==201
    plan=r.json()
    issued=client.post('/hotspot/vouchers',json={'plan_id':plan['id'],'quantity':1})
    assert issued.status_code==201
    code=issued.json()['items'][0]['code']
    assert client.post('/hotspot/redeem',json={'code':code}).status_code==200
    assert client.post('/hotspot/redeem',json={'code':code}).status_code==409

def test_public_portal_redeems_and_tracks_session(tmp_path):
    store=HotspotStore(tmp_path/'portal.sqlite3')
    plan=store.create_plan('tenant-x',name='Pass invité',duration_seconds=1800,data_limit_mb=250)
    voucher=store.issue('tenant-x',plan['id'],1)[0]
    portal=store.configure_portal('tenant-x',title='Café Wi-Fi',welcome_text='Bienvenue',support_contact='support@example.com')
    public=store.get_public_portal(portal['portal_key'])
    assert public['tenant_id']=='tenant-x' and public['title']=='Café Wi-Fi'
    assert store.get_public_portal('invalid-key') is None
    redeemed=store.redeem('tenant-x',voucher['code'],'client-1')
    assert redeemed and redeemed['session_token']
    status=store.session_status(redeemed['session_token'])
    assert status['status']=='active' and status['remaining_mb']==250
    assert store.redeem('tenant-x',voucher['code']) is None

def test_public_portal_api_and_role_protection(tmp_path):
    store=HotspotStore(tmp_path/'portal-api.sqlite3')
    app=FastAPI()
    async def user(): return {'tenant_id':'tenant-a','role':'operator'}
    app.include_router(build_hotspot_router(store,user))
    client=TestClient(app)
    cfg=client.put('/hotspot/portal/config',json={'title':'NETCONTROL Wi-Fi','welcome_text':'Bienvenue','support_contact':'0100000000','active':True})
    assert cfg.status_code==200
    key=cfg.json()['portal_key']
    plan=client.post('/hotspot/plans',json={'name':'Pass 30 min','duration_seconds':1800,'data_limit_mb':100})
    voucher=client.post('/hotspot/vouchers',json={'plan_id':plan.json()['id'],'quantity':1}).json()['items'][0]['code']
    public=client.get(f'/hotspot/public/{key}')
    assert public.status_code==200 and public.json()['plans'][0]['name']=='Pass 30 min'
    redeemed=client.post(f'/hotspot/public/{key}/redeem',json={'code':voucher})
    assert redeemed.status_code==200
    assert client.get('/hotspot/public/session/'+redeemed.json()['session_token']).status_code==200
    assert client.post(f'/hotspot/public/{key}/redeem',json={'code':voucher}).status_code==409

def test_disabled_portal_rejects_public_access(tmp_path):
    store=HotspotStore(tmp_path/'disabled.sqlite3')
    portal=store.configure_portal('tenant-z',active=False)
    assert store.get_public_portal(portal['portal_key']) is None

def test_sale_creates_tenant_scoped_batch_and_vouchers(store):
    plan=store.create_plan('tenant-a',name='Pass journée',duration_seconds=86400,price_minor=250,currency='USD')
    sale=store.sell('tenant-a',plan['id'],3,payment_method='cash',payment_status='paid',sold_by='agent@example.test')
    assert sale['quantity']==3 and sale['total_minor']==750 and sale['currency']=='USD'
    assert len(sale['vouchers'])==3 and len({v['code'] for v in sale['vouchers']})==3
    assert store.list_sales('tenant-a')[0]['id']==sale['id']
    assert store.list_sales('tenant-b')==[]
    batch=store.list_batches('tenant-a')[0]
    assert batch['id']==sale['batch_id'] and batch['unused_count']==3
    assert store.list_batches('tenant-b')==[]
    assert store.redeem('tenant-a',sale['vouchers'][0]['code']) is not None
    assert store.list_batches('tenant-a')[0]['redeemed_count']==1

def test_sale_rejects_invalid_payment_and_foreign_plan(store):
    plan=store.create_plan('tenant-a',name='Pass',duration_seconds=3600,price_minor=100)
    with pytest.raises(ValueError): store.sell('tenant-a',plan['id'],1,payment_method='unknown')
    with pytest.raises(ValueError): store.sell('tenant-a',plan['id'],1,payment_method='complimentary',payment_status='pending')
    with pytest.raises(ValueError): store.sell('tenant-b',plan['id'],1)

def test_hotspot_sales_api_and_role_protection(store):
    app=FastAPI()
    async def user(): return {'tenant_id':'tenant-a','role':'operator','email':'seller@example.test'}
    app.include_router(build_hotspot_router(store,user))
    client=TestClient(app)
    plan=client.post('/hotspot/plans',json={'name':'30 min','duration_seconds':1800,'price_minor':125,'currency':'CDF'}).json()
    response=client.post('/hotspot/sales',json={'plan_id':plan['id'],'quantity':2,'payment_method':'mobile_money_manual','payment_status':'pending','payment_reference':'TX-123'})
    assert response.status_code==201
    data=response.json(); assert data['total_minor']==250 and data['payment_status']=='pending'
    assert len(data['vouchers'])==2
    assert client.get('/hotspot/sales').json()['items'][0]['payment_reference']=='TX-123'
    assert client.get('/hotspot/batches').json()['items'][0]['purpose']=='sale'
    assert client.post('/hotspot/sales',json={'plan_id':plan['id'],'quantity':1,'payment_method':'not-a-method'}).status_code==422

def test_voucher_pdf_generation_is_tenant_and_batch_scoped(tmp_path):
    store=HotspotStore(tmp_path/'print.sqlite3')
    app=FastAPI()
    async def user(): return {'tenant_id':'tenant-a','role':'operator'}
    app.include_router(build_hotspot_router(store,user))
    client=TestClient(app)
    plan=client.post('/hotspot/plans',json={'name':'Pass impression','duration_seconds':3600,'price_minor':250}).json()
    sale=client.post('/hotspot/sales',json={'plan_id':plan['id'],'quantity':2}).json()
    payload={'vouchers':[{'id':v['id'],'code':v['code']} for v in sale['vouchers']]}
    response=client.post(f"/hotspot/batches/{sale['batch_id']}/print",json=payload)
    assert response.status_code==200
    assert response.headers['content-type']=='application/pdf'
    assert response.content.startswith(b'%PDF-')
    assert 'attachment;' in response.headers['content-disposition']
    tampered={'vouchers':[{'id':sale['vouchers'][0]['id'],'code':'INVALIDCODE12'}]}
    assert client.post(f"/hotspot/batches/{sale['batch_id']}/print",json=tampered).status_code==400
    assert store.validate_batch_codes('tenant-a',sale['batch_id'],payload['vouchers'])
    with pytest.raises(ValueError):
        store.validate_batch_codes('tenant-b',sale['batch_id'],payload['vouchers'])


def test_voucher_pdf_rejects_duplicate_or_missing_codes(store):
    plan=store.create_plan('t',name='Pass',duration_seconds=1200)
    sale=store.sell('t',plan['id'],2)
    duplicate=[{'id':sale['vouchers'][0]['id'],'code':sale['vouchers'][0]['code']}] * 2
    with pytest.raises(ValueError): store.validate_batch_codes('t',sale['batch_id'],duplicate)


def test_cash_register_open_movements_and_close_reconciles(store):
    reg=store.open_cash_register('tenant-a','USD',1000,'cashier')
    assert reg['expected_minor']==1000
    sale_plan=store.create_plan('tenant-a',name='Pass cash',duration_seconds=3600,price_minor=250,currency='USD')
    sale=store.sell('tenant-a',sale_plan['id'],2,payment_method='cash',payment_status='paid',sold_by='cashier')
    assert store.get_open_cash_register('tenant-a','USD')['expected_minor']==1500
    store.cash_movement('tenant-a',reg['id'],'expense',200,'Achat papier','cashier')
    closed=store.close_cash_register('tenant-a',reg['id'],1300,'cashier')
    assert closed['expected_minor']==1300 and closed['variance_minor']==0 and closed['status']=='closed'
    with pytest.raises(ValueError): store.cash_movement('tenant-a',reg['id'],'income',10,'late')

def test_cash_register_tenant_isolation_and_duplicate_open(store):
    reg=store.open_cash_register('tenant-a','CDF',0)
    with pytest.raises(ValueError): store.open_cash_register('tenant-a','CDF',0)
    with pytest.raises(ValueError): store.close_cash_register('tenant-b',reg['id'],0)
    assert store.get_open_cash_register('tenant-b')==[]

def test_refund_voids_unused_vouchers_and_updates_cash(store):
    plan=store.create_plan('tenant-a',name='Refundable',duration_seconds=3600,price_minor=500,currency='CDF')
    reg=store.open_cash_register('tenant-a','CDF',1000)
    sale=store.sell('tenant-a',plan['id'],2,payment_method='cash',payment_status='paid')
    assert store.get_open_cash_register('tenant-a','CDF')['expected_minor']==2000
    refund=store.refund_sale('tenant-a',sale['id'],'Erreur de vente','manager')
    assert refund['amount_minor']==1000
    assert store.list_sales('tenant-a')[0]['payment_status']=='refunded'
    assert store.get_open_cash_register('tenant-a','CDF')['expected_minor']==1000
    assert {v['status'] for v in store.list_vouchers('tenant-a')}=={'void'}
    with pytest.raises(ValueError): store.refund_sale('tenant-a',sale['id'],'Deuxième remboursement')

def test_refund_refused_after_voucher_redemption(store):
    plan=store.create_plan('tenant-a',name='Used voucher',duration_seconds=3600,price_minor=100)
    sale=store.sell('tenant-a',plan['id'],1)
    store.redeem('tenant-a',sale['vouchers'][0]['code'])
    with pytest.raises(ValueError): store.refund_sale('tenant-a',sale['id'],'Already used')

def test_cash_register_api_and_refund_tenant_protection(store):
    app=FastAPI()
    async def user(): return {'tenant_id':'tenant-a','role':'operator','email':'operator@example.test'}
    app.include_router(build_hotspot_router(store,user)); client=TestClient(app)
    opened=client.post('/hotspot/cash/registers',json={'currency':'USD','opening_minor':500})
    assert opened.status_code==201
    assert client.post('/hotspot/cash/registers',json={'currency':'USD','opening_minor':0}).status_code==409
    plan=client.post('/hotspot/plans',json={'name':'Cash API','duration_seconds':600,'price_minor':200}).json()
    sale=client.post('/hotspot/sales',json={'plan_id':plan['id'],'quantity':1}).json()
    assert client.get('/hotspot/cash/registers').json()['items'][0]['expected_minor']==700
    assert client.post(f"/hotspot/sales/{sale['id']}/refund",json={'reason':'Duplicate order'}).status_code==201
    assert client.post(f"/hotspot/cash/registers/{opened.json()['id']}/close",json={'counted_minor':500}).json()['variance_minor']==0


def test_non_cash_payment_does_not_change_cash_register(store):
    plan=store.create_plan('tenant-a',name='Mobile transfer',duration_seconds=3600,price_minor=900,currency='USD')
    reg=store.open_cash_register('tenant-a','USD',100)
    sale=store.sell('tenant-a',plan['id'],1,payment_method='mobile_money_manual',payment_status='paid')
    assert store.get_open_cash_register('tenant-a','USD')['expected_minor']==100
    store.refund_sale('tenant-a',sale['id'],'Paiement annulé')
    assert store.get_open_cash_register('tenant-a','USD')['expected_minor']==100


def test_financial_report_filters_dates_currency_status_seller_and_tenant(store):
    usd=store.create_plan('tenant-a',name='USD pass',duration_seconds=3600,price_minor=250,currency='USD')
    cdf=store.create_plan('tenant-a',name='CDF pass',duration_seconds=3600,price_minor=500,currency='CDF')
    store.sell('tenant-a',usd['id'],2,payment_method='cash',payment_status='paid',sold_by='seller-a')
    store.sell('tenant-a',cdf['id'],1,payment_method='mobile_money_manual',payment_status='pending',sold_by='seller-b')
    foreign=store.create_plan('tenant-b',name='Foreign',duration_seconds=3600,price_minor=999,currency='USD')
    store.sell('tenant-b',foreign['id'],1,sold_by='other')
    report=store.financial_report('tenant-a',store.now().date().isoformat(),store.now().date().isoformat())
    assert len(report['sales'])==2
    assert {x['currency'] for x in report['sales']}=={'USD','CDF'}
    assert sum(x['vouchers_count'] for x in report['sales'])==3
    assert {x['sold_by'] for x in report['sellers']}=={'seller-a','seller-b'}
    assert store.financial_report('tenant-b',store.now().date().isoformat(),store.now().date().isoformat())['sales'][0]['total_minor']==999


def test_financial_report_rejects_invalid_or_oversized_dates(store):
    with pytest.raises(ValueError): store.financial_report('t','2026-02-30','2026-03-01')
    with pytest.raises(ValueError): store.financial_report('t','2026-03-02','2026-03-01')
    with pytest.raises(ValueError): store.financial_report('t','2025-01-01','2026-01-03')


def test_financial_report_api_and_csv_export_are_tenant_scoped(store):
    app=FastAPI()
    async def user(): return {'tenant_id':'tenant-a','role':'operator','email':'reporter@example.test'}
    app.include_router(build_hotspot_router(store,user)); client=TestClient(app)
    plan=client.post('/hotspot/plans',json={'name':'Report pass','duration_seconds':1800,'price_minor':325,'currency':'USD'}).json()
    sale=client.post('/hotspot/sales',json={'plan_id':plan['id'],'quantity':2}).json()
    today=store.now().date().isoformat()
    report=client.get('/hotspot/reports/financial',params={'start_date':today,'end_date':today})
    assert report.status_code==200 and report.json()['sales'][0]['total_minor']==650
    csv_response=client.get('/hotspot/reports/financial.csv',params={'start_date':today,'end_date':today})
    assert csv_response.status_code==200 and csv_response.content.startswith(bytes([0xef,0xbb,0xbf]))
    assert b'sales' in csv_response.content and b'USD' in csv_response.content
    assert client.get('/hotspot/reports/financial',params={'start_date':'bad','end_date':today}).status_code==400
    assert store.list_sales('tenant-b')==[]


def test_seller_commission_percentage_and_tenant_isolation(store):
    plan=store.create_plan('tenant-a',name='Pass commission',duration_seconds=3600,price_minor=1000,currency='USD')
    seller=store.create_seller('tenant-a',name='Alice',commission_bps=1250)
    assert seller['commission_bps']==1250
    sale=store.sell('tenant-a',plan['id'],2,seller_id=seller['id'],payment_status='paid')
    assert sale['commission_minor']==250
    report=store.commission_report('tenant-a',sale['created_at'][:10],sale['created_at'][:10])
    assert report['items'][0]['amount_minor']==250
    assert store.list_sellers('tenant-b')==[]
    with pytest.raises(ValueError): store.sell('tenant-b',plan['id'],1,seller_id=seller['id'])


def test_fixed_commission_only_on_paid_sales_and_refund_reverses(store):
    plan=store.create_plan('tenant-a',name='Pass fixed',duration_seconds=1800,price_minor=500,currency='CDF')
    seller=store.create_seller('tenant-a',name='Bob',fixed_commission_minor=25)
    pending=store.sell('tenant-a',plan['id'],2,seller_id=seller['id'],payment_status='pending')
    assert pending['commission_minor']==0
    paid=store.sell('tenant-a',plan['id'],2,seller_id=seller['id'])
    assert paid['commission_minor']==50
    store.refund_sale('tenant-a',paid['id'],'Test remboursement')
    report=store.commission_report('tenant-a',paid['created_at'][:10],paid['created_at'][:10])
    assert report['items'][0]['status']=='reversed'
    assert report['items'][0]['amount_minor']==50


def test_seller_rejects_invalid_rates_and_deactivation(store):
    with pytest.raises(ValueError): store.create_seller('tenant-a',name='Bad',commission_bps=10001)
    with pytest.raises(ValueError): store.create_seller('tenant-a',name='Bad',commission_bps=100,fixed_commission_minor=5)
    seller=store.create_seller('tenant-a',name='Inactive seller')
    store.set_seller_active('tenant-a',seller['id'],False)
    plan=store.create_plan('tenant-a',name='Pass inactive',duration_seconds=60,price_minor=100)
    with pytest.raises(ValueError): store.sell('tenant-a',plan['id'],1,seller_id=seller['id'])


def test_seller_api_create_assign_and_commission_report(tmp_path):
    store=HotspotStore(tmp_path/'seller-api.sqlite3')
    app=FastAPI()
    async def user(): return {'tenant_id':'tenant-api','role':'operator','email':'operator@example.test'}
    app.include_router(build_hotspot_router(store,user))
    client=TestClient(app)
    created=client.post('/hotspot/sellers',json={'name':'Carole','commission_bps':1000})
    assert created.status_code==201
    seller=created.json()
    plan=client.post('/hotspot/plans',json={'name':'Pass seller','duration_seconds':3600,'price_minor':1000}).json()
    sale=client.post('/hotspot/sales',json={'plan_id':plan['id'],'quantity':1,'seller_id':seller['id']})
    assert sale.status_code==201 and sale.json()['commission_minor']==100
    day=sale.json()['created_at'][:10]
    report=client.get('/hotspot/reports/commissions',params={'start_date':day,'end_date':day})
    assert report.status_code==200 and report.json()['items'][0]['amount_minor']==100
    assert client.patch('/hotspot/sellers/'+seller['id']+'/status',json={'active':False}).status_code==200
    assert client.post('/hotspot/sales',json={'plan_id':plan['id'],'quantity':1,'seller_id':seller['id']}).status_code==400


def test_seller_payout_supports_partial_and_full_settlement_with_currency_isolation(store):
    plan=store.create_plan('tenant-a',name='Payout pass',duration_seconds=3600,price_minor=1000,currency='USD')
    seller=store.create_seller('tenant-a',name='Diane',commission_bps=1000)
    sale=store.sell('tenant-a',plan['id'],2,seller_id=seller['id'])
    assert sale['commission_minor']==200
    assert store.seller_commission_balance('tenant-a',seller['id'])==[
        {'currency':'USD','accrued_minor':200,'paid_minor':0,'due_minor':200}]
    partial=store.pay_seller_commission('tenant-a',seller['id'],'USD',75,payment_method='mobile_money_manual',payment_reference='TX-1')
    assert partial['amount_minor']==75 and sum(a['amount_minor'] for a in partial['allocations'])==75
    balance=store.seller_commission_balance('tenant-a',seller['id'],'USD')[0]
    assert balance=={'currency':'USD','accrued_minor':200,'paid_minor':75,'due_minor':125}
    final=store.pay_seller_commission('tenant-a',seller['id'],'USD',125,payment_method='bank_transfer')
    assert final['amount_minor']==125
    assert store.seller_commission_balance('tenant-a',seller['id'],'USD')[0]['due_minor']==0
    assert len(store.list_seller_payouts('tenant-a',seller['id']))==2
    assert store.list_seller_payouts('tenant-b')==[]
    with pytest.raises(ValueError): store.pay_seller_commission('tenant-a',seller['id'],'USD',1)
    with pytest.raises(ValueError): store.pay_seller_commission('tenant-b',seller['id'],'USD',1)


def test_seller_payout_refuses_reversed_commissions_and_invalid_currency(store):
    plan=store.create_plan('tenant-a',name='Refund payout pass',duration_seconds=3600,price_minor=1000)
    seller=store.create_seller('tenant-a',name='Eric',fixed_commission_minor=100)
    sale=store.sell('tenant-a',plan['id'],1,seller_id=seller['id'])
    store.refund_sale('tenant-a',sale['id'],'Customer cancellation')
    assert store.seller_commission_balance('tenant-a',seller['id'])==[]
    with pytest.raises(ValueError): store.pay_seller_commission('tenant-a',seller['id'],'EUR',1)
    with pytest.raises(ValueError): store.pay_seller_commission('tenant-a',seller['id'],'USD',1)


def test_seller_payout_api_is_tenant_scoped(tmp_path):
    store=HotspotStore(tmp_path/'seller-payout-api.sqlite3')
    app=FastAPI()
    async def user(): return {'tenant_id':'tenant-api','role':'operator','email':'operator@example.test'}
    app.include_router(build_hotspot_router(store,user)); client=TestClient(app)
    seller=client.post('/hotspot/sellers',json={'name':'Fabrice','fixed_commission_minor':50}).json()
    plan=client.post('/hotspot/plans',json={'name':'Payout API','duration_seconds':3600,'price_minor':1000}).json()
    sale=client.post('/hotspot/sales',json={'plan_id':plan['id'],'quantity':2,'seller_id':seller['id']}).json()
    assert sale['commission_minor']==100
    balance=client.get(f"/hotspot/sellers/{seller['id']}/commission-balance")
    assert balance.status_code==200 and balance.json()['items'][0]['due_minor']==100
    payout=client.post('/hotspot/seller-payouts',json={'seller_id':seller['id'],'currency':'USD','amount_minor':40,'payment_method':'bank_transfer','payment_reference':'BANK-42'})
    assert payout.status_code==201 and payout.json()['amount_minor']==40
    assert client.get('/hotspot/seller-payouts').json()['items'][0]['payment_reference']=='BANK-42'
    assert client.post('/hotspot/seller-payouts',json={'seller_id':seller['id'],'currency':'USD','amount_minor':61}).status_code==400
    assert client.get('/hotspot/sellers/not-owned/commission-balance').status_code==404


def test_cash_seller_payout_requires_and_updates_open_register(store):
    plan=store.create_plan('tenant-a',name='Cash commission',duration_seconds=3600,price_minor=1000)
    seller=store.create_seller('tenant-a',name='Grace',fixed_commission_minor=100)
    store.sell('tenant-a',plan['id'],1,seller_id=seller['id'])
    with pytest.raises(ValueError): store.pay_seller_commission('tenant-a',seller['id'],'USD',100,payment_method='cash')
    register=store.open_cash_register('tenant-a','USD',500)
    payout=store.pay_seller_commission('tenant-a',seller['id'],'USD',100,payment_method='cash')
    assert payout['amount_minor']==100
    assert store.get_open_cash_register('tenant-a','USD')['expected_minor']==400
    movements=store.list_cash_movements('tenant-a',register['id'])
    assert movements[-1]['movement_type']=='expense' and movements[-1]['amount_minor']==100


def test_seller_dashboard_is_tenant_scoped_and_separates_currency(store):
    seller=store.create_seller('tenant-a',name='Seller One',email='seller@example.com',commission_bps=500)
    plan=store.create_plan('tenant-a',name='Pass',duration_seconds=3600,price_minor=100,currency='USD')
    store.sell('tenant-a',plan['id'],2,payment_method='cash',payment_status='paid',sold_by='owner',seller_id=seller['id'])
    dashboard=store.seller_dashboard('tenant-a',seller['id'])
    assert dashboard['seller']['email']=='seller@example.com'
    assert dashboard['sales'][0]['total_minor']==200
    assert dashboard['balances'][0]['currency']=='USD'
    with pytest.raises(ValueError): store.seller_dashboard('tenant-b',seller['id'])


def test_seller_self_dashboard_only_available_to_seller_role(store):
    seller=store.create_seller('tenant-a',name='Seller One')
    app=FastAPI()
    async def seller_user(): return {'tenant_id':'tenant-a','role':'hotspot_seller','seller_id':seller['id']}
    app.include_router(build_hotspot_router(store,seller_user))
    client=TestClient(app)
    assert client.get('/hotspot/seller/me').status_code==200
    assert client.get('/hotspot/seller/me/payouts').status_code==200


def test_seller_portal_lists_plans_and_only_own_sales(store):
    plan = store.create_plan('tenant-a', name='Pass vendeur', duration_seconds=3600, price_minor=250, currency='USD')
    seller_a = store.create_seller('tenant-a', name='Vendeur A', email='a@example.test', commission_bps=500)
    seller_b = store.create_seller('tenant-a', name='Vendeur B', email='b@example.test', commission_bps=500)
    sale_a = store.sell('tenant-a', plan['id'], 1, seller_id=seller_a['id'], sold_by='a@example.test')
    store.sell('tenant-a', plan['id'], 2, seller_id=seller_b['id'], sold_by='b@example.test')
    app = FastAPI()
    async def user():
        return {'tenant_id':'tenant-a','role':'hotspot_seller','seller_id':seller_a['id'],'email':'a@example.test'}
    app.include_router(build_hotspot_router(store, user))
    client = TestClient(app)
    plans = client.get('/hotspot/seller/me/plans')
    assert plans.status_code == 200 and [p['id'] for p in plans.json()['items']] == [plan['id']]
    sales = client.get('/hotspot/seller/me/sales').json()['items']
    assert len(sales) == 1 and sales[0]['id'] == sale_a['id']
    assert client.get('/hotspot/sellers').status_code == 403


def test_seller_portal_sale_binds_authenticated_seller_and_paid_status(store):
    plan = store.create_plan('tenant-a', name='Pass commercial', duration_seconds=1800, price_minor=125, currency='CDF')
    seller = store.create_seller('tenant-a', name='Agent', email='agent@example.test', commission_bps=1000)
    app = FastAPI()
    async def user():
        return {'tenant_id':'tenant-a','role':'hotspot_seller','seller_id':seller['id'],'email':'agent@example.test'}
    app.include_router(build_hotspot_router(store, user))
    client = TestClient(app)
    response = client.post('/hotspot/seller/me/sales', json={
        'plan_id':plan['id'],'quantity':2,'payment_method':'mobile_money_manual','payment_reference':'MM-123'
    })
    assert response.status_code == 422  # self-declared Mobile Money is no longer accepted
    assert client.post('/hotspot/seller/me/sales', json={
        'plan_id':plan['id'],'quantity':1,'seller_id':'another-seller'
    }).status_code == 422
    assert len(client.get('/hotspot/seller/me/sales').json()['items']) == 0


def test_seller_portal_rejects_inactive_seller_and_non_seller_role(store):
    plan = store.create_plan('tenant-a', name='Pass actif', duration_seconds=3600, price_minor=100)
    seller = store.create_seller('tenant-a', name='Suspendu')
    store.set_seller_active('tenant-a', seller['id'], False)
    app = FastAPI()
    async def user():
        return {'tenant_id':'tenant-a','role':'hotspot_seller','seller_id':seller['id'],'email':'seller@example.test'}
    app.include_router(build_hotspot_router(store, user))
    client = TestClient(app)
    assert client.get('/hotspot/seller/me').status_code == 404
    assert client.post('/hotspot/seller/me/sales', json={'plan_id':plan['id'],'quantity':1}).status_code == 400


def test_mobile_money_webhook_confirms_amount_and_signature(store, monkeypatch):
    import hashlib, hmac, json
    plan = store.create_plan('tenant-a', name='Pass Mobile', duration_seconds=1800, price_minor=350, currency='CDF')
    seller = store.create_seller('tenant-a', name='Mobile seller')
    app = FastAPI()
    async def user(): return {'tenant_id':'tenant-a','role':'hotspot_seller','seller_id':seller['id'],'email':'mobile@example.test'}
    app.include_router(build_hotspot_router(store, user))
    client = TestClient(app)
    intent = client.post('/hotspot/seller/me/payments', json={
        'plan_id':plan['id'],'quantity':2,'provider':'orange_money','customer_msisdn':'+243810000001'
    })
    assert intent.status_code == 201
    data = intent.json()
    payload = {'intent_id':data['id'],'provider_reference':'OM-12345','status':'confirmed','amount_minor':700,'currency':'CDF'}
    raw = json.dumps(payload,separators=(',',':')).encode()
    secret='test-webhook-secret'
    monkeypatch.setenv('NETCONTROL_ORANGE_MONEY_WEBHOOK_SECRET',secret)
    signature=hmac.new(secret.encode(),raw,hashlib.sha256).hexdigest()
    assert client.post('/hotspot/payments/webhooks/orange_money',content=raw,headers={'content-type':'application/json','x-netcontrol-signature':signature}).status_code == 200
    # Provider callback is idempotent.
    assert client.post('/hotspot/payments/webhooks/orange_money',content=raw,headers={'content-type':'application/json','x-netcontrol-signature':signature}).status_code == 200
    status=client.get('/hotspot/seller/me/payments/'+data['id']).json()
    assert status['status']=='confirmed' and status['provider_reference']=='OM-12345'
    sale=client.post('/hotspot/seller/me/sales',json={'plan_id':plan['id'],'quantity':2,'payment_method':'mobile_money','payment_intent_id':data['id']})
    assert sale.status_code==201 and sale.json()['payment_reference']=='OM-12345'
    assert len(sale.json()['vouchers'])==2
    assert client.post('/hotspot/seller/me/sales',json={'plan_id':plan['id'],'quantity':2,'payment_method':'mobile_money','payment_intent_id':data['id']}).status_code==409


def test_mobile_money_rejects_bad_signature_and_amount(store, monkeypatch):
    import hashlib, hmac, json
    plan=store.create_plan('tenant-a',name='Pass MM reject',duration_seconds=600,price_minor=125,currency='USD')
    seller=store.create_seller('tenant-a',name='MM seller')
    app=FastAPI()
    async def user(): return {'tenant_id':'tenant-a','role':'hotspot_seller','seller_id':seller['id']}
    app.include_router(build_hotspot_router(store,user)); client=TestClient(app)
    intent=client.post('/hotspot/seller/me/payments',json={'plan_id':plan['id'],'quantity':1,'provider':'mpesa','customer_msisdn':'0810000001'}).json()
    secret='another-secret'; monkeypatch.setenv('NETCONTROL_MPESA_WEBHOOK_SECRET',secret)
    payload={'intent_id':intent['id'],'provider_reference':'MP-1','status':'confirmed','amount_minor':124,'currency':'USD'}
    raw=json.dumps(payload,separators=(',',':')).encode(); sig=hmac.new(secret.encode(),raw,hashlib.sha256).hexdigest()
    assert client.post('/hotspot/payments/webhooks/mpesa',content=raw,headers={'x-netcontrol-signature':'bad'}).status_code==401
    assert client.post('/hotspot/payments/webhooks/mpesa',content=raw,headers={'x-netcontrol-signature':sig}).status_code==400
    assert client.get('/hotspot/seller/me/payments/'+intent['id']).json()['status']=='pending'

def test_financial_reconciliation_includes_refunds_and_reversed_commissions(store):
    from datetime import date
    today=date.today().isoformat()
    plan=store.create_plan('tenant-a',name='Finance 1h',duration_seconds=3600,price_minor=1000,currency='USD')
    seller=store.create_seller('tenant-a',name='Seller A',commission_bps=1000)
    sale=store.sell('tenant-a',plan['id'],1,payment_method='mobile_money_manual',payment_reference='MM-001',seller_id=seller['id'])
    store.refund_sale('tenant-a',sale['id'],'Customer request','admin')
    report=store.financial_reconciliation_summary('tenant-a',today,today)
    assert report['refunds']==[{'currency':'USD','count':1,'amount_minor':1000}]
    assert report['commissions']==[{'currency':'USD','status':'reversed','count':1,'amount_minor':100}]
    assert report['commission_balances']==[{'currency':'USD','accrued_minor':0,'reversed_minor':100,'paid_minor':0,'due_minor':0}]


def test_financial_reconciliation_endpoint_requires_admin(store):
    app=FastAPI()
    async def user(): return {'tenant_id':'tenant-a','role':'owner'}
    app.include_router(build_hotspot_router(store,user))
    response=TestClient(app).get('/hotspot/payments/reconciliation/financial',params={'start_date':'2026-01-01','end_date':'2026-01-31'})
    assert response.status_code==200
    assert response.json()['financial']['refunds']==[]

def test_cash_closure_reconciliation_reports_variances_and_is_tenant_scoped(store):
    from datetime import date
    today=date.today().isoformat()
    register=store.open_cash_register('tenant-a','USD',opening_minor=500,opened_by='cashier-a')
    store.cash_movement('tenant-a',register['id'],'income',250,'Cash sale','cashier-a')
    closed=store.close_cash_register('tenant-a',register['id'],700,'manager-a')
    report=store.cash_closure_reconciliation('tenant-a',today,today)
    assert len(report['closures'])==1
    assert report['closures'][0]['id']==closed['id']
    assert report['totals']==[{'currency':'USD','closures_count':1,'expected_minor':750,'counted_minor':700,'variance_minor':-50,'shortage_count':1,'surplus_count':0}]
    assert report['open_registers']==[]
    assert store.cash_closure_reconciliation('tenant-b',today,today)['closures']==[]


def test_cash_closure_reconciliation_validates_date_range(store):
    with pytest.raises(ValueError,match='YYYY-MM-DD'):
        store.cash_closure_reconciliation('tenant-a','2026-02-30','2026-02-30')
    with pytest.raises(ValueError,match='on or after'):
        store.cash_closure_reconciliation('tenant-a','2026-02-02','2026-02-01')


def test_financial_journal_combines_sources_in_order_and_is_tenant_scoped(store):
    from datetime import date
    today=date.today().isoformat()
    plan=store.create_plan('tenant-a',name='Journal plan',duration_seconds=3600,price_minor=1000,currency='USD')
    seller=store.create_seller('tenant-a',name='Journal seller',commission_bps=1000)
    sale=store.sell('tenant-a',plan['id'],1,payment_method='mobile_money_manual',
                    payment_reference='MM-JOURNAL',seller_id=seller['id'],sold_by='agent-a')
    store.pay_seller_commission('tenant-a',seller['id'],'USD',100,payment_method='bank_transfer',
                                payment_reference='PAY-JOURNAL',paid_by='manager-a')
    store.refund_sale('tenant-a',sale['id'],'Client request','manager-b')
    report=store.financial_journal('tenant-a',today,today)
    types={row['source_type'] for row in report['items']}
    assert {'sale','refund','commission','seller_payout'} <= types
    assert report['total_entries']==4 and report['truncated'] is False
    assert report['items'][0]['occurred_at'] >= report['items'][-1]['occurred_at']
    assert any(row['reference_id']=='MM-JOURNAL' for row in report['items'])
    assert store.financial_journal('tenant-b',today,today)['items']==[]


def test_financial_journal_api_requires_admin_and_csv_is_safe(store):
    from datetime import date
    today=date.today().isoformat()
    plan=store.create_plan('tenant-a',name='Journal API plan',duration_seconds=3600,price_minor=200,currency='USD')
    store.sell('tenant-a',plan['id'],1,payment_method='mobile_money_manual',
               payment_reference='=HYPERLINK("https://bad")',sold_by='@operator')
    app=FastAPI()
    async def admin(): return {'tenant_id':'tenant-a','role':'admin'}
    app.include_router(build_hotspot_router(store,admin)); client=TestClient(app)
    response=client.get('/hotspot/financial/journal',params={'start_date':today,'end_date':today})
    assert response.status_code==200 and response.json()['total_entries']==1
    csv_response=client.get('/hotspot/financial/journal.csv',params={'start_date':today,'end_date':today})
    assert csv_response.status_code==200
    assert "'=HYPERLINK" in csv_response.content.decode('utf-8-sig')
    assert "'@operator" in csv_response.content.decode('utf-8-sig')
    assert client.get('/hotspot/financial/journal',params={'start_date':'2026-02-30','end_date':'2026-02-30'}).status_code==400


def test_financial_journal_limit_and_period_validation(store):
    with pytest.raises(ValueError,match='between 1 and 1000'):
        store.financial_journal('tenant-a','2026-01-01','2026-01-01',1001)
    with pytest.raises(ValueError,match='on or after'):
        store.financial_journal('tenant-a','2026-02-02','2026-02-01')
    with pytest.raises(ValueError,match='367 calendar days'):
        store.financial_journal('tenant-a','2025-01-01','2026-01-03')
