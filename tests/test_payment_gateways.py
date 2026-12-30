import httpx
import pytest
from netcontrol_hotspot.gateways import RestPaymentGateway, GatewayNotConfigured, GatewayError

@pytest.mark.asyncio
async def test_rest_gateway_sends_idempotent_collect_request_and_validates_response():
    seen = {}
    def handler(request):
        seen['headers'] = dict(request.headers)
        seen['body'] = request.read()
        return httpx.Response(200, json={'transaction_id':'provider-123','payment_url':'https://pay.example/abc','status':'pending'})
    env = {
        'NETCONTROL_ORANGE_MONEY_PAYMENT_CREATE_URL':'https://api.example/collect',
        'NETCONTROL_ORANGE_MONEY_API_TOKEN':'secret-token',
        'NETCONTROL_ORANGE_MONEY_MERCHANT_ID':'merchant-1',
        'NETCONTROL_MOBILE_MONEY_CALLBACK_URL':'https://netcontrol.example/hotspot/payments/webhooks',
    }
    gateway = RestPaymentGateway('orange_money', environ=env, transport=httpx.MockTransport(handler))
    intent = {'id':'intent-1','tenant_id':'t1','seller_id':'s1','plan_id':'p1','quantity':2,
              'amount_minor':500,'currency':'CDF','customer_msisdn':'+243900000000',
              'expires_at':'2026-12-25T12:00:00+00:00'}
    result = await gateway.initiate(intent)
    assert result == {'provider_reference':'provider-123','checkout_url':'https://pay.example/abc','provider_status':'pending'}
    assert seen['headers']['idempotency-key'] == 'intent-1'
    assert b'"amount_minor":500' in seen['body']
    assert b'orange_money' in seen['body']

@pytest.mark.asyncio
async def test_rest_gateway_requires_all_credentials():
    gateway = RestPaymentGateway('mpesa', environ={})
    with pytest.raises(GatewayNotConfigured):
        await gateway.initiate({'id':'x'})

@pytest.mark.asyncio
async def test_rest_gateway_rejects_non_https_endpoint():
    env = {'NETCONTROL_AFRIMONEY_PAYMENT_CREATE_URL':'http://payments.example/create',
           'NETCONTROL_AFRIMONEY_API_TOKEN':'x','NETCONTROL_AFRIMONEY_MERCHANT_ID':'m',
           'NETCONTROL_MOBILE_MONEY_CALLBACK_URL':'https://netcontrol.example/hotspot/payments/webhooks'}
    gateway = RestPaymentGateway('afrimoney', environ=env)
    with pytest.raises(GatewayError):
        await gateway.initiate({'id':'x','amount_minor':1,'currency':'USD','customer_msisdn':'123456789','expires_at':'x','tenant_id':'t','seller_id':'s','plan_id':'p','quantity':1})

from cryptography.fernet import Fernet
from netcontrol_hotspot.gateways import PaymentProviderConfigStore

def test_provider_config_encrypts_secrets_and_is_tenant_scoped(tmp_path):
    key = Fernet.generate_key().decode()
    configs = PaymentProviderConfigStore(tmp_path/'providers.sqlite3', encryption_key=key)
    saved = configs.save('tenant-a', 'orange_money', payment_url='https://api.example/collect',
        health_url='https://api.example/health', merchant_id='merchant-a', api_token='super-secret-token',
        webhook_secret='a-webhook-secret-long-enough', callback_url='https://nc.example/hotspot/payments/webhooks', enabled=True)
    assert saved['api_token'] == 'super-secret-token'
    assert configs.get('tenant-b', 'orange_money') is None
    assert configs.list_public('tenant-a')[0]['merchant_id'] == 'merchant-a'
    raw = (tmp_path/'providers.sqlite3').read_bytes()
    assert b'super-secret-token' not in raw and b'a-webhook-secret-long-enough' not in raw

def test_provider_config_requires_encryption_key(tmp_path):
    configs = PaymentProviderConfigStore(tmp_path/'providers.sqlite3')
    with pytest.raises(RuntimeError, match='NETCONTROL_SECRETS_KEY'):
        configs.save('tenant-a', 'mpesa', payment_url='https://a.example/pay', health_url='https://a.example/health',
            merchant_id='m', api_token='12345678', webhook_secret='1234567890123456',
            callback_url='https://nc.example/callback', enabled=True)

@pytest.mark.asyncio
async def test_gateway_health_check_uses_safe_authenticated_get():
    seen = {}
    def handler(request):
        seen['method'] = request.method
        seen['auth'] = request.headers.get('authorization')
        return httpx.Response(200, json={'status':'ok'})
    config = {'payment_url':'https://api.example/pay','health_url':'https://api.example/health',
        'merchant_id':'m','api_token':'secret-token','callback_url':'https://nc.example/callback'}
    gateway = RestPaymentGateway('mpesa', config=config, transport=httpx.MockTransport(handler))
    assert await gateway.test_connection() == {'reachable':True,'http_status':200}
    assert seen == {'method':'GET','auth':'Bearer secret-token'}

def test_provider_configuration_api_is_operator_only_and_masks_credentials(tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from netcontrol_hotspot.api import build_hotspot_router
    from netcontrol_hotspot.store import HotspotStore
    monkeypatch.setenv('NETCONTROL_SECRETS_KEY', Fernet.generate_key().decode())
    store = HotspotStore(tmp_path/'hotspot.sqlite3')
    app = FastAPI()
    async def operator_user(): return {'tenant_id':'tenant-1','role':'operator'}
    app.include_router(build_hotspot_router(store, operator_user))
    client = TestClient(app)
    payload = {'payment_url':'https://pay.example/create','health_url':'https://pay.example/health',
        'merchant_id':'merchant-1','api_token':'private-token-123','webhook_secret':'private-webhook-secret',
        'callback_url':'https://nc.example/hotspot/payments/webhooks','enabled':True}
    saved = client.put('/hotspot/providers/orange_money', json=payload)
    assert saved.status_code == 200
    assert 'api_token' not in saved.text and 'webhook_secret' not in saved.text
    listing = client.get('/hotspot/providers').json()['items']
    assert listing[0]['enabled'] and listing[0]['merchant_id'] == 'merchant-1'
    async def seller_user(): return {'tenant_id':'tenant-1','role':'hotspot_seller','seller_id':'s1'}
    seller_app = FastAPI(); seller_app.include_router(build_hotspot_router(store, seller_user))
    assert TestClient(seller_app).get('/hotspot/providers').status_code == 403


def test_provider_enable_toggle_is_tenant_scoped(tmp_path):
    key = Fernet.generate_key().decode()
    configs = PaymentProviderConfigStore(tmp_path/'providers.sqlite3', encryption_key=key)
    configs.save('tenant-a', 'mpesa', payment_url='https://api.example/pay',
        health_url='https://api.example/health', merchant_id='m', api_token='private-token',
        webhook_secret='private-webhook-secret', callback_url='https://nc.example/callback', enabled=True)
    updated = configs.set_enabled('tenant-a', 'mpesa', False)
    assert updated['enabled'] is False
    assert configs.list_public('tenant-b') == []
    with pytest.raises(ValueError, match='not configured'):
        configs.set_enabled('tenant-b', 'mpesa', True)


def test_mobile_money_admin_api_lists_masked_transactions_and_controls_provider(tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from netcontrol_hotspot.api import build_hotspot_router
    from netcontrol_hotspot.store import HotspotStore
    monkeypatch.setenv('NETCONTROL_SECRETS_KEY', Fernet.generate_key().decode())
    store = HotspotStore(tmp_path/'hotspot.sqlite3')
    app = FastAPI()
    async def admin_user(): return {'tenant_id':'tenant-1','role':'admin'}
    app.include_router(build_hotspot_router(store, admin_user))
    client = TestClient(app)
    payload = {'payment_url':'https://pay.example/create','health_url':'https://pay.example/health',
        'merchant_id':'merchant-1','api_token':'private-token-123','webhook_secret':'private-webhook-secret',
        'callback_url':'https://nc.example/hotspot/payments/webhooks','enabled':True}
    assert client.put('/hotspot/providers/airtel_money', json=payload).status_code == 200
    disabled = client.patch('/hotspot/providers/airtel_money/enabled', json={'enabled':False})
    assert disabled.status_code == 200 and disabled.json()['enabled'] is False
    import sqlite3
    with sqlite3.connect(store.path) as db:
        db.execute("""INSERT INTO hotspot_payment_intents
            (id,tenant_id,seller_id,plan_id,quantity,provider,customer_msisdn,amount_minor,currency,status,expires_at,created_at,updated_at)
            VALUES('pi-1','tenant-1','seller-1','plan-1',1,'airtel_money','+243900123456',2500,'CDF','pending','2099-01-01','2026-12-25','2026-12-25')""")
        db.execute("""INSERT INTO hotspot_payment_intents
            (id,tenant_id,seller_id,plan_id,quantity,provider,customer_msisdn,amount_minor,currency,status,expires_at,created_at,updated_at)
            VALUES('pi-2','tenant-2','seller-2','plan-1',1,'airtel_money','+243900999999',2500,'CDF','pending','2099-01-01','2026-12-25','2026-12-25')""")
    result = client.get('/hotspot/payments/transactions').json()['items']
    assert len(result) == 1
    assert result[0]['customer_phone_masked'].endswith('3456')
    assert '+243900123456' not in str(result)
    async def operator_user(): return {'tenant_id':'tenant-1','role':'operator'}
    operator_app = FastAPI(); operator_app.include_router(build_hotspot_router(store, operator_user))
    assert TestClient(operator_app).get('/hotspot/payments/transactions').status_code == 403


def test_mobile_money_reconciliation_matches_and_flags_unlinked_sales(tmp_path):
    import sqlite3
    from netcontrol_hotspot.payments import MobileMoneyStore
    from netcontrol_hotspot.store import HotspotStore
    store = HotspotStore(tmp_path/'reconcile.sqlite3')
    plan = store.create_plan('tenant-a', name='1h', duration_seconds=3600, price_minor=2500, currency='CDF')
    sale = store.sell('tenant-a', plan['id'], 1, payment_method='mobile_money_manual',
                      payment_status='paid', payment_reference='provider-ref-1')
    MobileMoneyStore(store.path)  # initialize payment-intent ledger
    with sqlite3.connect(store.path) as db:
        db.execute("""INSERT INTO hotspot_payment_intents
            (id,tenant_id,seller_id,plan_id,quantity,provider,customer_msisdn,amount_minor,currency,status,
             provider_reference,sale_id,expires_at,created_at,confirmed_at,updated_at)
            VALUES(?,?,?,?,1,'mpesa','+243900123456',2500,'CDF','consumed','provider-ref-1',?,
                   '2099-01-01','2026-12-25','2026-12-25','2026-12-25')""",
            ('intent-linked','tenant-a','seller-a',plan['id'],sale['id']))
        db.execute("""INSERT INTO hotspot_payment_intents
            (id,tenant_id,seller_id,plan_id,quantity,provider,customer_msisdn,amount_minor,currency,status,
             provider_reference,expires_at,created_at,updated_at)
            VALUES('intent-open','tenant-a','seller-a',?,1,'mpesa','+243900000000',2500,'CDF','confirmed',
                   'provider-ref-2','2099-01-01','2026-12-25','2026-12-25')""", (plan['id'],))
        db.execute("""INSERT INTO hotspot_payment_intents
            (id,tenant_id,seller_id,plan_id,quantity,provider,customer_msisdn,amount_minor,currency,status,
             provider_reference,expires_at,created_at,updated_at)
            VALUES('intent-other','tenant-b','seller-b',?,1,'mpesa','+243900000001',2500,'CDF','confirmed',
                   'provider-ref-3','2099-01-01','2026-12-25','2026-12-25')""", (plan['id'],))
    report = MobileMoneyStore(store.path).reconciliation_report('tenant-a')
    assert report['summary']['matched'] == 1
    assert report['summary']['confirmed_not_sold'] == 1
    assert report['summary']['sale_without_confirmed_intent'] == 0
    assert all(x['id'] != 'intent-other' for x in report['items'])


def test_mobile_money_reconciliation_api_is_admin_only_and_validates_dates(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from netcontrol_hotspot.api import build_hotspot_router
    from netcontrol_hotspot.store import HotspotStore
    store = HotspotStore(tmp_path/'reconcile-api.sqlite3')
    app = FastAPI()
    async def admin(): return {'tenant_id':'tenant-a','role':'admin'}
    app.include_router(build_hotspot_router(store, admin))
    client = TestClient(app)
    assert client.get('/hotspot/payments/reconciliation?start_date=2026-12-01&end_date=2026-12-31').status_code == 200
    assert client.get('/hotspot/payments/reconciliation?start_date=bad').status_code == 400
    async def operator(): return {'tenant_id':'tenant-a','role':'operator'}
    app2 = FastAPI(); app2.include_router(build_hotspot_router(store, operator))
    assert TestClient(app2).get('/hotspot/payments/reconciliation').status_code == 403


def test_mobile_money_reconciliation_matches_by_reference_and_checks_quantity_plan(tmp_path):
    import sqlite3
    from netcontrol_hotspot.payments import MobileMoneyStore
    from netcontrol_hotspot.store import HotspotStore
    store = HotspotStore(tmp_path/'reconcile-reference.sqlite3')
    plan = store.create_plan('tenant-a', name='2h', duration_seconds=7200, price_minor=4000, currency='CDF')
    sale = store.sell('tenant-a', plan['id'], 2, payment_method='mobile_money_manual',
                      payment_status='paid', payment_reference='provider-ref-link')
    MobileMoneyStore(store.path)
    with sqlite3.connect(store.path) as db:
        db.execute("""INSERT INTO hotspot_payment_intents
            (id,tenant_id,seller_id,plan_id,quantity,provider,customer_msisdn,amount_minor,currency,status,
             provider_reference,expires_at,created_at,updated_at)
            VALUES('intent-no-sale-link','tenant-a','seller-a',?,2,'mpesa','+243900123456',8000,'CDF','confirmed',
                   'provider-ref-link','2099-01-01','2026-12-25','2026-12-25')""", (plan['id'],))
    report = MobileMoneyStore(store.path).reconciliation_report('tenant-a')
    assert report['summary']['sale_link_missing'] == 1
    assert report['summary']['sale_without_confirmed_intent'] == 0
    assert report['items'][0]['quantity'] == 2


def test_mobile_money_reconciliation_flags_duplicate_sale_references(tmp_path):
    import sqlite3
    from netcontrol_hotspot.payments import MobileMoneyStore
    from netcontrol_hotspot.store import HotspotStore
    store = HotspotStore(tmp_path/'reconcile-duplicate.sqlite3')
    plan = store.create_plan('tenant-a', name='1h', duration_seconds=3600, price_minor=1000, currency='CDF')
    first = store.sell('tenant-a', plan['id'], 1, payment_method='mobile_money_manual', payment_status='paid', payment_reference='same-ref')
    second = store.sell('tenant-a', plan['id'], 1, payment_method='mobile_money_manual', payment_status='paid', payment_reference='same-ref')
    MobileMoneyStore(store.path)
    with sqlite3.connect(store.path) as db:
        db.execute("""INSERT INTO hotspot_payment_intents
            (id,tenant_id,seller_id,plan_id,quantity,provider,customer_msisdn,amount_minor,currency,status,
             provider_reference,sale_id,expires_at,created_at,updated_at)
            VALUES('intent-duplicate','tenant-a','seller-a',?,1,'mpesa','+243900123456',1000,'CDF','consumed',
                   'same-ref',?,'2099-01-01','2026-12-25','2026-12-25')""", (plan['id'], first['id']))
    report = MobileMoneyStore(store.path).reconciliation_report('tenant-a')
    assert report['summary']['duplicate_sale_reference'] == 1
    assert report['summary']['sale_without_confirmed_intent'] == 0


def test_mobile_money_reconciliation_csv_export_is_admin_only_and_formula_safe(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from netcontrol_hotspot.api import build_hotspot_router
    from netcontrol_hotspot.store import HotspotStore
    store = HotspotStore(tmp_path/'reconcile-export.sqlite3')
    plan = store.create_plan('tenant-a', name='CSV plan', duration_seconds=3600, price_minor=1250, currency='CDF')
    store.sell('tenant-a', plan['id'], 1, payment_method='mobile_money_manual',
               payment_status='paid', payment_reference='=HYPERLINK("https://evil.example")')
    app = FastAPI()
    async def admin(): return {'tenant_id':'tenant-a','role':'admin'}
    app.include_router(build_hotspot_router(store, admin))
    client = TestClient(app)
    response = client.get('/hotspot/payments/reconciliation.csv')
    assert response.status_code == 200
    assert 'text/csv' in response.headers['content-type']
    assert "'=HYPERLINK" in response.content.decode('utf-8-sig')
    assert 'attachment;' in response.headers['content-disposition']
    assert client.get('/hotspot/payments/reconciliation.csv?start_date=2026-99-99').status_code == 400
    async def operator(): return {'tenant_id':'tenant-a','role':'operator'}
    app2 = FastAPI(); app2.include_router(build_hotspot_router(store, operator))
    assert TestClient(app2).get('/hotspot/payments/reconciliation.csv').status_code == 403
