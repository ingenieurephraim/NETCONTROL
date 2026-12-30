import os, time
from cryptography.fernet import Fernet
os.environ.setdefault("NETCONTROL_ENCRYPTION_KEY", Fernet.generate_key().decode())
os.environ.setdefault("NETCONTROL_AUTH_SECRET", "test-only-secret-that-is-longer-than-32-characters")
os.environ.setdefault("NETCONTROL_DATA_DIR", "/tmp/netcontrol-host-tests-suite")
from fastapi.testclient import TestClient
from netcontrol_host.main import app, _password_hash, _password_ok, _token, _decode


def test_password_hash_verifies_and_uses_unique_salt():
    first = _password_hash("Correct horse battery staple")
    second = _password_hash("Correct horse battery staple")
    assert first != second
    assert _password_ok("Correct horse battery staple", first)
    assert not _password_ok("wrong", first)


def test_signed_tokens_reject_tampering_and_expiry():
    token = _token({"sub": "u1", "tid": "t1", "exp": int(time.time()) + 60})
    assert _decode(token)["sub"] == "u1"
    body, _ = token.split(".", 1)
    try:
        _decode(body + ".invalid")
        assert False
    except Exception:
        pass
    expired = _token({"sub": "u1", "tid": "t1", "exp": int(time.time()) - 1})
    try:
        _decode(expired)
        assert False
    except Exception:
        pass


def test_health_and_dashboard_static_files():
    client = TestClient(app)
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/").status_code == 200
    assert client.get("/web/app.js").status_code == 200


def _auth_user(role="owner"):
    import uuid
    from datetime import datetime, timezone
    from netcontrol_host.main import _db
    tenant_id, user_id = str(uuid.uuid4()), str(uuid.uuid4())
    with _db() as db:
        db.execute("INSERT INTO tenants VALUES(?,?,?)", (tenant_id, "Test Org", datetime.now(timezone.utc).isoformat()))
        db.execute("INSERT INTO users(id,tenant_id,email,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,?)", (user_id, tenant_id, f"{user_id}@example.test",
            _password_hash("A-very-strong-test-password"), role, 1, datetime.now(timezone.utc).isoformat()))
    token = _token({"sub": user_id, "tid": tenant_id, "exp": int(time.time()) + 600})
    return {"Authorization": f"Bearer {token}"}, tenant_id, user_id


def test_tenant_admin_can_create_list_and_deactivate_users():
    client = TestClient(app)
    headers, tenant_id, _ = _auth_user("owner")
    created = client.post("/admin/users", headers=headers, json={
        "email": f"operator-{tenant_id}@example.test", "password": "A-strong-password-123", "role": "operator"
    })
    assert created.status_code == 201
    uid = created.json()["id"]
    assert created.json()["role"] == "operator"
    listed = client.get("/admin/users", headers=headers)
    assert listed.status_code == 200
    assert any(x["id"] == uid for x in listed.json()["items"])
    disabled = client.patch(f"/admin/users/{uid}/status", headers=headers, json={"active": False})
    assert disabled.status_code == 200 and disabled.json()["active"] is False
    assert client.get("/admin/tenant", headers=headers).json()["active_users"] == 1


def test_tenant_admin_routes_enforce_role_and_tenant_isolation():
    client = TestClient(app)
    viewer_headers, _, _ = _auth_user("viewer")
    assert client.get("/admin/users", headers=viewer_headers).status_code == 403
    owner_headers, _, _ = _auth_user("owner")
    other_headers, _, _ = _auth_user("owner")
    other_created = client.post("/admin/users", headers=other_headers, json={
        "email": f"isolated-{other_headers['Authorization'][-8:]}@example.test", "password": "A-strong-password-123", "role": "viewer"
    })
    assert other_created.status_code == 201
    other_id = other_created.json()["id"]
    assert client.patch(f"/admin/users/{other_id}/status", headers=owner_headers, json={"active": False}).status_code == 404


def test_only_owner_can_grant_admin_and_cannot_disable_self():
    client = TestClient(app)
    admin_headers, _, admin_id = _auth_user("admin")
    response = client.post("/admin/users", headers=admin_headers, json={
        "email": f"newadmin-{admin_headers['Authorization'][-8:]}@example.test", "password": "A-strong-password-123", "role": "admin"
    })
    assert response.status_code == 403
    self_disable = client.patch(f"/admin/users/{admin_id}/status", headers=admin_headers, json={"active": False})
    assert self_disable.status_code == 400


def test_web_contains_login_and_tenant_user_admin_controls():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    html = (root / "web" / "index.html").read_text()
    js = (root / "web" / "app.js").read_text()
    assert 'id="login-submit"' in html
    assert 'id="login-password-toggle"' in html
    assert 'id="logout"' in html
    assert "removeItem('nc_token')" in js and "$('logout').hidden=!state.token" in js
    assert "login-password-toggle" in js and "field.type=visible?'text':'password'" in js
    assert 'id="user-create-form"' in html
    assert "'/admin/users'" in js or '"/admin/users"' in js
    assert '/auth/login' in js


def test_admin_can_create_scoped_hotspot_seller_login_and_seller_sees_only_self():
    from netcontrol_host.main import hotspot
    from uuid import uuid4
    client=TestClient(app)
    headers,tenant_id,_=_auth_user('owner')
    seller=hotspot.create_seller(tenant_id,name='Portal Seller '+str(uuid4())[:8],email='portal-seller-'+str(uuid4())[:8]+'@example.test')
    email=seller['email']; password='Seller-Strong-Password-2026!'
    created=client.post('/admin/hotspot/seller-accounts',headers=headers,json={'seller_id':seller['id'],'email':email,'password':password})
    assert created.status_code==201
    assert client.patch(f"/admin/users/{created.json()['id']}/role", headers=headers, json={"role": "viewer"}).status_code == 403
    login=client.post('/auth/login',json={'email':email,'password':password})
    assert login.status_code==200 and login.json()['user']['role']=='hotspot_seller'
    seller_headers={'Authorization':'Bearer '+login.json()['access_token']}
    assert client.get('/hotspot/seller/me',headers=seller_headers).status_code==200
    assert client.get('/hotspot/sellers',headers=seller_headers).status_code==403
    assert client.post('/hotspot/plans',headers=seller_headers,json={'name':'Nope','duration_seconds':3600}).status_code==403


def test_billing_plan_catalog_and_trial_subscription_are_tenant_scoped():
    client = TestClient(app)
    headers, tenant_id, _ = _auth_user("owner")
    plans = client.get('/billing/plans', headers=headers)
    assert plans.status_code == 200
    assert {p['id'] for p in plans.json()['items']} == {'starter', 'business', 'enterprise'}
    response = client.get('/billing/subscription', headers=headers)
    assert response.status_code == 200
    assert response.json()['subscription']['plan_id'] == 'starter'
    assert response.json()['subscription']['status'] == 'trialing'
    assert response.json()['usage']['users'] == 1
    assert client.get('/billing/invoices', headers=headers).json()['items'] == []


def test_only_configured_superadmin_can_assign_subscription_and_invoice(monkeypatch):
    import netcontrol_host.main as host
    client = TestClient(app)
    headers, tenant_id, user_id = _auth_user('owner')
    assert client.get('/superadmin/overview', headers=headers).status_code == 403
    with host._db() as db:
        email = db.execute('SELECT email FROM users WHERE id=?', (user_id,)).fetchone()['email']
    monkeypatch.setattr(host, 'SUPERADMIN_EMAILS', {email})
    overview = client.get('/superadmin/overview', headers=headers)
    assert overview.status_code == 200
    assigned = client.put(f'/superadmin/tenants/{tenant_id}/subscription', headers=headers, json={
        'plan_id': 'business', 'status': 'active', 'period_days': 30,
        'payment_status': 'paid', 'payment_reference': 'MM-TEST-123'
    })
    assert assigned.status_code == 200
    assert assigned.json()['invoice_status'] == 'paid'
    current = client.get('/billing/subscription', headers=headers).json()['subscription']
    assert current['plan_id'] == 'business' and current['status'] == 'active'
    invoices = client.get('/billing/invoices', headers=headers).json()['items']
    assert len(invoices) == 1 and invoices[0]['payment_reference'] == 'MM-TEST-123'


def test_subscription_expiry_blocks_router_and_user_quota_creation():
    import netcontrol_host.main as host
    from datetime import datetime, timezone, timedelta
    client = TestClient(app)
    headers, tenant_id, _ = _auth_user('owner')
    host._subscription(tenant_id)
    expired = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    with host._db() as db:
        db.execute("UPDATE saas_subscriptions SET current_period_end=? WHERE tenant_id=?", (expired, tenant_id))
    assert client.get('/billing/subscription', headers=headers).json()['subscription']['status'] == 'expired'
    created = client.post('/routers', headers=headers, json={
        'name': 'Quota router', 'host': '192.0.2.1', 'port': 443, 'username': 'api', 'password': 'router-password'
    })
    assert created.status_code == 402
    user = client.post('/admin/users', headers=headers, json={
        'email': f'expired-{tenant_id}@example.test', 'password': 'A-strong-password-123', 'role': 'viewer'
    })
    assert user.status_code == 402


def test_superadmin_subscription_rejects_unknown_tenant_and_invalid_plan(monkeypatch):
    import netcontrol_host.main as host
    client = TestClient(app)
    headers, _, user_id = _auth_user('owner')
    with host._db() as db:
        email = db.execute('SELECT email FROM users WHERE id=?', (user_id,)).fetchone()['email']
    monkeypatch.setattr(host, 'SUPERADMIN_EMAILS', {email})
    assert client.put('/superadmin/tenants/not-a-tenant/subscription', headers=headers, json={
        'plan_id': 'starter', 'status': 'active', 'period_days': 30
    }).status_code == 404
    assert client.put('/superadmin/tenants/not-a-tenant/subscription', headers=headers, json={
        'plan_id': 'free-unlimited', 'status': 'active', 'period_days': 30
    }).status_code == 422


def test_saas_billing_ui_controls_exist():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    html = (root / 'web' / 'index.html').read_text()
    js = (root / 'web' / 'app.js').read_text()
    assert 'id="saas-billing"' in html
    assert 'id="superadmin-subscription-form"' in html
    assert '/billing/subscription' in js
    assert '/superadmin/overview' in js


def test_saas_payment_intent_requires_org_admin_and_is_tenant_scoped():
    client = TestClient(app)
    owner_headers, tenant_id, _ = _auth_user('owner')
    created = client.post('/billing/payment-intents', headers=owner_headers, json={
        'plan_id': 'business', 'provider': 'orange_money', 'customer_msisdn': '+243900000000'
    })
    assert created.status_code == 201
    body = created.json()
    assert body['status'] == 'pending' and body['gateway_initiated'] is False
    assert body['amount_minor'] == 4900 and body['currency'] == 'USD'
    assert client.get(f"/billing/payment-intents/{body['id']}", headers=owner_headers).status_code == 200
    other_headers, _, _ = _auth_user('owner')
    assert client.get(f"/billing/payment-intents/{body['id']}", headers=other_headers).status_code == 404
    viewer_headers, _, _ = _auth_user('viewer')
    assert client.post('/billing/payment-intents', headers=viewer_headers, json={
        'plan_id': 'business', 'provider': 'orange_money', 'customer_msisdn': '+243900000000'
    }).status_code == 403


def test_saas_payment_webhook_confirms_invoice_and_renews_subscription(monkeypatch):
    import hashlib, hmac, json, uuid
    from datetime import datetime, timezone, timedelta
    import netcontrol_host.main as host
    client = TestClient(app)
    headers, tenant_id, _ = _auth_user('owner')
    host._subscription(tenant_id)
    intent_id, invoice_id = str(uuid.uuid4()), str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    end = (now + timedelta(minutes=15)).isoformat()
    with host._db() as db:
        sub = db.execute('SELECT id FROM saas_subscriptions WHERE tenant_id=?', (tenant_id,)).fetchone()
        db.execute("INSERT INTO saas_invoices(id,tenant_id,subscription_id,plan_id,amount_minor,currency,status,payment_reference,period_start,period_end,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (invoice_id, tenant_id, sub['id'], 'business', 4900, 'USD', 'pending', intent_id, now.isoformat(), end, now.isoformat()))
        db.execute("INSERT INTO saas_payment_intents(id,tenant_id,plan_id,provider,customer_msisdn,amount_minor,currency,status,invoice_id,period_days,expires_at,created_at) VALUES(?,?,?,?,?,?,?,'pending',?,?,?,?)",
            (intent_id, tenant_id, 'business', 'orange_money', '+243900000000', 4900, 'USD', invoice_id, 30, end, now.isoformat()))
        db.execute("UPDATE saas_subscriptions SET status='past_due',grace_until=? WHERE tenant_id=?", ((now + timedelta(days=2)).isoformat(), tenant_id))
    secret = 'test-saas-webhook-secret-123456'
    monkeypatch.setenv('NETCONTROL_ORANGE_MONEY_WEBHOOK_SECRET', secret)
    payload = {'intent_id': intent_id, 'status': 'confirmed', 'amount_minor': 4900, 'currency': 'USD', 'provider_reference': 'ORANGE-TXN-' + intent_id}
    raw = json.dumps(payload, separators=(',', ':')).encode()
    signature = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    response = client.post('/billing/payments/webhooks/orange_money', content=raw, headers={'content-type':'application/json','x-netcontrol-signature':signature})
    assert response.status_code == 200 and response.json()['status'] == 'confirmed'
    renewed = client.get('/billing/subscription', headers=headers).json()['subscription']
    assert renewed['plan_id'] == 'business' and renewed['status'] == 'active' and renewed['grace_until'] is None
    with host._db() as db:
        assert db.execute('SELECT status FROM saas_invoices WHERE id=?', (invoice_id,)).fetchone()['status'] == 'paid'
    duplicate = client.post('/billing/payments/webhooks/orange_money', content=raw, headers={'content-type':'application/json','x-netcontrol-signature':signature})
    assert duplicate.status_code == 200 and duplicate.json()['duplicate'] is True


def test_saas_payment_webhook_rejects_bad_signature_and_amount(monkeypatch):
    import hashlib, hmac, json, uuid
    from datetime import datetime, timezone, timedelta
    import netcontrol_host.main as host
    client = TestClient(app)
    headers, tenant_id, _ = _auth_user('owner')
    host._subscription(tenant_id)
    intent_id, invoice_id = str(uuid.uuid4()), str(uuid.uuid4())
    now = datetime.now(timezone.utc); end = (now + timedelta(minutes=10)).isoformat()
    with host._db() as db:
        sub=db.execute('SELECT id FROM saas_subscriptions WHERE tenant_id=?',(tenant_id,)).fetchone()
        db.execute("INSERT INTO saas_invoices(id,tenant_id,subscription_id,plan_id,amount_minor,currency,status,payment_reference,period_start,period_end,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(invoice_id,tenant_id,sub['id'],'business',4900,'USD','pending',intent_id,now.isoformat(),end,now.isoformat()))
        db.execute("INSERT INTO saas_payment_intents(id,tenant_id,plan_id,provider,customer_msisdn,amount_minor,currency,status,invoice_id,period_days,expires_at,created_at) VALUES(?,?,?,?,?,?,?,'pending',?,?,?,?)",(intent_id,tenant_id,'business','orange_money','+243900000000',4900,'USD',invoice_id,30,end,now.isoformat()))
    secret='another-saas-webhook-secret-123456'; monkeypatch.setenv('NETCONTROL_ORANGE_MONEY_WEBHOOK_SECRET',secret)
    payload={'intent_id':intent_id,'status':'confirmed','amount_minor':1,'currency':'USD','provider_reference':'BAD-AMOUNT'}
    raw=json.dumps(payload,separators=(',',':')).encode(); sig=hmac.new(secret.encode(),raw,hashlib.sha256).hexdigest()
    assert client.post('/billing/payments/webhooks/orange_money',content=raw,headers={'x-netcontrol-signature':'bad'}).status_code==401
    assert client.post('/billing/payments/webhooks/orange_money',content=raw,headers={'x-netcontrol-signature':sig}).status_code==409
    assert client.get('/billing/subscription',headers=headers).json()['subscription']['plan_id']=='starter'


def test_starter_monthly_voucher_quota_blocks_sales_before_ticket_issuance():
    import netcontrol_host.main as host
    client = TestClient(app)
    headers, tenant_id, _ = _auth_user('owner')
    host._subscription(tenant_id)
    plan = host.hotspot.create_plan(tenant_id, name='Quota test', duration_seconds=3600, price_minor=100, currency='USD')
    host.hotspot.sell(tenant_id, plan['id'], 100, payment_status='paid')
    assert host.hotspot.monthly_voucher_count(tenant_id) == 100
    response = client.post('/hotspot/sales', headers=headers, json={'plan_id':plan['id'],'quantity':1,'payment_method':'cash','payment_status':'paid'})
    assert response.status_code == 402
    stock = client.post('/hotspot/vouchers', headers=headers, json={'plan_id':plan['id'],'quantity':1})
    assert stock.status_code == 402
    assert host.hotspot.monthly_voucher_count(tenant_id) == 100



def test_saas_lifecycle_reminder_is_idempotent_and_tenant_scoped():
    import netcontrol_host.main as host
    from datetime import datetime, timezone, timedelta
    headers, tenant_id, _ = _auth_user("owner")
    now = datetime.now(timezone.utc)
    host._subscription(tenant_id)
    due = now + timedelta(days=1)
    with host._db() as db:
        db.execute("UPDATE saas_subscriptions SET status='active',current_period_end=?,grace_until=NULL WHERE tenant_id=?", (due.isoformat(), tenant_id))
    first = host.process_saas_lifecycle(now)
    second = host.process_saas_lifecycle(now + timedelta(minutes=1))
    assert first["upcoming"] == 1
    assert second["upcoming"] == 0
    client = TestClient(host.app)
    notices = client.get('/billing/notifications', headers=headers)
    assert notices.status_code == 200
    assert len(notices.json()["items"]) == 1


def test_saas_lifecycle_grace_then_suspension_and_paid_reactivation():
    import netcontrol_host.main as host
    from datetime import datetime, timezone, timedelta
    headers, tenant_id, _ = _auth_user("owner")
    now = datetime.now(timezone.utc)
    host._subscription(tenant_id)
    due = now - timedelta(hours=1)
    with host._db() as db:
        db.execute("UPDATE saas_subscriptions SET status='active',current_period_end=?,grace_until=NULL WHERE tenant_id=?", (due.isoformat(), tenant_id))
    result = host.process_saas_lifecycle(now)
    assert result["past_due"] == 1
    sub = host._subscription(tenant_id)
    assert sub["status"] == "past_due"
    assert host._enforce_quota(tenant_id, "users") is None  # grace keeps service available
    grace = datetime.fromisoformat(sub["grace_until"])
    host.process_saas_lifecycle(grace + timedelta(seconds=1))
    assert host._subscription(tenant_id)["status"] == "suspended"
    import pytest
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as blocked:
        host._enforce_quota(tenant_id, "users")
    assert blocked.value.status_code == 402
    with host._db() as db:
        db.execute("UPDATE saas_subscriptions SET status='active',current_period_end=?,grace_until=NULL WHERE tenant_id=?", ((now + timedelta(days=30)).isoformat(), tenant_id))
    assert host._subscription(tenant_id)["status"] == "active"


def test_postgres_auth_mode_requires_tenant_and_uses_postgres_repository(monkeypatch):
    import netcontrol_host.main as host
    client = TestClient(app)
    monkeypatch.setenv("NETCONTROL_AUTH_STORAGE", "postgres")
    monkeypatch.setenv("NETCONTROL_DATABASE_URL", "postgresql://db.example/netcontrol")

    class FakeRepository:
        def __init__(self, url):
            assert url == "postgresql://db.example/netcontrol"
        def login_lock_remaining(self, **kwargs):
            assert kwargs["tenant_id"] == "pg-tenant"
            return 0
        def record_auth_event(self, **kwargs):
            assert kwargs["tenant_id"] == "pg-tenant"
        def clear_login_pair(self, **kwargs):
            assert kwargs["tenant_id"] == "pg-tenant"
        def get_login_user(self, *, tenant_id, email):
            assert tenant_id == "pg-tenant" and email == "pg-user@example.test"
            return {"id": "pg-user", "tenant_id": tenant_id, "email": email,
                    "password_hash": host._password_hash("A-very-strong-test-password"),
                    "role": "owner", "active": 1, "seller_id": None}
        def get_user(self, *, tenant_id, user_id):
            assert tenant_id == "pg-tenant" and user_id == "pg-user"
            return {"id": user_id, "tenant_id": tenant_id, "email": "pg-user@example.test",
                    "role": "owner", "active": 1, "seller_id": None}
        def create_session(self, **kwargs):
            self.session_id = kwargs["session_id"]
        def get_session(self, *, tenant_id, user_id, session_id):
            return {"id": session_id, "revoked_at": None,
                    "expires_at": (host.datetime.now(host.timezone.utc) + host.timedelta(hours=1)).isoformat()}
        def touch_session(self, **kwargs):
            return True

    monkeypatch.setattr(host, "PostgresAuthRepository", FakeRepository)
    missing_tenant = client.post("/auth/login", json={
        "email": "pg-user@example.test", "password": "A-very-strong-test-password"})
    assert missing_tenant.status_code == 400

    response = client.post("/auth/login", json={
        "email": "pg-user@example.test", "password": "A-very-strong-test-password",
        "tenant_id": "pg-tenant"})
    assert response.status_code == 200
    token = response.json()["access_token"]
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200 and me.json()["tenant_id"] == "pg-tenant", me.text


def test_postgres_registration_creates_owner_and_trial_atomically_at_repository_boundary(monkeypatch):
    import netcontrol_host.main as host
    client = TestClient(app)
    monkeypatch.setenv("NETCONTROL_AUTH_STORAGE", "postgres")
    monkeypatch.setenv("NETCONTROL_DATABASE_URL", "postgresql://db.example/netcontrol")
    captured = {}

    class FakeRepository:
        def __init__(self, url):
            assert url == "postgresql://db.example/netcontrol"
        def register_tenant_owner_trial(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(host, "PostgresAuthRepository", FakeRepository)
    response = client.post("/auth/register", json={
        "organization_name": "  Example   Network ",
        "email": " OWNER@EXAMPLE.COM ",
        "password": "A-very-strong-test-password",
    })
    assert response.status_code == 201
    body = response.json()
    assert body["plan"] == "starter" and body["subscription_status"] == "trialing"
    assert body["tenant_id"] == captured["tenant_id"]
    assert captured["email"] == "owner@example.com"
    assert host._password_ok("A-very-strong-test-password", captured["password_hash"])
    assert body["trial_ends_at"].endswith("+00:00")


def test_postgres_registration_is_disabled_in_sqlite_mode(monkeypatch):
    monkeypatch.setenv("NETCONTROL_AUTH_STORAGE", "sqlite")
    response = TestClient(app).post("/auth/register", json={
        "organization_name": "Example Network", "email": "owner@example.com",
        "password": "A-very-strong-test-password",
    })
    assert response.status_code == 404


def test_superadmin_tenant_directory_search_filters_and_paginates(monkeypatch):
    import netcontrol_host.main as host
    client = TestClient(app)
    headers, tenant_id, user_id = _auth_user('owner')
    with host._db() as db:
        email = db.execute('SELECT email FROM users WHERE id=?', (user_id,)).fetchone()['email']
        db.execute('UPDATE tenants SET name=? WHERE id=?', ('Kinshasa Pilot Network', tenant_id))
    monkeypatch.setattr(host, 'SUPERADMIN_EMAILS', {email})
    found = client.get('/superadmin/overview?q=kinshasa&limit=1&offset=0', headers=headers)
    assert found.status_code == 200
    body = found.json()
    assert body['filtered_count'] == 1 and body['limit'] == 1
    assert body['tenants'][0]['id'] == tenant_id
    assert body['tenant_count'] >= 1
    assert client.get('/superadmin/overview?plan_id=not-a-plan', headers=headers).status_code == 422
    assert client.get('/superadmin/overview?status=unknown', headers=headers).status_code == 422


def test_superadmin_tenant_detail_contains_scoped_subscription_usage_and_invoices(monkeypatch):
    import netcontrol_host.main as host
    client = TestClient(app)
    headers, tenant_id, user_id = _auth_user('owner')
    with host._db() as db:
        email = db.execute('SELECT email FROM users WHERE id=?', (user_id,)).fetchone()['email']
    monkeypatch.setattr(host, 'SUPERADMIN_EMAILS', {email})
    detail = client.get(f'/superadmin/tenants/{tenant_id}', headers=headers)
    assert detail.status_code == 200
    body = detail.json()
    assert body['tenant']['id'] == tenant_id
    assert body['subscription']['plan_id'] == 'starter'
    assert body['usage']['users'] == 1
    assert body['usage']['monthly_vouchers'] >= 0
    assert body['invoices'] == []
    assert client.get('/superadmin/tenants/unknown-tenant', headers=headers).status_code == 404


def test_permission_catalog_is_admin_only_and_describes_effective_roles():
    client = TestClient(app)
    owner_headers, _, _ = _auth_user("owner")
    response = client.get("/admin/permissions", headers=owner_headers)
    assert response.status_code == 200
    payload = response.json()
    roles = {item["role"]: item for item in payload["roles"]}
    assert payload["current_role"] == "owner"
    assert roles["owner"]["all_permissions"] is True
    assert "device.qos.manage" in roles["operator"]["permissions"]
    assert "device.qos.manage" not in roles["viewer"]["permissions"]
    assert set(roles["hotspot_seller"]["permissions"]) == {"hotspot.sales.read", "hotspot.sales.create"}
    viewer_headers, _, _ = _auth_user("viewer")
    assert client.get("/admin/permissions", headers=viewer_headers).status_code == 403


def test_owner_can_change_tenant_user_role_and_admin_cannot_grant_admin():
    client = TestClient(app)
    owner_headers, tenant_id, _ = _auth_user("owner")
    created = client.post("/admin/users", headers=owner_headers, json={
        "email": f"role-target-{tenant_id}@example.test",
        "password": "A-strong-password-123", "role": "viewer",
    })
    assert created.status_code == 201
    uid = created.json()["id"]
    changed = client.patch(f"/admin/users/{uid}/role", headers=owner_headers, json={"role": "operator"})
    assert changed.status_code == 200 and changed.json()["role"] == "operator"
    granted = client.patch(f"/admin/users/{uid}/role", headers=owner_headers, json={"role": "admin"})
    assert granted.status_code == 200 and granted.json()["role"] == "admin"

    admin_headers, admin_tenant, _ = _auth_user("admin")
    admin_created = client.post("/admin/users", headers=admin_headers, json={
        "email": f"admin-target-{admin_tenant}@example.test",
        "password": "A-strong-password-123", "role": "viewer",
    })
    assert admin_created.status_code == 201
    denied = client.patch(f"/admin/users/{admin_created.json()['id']}/role", headers=admin_headers, json={"role": "admin"})
    assert denied.status_code == 403


def test_role_change_rejects_self_escalation_and_cross_tenant_targets():
    client = TestClient(app)
    owner_headers, _, owner_id = _auth_user("owner")
    assert client.patch(f"/admin/users/{owner_id}/role", headers=owner_headers, json={"role": "viewer"}).status_code == 400
    other_headers, _, other_id = _auth_user("owner")
    assert client.patch(f"/admin/users/{other_id}/role", headers=owner_headers, json={"role": "viewer"}).status_code == 404


def test_password_change_revokes_existing_sessions_and_records_event():
    client = TestClient(app)
    headers, tenant_id, user_id = _auth_user("owner")
    changed = client.post("/auth/change-password", headers=headers, json={
        "current_password": "A-very-strong-test-password",
        "new_password": "New-very-strong-password-2026!"
    })
    assert changed.status_code == 200
    assert changed.json()["sessions_revoked"] is True
    assert client.get("/auth/me", headers=headers).status_code == 401
    login = client.post("/auth/login", json={"email": f"{user_id}@example.test",
        "password": "New-very-strong-password-2026!"})
    assert login.status_code == 200
    events = client.get("/admin/auth-events", headers={"Authorization": "Bearer " + login.json()["access_token"]})
    assert events.status_code == 200
    assert any(item["event_type"] == "password_change" for item in events.json()["items"])


def test_admin_password_reset_is_tenant_scoped_and_revokes_target_sessions():
    client = TestClient(app)
    owner_headers, tenant_id, _ = _auth_user("owner")
    created = client.post("/admin/users", headers=owner_headers, json={
        "email": f"reset-{tenant_id}@example.test", "password": "Initial-strong-password-2026!", "role": "viewer"
    })
    assert created.status_code == 201
    uid = created.json()["id"]
    login = client.post("/auth/login", json={"email": f"reset-{tenant_id}@example.test",
        "password": "Initial-strong-password-2026!"})
    assert login.status_code == 200
    target_headers = {"Authorization": "Bearer " + login.json()["access_token"]}
    reset = client.post(f"/admin/users/{uid}/reset-password", headers=owner_headers,
        json={"new_password": "Reset-strong-password-2026!"})
    assert reset.status_code == 200 and reset.json()["sessions_revoked"]
    assert client.get("/auth/me", headers=target_headers).status_code == 401
    assert client.post("/auth/login", json={"email": f"reset-{tenant_id}@example.test",
        "password": "Reset-strong-password-2026!"}).status_code == 200


def test_admin_cannot_reset_owner_or_other_tenant_password():
    client = TestClient(app)
    owner_headers, _, owner_id = _auth_user("owner")
    admin_headers, _, _ = _auth_user("admin")
    assert client.post(f"/admin/users/{owner_id}/reset-password", headers=admin_headers,
        json={"new_password": "Reset-strong-password-2026!"}).status_code == 404
    # Owners must use their own current-password flow; self-reset is rejected.
    assert client.post(f"/admin/users/{owner_id}/reset-password", headers=owner_headers,
        json={"new_password": "Reset-strong-password-2026!"}).status_code == 400


def test_login_rate_limit_returns_429_and_retry_after(monkeypatch):
    import uuid
    import netcontrol_host.main as host
    monkeypatch.setenv('NETCONTROL_LOGIN_PAIR_MAX_FAILURES', '2')
    monkeypatch.setenv('NETCONTROL_LOGIN_IP_MAX_FAILURES', '10')
    client = TestClient(app, client=('198.51.100.31', 4312))
    headers, tenant_id, user_id = _auth_user('owner')
    with host._db() as db:
        email = db.execute('SELECT email FROM users WHERE id=?', (user_id,)).fetchone()['email']
    payload = {'email': email, 'password': 'definitely-wrong-password'}
    assert client.post('/auth/login', json=payload).status_code == 401
    assert client.post('/auth/login', json=payload).status_code == 401
    blocked = client.post('/auth/login', json=payload)
    assert blocked.status_code == 429
    assert int(blocked.headers['retry-after']) > 0
    assert blocked.json()['detail'] == 'Too many login attempts; try again later'


def test_login_rate_limit_is_scoped_to_ip_email_pair_and_success_clears_pair(monkeypatch):
    import netcontrol_host.main as host
    monkeypatch.setenv('NETCONTROL_LOGIN_PAIR_MAX_FAILURES', '2')
    monkeypatch.setenv('NETCONTROL_LOGIN_IP_MAX_FAILURES', '20')
    headers, tenant_id, user_id = _auth_user('owner')
    with host._db() as db:
        row = db.execute('SELECT email FROM users WHERE id=?', (user_id,)).fetchone()
    email = row['email']
    first_ip = TestClient(app, client=('198.51.100.32', 4312))
    second_ip = TestClient(app, client=('198.51.100.33', 4312))
    bad = {'email': email, 'password': 'wrong-password'}
    assert first_ip.post('/auth/login', json=bad).status_code == 401
    assert first_ip.post('/auth/login', json=bad).status_code == 401
    assert first_ip.post('/auth/login', json=bad).status_code == 429
    good = {'email': email, 'password': 'A-very-strong-test-password'}
    assert second_ip.post('/auth/login', json=good).status_code == 200


def test_auth_event_retention_is_tenant_scoped_and_dry_run_by_default():
    from datetime import datetime, timezone, timedelta
    import uuid
    import netcontrol_host.main as host
    client = TestClient(app)
    owner_headers, tenant_id, user_id = _auth_user('owner')
    other_headers, other_tenant, other_id = _auth_user('owner')
    old = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    with host._db() as db:
        for tid, uid in ((tenant_id, user_id), (other_tenant, other_id)):
            db.execute('INSERT INTO auth_events(id,tenant_id,user_id,email,event_type,success,created_at) VALUES(?,?,?,?,?,?,?)',
                       (str(uuid.uuid4()), tid, uid, uid+'@example.test', 'login', 0, old))
    preview = client.delete('/admin/auth-events?older_than_days=90', headers=owner_headers)
    assert preview.status_code == 200 and preview.json()['matched_events'] == 1
    assert preview.json()['deleted'] == 0 and preview.json()['dry_run'] is True
    deleted = client.delete('/admin/auth-events?older_than_days=90&dry_run=false', headers=owner_headers)
    assert deleted.status_code == 200 and deleted.json()['deleted'] == 1
    with host._db() as db:
        assert db.execute('SELECT COUNT(*) FROM auth_events WHERE tenant_id=? AND created_at=?',
                          (tenant_id, old)).fetchone()[0] == 0
        assert db.execute('SELECT COUNT(*) FROM auth_events WHERE tenant_id=? AND created_at=?',
                          (other_tenant, old)).fetchone()[0] == 1


def test_openapi_schema_resolves_monitoring_alert_input():
    client = TestClient(app)
    response = client.get('/openapi.json')
    assert response.status_code == 200
    schema = response.json()
    assert 'AlertRuleInput' in schema['components']['schemas']
    assert '/routers/{router_id}/monitoring/alerts/rules' in schema['paths']


def test_login_sessions_can_be_listed_and_revoked_individually():
    from uuid import uuid4
    from datetime import datetime, timezone
    from netcontrol_host.main import _db
    client = TestClient(app)
    tenant_id, user_id = str(uuid4()), str(uuid4())
    email = f'session-{uuid4()}@example.test'
    with _db() as db:
        db.execute('INSERT INTO tenants VALUES(?,?,?)', (tenant_id, 'Session Test', datetime.now(timezone.utc).isoformat()))
        db.execute('INSERT INTO users(id,tenant_id,email,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,?)',
            (user_id, tenant_id, email, _password_hash('A-very-strong-test-password'), 'owner', 1, datetime.now(timezone.utc).isoformat()))
    login1 = client.post('/auth/login', json={'email': email, 'password': 'A-very-strong-test-password'})
    login2 = client.post('/auth/login', json={'email': email, 'password': 'A-very-strong-test-password'})
    assert login1.status_code == login2.status_code == 200
    h1 = {'Authorization': 'Bearer ' + login1.json()['access_token']}
    h2 = {'Authorization': 'Bearer ' + login2.json()['access_token']}
    sessions = client.get('/auth/sessions', headers=h1)
    assert sessions.status_code == 200 and len(sessions.json()['items']) >= 2
    current = next(item for item in sessions.json()['items'] if item['current'])
    other = next(item for item in sessions.json()['items'] if not item['current'])
    assert client.delete('/auth/sessions/' + other['id'], headers=h1).status_code == 200
    assert client.get('/auth/me', headers=h2).status_code == 401
    assert client.get('/auth/me', headers=h1).status_code == 200
    assert current['id'] != other['id']


def test_revoke_other_sessions_preserves_current_session():
    from uuid import uuid4
    from datetime import datetime, timezone
    from netcontrol_host.main import _db
    client = TestClient(app)
    tenant_id, user_id = str(uuid4()), str(uuid4())
    email = f'revoke-{uuid4()}@example.test'
    with _db() as db:
        db.execute('INSERT INTO tenants VALUES(?,?,?)', (tenant_id, 'Revoke Test', datetime.now(timezone.utc).isoformat()))
        db.execute('INSERT INTO users(id,tenant_id,email,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,?)',
            (user_id, tenant_id, email, _password_hash('A-very-strong-test-password'), 'owner', 1, datetime.now(timezone.utc).isoformat()))
    a = client.post('/auth/login', json={'email': email, 'password': 'A-very-strong-test-password'}).json()['access_token']
    b = client.post('/auth/login', json={'email': email, 'password': 'A-very-strong-test-password'}).json()['access_token']
    ha, hb = {'Authorization': 'Bearer ' + a}, {'Authorization': 'Bearer ' + b}
    result = client.delete('/auth/sessions', headers=ha)
    assert result.status_code == 200 and result.json()['current_session_preserved'] is True
    assert client.get('/auth/me', headers=ha).status_code == 200
    assert client.get('/auth/me', headers=hb).status_code == 401


def test_password_recovery_token_is_one_time_and_revokes_sessions(monkeypatch):
    import uuid
    from datetime import datetime, timezone, timedelta
    import netcontrol_host.main as host
    client = TestClient(app)
    tenant_id, user_id = str(uuid.uuid4()), str(uuid.uuid4())
    email = f"recover-{user_id}@example.test"
    now = datetime.now(timezone.utc).isoformat()
    session_id = str(uuid.uuid4())
    with host._db() as db:
        db.execute("INSERT INTO tenants VALUES(?,?,?)", (tenant_id, "Recovery Org", now))
        db.execute("INSERT INTO users(id,tenant_id,email,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,?)",
                   (user_id, tenant_id, email, host._password_hash("Old-password-12345"), "owner", 1, now))
        db.execute("INSERT INTO auth_sessions(id,tenant_id,user_id,created_at,expires_at,last_seen_at) VALUES(?,?,?,?,?,?)",
                   (session_id, tenant_id, user_id, now,
                    (datetime.now(timezone.utc)+timedelta(hours=1)).isoformat(), now))
    sent = {}
    monkeypatch.setattr(host, "_send_recovery_email", lambda recipient, token: sent.update(recipient=recipient, token=token))
    response = client.post("/auth/password-recovery/request", json={"email": email})
    assert response.status_code == 200 and "token" not in response.text
    assert sent["recipient"] == email
    completed = client.post("/auth/password-recovery/complete", json={
        "tenant_id": tenant_id, "token": sent["token"], "new_password": "New-password-12345"})
    assert completed.status_code == 200 and completed.json()["sessions_revoked"] is True
    with host._db() as db:
        user = db.execute("SELECT password_hash,auth_version FROM users WHERE id=?", (user_id,)).fetchone()
        session = db.execute("SELECT revoked_at FROM auth_sessions WHERE id=?", (session_id,)).fetchone()
    assert host._password_ok("New-password-12345", user["password_hash"])
    assert user["auth_version"] == 1 and session["revoked_at"] is not None
    reused = client.post("/auth/password-recovery/complete", json={
        "tenant_id": tenant_id, "token": sent["token"], "new_password": "Another-password-123"})
    assert reused.status_code == 400


def test_password_recovery_unknown_account_has_same_generic_response(monkeypatch):
    import netcontrol_host.main as host
    client = TestClient(app)
    monkeypatch.setattr(host, "_send_recovery_email", lambda recipient, token: (_ for _ in ()).throw(AssertionError("must not send")))
    response = client.post("/auth/password-recovery/request", json={"email": "not-found@example.test"})
    assert response.status_code == 200
    assert response.json() == {"ok": True, "message": "If the account exists, recovery instructions will be sent."}
    assert "token" not in response.text
