from __future__ import annotations

import sys
import types

import pytest

from netcontrol_host.postgres_auth import PostgresAuthRepository


class FakeCursor:
    def __init__(self, rows=()):
        self.rows = list(rows)
    def fetchone(self):
        return self.rows[0] if self.rows else None
    def fetchall(self):
        return self.rows


class FakeConnection:
    def __init__(self, events, rows=()):
        self.events, self.rows = events, rows
    def __enter__(self):
        self.events.append("begin")
        return self
    def __exit__(self, typ, value, tb):
        self.events.append("rollback" if typ else "commit")
    def execute(self, sql, params):
        self.events.append(("sql", " ".join(sql.split()), params))
        return FakeCursor(self.rows)


def install_fake(monkeypatch, events, rows=()):
    monkeypatch.setitem(sys.modules, "psycopg", types.SimpleNamespace(
        connect=lambda url: FakeConnection(events, rows)))


def test_create_user_is_tenant_scoped_and_normalizes_email(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    repo = PostgresAuthRepository("postgresql://db.example/netcontrol")
    repo.create_user(tenant_id="t-1", user_id="u-1", email=" OWNER@EXAMPLE.COM ",
                     password_hash="hash", role="owner", created_at="now")
    assert events[1][1].startswith("SELECT set_config('netcontrol.tenant_id'")
    assert events[2][2] == ("u-1", "t-1", "owner@example.com", "hash", "owner", 1, "now", None)
    assert events[-1] == "commit"


def test_get_user_returns_only_requested_tenant(monkeypatch):
    events = []
    row = ("u-1", "t-1", "owner@example.com", "owner", 1, None)
    install_fake(monkeypatch, events, [row])
    result = PostgresAuthRepository("postgresql://db.example/netcontrol").get_user(
        tenant_id="t-1", user_id="u-1")
    assert result == dict(zip(("id", "tenant_id", "email", "role", "active", "seller_id"), row))
    assert events[2][2] == ("u-1", "t-1")


def test_list_users_bounds_limit_before_query(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    repo = PostgresAuthRepository("postgresql://db.example/netcontrol")
    with pytest.raises(ValueError, match="limit"):
        repo.list_users(tenant_id="t-1", limit=501)
    assert not events


def test_empty_tenant_fails_closed(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    repo = PostgresAuthRepository("postgresql://db.example/netcontrol")
    with pytest.raises(ValueError, match="tenant_id"):
        repo.create_user(tenant_id="", user_id="u", email="a@b.com",
                         password_hash="h", role="owner", created_at="now")
    assert not events


def test_get_login_user_is_scoped_and_returns_password_hash(monkeypatch):
    events = []
    row = ("u-1", "t-1", "owner@example.com", "hash", "owner", 1, None)
    install_fake(monkeypatch, events, [row])
    result = PostgresAuthRepository("postgresql://db.example/netcontrol").get_login_user(
        tenant_id="t-1", email=" OWNER@EXAMPLE.COM ")
    assert result == dict(zip(("id", "tenant_id", "email", "password_hash", "role", "active", "seller_id"), row))
    assert events[2][2] == ("owner@example.com", "t-1")


def test_get_login_user_rejects_empty_tenant_before_connecting(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    repo = PostgresAuthRepository("postgresql://db.example/netcontrol")
    with pytest.raises(ValueError, match="tenant_id"):
        repo.get_login_user(tenant_id="", email="owner@example.com")
    assert not events


def test_set_user_active_is_tenant_scoped(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    repo = PostgresAuthRepository("postgresql://db.example/netcontrol")
    # The fake cursor reports one updated row for this repository operation.
    original = FakeConnection.execute
    def execute(self, sql, params):
        cursor = original(self, sql, params)
        cursor.rowcount = 1
        return cursor
    monkeypatch.setattr(FakeConnection, "execute", execute)
    assert repo.set_user_active(tenant_id="t-1", user_id="u-1", active=False)
    assert events[2][2] == (0, "u-1", "t-1")


def test_list_admin_users_uses_tenant_context(monkeypatch):
    events = []
    row = ("u-1", "user@example.com", "viewer", 1, "2026-01-01T00:00:00Z")
    install_fake(monkeypatch, events, [row])
    result = PostgresAuthRepository("postgresql://db.example/netcontrol").list_admin_users(tenant_id="t-1")
    assert result == [dict(zip(("id", "email", "role", "active", "created_at"), row))]
    assert events[1][1].startswith("SELECT set_config('netcontrol.tenant_id'")
    assert events[2][2] == ("t-1",)


def test_get_tenant_summary_reads_tenant_and_active_count(monkeypatch):
    events = []
    tenant = ("t-1", "Example", "2026-01-01T00:00:00Z")
    count = (3,)
    install_fake(monkeypatch, events, [tenant])
    # The fake connection returns the same rows for every statement, so model
    # the second query with a connection that switches result sets.
    class TwoQueryConnection(FakeConnection):
        def __init__(self, events):
            super().__init__(events)
            self.calls = 0
        def execute(self, sql, params):
            self.events.append(("sql", " ".join(sql.split()), params))
            if sql.startswith("SELECT set_config"):
                return FakeCursor([])
            self.calls += 1
            return FakeCursor([tenant] if self.calls == 1 else [count])
    monkeypatch.setitem(sys.modules, "psycopg", types.SimpleNamespace(
        connect=lambda url: TwoQueryConnection(events)))
    result = PostgresAuthRepository("postgresql://db.example/netcontrol").get_tenant_summary(tenant_id="t-1")
    assert result == {"id": "t-1", "name": "Example", "created_at": "2026-01-01T00:00:00Z", "active_users": 3}


def test_count_active_users_uses_tenant_scope(monkeypatch):
    events = []
    install_fake(monkeypatch, events, [(4,)])
    count = PostgresAuthRepository("postgresql://db.example/netcontrol").count_active_users(tenant_id="t-1")
    assert count == 4
    assert events[1][1].startswith("SELECT set_config('netcontrol.tenant_id'")
    assert events[2][2] == ("t-1",)


def test_count_active_users_rejects_empty_tenant(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    with pytest.raises(ValueError, match="tenant_id"):
        PostgresAuthRepository("postgresql://db.example/netcontrol").count_active_users(tenant_id=" ")
    assert not events


def test_create_seller_account_is_tenant_scoped_and_normalizes_email(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    PostgresAuthRepository("postgresql://db.example/netcontrol").create_seller_account(
        tenant_id="t-1", user_id="u-seller", seller_id="seller-7",
        email=" Seller@Example.com ", password_hash="hash", created_at="now")
    assert events[1][1].startswith("SELECT set_config('netcontrol.tenant_id'")
    assert events[2][2] == ("u-seller", "t-1", "seller@example.com", "hash", "now", "seller-7")
    assert "hotspot_seller" in events[2][1]
    assert events[-1] == "commit"


def test_create_seller_account_rejects_invalid_email_before_connecting(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    with pytest.raises(ValueError, match="email"):
        PostgresAuthRepository("postgresql://db.example/netcontrol").create_seller_account(
            tenant_id="t-1", user_id="u", seller_id="s", email="bad",
            password_hash="hash", created_at="now")
    assert not events


def test_provision_tenant_owner_is_atomic_and_normalizes_email(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    PostgresAuthRepository("postgresql://db.example/netcontrol").provision_tenant_owner(
        tenant_id="tenant-new", tenant_name="  New Org  ", user_id="owner-new",
        email=" OWNER@EXAMPLE.COM ", password_hash="scrypt-hash", created_at="now")
    sql_events = [event for event in events if isinstance(event, tuple) and event[0] == "sql"]
    assert len(sql_events) == 3  # set_config + tenant + owner
    assert sql_events[1][2] == ("tenant-new", "New Org", "now")
    assert sql_events[2][2] == ("owner-new", "tenant-new", "owner@example.com", "scrypt-hash", "now")
    assert "'owner'" in sql_events[2][1]
    assert events[-1] == "commit"


def test_provision_tenant_owner_rejects_bad_email_before_connecting(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    with pytest.raises(ValueError, match="email"):
        PostgresAuthRepository("postgresql://db.example/netcontrol").provision_tenant_owner(
            tenant_id="t", tenant_name="Org", user_id="u", email="invalid",
            password_hash="hash", created_at="now")
    assert not events


def test_provision_tenant_owner_requires_all_fields_before_connecting(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    with pytest.raises(ValueError, match="required"):
        PostgresAuthRepository("postgresql://db.example/netcontrol").provision_tenant_owner(
            tenant_id="", tenant_name="Org", user_id="u", email="owner@example.com",
            password_hash="hash", created_at="now")
    assert not events


def test_register_tenant_owner_trial_is_single_atomic_transaction(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    PostgresAuthRepository("postgresql://db.example/netcontrol").register_tenant_owner_trial(
        tenant_id="t-new", tenant_name="New Org", user_id="u-owner",
        email=" OWNER@EXAMPLE.COM ", password_hash="scrypt", now="2026-12-25T00:00:00Z",
        trial_ends_at="2026-01-08T00:00:00Z", subscription_id="sub-1")
    sql = [e for e in events if isinstance(e, tuple) and e[0] == "sql"]
    assert len(sql) == 4  # tenant context + tenant + owner + trial
    assert sql[1][2] == ("t-new", "New Org", "2026-12-25T00:00:00Z")
    assert sql[2][2] == ("u-owner", "t-new", "owner@example.com", "scrypt", "2026-12-25T00:00:00Z")
    assert "'starter', 'trialing'" in sql[3][1]
    assert sql[3][2] == ("sub-1", "t-new", "2026-12-25T00:00:00Z", "2026-01-08T00:00:00Z", "2026-12-25T00:00:00Z", "2026-12-25T00:00:00Z")
    assert events[-1] == "commit"


def test_register_tenant_owner_trial_rejects_invalid_input_before_connecting(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    with pytest.raises(ValueError, match="email"):
        PostgresAuthRepository("postgresql://db.example/netcontrol").register_tenant_owner_trial(
            tenant_id="t", tenant_name="Org", user_id="u", email="bad",
            password_hash="hash", now="now", trial_ends_at="later", subscription_id="sub")
    assert events == []


def test_get_subscription_reads_only_current_tenant(monkeypatch):
    events = []
    row = ("sub-1", "tenant-1", "starter", "trialing", "2026-01-01T00:00:00+00:00",
           "2026-01-15T00:00:00+00:00", "2026-01-01T00:00:00+00:00",
           "2026-01-01T00:00:00+00:00", None)
    install_fake(monkeypatch, events, [row])
    result = PostgresAuthRepository("postgresql://db.example/netcontrol").get_subscription(tenant_id="tenant-1")
    assert result["id"] == "sub-1"
    assert result["tenant_id"] == "tenant-1"
    assert events[1][1].startswith("SELECT set_config('netcontrol.tenant_id'")
    assert events[2][2] == ("tenant-1",)


def test_get_subscription_rejects_missing_tenant_before_connecting(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    with pytest.raises(ValueError, match="tenant_id"):
        PostgresAuthRepository("postgresql://db.example/netcontrol").get_subscription(tenant_id=" ")
    assert not events


def test_advance_subscription_moves_expired_trial_into_grace(monkeypatch):
    events = []
    row = ("trialing", "2026-01-01T00:00:00+00:00", None)
    install_fake(monkeypatch, events, [row])
    result = PostgresAuthRepository("postgresql://db.example/netcontrol").advance_subscription_lifecycle(
        tenant_id="tenant-1", now="2026-01-02T00:00:00+00:00", grace_days=3)
    assert result == "past_due"
    update = [e for e in events if isinstance(e, tuple) and e[0] == "sql"][-1]
    assert "SET status = %s, grace_until = %s" in update[1]
    assert update[2][0] == "past_due"
    assert update[2][3] == "tenant-1"


def test_advance_subscription_suspends_after_grace(monkeypatch):
    events = []
    row = ("past_due", "2026-01-01T00:00:00+00:00", "2026-01-03T00:00:00+00:00")
    install_fake(monkeypatch, events, [row])
    result = PostgresAuthRepository("postgresql://db.example/netcontrol").advance_subscription_lifecycle(
        tenant_id="tenant-1", now="2026-01-04T00:00:00+00:00", grace_days=3)
    assert result == "suspended"
    assert "SET status = %s, updated_at = %s" in events[-2][1]


def test_advance_subscription_validates_timezone_and_grace(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    repo = PostgresAuthRepository("postgresql://db.example/netcontrol")
    with pytest.raises(ValueError, match="timezone"):
        repo.advance_subscription_lifecycle(tenant_id="t", now="2026-01-01T00:00:00", grace_days=3)
    with pytest.raises(ValueError, match="grace_days"):
        repo.advance_subscription_lifecycle(tenant_id="t", now="2026-01-01T00:00:00Z", grace_days=31)
    assert not events


def test_list_saas_invoices_is_tenant_scoped_and_limited(monkeypatch):
    events = []
    install_fake(monkeypatch, events, rows=[("inv-1", "business", 4900, "USD", "paid", "ref", "start", "end", "created", "paid")])
    repo = PostgresAuthRepository("postgresql://db.example/netcontrol")
    result = repo.list_saas_invoices(tenant_id="tenant-a", limit=25)
    assert result[0]["id"] == "inv-1"
    assert events[1][1].startswith("SELECT set_config('netcontrol.tenant_id'")
    assert "WHERE tenant_id = %s" in events[2][1]
    assert events[2][2] == ("tenant-a", 25)


@pytest.mark.parametrize("tenant,limit", [("", 10), ("tenant-a", 0), ("tenant-a", 101)])
def test_list_saas_invoices_rejects_invalid_scope_or_limit(tenant, limit):
    repo = PostgresAuthRepository("postgresql://db.example/netcontrol")
    with pytest.raises(ValueError):
        repo.list_saas_invoices(tenant_id=tenant, limit=limit)



def test_create_saas_invoice_and_payment_intent_is_atomic_and_tenant_scoped(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    repo = PostgresAuthRepository("postgresql://db.example/netcontrol")
    repo.create_saas_invoice_and_payment_intent(
        tenant_id="tenant-a",
        invoice={"id":"inv-1", "tenant_id":"tenant-a", "subscription_id":"sub-1", "plan_id":"business",
                 "amount_minor":4900, "currency":"USD", "period_start":"start", "period_end":"end", "created_at":"now"},
        intent={"id":"pi-1", "tenant_id":"tenant-a", "plan_id":"business", "provider":"mpesa",
                "customer_msisdn":"+243000000000", "amount_minor":4900, "currency":"USD", "invoice_id":"inv-1",
                "period_days":30, "expires_at":"later", "created_at":"now"})
    sql = [event for event in events if isinstance(event, tuple) and event[0] == "sql"]
    assert len(sql) == 3
    assert "INSERT INTO saas_invoices" in sql[1][1]
    assert "INSERT INTO saas_payment_intents" in sql[2][1]
    assert sql[1][2][1] == "tenant-a"
    assert sql[2][2][1] == "tenant-a"
    assert events[-1] == "commit"


def test_create_saas_invoice_and_intent_rejects_cross_tenant_or_mismatch(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    repo = PostgresAuthRepository("postgresql://db.example/netcontrol")
    invoice = {"id":"inv", "tenant_id":"tenant-a", "subscription_id":"sub", "plan_id":"business",
               "amount_minor":100, "currency":"USD", "period_start":"s", "period_end":"e", "created_at":"n"}
    intent = {"id":"pi", "tenant_id":"tenant-b", "plan_id":"business", "provider":"mpesa",
              "customer_msisdn":"+243000000000", "amount_minor":100, "currency":"USD", "invoice_id":"inv",
              "period_days":30, "expires_at":"x", "created_at":"n"}
    with pytest.raises(ValueError, match="tenant mismatch"):
        repo.create_saas_invoice_and_payment_intent(tenant_id="tenant-a", invoice=invoice, intent=intent)
    assert events == []


def test_get_saas_payment_intent_expires_intent_and_invoice_together(monkeypatch):
    events = []
    install_fake(monkeypatch, events, rows=[("pi-1", "inv-1", "business", "mpesa", 4900, "USD", "pending", "", "", "2026-12-24T00:00:00+00:00", "created", None)])
    item = PostgresAuthRepository("postgresql://db.example/netcontrol").get_saas_payment_intent(
        tenant_id="tenant-a", intent_id="pi-1", now="2026-12-25T00:00:00+00:00")
    assert item["status"] == "expired"
    updates = [event for event in events if isinstance(event, tuple) and event[0] == "sql"]
    assert any("UPDATE saas_payment_intents SET status='expired'" in event[1] for event in updates)
    assert any("UPDATE saas_invoices SET status='expired'" in event[1] for event in updates)
    assert events[-1] == "commit"


def test_confirm_saas_payment_renews_subscription_and_pays_invoice_atomically(monkeypatch):
    events = []
    class SequencedConnection(FakeConnection):
        def __init__(self, events):
            super().__init__(events)
            self.calls = 0
        def execute(self, sql, params):
            normalized = " ".join(sql.split())
            self.events.append(("sql", normalized, params))
            self.calls += 1
            if "SELECT id, invoice_id, plan_id, provider" in normalized:
                return FakeCursor([("pi-1", "inv-1", "business", "mpesa", 4900, "USD", "pending", 30, "2027-01-01T00:00:00+00:00")])
            if "SELECT id, current_period_end FROM saas_subscriptions" in normalized:
                return FakeCursor([("sub-1", "2026-12-20T00:00:00+00:00")])
            return FakeCursor()
    monkeypatch.setitem(sys.modules, "psycopg", types.SimpleNamespace(connect=lambda url: SequencedConnection(events)))
    result = PostgresAuthRepository("postgresql://db.example/netcontrol").confirm_saas_payment_intent(
        tenant_id="tenant-a", intent_id="pi-1", provider="mpesa",
        provider_reference="MPESA-123", now="2026-12-25T12:00:00+00:00")
    assert result == {"result": "confirmed", "duplicate": False}
    sql = [event[1] for event in events if isinstance(event, tuple) and event[0] == "sql"]
    assert any("FOR UPDATE" in query and "saas_payment_intents" in query for query in sql)
    assert any("UPDATE saas_subscriptions SET plan_id" in query for query in sql)
    assert any("UPDATE saas_payment_intents SET status='confirmed'" in query for query in sql)
    assert any("UPDATE saas_invoices SET status='paid'" in query for query in sql)
    assert events[-1] == "commit"


def test_confirm_saas_payment_rejects_duplicate_reference(monkeypatch):
    events = []
    class DuplicateConnection(FakeConnection):
        def __init__(self, events): super().__init__(events); self.calls = 0
        def execute(self, sql, params):
            normalized = " ".join(sql.split()); self.events.append(("sql", normalized, params)); self.calls += 1
            if "SELECT id, invoice_id, plan_id, provider" in normalized:
                return FakeCursor([("pi-1", "inv-1", "business", "mpesa", 4900, "USD", "pending", 30, "2027-01-01T00:00:00+00:00")])
            if "SELECT id FROM saas_payment_intents WHERE provider" in normalized:
                return FakeCursor([("pi-other",)])
            return FakeCursor()
    monkeypatch.setitem(sys.modules, "psycopg", types.SimpleNamespace(connect=lambda url: DuplicateConnection(events)))
    result = PostgresAuthRepository("postgresql://db.example/netcontrol").confirm_saas_payment_intent(
        tenant_id="tenant-a", intent_id="pi-1", provider="mpesa",
        provider_reference="USED-REF", now="2026-12-25T12:00:00+00:00")
    assert result == {"result": "duplicate_reference"}
    assert events[-1] == "commit"
    assert not any("UPDATE saas_subscriptions" in event[1] for event in events if isinstance(event, tuple))


def test_save_saas_provider_config_is_tenant_scoped_and_encrypts_as_given(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    PostgresAuthRepository("postgresql://db.example/netcontrol").save_saas_provider_config(
        tenant_id="tenant-a", provider="mpesa", payment_url="https://pay.example",
        health_url="", merchant_id="merchant", api_token_enc=b"encrypted-token",
        webhook_secret_enc=b"encrypted-secret", callback_url="https://app.example/callback",
        enabled=True, updated_at="2026-12-25T12:00:00+00:00")
    assert events[1][1].startswith("SELECT set_config('netcontrol.tenant_id'")
    sql = events[2][1]
    assert "ON CONFLICT (tenant_id,provider) DO UPDATE" in sql
    assert events[2][2][0:2] == ("tenant-a", "mpesa")
    assert events[-1] == "commit"


def test_get_saas_provider_config_is_tenant_scoped(monkeypatch):
    events = []
    row = ("tenant-a", "mpesa", "https://pay.example", "", "merchant", b"token", b"secret", "https://cb.example", True, "now")
    install_fake(monkeypatch, events, [row])
    result = PostgresAuthRepository("postgresql://db.example/netcontrol").get_saas_provider_config(
        tenant_id="tenant-a", provider="mpesa")
    assert result["api_token_enc"] == b"token"
    assert result["webhook_secret_enc"] == b"secret"
    assert events[1][1].startswith("SELECT set_config('netcontrol.tenant_id'")
    assert events[2][2] == ("tenant-a", "mpesa")


def test_list_saas_provider_configs_never_returns_secrets(monkeypatch):
    events = []
    row = ("mpesa", "https://pay.example", "", "merchant", "https://cb.example", True, "now")
    install_fake(monkeypatch, events, [row])
    result = PostgresAuthRepository("postgresql://db.example/netcontrol").list_saas_provider_configs(tenant_id="tenant-a")
    assert result == [dict(zip(("provider", "payment_url", "health_url", "merchant_id", "callback_url", "enabled", "updated_at"), row))]
    assert "api_token_enc" not in result[0]
    assert events[2][2] == ("tenant-a",)


def test_set_user_role_uses_tenant_scoped_transaction(monkeypatch):
    calls = []
    class Cursor:
        rowcount = 1
    class DB:
        def execute(self, query, params):
            calls.append((query, params))
            return Cursor()
    class Context:
        def __enter__(self): return DB()
        def __exit__(self, *args): return False
    monkeypatch.setattr("netcontrol_host.postgres_auth.tenant_transaction", lambda url, tid: (calls.append((url, tid)) or Context()))
    repo = PostgresAuthRepository("postgresql://example")
    assert repo.set_user_role(tenant_id="tenant-a", user_id="user-a", role="operator") is True
    assert calls[0] == ("postgresql://example", "tenant-a")
    assert calls[1][1] == ("operator", "user-a", "tenant-a")


def test_set_user_role_rejects_unknown_role_before_database(monkeypatch):
    def fail(*args):
        raise AssertionError("database must not be called")
    monkeypatch.setattr("netcontrol_host.postgres_auth.tenant_transaction", fail)
    with pytest.raises(ValueError):
        PostgresAuthRepository("postgresql://example").set_user_role(
            tenant_id="tenant-a", user_id="user-a", role="owner")


def test_postgres_auth_event_write_and_list_are_tenant_scoped(monkeypatch):
    events = []
    install_fake(monkeypatch, events, [("evt-1", "u-1", "a@example.test", "login", True, "192.0.2.1", "agent", "2026-12-25T00:00:00+00:00")])
    repo = PostgresAuthRepository("postgresql://db.example/netcontrol")
    repo.record_auth_event(tenant_id="t-1", event_id="evt-1", user_id="u-1",
        email="a@example.test", event_type="login", success=True,
        ip_address="192.0.2.1", user_agent="agent", created_at="2026-12-25T00:00:00+00:00")
    assert "INSERT INTO auth_events" in events[2][1]
    assert events[2][2][1] == "t-1"
    listed = repo.list_auth_events(tenant_id="t-1", limit=10)
    assert listed[0]["id"] == "evt-1"
    assert "WHERE tenant_id=%s" in events[-2][1]


def test_postgres_login_throttle_uses_tenant_scoped_atomic_upsert(monkeypatch):
    events = []
    install_fake(monkeypatch, events, [(1234,)])
    repo = PostgresAuthRepository("postgresql://db.example/netcontrol")
    remaining = repo.record_login_failure(tenant_id="t-1", pair_key="pair:abc", ip_key="ip:def",
        now=1000, window=900, lock_seconds=600, pair_max=2, ip_max=5)
    assert remaining == 234
    upserts = [event for event in events if isinstance(event, tuple) and event[0] == "sql" and "ON CONFLICT" in event[1]]
    assert len(upserts) == 2
    assert all("auth_login_limits" in event[1] for event in upserts)
    assert all(event[2][0] == "t-1" for event in upserts)


def test_postgres_auth_repository_rejects_invalid_audit_limit_before_database(monkeypatch):
    events = []
    install_fake(monkeypatch, events)
    with pytest.raises(ValueError, match="limit"):
        PostgresAuthRepository("postgresql://db.example/netcontrol").list_auth_events(tenant_id="t-1", limit=201)
    assert events == []
