from datetime import datetime, timezone, timedelta
import pytest

import netcontrol_hotspot.postgres_payments as payments


class _Cursor:
    def __init__(self, intent, duplicate=None):
        self.intent = intent
        self.duplicate = duplicate
        self.statements = []
        self.rowcount = 1
    def execute(self, sql, params=()):
        self.statements.append((sql, params))
        if "SELECT * FROM hotspot_payment_intents" in sql:
            self.result = self.intent
        elif "SELECT status,provider FROM hotspot_payment_intents" in sql:
            self.result = (self.intent["status"], self.intent["provider"])
        elif "SELECT id FROM hotspot_payment_intents" in sql:
            self.result = self.duplicate
        else:
            self.result = None
        return self
    def fetchone(self):
        return self.result


class _Tx:
    def __init__(self, cursor): self.cursor = cursor
    def __enter__(self): return self.cursor
    def __exit__(self, *args): return False


def _intent():
    now = datetime.now(timezone.utc)
    return {
        "id": "intent-1", "tenant_id": "tenant-1", "seller_id": "seller-1",
        "plan_id": "plan-1", "quantity": 1, "provider": "mpesa",
        "customer_msisdn": "+243000000000", "amount_minor": 100, "currency": "USD",
        "status": "pending", "provider_reference": "", "sale_id": None,
        "expires_at": (now + timedelta(minutes=10)).isoformat(), "created_at": now.isoformat(),
        "confirmed_at": None, "updated_at": now.isoformat(), "checkout_url": "", "gateway_status": "pending",
    }


def test_postgres_webhook_rejects_reused_provider_reference(monkeypatch):
    cursor = _Cursor(_intent(), duplicate=("intent-other",))
    monkeypatch.setattr(payments, "tenant_transaction", lambda *a, **k: _Tx(cursor))
    payload = {"tenant_id": "tenant-1", "intent_id": "intent-1", "status": "confirmed",
               "provider_reference": "tx-duplicate", "amount_minor": 100, "currency": "USD"}
    with pytest.raises(ValueError, match="already been used"):
        payments.PostgresMobileMoneyStore("postgresql://example").apply_webhook("mpesa", payload)
    assert any("SELECT id FROM hotspot_payment_intents" in sql for sql, _ in cursor.statements)
    assert not any("UPDATE hotspot_payment_intents SET status=%s" in sql for sql, _ in cursor.statements)


def test_postgres_gateway_result_rejects_reused_reference(monkeypatch):
    cursor = _Cursor(_intent(), duplicate=("intent-other",))
    monkeypatch.setattr(payments, "tenant_transaction", lambda *a, **k: _Tx(cursor))
    with pytest.raises(ValueError, match="already been used"):
        payments.PostgresMobileMoneyStore("postgresql://example").attach_gateway_result(
            "tenant-1", "seller-1", "intent-1", {"provider_reference": "tx-duplicate"})
    assert not any("UPDATE hotspot_payment_intents SET provider_reference" in sql for sql, _ in cursor.statements)


def test_postgres_webhook_rejects_unsupported_provider_before_database(monkeypatch):
    monkeypatch.setattr(payments, "tenant_transaction", lambda *a, **k: pytest.fail("database must not be touched"))
    with pytest.raises(ValueError, match="Unsupported Mobile Money provider"):
        payments.PostgresMobileMoneyStore("postgresql://example").apply_webhook("unknown", {})


def test_postgres_gateway_result_requires_reference_before_database(monkeypatch):
    monkeypatch.setattr(payments, "tenant_transaction", lambda *a, **k: pytest.fail("database must not be touched"))
    with pytest.raises(ValueError, match="reference is required"):
        payments.PostgresMobileMoneyStore("postgresql://example").attach_gateway_result(
            "tenant-1", "seller-1", "intent-1", {"provider_reference": "  "})
