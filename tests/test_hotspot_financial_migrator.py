import sqlite3
from pathlib import Path
import pytest
from netcontrol_hotspot.migrate_financial_postgres import inspect_financial, migrate_financial


def _db(path: Path):
    with sqlite3.connect(path) as db:
        db.execute("""CREATE TABLE hotspot_payment_intents(
            id TEXT PRIMARY KEY, tenant_id TEXT, seller_id TEXT, plan_id TEXT, quantity INTEGER,
            provider TEXT, customer_msisdn TEXT, amount_minor INTEGER, currency TEXT, status TEXT,
            provider_reference TEXT DEFAULT '', sale_id TEXT, expires_at TEXT, created_at TEXT,
            confirmed_at TEXT, updated_at TEXT, checkout_url TEXT DEFAULT '', gateway_status TEXT DEFAULT '')""")
        db.execute("""CREATE TABLE hotspot_provider_configs(
            tenant_id TEXT, provider TEXT, payment_url TEXT, health_url TEXT DEFAULT '', merchant_id TEXT,
            api_token_enc BLOB, webhook_secret_enc BLOB, callback_url TEXT, enabled INTEGER DEFAULT 0,
            updated_at TEXT, PRIMARY KEY(tenant_id,provider))""")
        db.execute("INSERT INTO hotspot_payment_intents VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            "i1", "t1", "s1", "p1", 1, "mpesa", "+243000000000", 100, "USD", "pending", "", None,
            "2030-01-01T00:00:00+00:00", "2029-12-31T00:00:00+00:00", None,
            "2029-12-31T00:00:00+00:00", "", ""))
        db.execute("INSERT INTO hotspot_provider_configs VALUES(?,?,?,?,?,?,?,?,?,?)", (
            "t1", "mpesa", "https://pay.example", "https://health.example", "merchant",
            b"fernet-token-ciphertext", b"fernet-webhook-ciphertext", "https://callback.example", 1,
            "2029-12-31T00:00:00+00:00"))


def test_inspect_financial_read_only_and_tenant_filter(tmp_path):
    path = tmp_path / "hotspot.sqlite3"
    _db(path)
    assert inspect_financial(path) == {"tables": {"hotspot_payment_intents": 1, "hotspot_provider_configs": 1}, "total_rows": 2}
    assert inspect_financial(path, "other")["total_rows"] == 0


def test_migrate_requires_postgres_url(tmp_path):
    path = tmp_path / "hotspot.sqlite3"
    _db(path)
    with pytest.raises(ValueError):
        migrate_financial("sqlite:///bad", path)


def test_rejects_invalid_payment_provider(tmp_path):
    path = tmp_path / "hotspot.sqlite3"
    _db(path)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE hotspot_payment_intents SET provider='unknown'")
    # Validation occurs before any destination transaction is opened.
    import netcontrol_hotspot.migrate_financial_postgres as migrator
    monkey = pytest.MonkeyPatch()
    monkey.setattr(migrator, "tenant_transaction", lambda *a, **k: pytest.fail("destination must not be touched"))
    try:
        with pytest.raises(RuntimeError, match="invalid payment intent"):
            migrate_financial("postgresql://example", path)
    finally:
        monkey.undo()


def test_rejects_missing_encrypted_provider_secret(tmp_path):
    path = tmp_path / "hotspot.sqlite3"
    _db(path)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE hotspot_provider_configs SET webhook_secret_enc=x''")
    import netcontrol_hotspot.migrate_financial_postgres as migrator
    monkey = pytest.MonkeyPatch()
    monkey.setattr(migrator, "tenant_transaction", lambda *a, **k: pytest.fail("destination must not be touched"))
    try:
        with pytest.raises(RuntimeError, match="invalid encrypted provider config"):
            migrate_financial("postgresql://example", path)
    finally:
        monkey.undo()


def test_provider_configs_target_canonical_saas_table_and_verify_rows(tmp_path, monkeypatch):
    path = tmp_path / "hotspot.sqlite3"
    _db(path)
    import netcontrol_hotspot.migrate_financial_postgres as migrator

    class Cursor:
        def __init__(self):
            self.rows = {}
            self.last = None
            self.statements = []
        def execute(self, sql, params=()):
            self.statements.append(sql)
            if sql.startswith("INSERT INTO "):
                table = sql.split()[2]
                columns = sql.split("(", 1)[1].split(")", 1)[0].split(",")
                self.rows[(table, tuple(str(params[columns.index(k)]) for k in (("id",) if table == "hotspot_payment_intents" else ("tenant_id", "provider"))))] = tuple(params)
                self.last = None
            elif sql.startswith("SELECT "):
                table = sql.split()[3]
                key = (("id",) if table == "hotspot_payment_intents" else ("tenant_id", "provider"))
                wanted = (str(params[-1]),) if len(key) == 1 else (str(params[-2]), str(params[-1]))
                values = self.rows.get((table, wanted))
                self.last = dict(zip(("id", "tenant_id", "seller_id", "plan_id", "quantity", "provider", "customer_msisdn", "amount_minor", "currency", "status", "provider_reference", "sale_id", "expires_at", "created_at", "confirmed_at", "updated_at", "checkout_url", "gateway_status") if table == "hotspot_payment_intents" else migrator.CONFIG_COLUMNS, values)) if values else None
            return self
        def fetchone(self):
            return self.last

    cursor = Cursor()
    class Tx:
        def __enter__(self): return cursor
        def __exit__(self, *args): return False
    monkeypatch.setattr(migrator, "tenant_transaction", lambda *a, **k: Tx())
    result = migrate_financial("postgresql://example", path)
    assert result["tenants"]["t1"]["hotspot_provider_configs"] == 1
    assert any("INSERT INTO saas_provider_configs" in sql for sql in cursor.statements)
    assert not any("INSERT INTO hotspot_provider_configs" in sql for sql in cursor.statements)
