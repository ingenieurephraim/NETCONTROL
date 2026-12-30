from pathlib import Path

from netcontrol_host.migrate_postgres import SCHEMA_MIGRATIONS


def test_hotspot_financial_schema_is_ordered_after_saas_dependencies():
    assert SCHEMA_MIGRATIONS == (
        "003_saas_invoices",
        "004_saas_payment_intents",
        "005_saas_provider_configs",
        "006_hotspot_financial_ledger",
        "008_hotspot_cash_registers",
        "010_hotspot_seller_commissions",
        "015_hotspot_operations",
    )


def test_hotspot_financial_schema_has_tenant_scoped_ledger_and_constraints():
    root = Path(__file__).resolve().parents[1]
    sql = (root / "migrations" / "006_hotspot_financial_ledger.sql").read_text()
    assert "CREATE TABLE IF NOT EXISTS hotspot_sales" in sql
    assert "CREATE TABLE IF NOT EXISTS hotspot_payment_intents" in sql
    assert "REFERENCES tenants(id) ON DELETE CASCADE" in sql
    assert "ux_hotspot_payment_provider_reference" in sql
    assert "CHECK (currency IN ('USD', 'CDF'))" in sql
    assert "CHECK (status IN ('pending', 'confirmed', 'failed', 'expired', 'processing', 'consumed'))" in sql


def test_rls_migration_includes_hotspot_financial_tables():
    root = Path(__file__).resolve().parents[1]
    sql = (root / "migrations" / "002_tenant_row_level_security.sql").read_text()
    assert "'hotspot_sales', 'hotspot_payment_intents'" in sql
    assert "hotspot_cash_registers" in sql and "hotspot_refunds" in sql


def test_postgres_hotspot_payment_repository_requires_tenant_scoped_webhook():
    from netcontrol_hotspot.postgres_payments import PostgresMobileMoneyStore
    import pytest
    repo = PostgresMobileMoneyStore("postgresql://example.invalid/db")
    with pytest.raises(ValueError, match="tenant_id"):
        repo.apply_webhook("mpesa", {
            "intent_id": "intent-1", "status": "confirmed",
            "provider_reference": "ref-1", "amount_minor": 100, "currency": "USD",
        })


def test_postgres_hotspot_payment_repository_validates_intent_creation_before_database():
    from netcontrol_hotspot.postgres_payments import PostgresMobileMoneyStore
    import pytest
    repo = PostgresMobileMoneyStore("postgresql://example.invalid/db")
    with pytest.raises(ValueError, match="Unsupported Mobile Money provider"):
        repo.create_intent("tenant-a", "seller-a", {"id":"p1","price_minor":100,"currency":"USD"}, 1, "unknown", "+243000000000")
    with pytest.raises(ValueError, match="Quantity"):
        repo.create_intent("tenant-a", "seller-a", {"id":"p1","price_minor":100,"currency":"USD"}, 101, "mpesa", "+243000000000")


def test_hotspot_sales_migration_inspection_is_read_only_and_tenant_scoped(tmp_path):
    import sqlite3
    from netcontrol_hotspot.migrate_sales_postgres import inspect_sales
    db_path = tmp_path / "hotspot.sqlite3"
    with sqlite3.connect(db_path) as db:
        db.execute("CREATE TABLE hotspot_sales (id TEXT, tenant_id TEXT, quantity INTEGER, total_minor INTEGER)")
        db.executemany("INSERT INTO hotspot_sales VALUES (?,?,?,?)", [
            ("s1", "tenant-a", 2, 500), ("s2", "tenant-a", 1, 250), ("s3", "tenant-b", 1, 100)
        ])
    all_rows = inspect_sales(db_path)
    assert all_rows["total_sales"] == 3
    assert all_rows["tenants"]["tenant-a"] == {"sales_count": 2, "vouchers": 3, "total_minor": 750}
    only_a = inspect_sales(db_path, "tenant-a")
    assert list(only_a["tenants"]) == ["tenant-a"]
    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT COUNT(*) FROM hotspot_sales").fetchone()[0] == 3


def test_hotspot_sales_migration_rejects_non_postgres_destination(tmp_path):
    import sqlite3
    import pytest
    from netcontrol_hotspot.migrate_sales_postgres import migrate_sales
    db_path = tmp_path / "hotspot.sqlite3"
    with sqlite3.connect(db_path) as db:
        db.execute("CREATE TABLE hotspot_sales (id TEXT, tenant_id TEXT, quantity INTEGER, total_minor INTEGER)")
    with pytest.raises(ValueError, match="PostgreSQL"):
        migrate_sales("sqlite:///wrong.db", db_path)


def test_hotspot_cash_schema_has_register_movements_and_refunds():
    root = Path(__file__).resolve().parents[1]
    sql = (root / "migrations" / "008_hotspot_cash_registers.sql").read_text()
    assert "CREATE TABLE IF NOT EXISTS hotspot_cash_registers" in sql
    assert "CREATE TABLE IF NOT EXISTS hotspot_cash_movements" in sql
    assert "CREATE TABLE IF NOT EXISTS hotspot_refunds" in sql
    assert "ux_hotspot_cash_open" in sql
    assert "REFERENCES hotspot_sales(id) ON DELETE RESTRICT" in sql


def test_hotspot_cash_rls_is_opt_in_and_tenant_scoped():
    root = Path(__file__).resolve().parents[1]
    sql = (root / "migrations" / "009_hotspot_cash_rls.sql").read_text()
    for table in ("hotspot_cash_registers", "hotspot_cash_movements", "hotspot_refunds"):
        assert table in sql
    assert "netcontrol.tenant_id" in sql


def test_hotspot_seller_commission_schema_has_tenant_scope_and_accounting_constraints():
    root = Path(__file__).resolve().parents[1]
    sql = (root / "migrations" / "010_hotspot_seller_commissions.sql").read_text()
    for table in ("hotspot_sellers", "hotspot_commissions", "hotspot_seller_payouts", "hotspot_seller_payout_allocations"):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in sql
    assert "commission_bps BETWEEN 0 AND 10000" in sql
    assert "CHECK (currency IN ('USD','CDF'))" in sql
    assert "UNIQUE (payout_id,commission_id)" in sql
    assert "REFERENCES hotspot_sales(id) ON DELETE RESTRICT" in sql


def test_hotspot_seller_commission_rls_is_opt_in_and_tenant_scoped():
    root = Path(__file__).resolve().parents[1]
    sql = (root / "migrations" / "011_hotspot_seller_commissions_rls.sql").read_text()
    for table in ("hotspot_sellers", "hotspot_commissions", "hotspot_seller_payouts", "hotspot_seller_payout_allocations"):
        assert table in sql
    assert "FORCE ROW LEVEL SECURITY" in sql
    assert "netcontrol.tenant_id" in sql


def _seller_migration_fixture(path):
    import sqlite3
    with sqlite3.connect(path) as db:
        db.executescript("""
        CREATE TABLE hotspot_sellers (
          id TEXT, tenant_id TEXT, name TEXT, email TEXT, commission_bps INTEGER,
          fixed_commission_minor INTEGER, active INTEGER, created_at TEXT);
        CREATE TABLE hotspot_commissions (
          id TEXT, tenant_id TEXT, seller_id TEXT, sale_id TEXT, currency TEXT,
          amount_minor INTEGER, status TEXT, created_at TEXT);
        CREATE TABLE hotspot_seller_payouts (
          id TEXT, tenant_id TEXT, seller_id TEXT, currency TEXT, amount_minor INTEGER,
          payment_method TEXT, payment_reference TEXT, paid_by TEXT, created_at TEXT);
        CREATE TABLE hotspot_seller_payout_allocations (
          id TEXT, tenant_id TEXT, payout_id TEXT, commission_id TEXT, amount_minor INTEGER);
        """)
        db.execute("INSERT INTO hotspot_sellers VALUES (?,?,?,?,?,?,?,?)",
                   ("seller-1", "tenant-a", "Agent A", "a@example.test", 500, 0, 1, "2026-01-01"))
        db.execute("INSERT INTO hotspot_commissions VALUES (?,?,?,?,?,?,?,?)",
                   ("commission-1", "tenant-a", "seller-1", "sale-1", "USD", 250, "accrued", "2026-01-02"))
        db.execute("INSERT INTO hotspot_seller_payouts VALUES (?,?,?,?,?,?,?,?,?)",
                   ("payout-1", "tenant-a", "seller-1", "USD", 100, "cash", "ref-1", "admin", "2026-01-03"))
        db.execute("INSERT INTO hotspot_seller_payout_allocations VALUES (?,?,?,?,?)",
                   ("allocation-1", "tenant-a", "payout-1", "commission-1", 100))


def test_seller_commission_migration_inspects_all_four_tables_read_only(tmp_path):
    import sqlite3
    from netcontrol_hotspot.migrate_seller_commissions_postgres import inspect_seller_commissions
    path = tmp_path / "hotspot.sqlite3"
    _seller_migration_fixture(path)
    report = inspect_seller_commissions(path)
    assert report["tenant_count"] == 1
    tables = report["tenants"]["tenant-a"]
    assert tables["hotspot_sellers"]["count"] == 1
    assert tables["hotspot_commissions"] == {"count": 1, "amount_minor": 250}
    assert tables["hotspot_seller_payouts"] == {"count": 1, "amount_minor": 100}
    assert tables["hotspot_seller_payout_allocations"] == {"count": 1, "amount_minor": 100}
    assert inspect_seller_commissions(path, "tenant-missing")["tenants"] == {}
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM hotspot_seller_payout_allocations").fetchone()[0] == 1


def test_seller_commission_migration_rejects_missing_tables_and_non_postgres_url(tmp_path):
    import sqlite3
    import pytest
    from netcontrol_hotspot.migrate_seller_commissions_postgres import (
        inspect_seller_commissions, migrate_seller_commissions,
    )
    missing = tmp_path / "missing.sqlite3"
    with sqlite3.connect(missing) as db:
        db.execute("CREATE TABLE hotspot_sellers (id TEXT, tenant_id TEXT)")
    with pytest.raises(RuntimeError, match="missing required tables"):
        inspect_seller_commissions(missing)
    complete = tmp_path / "complete.sqlite3"
    _seller_migration_fixture(complete)
    with pytest.raises(ValueError, match="PostgreSQL"):
        migrate_seller_commissions("sqlite:///not-postgres.db", complete)


def _cash_migration_fixture(path):
    import sqlite3
    with sqlite3.connect(path) as db:
        db.executescript("""
        CREATE TABLE hotspot_cash_registers (
          id TEXT, tenant_id TEXT, currency TEXT, opened_by TEXT, opening_minor INTEGER,
          opened_at TEXT, closed_by TEXT, closed_at TEXT, expected_minor INTEGER,
          counted_minor INTEGER, variance_minor INTEGER, status TEXT);
        CREATE TABLE hotspot_cash_movements (
          id TEXT, tenant_id TEXT, register_id TEXT, movement_type TEXT, amount_minor INTEGER,
          currency TEXT, description TEXT, reference_id TEXT, created_by TEXT, created_at TEXT);
        CREATE TABLE hotspot_refunds (
          id TEXT, tenant_id TEXT, sale_id TEXT, amount_minor INTEGER, currency TEXT,
          reason TEXT, refunded_by TEXT, created_at TEXT);
        """)
        db.execute("INSERT INTO hotspot_cash_registers VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
          ("reg-1", "tenant-a", "USD", "owner", 1000, "2026-01-01", None, None, None, None, None, "open"))
        db.execute("INSERT INTO hotspot_cash_movements VALUES (?,?,?,?,?,?,?,?,?,?)",
          ("move-1", "tenant-a", "reg-1", "income", 500, "USD", "Top-up", "", "owner", "2026-01-02"))
        db.execute("INSERT INTO hotspot_refunds VALUES (?,?,?,?,?,?,?,?)",
          ("refund-1", "tenant-a", "sale-1", 200, "USD", "Customer request", "owner", "2026-01-03"))


def test_hotspot_cash_migration_inspection_is_tenant_scoped_and_read_only(tmp_path):
    import sqlite3
    from netcontrol_hotspot.migrate_cash_postgres import inspect_cash
    path = tmp_path / "hotspot-cash.sqlite3"
    _cash_migration_fixture(path)
    report = inspect_cash(path)
    assert report["tenant_count"] == 1
    tables = report["tenants"]["tenant-a"]
    assert tables["hotspot_cash_registers"] == {"count": 1, "amount_minor": 1000}
    assert tables["hotspot_cash_movements"] == {"count": 1, "amount_minor": 500}
    assert tables["hotspot_refunds"] == {"count": 1, "amount_minor": 200}
    assert inspect_cash(path, "tenant-missing")["tenants"] == {}
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM hotspot_refunds").fetchone()[0] == 1


def test_hotspot_cash_migration_rejects_missing_tables_and_non_postgres_url(tmp_path):
    import sqlite3, pytest
    from netcontrol_hotspot.migrate_cash_postgres import inspect_cash, migrate_cash
    missing = tmp_path / "missing-cash.sqlite3"
    with sqlite3.connect(missing) as db:
        db.execute("CREATE TABLE hotspot_cash_registers (id TEXT, tenant_id TEXT)")
    with pytest.raises(RuntimeError, match="missing required tables"):
        inspect_cash(missing)
    complete = tmp_path / "complete-cash.sqlite3"
    _cash_migration_fixture(complete)
    with pytest.raises(ValueError, match="PostgreSQL"):
        migrate_cash("sqlite:///not-postgres.db", complete)


def test_hotspot_cash_migration_rejects_duplicate_source_ids(tmp_path):
    import sqlite3, pytest
    from netcontrol_hotspot.migrate_cash_postgres import inspect_cash
    path = tmp_path / "duplicate-cash.sqlite3"
    _cash_migration_fixture(path)
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO hotspot_cash_registers VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
          ("reg-1", "tenant-a", "USD", "owner", 1000, "2026-01-01", None, None, None, None, None, "open"))
    with pytest.raises(RuntimeError, match="Duplicate IDs"):
        inspect_cash(path)
