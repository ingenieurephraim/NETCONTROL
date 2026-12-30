from pathlib import Path
import sqlite3

from netcontrol_host.migrate_postgres import TABLES, _sqlite_rows

ROOT = Path(__file__).resolve().parents[1]

def test_postgresql_baseline_covers_all_runtime_sqlite_tables():
    schema = (ROOT / "migrations/001_initial_postgresql.sql").read_text()
    for group in TABLES.values():
        for table in group:
            assert f"CREATE TABLE IF NOT EXISTS {table}" in schema


def test_sqlite_source_reader_reads_rows_without_mutating_source(tmp_path):
    path = tmp_path / "auth.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE tenants(id TEXT PRIMARY KEY, name TEXT)")
        db.execute("INSERT INTO tenants VALUES('t1','Org')")
    columns, rows = _sqlite_rows(path, "tenants")
    assert columns == ["id", "name"]
    assert [tuple(row) for row in rows] == [("t1", "Org")]
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM tenants").fetchone()[0] == 1

def test_sqlite_source_reader_handles_missing_database_or_table(tmp_path):
    assert _sqlite_rows(tmp_path / "missing.sqlite3", "tenants") == ([], [])
    path = tmp_path / "empty.sqlite3"
    sqlite3.connect(path).close()
    assert _sqlite_rows(path, "tenants") == ([], [])


def test_postgresql_rls_migration_covers_every_tenant_table():
    policy = (ROOT / "migrations/002_tenant_row_level_security.sql").read_text()
    for table in [t for group in TABLES.values() for t in group if t != "tenants"]:
        assert f"'{table}'" in policy
    assert "ALTER TABLE tenants ENABLE ROW LEVEL SECURITY" in policy
    assert "ALTER TABLE tenants FORCE ROW LEVEL SECURITY" in policy
    assert "ALTER TABLE %I ENABLE ROW LEVEL SECURITY" in policy
    assert "ALTER TABLE %I FORCE ROW LEVEL SECURITY" in policy
    assert "current_setting(''netcontrol.tenant_id'', true)" in policy
    assert "WITH CHECK" in policy

def test_rls_migration_is_documented_as_not_yet_runtime_enabled():
    policy = (ROOT / "migrations/002_tenant_row_level_security.sql").read_text()
    readme = (ROOT / "README.md").read_text()
    assert "Apply only after the API" in policy
    assert "L’API utilise toujours SQLite" in readme

def test_source_inventory_reports_allowlisted_tables_without_writing(tmp_path):
    from netcontrol_host.migrate_postgres import source_inventory
    auth = tmp_path / 'auth.sqlite3'
    network = tmp_path / 'network.sqlite3'
    with sqlite3.connect(auth) as db:
        db.executescript('CREATE TABLE tenants(id TEXT); CREATE TABLE users(id TEXT); INSERT INTO tenants VALUES ("t1"); INSERT INTO users VALUES ("u1");')
    with sqlite3.connect(network) as db:
        db.executescript('CREATE TABLE routers(id TEXT); INSERT INTO routers VALUES ("r1");')
    counts = source_inventory(auth, network)
    assert counts['tenants'] == 1
    assert counts['users'] == 1
    assert counts['routers'] == 1
    assert counts['devices'] == 0
    with sqlite3.connect(auth) as db:
        assert db.execute('SELECT COUNT(*) FROM tenants').fetchone()[0] == 1


def test_source_inventory_handles_absent_source_files(tmp_path):
    from netcontrol_host.migrate_postgres import source_inventory
    counts = source_inventory(tmp_path / 'missing-auth.db', tmp_path / 'missing-network.db')
    assert set(counts) == {table for group in TABLES.values() for table in group}
    assert all(value == 0 for value in counts.values())


def test_schema_migrations_apply_in_dependency_order_and_are_idempotent():
    from netcontrol_host.migrate_postgres import apply_schema_migrations

    class FakeConnection:
        def __init__(self):
            self.applied = set()
            self.sql_files = []

        def execute(self, statement, params=None):
            if statement.startswith("SELECT 1 FROM schema_migrations"):
                class Result:
                    def __init__(self, found): self.found = found
                    def fetchone(self): return (1,) if self.found else None
                return Result(params[0] in self.applied)
            if statement.startswith("INSERT INTO schema_migrations"):
                self.applied.add(params[0])
                return self
            if statement.lstrip().startswith("--"):
                self.sql_files.append(statement)
                return self
            raise AssertionError(f"Unexpected SQL: {statement[:80]}")

    conn = FakeConnection()
    assert apply_schema_migrations(conn) == [
        "003_saas_invoices", "004_saas_payment_intents", "005_saas_provider_configs",
        "006_hotspot_financial_ledger", "008_hotspot_cash_registers", "010_hotspot_seller_commissions", "015_hotspot_operations"
    ]
    assert apply_schema_migrations(conn) == []
    assert len(conn.sql_files) == 7
    assert apply_schema_migrations(conn, include_rls=True) == ["002_tenant_row_level_security", "007_hotspot_financial_rls", "009_hotspot_cash_rls", "011_hotspot_seller_commissions_rls", "012_auth_sessions_and_password_events", "013_auth_sessions_and_recovery", "014_postgres_auth_audit_and_login_limits", "016_hotspot_operations_rls"]
    assert len(conn.sql_files) == 15
    assert "CREATE POLICY tenant_scope ON auth_password_reset_tokens" in conn.sql_files[-3]
    assert "CREATE POLICY tenant_scope ON auth_login_limits" in conn.sql_files[-2]
    assert "hotspot_sessions" in conn.sql_files[-1]


def test_schema_migration_order_places_rls_after_dependent_tables():
    from netcontrol_host.migrate_postgres import SCHEMA_MIGRATIONS
    assert SCHEMA_MIGRATIONS == (
        "003_saas_invoices", "004_saas_payment_intents", "005_saas_provider_configs",
        "006_hotspot_financial_ledger", "008_hotspot_cash_registers", "010_hotspot_seller_commissions", "015_hotspot_operations"
    )
    rls = (ROOT / "migrations/002_tenant_row_level_security.sql").read_text()
    for table in ("saas_invoices", "saas_payment_intents", "saas_provider_configs", "hotspot_sales", "hotspot_payment_intents"):
        assert f"'{table}'" in rls


def test_postgres_readiness_audit_detects_missing_schema_migrations_and_rls():
    from netcontrol_host.postgres_readiness import (
        REQUIRED_TABLES, REQUIRED_MIGRATIONS, RLS_TABLES, evaluate_readiness,
    )
    report = evaluate_readiness(
        tables=set(REQUIRED_TABLES), migrations=set(REQUIRED_MIGRATIONS),
        rls_enabled=set(RLS_TABLES), rls_forced=set(RLS_TABLES),
        policies=set(RLS_TABLES),
    )
    assert report["ready_for_database_review"] is True
    assert report["runtime_cutover"] == "NOT_VERIFIED"
    # The audit must include the auth schema introduced in releases 0.94–0.98.
    assert {"012_auth_sessions_and_password_events", "013_auth_sessions_and_recovery",
            "014_postgres_auth_audit_and_login_limits"}.issubset(REQUIRED_MIGRATIONS)
    assert {"auth_events", "auth_sessions", "auth_password_reset_tokens",
            "auth_login_limits"}.issubset(REQUIRED_TABLES)
    assert {"auth_events", "auth_sessions", "auth_password_reset_tokens",
            "auth_login_limits"}.issubset(RLS_TABLES)
    incomplete = evaluate_readiness(
        tables=set(REQUIRED_TABLES) - {"hotspot_refunds"},
        migrations=set(REQUIRED_MIGRATIONS) - {"014_postgres_auth_audit_and_login_limits"},
        rls_enabled=set(RLS_TABLES) - {"hotspot_refunds"},
        rls_forced=set(RLS_TABLES), policies=set(RLS_TABLES),
    )
    assert incomplete["ready_for_database_review"] is False
    assert incomplete["missing_tables"] == ["hotspot_refunds"]
    assert incomplete["missing_migrations"] == ["014_postgres_auth_audit_and_login_limits"]
    assert incomplete["rls_not_enabled"] == ["hotspot_refunds"]


def test_postgres_readiness_rejects_non_postgres_url():
    import pytest
    from netcontrol_host.postgres_readiness import inspect_postgres
    with pytest.raises(ValueError, match="PostgreSQL"):
        inspect_postgres("sqlite:///wrong.db")


def test_sqlite_migration_coverage_distinguishes_copy_paths_and_gaps(tmp_path):
    from netcontrol_host.sqlite_migration_coverage import build_report
    auth = tmp_path / "auth.sqlite3"
    network = tmp_path / "network.sqlite3"
    hotspot = tmp_path / "hotspot.sqlite3"
    with sqlite3.connect(auth) as db:
        db.executescript("""
            CREATE TABLE tenants(id TEXT);
            INSERT INTO tenants VALUES ('tenant-1');
            CREATE TABLE auth_events(id TEXT);
            INSERT INTO auth_events VALUES ('event-1');
            CREATE TABLE saas_lifecycle_events(id TEXT);
            INSERT INTO saas_lifecycle_events VALUES ('life-1');
        """)
    with sqlite3.connect(network) as db:
        db.executescript("""
            CREATE TABLE routers(id TEXT);
            INSERT INTO routers VALUES ('router-1');
        """)
    with sqlite3.connect(hotspot) as db:
        db.executescript("""
            CREATE TABLE hotspot_plans(id TEXT);
            INSERT INTO hotspot_plans VALUES ('plan-hotspot');
            CREATE TABLE hotspot_sales(id TEXT);
            INSERT INTO hotspot_sales VALUES ('sale-1');
            CREATE TABLE hotspot_vouchers(id TEXT);
            INSERT INTO hotspot_vouchers VALUES ('voucher-1');
            CREATE TABLE hotspot_payment_intents(id TEXT);
            INSERT INTO hotspot_payment_intents VALUES ('intent-1');
        """)
    report = build_report(auth, network, hotspot)
    rows = {row["table"]: row for source in report["sources"] for row in source["tables"]}
    assert rows["tenants"]["migration_method"] == "core_migrator"
    assert rows["routers"]["migration_method"] == "core_migrator"
    assert rows["hotspot_sales"]["migration_method"] == "dedicated_migrator"
    assert rows["auth_events"]["migration_method"] == "schema_only_no_data_migrator"
    assert rows["hotspot_plans"]["migration_method"] == "dedicated_migrator"
    assert rows["hotspot_vouchers"]["migration_method"] == "dedicated_migrator"
    assert rows["hotspot_payment_intents"]["migration_method"] == "dedicated_migrator"
    assert any(source["source"] == "hotspot" for source in report["sources"])
    assert report["postgres_runtime_cutover"] == "NOT_VERIFIED"
    assert report["source_mutations"] == "NONE"


def test_sqlite_migration_coverage_handles_missing_sources(tmp_path):
    from netcontrol_host.sqlite_migration_coverage import build_report
    report = build_report(tmp_path / "auth.sqlite3", tmp_path / "network.sqlite3", tmp_path / "hotspot.sqlite3")
    assert report["summary"]["source_files_missing"] == 3
    assert report["summary"]["tables_found"] == 0
    assert report["gaps"] == []


def test_sqlite_migration_coverage_strict_cli_returns_two_for_data_gaps(tmp_path):
    from netcontrol_host.sqlite_migration_coverage import main
    auth = tmp_path / "auth.sqlite3"
    network = tmp_path / "network.sqlite3"
    with sqlite3.connect(auth) as db:
        db.execute("CREATE TABLE auth_events(id TEXT)")
    assert main(["--auth-db", str(auth), "--network-db", str(network), "--hotspot-db", str(tmp_path / "hotspot.sqlite3"), "--strict"]) == 2
