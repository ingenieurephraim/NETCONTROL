"""Read-only PostgreSQL cutover readiness audit for NETCONTROL.

This command never changes schema or data. It reports whether the staged
PostgreSQL schema and tenant RLS policies are present; it does not assert that
all application domains have switched away from SQLite.
"""
from __future__ import annotations

import argparse
import json
import os
from typing import Any

REQUIRED_TABLES = frozenset({
    "schema_migrations", "tenants", "users", "routers", "command_audit",
    "monitoring_samples", "devices", "device_presence", "monitoring_alert_rules",
    "monitoring_alert_events", "saas_subscriptions", "saas_invoices",
    "saas_payment_intents", "saas_provider_configs", "hotspot_sales", "hotspot_plans", "hotspot_batches", "hotspot_vouchers", "hotspot_portals", "hotspot_sessions",
    "hotspot_payment_intents", "hotspot_cash_registers", "hotspot_cash_movements",
    "hotspot_refunds", "hotspot_sellers", "hotspot_commissions",
    "hotspot_seller_payouts", "hotspot_seller_payout_allocations",
    "auth_events", "auth_sessions", "auth_password_reset_tokens", "auth_login_limits",
})
RLS_TABLES = REQUIRED_TABLES - {"schema_migrations"}
REQUIRED_MIGRATIONS = frozenset({
    "001_initial_postgresql", "002_tenant_row_level_security",
    "003_saas_invoices", "004_saas_payment_intents", "005_saas_provider_configs",
    "006_hotspot_financial_ledger", "007_hotspot_financial_rls",
    "008_hotspot_cash_registers", "009_hotspot_cash_rls",
    "010_hotspot_seller_commissions", "011_hotspot_seller_commissions_rls",
    "012_auth_sessions_and_password_events", "013_auth_sessions_and_recovery",
    "014_postgres_auth_audit_and_login_limits", "015_hotspot_operations", "016_hotspot_operations_rls",
})


def evaluate_readiness(*, tables: set[str], migrations: set[str],
                       rls_enabled: set[str], rls_forced: set[str],
                       policies: set[str]) -> dict[str, Any]:
    """Evaluate a catalog snapshot; pure function for deterministic testing."""
    missing_tables = sorted(REQUIRED_TABLES - tables)
    missing_migrations = sorted(REQUIRED_MIGRATIONS - migrations)
    missing_rls = sorted(RLS_TABLES - rls_enabled)
    not_forced = sorted(RLS_TABLES - rls_forced)
    missing_policies = sorted(RLS_TABLES - policies)
    checks = {
        "schema_complete": not missing_tables,
        "migrations_complete": not missing_migrations,
        "rls_enabled": not missing_rls,
        "rls_forced": not not_forced,
        "tenant_policies_present": not missing_policies,
    }
    return {
        "ready_for_database_review": all(checks.values()),
        "checks": checks,
        "missing_tables": missing_tables,
        "missing_migrations": missing_migrations,
        "rls_not_enabled": missing_rls,
        "rls_not_forced": not_forced,
        "missing_tenant_policies": missing_policies,
        "runtime_cutover": "NOT_VERIFIED",
        "note": "A successful catalog audit does not prove application cutover, tenant isolation under load, backups, or restore readiness.",
    }


def inspect_postgres(database_url: str) -> dict[str, Any]:
    if not (database_url or "").strip().startswith(("postgresql://", "postgres://")):
        raise ValueError("A PostgreSQL database URL is required")
    try:
        import psycopg
    except ImportError as exc:
        raise RuntimeError("Install psycopg[binary]>=3.2,<4") from exc
    with psycopg.connect(database_url, connect_timeout=8) as conn:
        table_rows = conn.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()"
        ).fetchall()
        migration_rows = conn.execute(
            "SELECT version FROM schema_migrations"
        ).fetchall() if "schema_migrations" in {r[0] for r in table_rows} else []
        rls_rows = conn.execute(
            "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity, "
            "EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = current_schema() "
            "AND p.tablename = c.relname AND p.policyname = 'tenant_scope') "
            "FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
            "WHERE n.nspname=current_schema() AND c.relkind='r'"
        ).fetchall()
    table_set = {r[0] for r in table_rows}
    enabled = {r[0] for r in rls_rows if r[1]}
    forced = {r[0] for r in rls_rows if r[2]}
    policies = {r[0] for r in rls_rows if r[3]}
    report = evaluate_readiness(
        tables=table_set, migrations={r[0] for r in migration_rows},
        rls_enabled=enabled, rls_forced=forced, policies=policies,
    )
    report["database"] = "connected"
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only NETCONTROL PostgreSQL readiness audit")
    parser.add_argument("--database-url", default=os.getenv("NETCONTROL_DATABASE_URL"))
    parser.add_argument("--output", help="Optional JSON report path")
    args = parser.parse_args()
    if not args.database_url:
        parser.error("Set NETCONTROL_DATABASE_URL or pass --database-url")
    report = inspect_postgres(args.database_url)
    rendered = json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True)
    print(rendered)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(rendered + "\n")
    return 0 if report["ready_for_database_review"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
