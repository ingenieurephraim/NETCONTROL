"""One-time, guarded SQLite -> PostgreSQL data migration for NETCONTROL.

Requires psycopg 3. The destination must be empty; source SQLite files are never
modified. Keep NETCONTROL_ENCRYPTION_KEY unchanged after migration.
"""
from __future__ import annotations
import argparse
import os
import json
import sqlite3
from pathlib import Path

TABLES = {
    "auth": ("tenants", "users"),
    "network": ("routers", "command_audit", "monitoring_samples", "devices",
                "device_presence", "monitoring_alert_rules", "monitoring_alert_events"),
}
IDENTITY_TABLES = {"command_audit", "monitoring_samples", "device_presence",
                   "monitoring_alert_rules", "monitoring_alert_events"}


def _sqlite_rows(path: Path, table: str):
    if not path.exists():
        return [], []
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as src:
        src.row_factory = sqlite3.Row
        try:
            rows = src.execute(f'SELECT * FROM "{table}"').fetchall()
        except sqlite3.OperationalError:
            return [], []
        return ([r.keys() for r in rows[:1]][0] if rows else
                [r[1] for r in src.execute(f'PRAGMA table_info("{table}")')]), rows


def source_inventory(auth_db: Path, network_db: Path) -> dict[str, int]:
    """Return a read-only row-count manifest for every table in the migration allowlist."""
    sources = {"auth": auth_db, "network": network_db}
    inventory: dict[str, int] = {}
    for source_name, tables in TABLES.items():
        for table in tables:
            _, rows = _sqlite_rows(sources[source_name], table)
            inventory[table] = len(rows)
    return inventory


SCHEMA_MIGRATIONS = (
    "003_saas_invoices",
    "004_saas_payment_intents",
    "005_saas_provider_configs",
    "006_hotspot_financial_ledger",
    "008_hotspot_cash_registers",
    "010_hotspot_seller_commissions",
    "015_hotspot_operations",
)


def apply_schema_migrations(conn, *, include_rls: bool = False) -> list[str]:
    """Apply ordered additive PostgreSQL migrations exactly once.

    RLS is deliberately opt-in: it must only be enabled after all deployed
    application paths use tenant_transaction and set the tenant context.
    """
    migrations_dir = Path(__file__).resolve().parents[1] / "migrations"
    versions = list(SCHEMA_MIGRATIONS)
    if include_rls:
        versions.extend(("002_tenant_row_level_security", "007_hotspot_financial_rls", "009_hotspot_cash_rls", "011_hotspot_seller_commissions_rls", "012_auth_sessions_and_password_events", "013_auth_sessions_and_recovery", "014_postgres_auth_audit_and_login_limits", "016_hotspot_operations_rls"))
    applied: list[str] = []
    for version in versions:
        exists = conn.execute(
            "SELECT 1 FROM schema_migrations WHERE version = %s", (version,)
        ).fetchone()
        if exists:
            continue
        migration_path = migrations_dir / f"{version}.sql"
        # Execute the complete file so PostgreSQL dollar-quoted DO blocks are
        # not incorrectly split at their internal semicolons.
        conn.execute(migration_path.read_text(encoding="utf-8"))
        conn.execute(
            "INSERT INTO schema_migrations(version) VALUES (%s) ON CONFLICT DO NOTHING",
            (version,),
        )
        applied.append(version)
    return applied


def migrate(database_url: str, auth_db: Path, network_db: Path, *, apply_rls: bool = False) -> dict[str, int]:
    try:
        import psycopg
        from psycopg import sql
    except ImportError as exc:
        raise RuntimeError("Install psycopg[binary]>=3.2,<4 before migration") from exc
    migration = Path(__file__).resolve().parents[1] / "migrations" / "001_initial_postgresql.sql"
    counts: dict[str, int] = {}
    with psycopg.connect(database_url) as conn:
        conn.execute(migration.read_text(encoding="utf-8"))
        target_tables = tuple(table for group in TABLES.values() for table in group)
        occupied = [table for table in target_tables
                    if conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]]
        if occupied:
            raise RuntimeError("Destination tables are not empty (" + ", ".join(occupied) + "); refusing to merge or overwrite")
        sources = {"auth": auth_db, "network": network_db}
        source_counts = source_inventory(auth_db, network_db)
        for source_name, tables in TABLES.items():
            for table in tables:
                columns, rows = _sqlite_rows(sources[source_name], table)
                if not rows:
                    counts[table] = 0
                    continue
                stmt = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                    sql.Identifier(table),
                    sql.SQL(",").join(map(sql.Identifier, columns)),
                    sql.SQL(",").join(sql.Placeholder() for _ in columns),
                )
                conn.cursor().executemany(stmt, [tuple(row) for row in rows])
                counts[table] = len(rows)
                if table in IDENTITY_TABLES:
                    conn.execute(sql.SQL("SELECT setval(pg_get_serial_sequence({}, 'id'), COALESCE(MAX(id), 1), MAX(id) IS NOT NULL) FROM {}")
                                 .format(sql.Literal(table), sql.Identifier(table)))
        conn.execute("INSERT INTO schema_migrations(version) VALUES ('001_initial_postgresql') ON CONFLICT DO NOTHING")
        # Additive SaaS tables are installed only after the baseline tenant
        # table and imported tenant records exist. RLS remains an explicit opt-in.
        apply_schema_migrations(conn, include_rls=apply_rls)
        # Verify persisted row counts before the transaction is committed.
        mismatches = []
        for table, expected in source_counts.items():
            actual = conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            if actual != expected:
                mismatches.append(f"{table}: source={expected}, destination={actual}")
        if mismatches:
            raise RuntimeError("Post-migration verification failed: " + "; ".join(mismatches))
    return counts


def main():
    parser = argparse.ArgumentParser(description="Migrate NETCONTROL SQLite data into an empty PostgreSQL database")
    parser.add_argument("--auth-db", type=Path, default=Path(os.getenv("NETCONTROL_AUTH_DB", "/var/lib/netcontrol/auth.sqlite3")))
    parser.add_argument("--network-db", type=Path, default=Path(os.getenv("NETCONTROL_NETWORK_DB", "/var/lib/netcontrol/network.sqlite3")))
    parser.add_argument("--dry-run", action="store_true", help="Inspect source databases and print a row-count manifest without connecting to PostgreSQL")
    parser.add_argument("--apply-rls", action="store_true", help="Also enable tenant RLS policies (only after every PostgreSQL runtime path sets tenant context)")
    parser.add_argument("--manifest", type=Path, help="Write the inspected/copied row counts as JSON")
    args = parser.parse_args()
    if args.dry_run:
        counts = source_inventory(args.auth_db, args.network_db)
        print("DRY RUN — no PostgreSQL connection and no source changes.")
    else:
        url = os.getenv("NETCONTROL_DATABASE_URL")
        if not url:
            parser.error("Set NETCONTROL_DATABASE_URL to the PostgreSQL destination URL")
        counts = migrate(url, args.auth_db, args.network_db, apply_rls=args.apply_rls)
        print("Migration completed and row counts verified:")
        print("Schema migrations applied: 003, 004, 005, 006, 008" + (", RLS policies" if args.apply_rls else ""))
    for table, count in counts.items():
        print(f"  {table}: {count}")
    if args.manifest:
        args.manifest.write_text(json.dumps(counts, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Manifest written: {args.manifest}")
    print("Source SQLite files were opened read-only. Keep backups and retain the same NETCONTROL_ENCRYPTION_KEY.")

if __name__ == "__main__":
    main()
