"""Guarded, idempotent transfer of Hotspot sellers, commissions and payouts.

The SQLite source is opened read-only. Sales must already have been migrated
because commissions reference hotspot_sales. PostgreSQL remains a staged target;
this command does not switch application runtime traffic.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
from pathlib import Path

from netcontrol_host.postgres_runtime import tenant_transaction

TABLES = {
    "hotspot_sellers": (
        "id", "tenant_id", "name", "email", "commission_bps",
        "fixed_commission_minor", "active", "created_at",
    ),
    "hotspot_commissions": (
        "id", "tenant_id", "seller_id", "sale_id", "currency",
        "amount_minor", "status", "created_at",
    ),
    "hotspot_seller_payouts": (
        "id", "tenant_id", "seller_id", "currency", "amount_minor",
        "payment_method", "payment_reference", "paid_by", "created_at",
    ),
    "hotspot_seller_payout_allocations": (
        "id", "tenant_id", "payout_id", "commission_id", "amount_minor",
    ),
}
ORDER = tuple(TABLES)


def _open_source(path: Path):
    if not path.is_file():
        raise FileNotFoundError(f"Hotspot SQLite database not found: {path}")
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True)


def _source_rows(src, table: str, tenant_id: str):
    columns = TABLES[table]
    return src.execute(
        f"SELECT {','.join(columns)} FROM {table} WHERE tenant_id=? ORDER BY id",
        (tenant_id,),
    ).fetchall()


def inspect_seller_commissions(sqlite_db: Path, tenant_id: str | None = None) -> dict:
    """Return tenant/table counts and monetary totals without changing SQLite."""
    with _open_source(sqlite_db) as src:
        src.row_factory = sqlite3.Row
        existing = {r[0] for r in src.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()}
        missing = [table for table in ORDER if table not in existing]
        if missing:
            raise RuntimeError("SQLite source is missing required tables: " + ", ".join(missing))
        if tenant_id:
            exists_for_tenant = any(
                src.execute(f"SELECT 1 FROM {table} WHERE tenant_id=? LIMIT 1", (tenant_id,)).fetchone()
                for table in ORDER
            )
            tenants = [tenant_id] if exists_for_tenant else []
        else:
            rows = src.execute(
                "SELECT tenant_id FROM hotspot_sellers UNION "
                "SELECT tenant_id FROM hotspot_commissions UNION "
                "SELECT tenant_id FROM hotspot_seller_payouts UNION "
                "SELECT tenant_id FROM hotspot_seller_payout_allocations ORDER BY tenant_id"
            ).fetchall()
            tenants = [str(r[0]) for r in rows]
        report = {}
        for tenant in tenants:
            per_table = {}
            for table in ORDER:
                rows = _source_rows(src, table, tenant)
                ids = [str(r["id"]) for r in rows]
                if len(ids) != len(set(ids)):
                    raise RuntimeError(f"Duplicate IDs in {table} for tenant {tenant}")
                amount_column = "amount_minor" if table != "hotspot_sellers" else None
                per_table[table] = {
                    "count": len(rows),
                    "amount_minor": sum(int(r[amount_column]) for r in rows) if amount_column else None,
                }
            report[tenant] = per_table
    return {"tenants": report, "tenant_count": len(report)}


def _values(table: str, row):
    values = [row[column] for column in TABLES[table]]
    if table == "hotspot_sellers":
        values[TABLES[table].index("active")] = bool(values[TABLES[table].index("active")])
    return tuple(values)


def migrate_seller_commissions(database_url: str, sqlite_db: Path, tenant_id: str | None = None) -> dict:
    if not database_url or not database_url.startswith(("postgresql://", "postgres://")):
        raise ValueError("A valid PostgreSQL database URL is required")
    manifest = inspect_seller_commissions(sqlite_db, tenant_id)
    result = {}
    with _open_source(sqlite_db) as src:
        src.row_factory = sqlite3.Row
        for tenant, table_report in manifest["tenants"].items():
            source = {table: _source_rows(src, table, tenant) for table in ORDER}
            # FK order matters: sellers, commissions, payouts, then allocations.
            with tenant_transaction(database_url, tenant) as dst:
                for table in ORDER:
                    columns = TABLES[table]
                    placeholders = ",".join(["%s"] * len(columns))
                    names = ",".join(columns)
                    for row in source[table]:
                        dst.execute(
                            f"INSERT INTO {table} ({names}) VALUES ({placeholders}) ON CONFLICT (id) DO NOTHING",
                            _values(table, row),
                        )
                    ids = [str(row["id"]) for row in source[table]]
                    if len(ids) != len(set(ids)):
                        raise RuntimeError(f"Duplicate source IDs in {table} for tenant {tenant}")
                    found = dst.execute(
                        f"SELECT {names} FROM {table} WHERE tenant_id=%s AND id = ANY(%s)",
                        (tenant, ids),
                    ).fetchall() if ids else []
                    by_id = {str(row[0]): row for row in found}
                    if len(by_id) != len(ids):
                        raise RuntimeError(
                            f"{table} migration count mismatch for tenant {tenant}; "
                            "check parent rows and cross-tenant ID conflicts"
                        )
                    for source_row in source[table]:
                        expected = _values(table, source_row)
                        actual = by_id[str(source_row["id"])]
                        for index, column in enumerate(columns):
                            actual_value = actual[index]
                            expected_value = expected[index]
                            if column == "active":
                                actual_value, expected_value = bool(actual_value), bool(expected_value)
                            if actual_value != expected_value:
                                raise RuntimeError(
                                    f"{table} row {source_row['id']} differs in column {column}"
                                )
            result[tenant] = {
                table: {**table_report[table], "verified_rows": len(source[table])}
                for table in ORDER
            }
    return {"tenant_count": len(result), "tenants": result}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sqlite-db", required=True, type=Path,
                        help="Existing Hotspot SQLite database (opened read-only)")
    parser.add_argument("--tenant-id", help="Transfer only this tenant")
    parser.add_argument("--database-url", default=os.getenv("NETCONTROL_DATABASE_URL", ""))
    parser.add_argument("--dry-run", action="store_true",
                        help="Inspect source counts only; do not connect to PostgreSQL")
    args = parser.parse_args(argv)
    report = (inspect_seller_commissions(args.sqlite_db, args.tenant_id) if args.dry_run
              else migrate_seller_commissions(args.database_url, args.sqlite_db, args.tenant_id))
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
