"""Guarded, idempotent migration of operational Hotspot data to PostgreSQL.

Only voucher code digests and session token digests are transferred; plaintext
voucher codes and session tokens are never stored by this migrator. SQLite is
opened read-only. Each tenant is migrated in one tenant-scoped transaction.
"""
from __future__ import annotations
import argparse
import json
import os
import re
import sqlite3
from pathlib import Path
from netcontrol_host.postgres_runtime import tenant_transaction

TABLE_COLUMNS = {
    "hotspot_plans": ("id", "tenant_id", "name", "duration_seconds", "data_limit_mb", "download_kbps", "upload_kbps", "price_minor", "currency", "active", "created_at"),
    "hotspot_batches": ("id", "tenant_id", "plan_id", "quantity", "purpose", "created_at"),
    "hotspot_vouchers": ("id", "tenant_id", "plan_id", "code_hash", "status", "created_at", "redeemed_at", "expires_at", "client_ref", "batch_id"),
    "hotspot_portals": ("tenant_id", "portal_key", "title", "welcome_text", "support_contact", "active", "updated_at"),
    "hotspot_sessions": ("id", "tenant_id", "voucher_id", "token_hash", "started_at", "expires_at", "data_limit_mb", "data_used_mb", "status", "last_seen_at"),
}
BOOL_COLUMNS = {"active"}
ORDER = tuple(TABLE_COLUMNS)


def _table_columns(db: sqlite3.Connection, table: str) -> set[str]:
    exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
    return {r[1] for r in db.execute(f'PRAGMA table_info("{table}")')} if exists else set()


def inspect_operations(sqlite_db: Path, tenant_id: str | None = None) -> dict:
    if not sqlite_db.is_file():
        raise FileNotFoundError(f"Hotspot SQLite database not found: {sqlite_db}")
    tenants: dict[str, dict] = {}
    with sqlite3.connect(f"file:{sqlite_db.resolve().as_posix()}?mode=ro", uri=True) as src:
        src.row_factory = sqlite3.Row
        for table in ORDER:
            columns = _table_columns(src, table)
            if not columns or "tenant_id" not in columns:
                continue
            where, params = (" WHERE tenant_id=?", (tenant_id,)) if tenant_id else ("", ())
            for row in src.execute(f'SELECT tenant_id, COUNT(*) AS n FROM "{table}"{where} GROUP BY tenant_id', params):
                item = tenants.setdefault(str(row["tenant_id"]), {name: 0 for name in ORDER})
                item[table] = int(row["n"])
    return {"tenants": tenants, "tables": {name: sum(v[name] for v in tenants.values()) for name in ORDER}, "total_rows": sum(sum(v.values()) for v in tenants.values())}


def _rows_for_tenant(src: sqlite3.Connection, table: str, tenant: str):
    columns = _table_columns(src, table)
    if not columns:
        return []
    selected = [c for c in TABLE_COLUMNS[table] if c in columns]
    if table == "hotspot_vouchers" and "batch_id" not in columns:
        selected = [c for c in selected if c != "batch_id"]
    rows = src.execute(f'SELECT {",".join(selected)} FROM "{table}" WHERE tenant_id=? ORDER BY rowid', (tenant,)).fetchall()
    return [(selected, row) for row in rows]


def _validate_source_tenant(src: sqlite3.Connection, tenant: str) -> None:
    """Reject malformed digests and cross-tenant or dangling operational links."""
    for table, column in (("hotspot_vouchers", "code_hash"), ("hotspot_sessions", "token_hash")):
        if column not in _table_columns(src, table):
            continue
        for row in src.execute(f'SELECT id, "{column}" FROM "{table}" WHERE tenant_id=?', (tenant,)):
            if not re.fullmatch(r"[0-9a-fA-F]{64}", str(row[column] or "")):
                raise RuntimeError(f"Refusing to migrate malformed {column} in {table} row {row['id']}")
    checks = (
        ("hotspot_batches", "plan_id", "hotspot_plans"),
        ("hotspot_vouchers", "plan_id", "hotspot_plans"),
        ("hotspot_vouchers", "batch_id", "hotspot_batches"),
        ("hotspot_sessions", "voucher_id", "hotspot_vouchers"),
    )
    for child, fk, parent in checks:
        if fk not in _table_columns(src, child) or not _table_columns(src, parent):
            continue
        bad = src.execute(
            f'SELECT c.id FROM "{child}" c LEFT JOIN "{parent}" p ON p.id=c."{fk}" AND p.tenant_id=c.tenant_id '
            f'WHERE c.tenant_id=? AND c."{fk}" IS NOT NULL AND p.id IS NULL LIMIT 1', (tenant,)
        ).fetchone()
        if bad:
            raise RuntimeError(f"Refusing to migrate {child} row {bad[0]} with missing or cross-tenant {fk}")


def migrate_operations(database_url: str, sqlite_db: Path, tenant_id: str | None = None) -> dict:
    if not (database_url or "").strip().startswith(("postgresql://", "postgres://")):
        raise ValueError("A valid PostgreSQL database URL is required")
    manifest = inspect_operations(sqlite_db, tenant_id)
    results = {}
    with sqlite3.connect(f"file:{sqlite_db.resolve().as_posix()}?mode=ro", uri=True) as src:
        src.row_factory = sqlite3.Row
        for tenant, counts in manifest["tenants"].items():
            _validate_source_tenant(src, tenant)
            verified = {}
            with tenant_transaction(database_url, tenant) as dst:
                for table in ORDER:
                    entries = _rows_for_tenant(src, table, tenant)
                    if not entries:
                        verified[table] = 0
                        continue
                    source_ids = set()
                    for columns, row in entries:
                        values = [bool(row[c]) if c in BOOL_COLUMNS else row[c] for c in columns]
                        if "id" in columns:
                            key = str(row["id"])
                        else:
                            key = tenant
                        if key in source_ids:
                            raise RuntimeError(f"Duplicate source key in {table}: {key}")
                        source_ids.add(key)
                        placeholders = ",".join(["%s"] * len(columns))
                        col_sql = ",".join(columns)
                        conflict = "tenant_id" if table == "hotspot_portals" else "id"
                        # Preserve existing destination rows; subsequent full-row verification
                        # makes reruns safe and rejects conflicting content.
                        dst.execute(f'INSERT INTO {table} ({col_sql}) VALUES ({placeholders}) ON CONFLICT ({conflict}) DO NOTHING', tuple(values))
                    keys = list(source_ids)
                    key_col = "tenant_id" if table == "hotspot_portals" else "id"
                    actual_rows = dst.execute(f'SELECT {",".join(TABLE_COLUMNS[table])} FROM {table} WHERE tenant_id=%s AND {key_col} = ANY(%s)', (tenant, keys)).fetchall()
                    found = {}
                    for actual in actual_rows:
                        if hasattr(actual, "keys"):
                            found[str(actual[key_col])] = actual
                        else:
                            found[str(actual[0 if key_col == "tenant_id" else TABLE_COLUMNS[table].index("id")])] = actual
                    if len(found) != len(source_ids):
                        raise RuntimeError(f"Verification count mismatch for {table}, tenant {tenant}")
                    for columns, row in entries:
                        key = str(row[key_col])
                        actual = found[key]
                        for col in columns:
                            got = actual[col] if hasattr(actual, "keys") else actual[TABLE_COLUMNS[table].index(col)]
                            expected = bool(row[col]) if col in BOOL_COLUMNS else row[col]
                            if got != expected:
                                raise RuntimeError(f"Verification mismatch: {table}.{col}, row {key}")
                    verified[table] = len(entries)
            results[tenant] = {"source": counts, "verified_rows": verified}
    return {"total_rows": manifest["total_rows"], "tenants": results}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sqlite-db", type=Path, required=True)
    parser.add_argument("--tenant-id")
    parser.add_argument("--database-url", default=os.getenv("NETCONTROL_DATABASE_URL", ""))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    result = inspect_operations(args.sqlite_db, args.tenant_id) if args.dry_run else migrate_operations(args.database_url, args.sqlite_db, args.tenant_id)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
