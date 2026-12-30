"""Guarded, idempotent transfer of Hotspot cash registers, movements and refunds.

SQLite is opened read-only. Sales must already exist in PostgreSQL before refunds
are transferred. This tool does not change the application's active database.
"""
from __future__ import annotations
import argparse, json, os, sqlite3
from pathlib import Path
from netcontrol_host.postgres_runtime import tenant_transaction

TABLES = {
    "hotspot_cash_registers": ("id", "tenant_id", "currency", "opened_by", "opening_minor", "opened_at", "closed_by", "closed_at", "expected_minor", "counted_minor", "variance_minor", "status"),
    "hotspot_cash_movements": ("id", "tenant_id", "register_id", "movement_type", "amount_minor", "currency", "description", "reference_id", "created_by", "created_at"),
    "hotspot_refunds": ("id", "tenant_id", "sale_id", "amount_minor", "currency", "reason", "refunded_by", "created_at"),
}
ORDER = tuple(TABLES)

def _open(path: Path):
    if not path.is_file(): raise FileNotFoundError(f"Hotspot SQLite database not found: {path}")
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True)

def _rows(src, table, tenant):
    cols = TABLES[table]
    return src.execute(f"SELECT {','.join(cols)} FROM {table} WHERE tenant_id=? ORDER BY id", (tenant,)).fetchall()

def inspect_cash(sqlite_db: Path, tenant_id: str | None = None) -> dict:
    with _open(sqlite_db) as src:
        src.row_factory = sqlite3.Row
        existing = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        missing = [t for t in ORDER if t not in existing]
        if missing: raise RuntimeError("SQLite source is missing required tables: " + ", ".join(missing))
        if tenant_id:
            tenants = [tenant_id] if any(src.execute(f"SELECT 1 FROM {t} WHERE tenant_id=? LIMIT 1", (tenant_id,)).fetchone() for t in ORDER) else []
        else:
            union = " UNION ".join(f"SELECT tenant_id FROM {t}" for t in ORDER)
            tenants = [str(r[0]) for r in src.execute(f"{union} ORDER BY tenant_id").fetchall()]
        report = {}
        for tenant in tenants:
            report[tenant] = {}
            for table in ORDER:
                rows = _rows(src, table, tenant); ids = [str(r['id']) for r in rows]
                if len(ids) != len(set(ids)): raise RuntimeError(f"Duplicate IDs in {table} for tenant {tenant}")
                amount = "amount_minor" if table != "hotspot_cash_registers" else "opening_minor"
                report[tenant][table] = {"count": len(rows), "amount_minor": sum(int(r[amount] or 0) for r in rows)}
    return {"tenant_count": len(report), "tenants": report}

def _values(table, row):
    return tuple(row[c] for c in TABLES[table])

def migrate_cash(database_url: str, sqlite_db: Path, tenant_id: str | None = None) -> dict:
    if not database_url or not database_url.startswith(("postgresql://", "postgres://")):
        raise ValueError("A valid PostgreSQL database URL is required")
    manifest = inspect_cash(sqlite_db, tenant_id); result = {}
    with _open(sqlite_db) as src:
        src.row_factory = sqlite3.Row
        for tenant, stats in manifest["tenants"].items():
            source = {t: _rows(src, t, tenant) for t in ORDER}
            with tenant_transaction(database_url, tenant) as dst:
                for table in ORDER:
                    cols = TABLES[table]; names = ",".join(cols); marks = ",".join(["%s"] * len(cols))
                    for row in source[table]:
                        dst.execute(f"INSERT INTO {table} ({names}) VALUES ({marks}) ON CONFLICT (id) DO NOTHING", _values(table, row))
                    ids = [str(r['id']) for r in source[table]]
                    found = dst.execute(f"SELECT {names} FROM {table} WHERE tenant_id=%s AND id = ANY(%s)", (tenant, ids)).fetchall() if ids else []
                    by_id = {str(r[0]): r for r in found}
                    if len(by_id) != len(ids): raise RuntimeError(f"{table} migration count mismatch for tenant {tenant}; verify parent rows and ID conflicts")
                    for row in source[table]:
                        actual = by_id[str(row['id'])]; expected = _values(table, row)
                        for i, col in enumerate(cols):
                            if actual[i] != expected[i]: raise RuntimeError(f"{table} row {row['id']} differs in column {col}")
            result[tenant] = {t: {**stats[t], "verified_rows": len(source[t])} for t in ORDER}
    return {"tenant_count": len(result), "tenants": result}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sqlite-db", required=True, type=Path); p.add_argument("--tenant-id")
    p.add_argument("--database-url", default=os.getenv("NETCONTROL_DATABASE_URL", "")); p.add_argument("--dry-run", action="store_true")
    a = p.parse_args(argv)
    out = inspect_cash(a.sqlite_db, a.tenant_id) if a.dry_run else migrate_cash(a.database_url, a.sqlite_db, a.tenant_id)
    print(json.dumps(out, indent=2, sort_keys=True)); return 0
if __name__ == "__main__": raise SystemExit(main())
