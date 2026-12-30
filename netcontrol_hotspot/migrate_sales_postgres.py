"""Guarded, idempotent migration of Hotspot sale ledger rows from SQLite to PostgreSQL.

This transfers financial sale records only. Voucher batches, voucher secrets, cash
registers, commissions and payouts remain in the Hotspot SQLite store.
"""
from __future__ import annotations
import argparse
import json
import os
import sqlite3
from pathlib import Path
from netcontrol_host.postgres_runtime import tenant_transaction

SALE_COLUMNS = (
    "id", "tenant_id", "batch_id", "plan_id", "quantity", "unit_price_minor",
    "total_minor", "currency", "payment_method", "payment_status",
    "payment_reference", "sold_by", "created_at", "seller_id",
)


def inspect_sales(sqlite_db: Path, tenant_id: str | None = None) -> dict:
    if not sqlite_db.is_file():
        raise FileNotFoundError(f"Hotspot SQLite database not found: {sqlite_db}")
    with sqlite3.connect(f"file:{sqlite_db}?mode=ro", uri=True) as src:
        src.row_factory = sqlite3.Row
        exists = src.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='hotspot_sales'").fetchone()
        if not exists:
            return {"tenants": {}, "total_sales": 0}
        if tenant_id:
            rows = src.execute("SELECT tenant_id, COUNT(*) AS sales_count, COALESCE(SUM(quantity),0) AS vouchers, COALESCE(SUM(total_minor),0) AS total_minor FROM hotspot_sales WHERE tenant_id=? GROUP BY tenant_id", (tenant_id,)).fetchall()
        else:
            rows = src.execute("SELECT tenant_id, COUNT(*) AS sales_count, COALESCE(SUM(quantity),0) AS vouchers, COALESCE(SUM(total_minor),0) AS total_minor FROM hotspot_sales GROUP BY tenant_id").fetchall()
    tenants = {str(r["tenant_id"]): {"sales_count": int(r["sales_count"]), "vouchers": int(r["vouchers"]), "total_minor": int(r["total_minor"])} for r in rows}
    return {"tenants": tenants, "total_sales": sum(x["sales_count"] for x in tenants.values())}


def migrate_sales(database_url: str, sqlite_db: Path, tenant_id: str | None = None) -> dict:
    if not database_url or not database_url.startswith(("postgresql://", "postgres://")):
        raise ValueError("A valid PostgreSQL database URL is required")
    manifest = inspect_sales(sqlite_db, tenant_id)
    migrated = {}
    with sqlite3.connect(f"file:{sqlite_db}?mode=ro", uri=True) as src:
        src.row_factory = sqlite3.Row
        for current_tenant in manifest["tenants"]:
            rows = src.execute(
                "SELECT " + ",".join(SALE_COLUMNS) + " FROM hotspot_sales WHERE tenant_id=? ORDER BY created_at,id",
                (current_tenant,),
            ).fetchall()
            expected = manifest["tenants"][current_tenant]
            with tenant_transaction(database_url, current_tenant) as dst:
                for row in rows:
                    values = tuple(row[column] for column in SALE_COLUMNS)
                    cur = dst.execute("""INSERT INTO hotspot_sales
                        (id,tenant_id,batch_id,plan_id,quantity,unit_price_minor,total_minor,currency,
                         payment_method,payment_status,payment_reference,sold_by,created_at,seller_id)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                        ON CONFLICT (id) DO UPDATE SET
                         payment_status=EXCLUDED.payment_status,
                         payment_reference=EXCLUDED.payment_reference,
                         sold_by=EXCLUDED.sold_by,
                         seller_id=EXCLUDED.seller_id
                        WHERE hotspot_sales.tenant_id=EXCLUDED.tenant_id""", values)
                    if cur.rowcount != 1:
                        raise RuntimeError(f"Sale {row['id']} already exists under a different tenant")
                actual = dst.execute("SELECT COUNT(*),COALESCE(SUM(quantity),0),COALESCE(SUM(total_minor),0) FROM hotspot_sales WHERE tenant_id=%s", (current_tenant,)).fetchone()
                observed = {"sales_count": int(actual[0]), "vouchers": int(actual[1]), "total_minor": int(actual[2])}
                # The target may already contain additional sales; require that all source
                # rows exist and that the source totals are represented, not equality of totals.
                source_ids = {str(r["id"]) for r in rows}
                if len(source_ids) != len(rows):
                    raise RuntimeError(f"Duplicate sale IDs in SQLite source for tenant {current_tenant}")
                found_rows = dst.execute(
                    "SELECT " + ",".join(SALE_COLUMNS) + " FROM hotspot_sales WHERE tenant_id=%s AND id = ANY(%s)",
                    (current_tenant, list(source_ids)),
                ).fetchall() if source_ids else []
                if len(found_rows) != len(source_ids):
                    raise RuntimeError(f"Sale count verification failed for tenant {current_tenant}")
                found_by_id = {str(r["id"] if hasattr(r, "keys") else r[0]): r for r in found_rows}
                for source_row in rows:
                    dest_row = found_by_id.get(str(source_row["id"]))
                    if dest_row is None:
                        raise RuntimeError(f"Sale {source_row['id']} is missing after migration")
                    for index, column in enumerate(SALE_COLUMNS):
                        actual_value = dest_row[column] if hasattr(dest_row, "keys") else dest_row[index]
                        if actual_value != source_row[column]:
                            raise RuntimeError(f"Sale {source_row['id']} verification mismatch in {column}")
                migrated[current_tenant] = {"source": expected, "destination": observed, "verified_source_rows": len(found_rows)}
    return {"total_sales": manifest["total_sales"], "tenants": migrated}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sqlite-db", required=True, type=Path, help="Path to the existing Hotspot SQLite database (read-only)")
    parser.add_argument("--tenant-id", help="Migrate only this tenant")
    parser.add_argument("--database-url", default=os.getenv("NETCONTROL_DATABASE_URL", ""))
    parser.add_argument("--dry-run", action="store_true", help="Only inspect source counts; do not connect to PostgreSQL")
    args = parser.parse_args(argv)
    result = inspect_sales(args.sqlite_db, args.tenant_id) if args.dry_run else migrate_sales(args.database_url, args.sqlite_db, args.tenant_id)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
