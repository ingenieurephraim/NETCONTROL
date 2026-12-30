"""Guarded migration of Mobile Money intents and encrypted provider configs.

SQLite is read-only. Existing ciphertext is copied byte-for-byte: configure the
same NETCONTROL_SECRETS_KEY in the PostgreSQL runtime before using migrated
provider credentials. No secrets are decrypted, logged, or exported.
"""
from __future__ import annotations
import argparse
import json
import os
import sqlite3
from pathlib import Path
from netcontrol_host.postgres_runtime import tenant_transaction

INTENT_COLUMNS = ("id", "tenant_id", "seller_id", "plan_id", "quantity", "provider",
    "customer_msisdn", "amount_minor", "currency", "status", "provider_reference",
    "sale_id", "expires_at", "created_at", "confirmed_at", "updated_at", "checkout_url", "gateway_status")
CONFIG_COLUMNS = ("tenant_id", "provider", "payment_url", "health_url", "merchant_id",
    "api_token_enc", "webhook_secret_enc", "callback_url", "enabled", "updated_at")
PROVIDERS = {"orange_money", "airtel_money", "mpesa", "afrimoney"}
STATUSES = {"pending", "confirmed", "failed", "expired", "processing", "consumed"}


def _columns(db, table):
    exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
    return {row[1] for row in db.execute(f'PRAGMA table_info("{table}")')} if exists else set()


def inspect_financial(sqlite_db: Path, tenant_id: str | None = None) -> dict:
    if not sqlite_db.is_file():
        raise FileNotFoundError(f"Hotspot SQLite database not found: {sqlite_db}")
    counts = {}
    with sqlite3.connect(f"file:{sqlite_db.resolve().as_posix()}?mode=ro", uri=True) as src:
        for table in ("hotspot_payment_intents", "hotspot_provider_configs"):
            cols = _columns(src, table)
            if not cols or "tenant_id" not in cols:
                counts[table] = 0
                continue
            where, params = (" WHERE tenant_id=?", (tenant_id,)) if tenant_id else ("", ())
            counts[table] = int(src.execute(f'SELECT COUNT(*) FROM "{table}"{where}', params).fetchone()[0])
    return {"tables": counts, "total_rows": sum(counts.values())}


def _rows(src, table, columns, tenant):
    present = _columns(src, table)
    if not present:
        return []
    selected = [c for c in columns if c in present]
    # Backward-compatible SQLite schemas before the optional gateway metadata.
    defaults = {"provider_reference": "", "sale_id": None, "confirmed_at": None,
                "checkout_url": "", "gateway_status": "", "health_url": ""}
    rows = src.execute(f'SELECT {",".join(selected)} FROM "{table}" WHERE tenant_id=? ORDER BY rowid', (tenant,)).fetchall()
    return [(dict(zip(selected, row)), selected, defaults) for row in rows]


def _validate(src, tenant):
    if _columns(src, "hotspot_payment_intents"):
        for row in src.execute("SELECT id,provider,status,quantity,amount_minor,currency FROM hotspot_payment_intents WHERE tenant_id=?", (tenant,)):
            if row[1] not in PROVIDERS or row[2] not in STATUSES or not 1 <= int(row[3]) <= 100 or int(row[4]) <= 0 or row[5] not in {"USD", "CDF"}:
                raise RuntimeError(f"Refusing invalid payment intent {row[0]}")
        if _columns(src, "hotspot_plans"):
            bad = src.execute("""SELECT i.id FROM hotspot_payment_intents i LEFT JOIN hotspot_plans p
                ON p.id=i.plan_id AND p.tenant_id=i.tenant_id
                WHERE i.tenant_id=? AND p.id IS NULL LIMIT 1""", (tenant,)).fetchone()
            if bad:
                raise RuntimeError(f"Payment intent {bad[0]} references a missing or cross-tenant plan")
    if _columns(src, "hotspot_provider_configs"):
        for row in src.execute("SELECT tenant_id,provider,api_token_enc,webhook_secret_enc FROM hotspot_provider_configs WHERE tenant_id=?", (tenant,)):
            if row[1] not in PROVIDERS or not isinstance(row[2], (bytes, bytearray)) or not row[2] or not isinstance(row[3], (bytes, bytearray)) or not row[3]:
                raise RuntimeError(f"Refusing invalid encrypted provider config for {row[1]}")


def migrate_financial(database_url: str, sqlite_db: Path, tenant_id: str | None = None) -> dict:
    if not (database_url or "").strip().startswith(("postgresql://", "postgres://")):
        raise ValueError("A valid PostgreSQL database URL is required")
    manifest = inspect_financial(sqlite_db, tenant_id)
    results = {}
    with sqlite3.connect(f"file:{sqlite_db.resolve().as_posix()}?mode=ro", uri=True) as src:
        src.row_factory = sqlite3.Row
        tenants = set()
        for table in ("hotspot_payment_intents", "hotspot_provider_configs"):
            if _columns(src, table):
                query, params = ("SELECT DISTINCT tenant_id FROM \"" + table + "\" WHERE tenant_id=?", (tenant_id,)) if tenant_id else (f'SELECT DISTINCT tenant_id FROM "{table}"', ())
                tenants.update(str(r[0]) for r in src.execute(query, params))
        for tenant in sorted(tenants):
            _validate(src, tenant)
            verified = {}
            with tenant_transaction(database_url, tenant) as dst:
                for source_table, target_table, columns, keycols in (
                    ("hotspot_payment_intents", "hotspot_payment_intents", INTENT_COLUMNS, ("id",)),
                    # The SQLite store is named hotspot_provider_configs, while
                    # PostgreSQL's canonical shared config table is saas_provider_configs.
                    ("hotspot_provider_configs", "saas_provider_configs", CONFIG_COLUMNS, ("tenant_id", "provider")),
                ):
                    entries = _rows(src, source_table, columns, tenant)
                    if not entries:
                        verified[source_table] = 0
                        continue
                    keys = set()
                    for item, selected, defaults in entries:
                        for col in columns:
                            if col not in item and col in defaults:
                                item[col] = defaults[col]
                        if source_table == "hotspot_provider_configs":
                            item["enabled"] = bool(item["enabled"])
                        key = tuple(str(item[k]) for k in keycols)
                        if key in keys:
                            raise RuntimeError(f"Duplicate source key in {source_table}: {key}")
                        keys.add(key)
                        cols = list(columns)
                        marks = ",".join(["%s"] * len(cols))
                        conflict = ",".join(keycols)
                        dst.execute(f'INSERT INTO {target_table} ({",".join(cols)}) VALUES ({marks}) ON CONFLICT ({conflict}) DO NOTHING', tuple(item[c] for c in cols))
                    where = " AND ".join(f"{k}=%s" for k in keycols)
                    fetched = {}
                    for key in keys:
                        args = (tenant, tenant, key[1]) if keycols[0] == "tenant_id" else (tenant, key[0])
                        # Always scope the read by tenant, even when the PK is id.
                        actual = dst.execute(f'SELECT {",".join(columns)} FROM {target_table} WHERE tenant_id=%s AND {where}', args).fetchone()
                        if actual is None:
                            raise RuntimeError(f"Verification row missing in {target_table}: {key}")
                        fetched[key] = actual
                    for item, selected, defaults in entries:
                        key = tuple(str(item[k]) for k in keycols)
                        actual = fetched[key]
                        for idx, col in enumerate(columns):
                            got = actual[col] if hasattr(actual, "keys") else actual[idx]
                            expected = item[col]
                            if col == "enabled": expected = bool(expected)
                            if got != expected:
                                raise RuntimeError(f"Verification mismatch: {target_table}.{col}, key={key}")
                    verified[source_table] = len(entries)
            results[tenant] = verified
    return {"total_rows": manifest["total_rows"], "tenants": results,
            "provider_ciphertext": "COPIED_UNCHANGED", "plaintext_secrets_exported": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sqlite-db", type=Path, required=True)
    parser.add_argument("--tenant-id")
    parser.add_argument("--database-url", default=os.getenv("NETCONTROL_DATABASE_URL", ""))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    result = inspect_financial(args.sqlite_db, args.tenant_id) if args.dry_run else migrate_financial(args.database_url, args.sqlite_db, args.tenant_id)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
