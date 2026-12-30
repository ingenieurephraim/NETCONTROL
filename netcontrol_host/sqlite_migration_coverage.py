"""Read-only inventory of SQLite tables versus NETCONTROL PostgreSQL migration coverage.

This audit never connects to PostgreSQL and never changes either SQLite source.
It distinguishes tables copied by the core migrator, tables with dedicated
Hotspot migrators, schema-only tables, and tables without a known target.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from netcontrol_host.migrate_postgres import TABLES as CORE_TABLES
from netcontrol_host.postgres_readiness import REQUIRED_TABLES

CORE = {table for group in CORE_TABLES.values() for table in group}
DEDICATED = {
    "hotspot_plans": "netcontrol_hotspot.migrate_operations_postgres",
    "hotspot_batches": "netcontrol_hotspot.migrate_operations_postgres",
    "hotspot_vouchers": "netcontrol_hotspot.migrate_operations_postgres",
    "hotspot_portals": "netcontrol_hotspot.migrate_operations_postgres",
    "hotspot_sessions": "netcontrol_hotspot.migrate_operations_postgres",
    "hotspot_payment_intents": "netcontrol_hotspot.migrate_financial_postgres",
    "hotspot_provider_configs": "netcontrol_hotspot.migrate_financial_postgres",
    "hotspot_sales": "netcontrol_hotspot.migrate_sales_postgres",
    "hotspot_cash_registers": "netcontrol_hotspot.migrate_cash_postgres",
    "hotspot_cash_movements": "netcontrol_hotspot.migrate_cash_postgres",
    "hotspot_refunds": "netcontrol_hotspot.migrate_cash_postgres",
    "hotspot_sellers": "netcontrol_hotspot.migrate_seller_commissions_postgres",
    "hotspot_commissions": "netcontrol_hotspot.migrate_seller_commissions_postgres",
    "hotspot_seller_payouts": "netcontrol_hotspot.migrate_seller_commissions_postgres",
    "hotspot_seller_payout_allocations": "netcontrol_hotspot.migrate_seller_commissions_postgres",
}


def inspect_sqlite(path: Path, source_name: str) -> dict[str, Any]:
    """Return sorted table names and row counts from a SQLite file opened read-only."""
    if not path.is_file():
        return {"source": source_name, "path": str(path), "status": "missing", "tables": []}
    uri = f"file:{path.resolve().as_posix()}?mode=ro"
    with sqlite3.connect(uri, uri=True, timeout=5) as db:
        names = [row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )]
        tables = []
        for name in names:
            # Names originate from sqlite_master, but quote identifiers defensively.
            quoted = '"' + name.replace('"', '""') + '"'
            count = int(db.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0])
            if name in CORE:
                method = "core_migrator"
                target = name
            elif name in DEDICATED:
                method = "dedicated_migrator"
                target = name
            elif name in REQUIRED_TABLES:
                method = "schema_only_no_data_migrator"
                target = name
            else:
                method = "no_known_postgres_target"
                target = None
            tables.append({
                "table": name,
                "rows": count,
                "postgres_target": target,
                "migration_method": method,
                "migrator": DEDICATED.get(name),
            })
    return {"source": source_name, "path": str(path), "status": "inspected", "tables": tables}


def build_report(auth_db: Path, network_db: Path, hotspot_db: Path | None = None) -> dict[str, Any]:
    sources = [inspect_sqlite(auth_db, "auth"), inspect_sqlite(network_db, "network")]
    if hotspot_db is not None:
        sources.append(inspect_sqlite(hotspot_db, "hotspot"))
    all_tables = [table for source in sources for table in source["tables"]]
    counts = {key: sum(1 for row in all_tables if row["migration_method"] == key) for key in (
        "core_migrator", "dedicated_migrator", "schema_only_no_data_migrator", "no_known_postgres_target"
    )}
    gaps = [row for row in all_tables if row["migration_method"] in (
        "schema_only_no_data_migrator", "no_known_postgres_target"
    )]
    return {
        "audit": "read_only_sqlite_migration_coverage",
        "sources": sources,
        "summary": {
            "source_files_inspected": sum(source["status"] == "inspected" for source in sources),
            "source_files_missing": sum(source["status"] == "missing" for source in sources),
            "tables_found": len(all_tables),
            "tables_by_migration_method": counts,
            "tables_requiring_migration_work": len(gaps),
        },
        "gaps": gaps,
        "postgres_runtime_cutover": "NOT_VERIFIED",
        "postgres_connection": "NOT_ATTEMPTED",
        "source_mutations": "NONE",
        "note": "A known PostgreSQL table or migrator does not prove that data has been copied or that the application runtime uses PostgreSQL. The separate Hotspot store is inspected when supplied.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    data_dir = Path(os.getenv("NETCONTROL_DATA_DIR", "/var/lib/netcontrol"))
    parser.add_argument("--auth-db", type=Path, default=Path(os.getenv("NETCONTROL_AUTH_DB", data_dir / "auth.sqlite3")))
    parser.add_argument("--network-db", type=Path, default=Path(os.getenv("NETCONTROL_NETWORK_DB", data_dir / "network.sqlite3")))
    parser.add_argument("--hotspot-db", type=Path, default=Path(os.getenv("NETCONTROL_HOTSPOT_DB", data_dir / "hotspot.sqlite3")), help="Separate Hotspot SQLite database")
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    parser.add_argument("--strict", action="store_true", help="Exit 2 if any source table lacks a data migrator")
    args = parser.parse_args(argv)
    report = build_report(args.auth_db, args.network_db, args.hotspot_db)
    rendered = json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True)
    print(rendered)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    if args.strict and report["summary"]["tables_requiring_migration_work"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
