from netcontrol_hotspot.store import HotspotStore
from netcontrol_hotspot.migrate_operations_postgres import inspect_operations, ORDER
from netcontrol_host.sqlite_migration_coverage import DEDICATED


def test_operations_migration_inspects_operational_tables_read_only(tmp_path):
    path = tmp_path / "hotspot.sqlite3"
    store = HotspotStore(path)
    plan = store.create_plan("tenant-a", name="Pass 1h", duration_seconds=3600, data_limit_mb=100)
    issued = store.issue("tenant-a", plan["id"], 2)
    portal = store.configure_portal("tenant-a", title="Wi-Fi invité")
    redeemed = store.redeem("tenant-a", issued[0]["code"], "device-a")

    report = inspect_operations(path)
    assert report["tenants"]["tenant-a"]["hotspot_plans"] == 1
    assert report["tenants"]["tenant-a"]["hotspot_batches"] == 1
    assert report["tenants"]["tenant-a"]["hotspot_vouchers"] == 2
    assert report["tenants"]["tenant-a"]["hotspot_portals"] == 1
    assert report["tenants"]["tenant-a"]["hotspot_sessions"] == 1
    assert set(report["tables"]) == set(ORDER)
    # The inspection report never contains raw voucher/session credentials.
    rendered = str(report)
    assert issued[0]["code"] not in rendered
    assert redeemed["session_token"] not in rendered
    assert portal["portal_key"] not in rendered


def test_operations_tables_are_classified_as_dedicated_migrations():
    for table in ("hotspot_plans", "hotspot_batches", "hotspot_vouchers", "hotspot_portals", "hotspot_sessions"):
        assert DEDICATED[table] == "netcontrol_hotspot.migrate_operations_postgres"


def test_operations_migration_preflight_rejects_plaintext_voucher_codes(tmp_path):
    import sqlite3
    import pytest
    from netcontrol_hotspot.migrate_operations_postgres import _validate_source_tenant

    path = tmp_path / "hotspot.sqlite3"
    store = HotspotStore(path)
    plan = store.create_plan("tenant-a", name="Pass", duration_seconds=600)
    voucher = store.issue("tenant-a", plan["id"], 1)[0]
    with sqlite3.connect(path) as db:
        db.execute("UPDATE hotspot_vouchers SET code_hash=? WHERE id=?", (voucher["code"], voucher["id"]))
    with sqlite3.connect(path) as db:
        db.row_factory = sqlite3.Row
        with pytest.raises(RuntimeError, match="malformed code_hash"):
            _validate_source_tenant(db, "tenant-a")
