import json
import sqlite3
from pathlib import Path

import pytest

from netcontrol_host.backup_restore import create_backup, restore_backup


def make_db(path: Path, value: str) -> None:
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE sample(value TEXT)")
        db.execute("INSERT INTO sample VALUES (?)", (value,))


def read_value(path: Path) -> str:
    with sqlite3.connect(path) as db:
        return db.execute("SELECT value FROM sample").fetchone()[0]


def test_backup_contains_consistent_sqlite_copies_and_manifest(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    make_db(data / "auth.sqlite3", "auth-v1")
    make_db(data / "network.sqlite3", "network-v1")
    backup = create_backup(data, tmp_path / "backups")
    manifest = json.loads((backup / "manifest.json").read_text())
    assert set(manifest["databases"]) == {"auth.sqlite3", "network.sqlite3"}
    assert read_value(backup / "auth.sqlite3") == "auth-v1"
    assert read_value(backup / "network.sqlite3") == "network-v1"


def test_restore_creates_pre_restore_backup_and_restores_data(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    make_db(data / "auth.sqlite3", "before")
    backup = create_backup(data, tmp_path / "backups")
    with sqlite3.connect(data / "auth.sqlite3") as db:
        db.execute("UPDATE sample SET value='changed'")
    safety = restore_backup(backup, data, tmp_path / "safety")
    assert read_value(data / "auth.sqlite3") == "before"
    assert safety.is_dir()
    assert read_value(safety / "auth.sqlite3") == "changed"


def test_restore_rejects_checksum_tampering_before_touching_live_db(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    make_db(data / "auth.sqlite3", "live")
    backup = create_backup(data, tmp_path / "backups")
    with sqlite3.connect(backup / "auth.sqlite3") as db:
        db.execute("UPDATE sample SET value='tampered'")
    with pytest.raises(ValueError, match="checksum"):
        restore_backup(backup, data, tmp_path / "safety")
    assert read_value(data / "auth.sqlite3") == "live"


def test_backup_fails_on_corrupt_database(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "auth.sqlite3").write_bytes(b"not a sqlite database")
    with pytest.raises((sqlite3.DatabaseError, RuntimeError)):
        create_backup(data, tmp_path / "backups")


def test_scheduled_job_verifies_and_retains_newest_backups(tmp_path):
    from netcontrol_host.backup_scheduler import run_backup_job

    data = tmp_path / "data"
    data.mkdir()
    make_db(data / "auth.sqlite3", "scheduled")
    root = tmp_path / "backups"
    first = run_backup_job(data, root, retain=2)
    second = run_backup_job(data, root, retain=2)
    third = run_backup_job(data, root, retain=2)
    assert first["status"] == second["status"] == third["status"] == "success"
    assert third["databases_verified"] == ["auth.sqlite3"]
    assert len(list(root.glob("netcontrol-*"))) == 2
    assert third["offsite_copy"] == "not_configured"


def test_retention_ignores_unknown_and_invalid_directories(tmp_path):
    from netcontrol_host.backup_scheduler import prune_backups

    data = tmp_path / "data"
    data.mkdir()
    make_db(data / "auth.sqlite3", "valid")
    root = tmp_path / "backups"
    valid = create_backup(data, root)
    unknown = root / "important-user-data"
    unknown.mkdir()
    invalid = root / "netcontrol-20200101T000000000000Z"
    invalid.mkdir()
    (invalid / "manifest.json").write_text("not json")
    removed = prune_backups(root, retain=1)
    assert removed == []
    assert valid.exists() and unknown.exists() and invalid.exists()


def test_retention_never_deletes_outside_backup_root(tmp_path):
    from netcontrol_host.backup_scheduler import prune_backups

    root = tmp_path / "backups"
    root.mkdir()
    outside = tmp_path / "netcontrol-20200101T000000000000Z"
    outside.mkdir()
    assert prune_backups(root, retain=1) == []
    assert outside.exists()


def test_retention_requires_at_least_one_backup(tmp_path):
    from netcontrol_host.backup_scheduler import prune_backups

    with pytest.raises(ValueError, match="greater than or equal to 1"):
        prune_backups(tmp_path / "backups", retain=0)


def test_failed_backup_job_does_not_apply_retention(tmp_path, monkeypatch):
    import netcontrol_host.backup_scheduler as scheduler

    data = tmp_path / "data"
    data.mkdir()
    make_db(data / "auth.sqlite3", "live")
    root = tmp_path / "backups"
    existing = create_backup(data, root)

    def fail_backup(*args, **kwargs):
        raise RuntimeError("simulated backup failure")

    monkeypatch.setattr(scheduler, "create_backup", fail_backup)
    with pytest.raises(RuntimeError, match="simulated"):
        scheduler.run_backup_job(data, root, retain=1)
    assert existing.exists()



def test_verify_backup_reports_all_integrity_checks(tmp_path):
    from netcontrol_host.backup_restore import verify_backup

    data = tmp_path / "data"
    data.mkdir()
    make_db(data / "auth.sqlite3", "verified")
    backup = create_backup(data, tmp_path / "backups")
    report = verify_backup(backup)
    assert report["status"] == "verified"
    assert report["databases_verified"] == ["auth.sqlite3"]
    assert report["checks"] == ["manifest", "file_size", "sha256", "sqlite_integrity"]


def test_verify_backup_rejects_size_or_manifest_tampering(tmp_path):
    from netcontrol_host.backup_restore import verify_backup

    data = tmp_path / "data"
    data.mkdir()
    make_db(data / "auth.sqlite3", "verified")
    backup = create_backup(data, tmp_path / "backups")
    manifest_path = backup / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["databases"]["auth.sqlite3"]["size_bytes"] += 1
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="checksum or size"):
        verify_backup(backup)


def test_restore_failure_rolls_back_live_database(tmp_path, monkeypatch):
    import netcontrol_host.backup_restore as restore_module

    data = tmp_path / "data"
    data.mkdir()
    make_db(data / "auth.sqlite3", "original")
    backup = create_backup(data, tmp_path / "backups")
    with sqlite3.connect(data / "auth.sqlite3") as db:
        db.execute("UPDATE sample SET value='current-live'")

    original_apply = restore_module._apply_backup
    calls = {"count": 0}

    def fail_once(source, entries, target_dir):
        calls["count"] += 1
        if calls["count"] == 1:
            with sqlite3.connect(target_dir / "auth.sqlite3") as db:
                db.execute("UPDATE sample SET value='partially-restored'")
            raise RuntimeError("simulated mid-restore failure")
        return original_apply(source, entries, target_dir)

    monkeypatch.setattr(restore_module, "_apply_backup", fail_once)
    with pytest.raises(RuntimeError, match="automatically restored"):
        restore_module.restore_backup(backup, data, tmp_path / "safety")
    assert read_value(data / "auth.sqlite3") == "current-live"
    assert calls["count"] == 2


def test_restore_rejects_symlinked_database_target(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    outside = tmp_path / "outside.sqlite3"
    make_db(outside, "do-not-touch")
    (data / "auth.sqlite3").symlink_to(outside)
    backup_source = tmp_path / "source"
    backup_source.mkdir()
    make_db(backup_source / "auth.sqlite3", "backup")
    backup = create_backup(backup_source, tmp_path / "backups")
    with pytest.raises(ValueError, match="symlink"):
        restore_backup(backup, data, tmp_path / "safety")
    assert read_value(outside) == "do-not-touch"
