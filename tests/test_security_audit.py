import json
import sqlite3
from pathlib import Path

from netcontrol_host.security_audit import evaluate_security, main


def _db(path: Path):
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE sample(value TEXT)")
        db.execute("INSERT INTO sample VALUES ('ok')")
    path.chmod(0o600)


def _env():
    return {
        "NETCONTROL_AUTH_SECRET": "a" * 48,
        "NETCONTROL_ENCRYPTION_KEY": "fernet-key-configured",
        "NETCONTROL_SECRETS_KEY": "provider-key-configured",
    }


def test_clean_local_installation_reports_ok_without_exposing_secrets(tmp_path):
    _db(tmp_path / "auth.sqlite3")
    _db(tmp_path / "network.sqlite3")
    tmp_path.chmod(0o700)
    report = evaluate_security(tmp_path, _env())
    assert report["status"] == "ok"
    assert report["read_only"] is True
    assert report["databases_inspected"] == 2
    assert "a" * 48 not in json.dumps(report)


def test_missing_auth_secret_is_critical(tmp_path):
    _db(tmp_path / "auth.sqlite3")
    report = evaluate_security(tmp_path, {})
    assert report["status"] == "critical"
    assert any(x["code"] == "secret.missing" and x["target"] == "NETCONTROL_AUTH_SECRET" for x in report["findings"])


def test_weak_permissions_are_reported(tmp_path):
    _db(tmp_path / "auth.sqlite3")
    tmp_path.chmod(0o777)
    report = evaluate_security(tmp_path, _env())
    assert report["status"] == "critical"
    assert any(x["code"] == "permission.group_or_world_writable" for x in report["findings"])


def test_corrupt_database_is_reported(tmp_path):
    (tmp_path / "network.sqlite3").write_bytes(b"not sqlite")
    (tmp_path / "network.sqlite3").chmod(0o600)
    tmp_path.chmod(0o700)
    report = evaluate_security(tmp_path, _env())
    assert any(x["code"] == "database.integrity_failed" for x in report["findings"])


def test_cli_writes_json_and_returns_critical_exit_code(tmp_path):
    output = tmp_path / "report.json"
    code = main(["--data-dir", str(tmp_path / "missing"), "--output", str(output)])
    assert code == 2
    assert json.loads(output.read_text())["status"] == "critical"
