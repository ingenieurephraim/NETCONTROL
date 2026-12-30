import os
os.environ.setdefault("NETCONTROL_AUTH_SECRET", "test-only-secret-not-for-production")
os.environ.setdefault("NETCONTROL_DATA_DIR", "/tmp/netcontrol-host-tests")

from fastapi.testclient import TestClient
from netcontrol_host.main import app


def test_health_live_and_ready_endpoints():
    client = TestClient(app)
    live = client.get("/health/live")
    ready = client.get("/health/ready")
    assert live.status_code == 200
    assert live.json()["version"] == "1.44.0"
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"


def test_readiness_fails_when_a_required_sqlite_store_is_unavailable(monkeypatch, tmp_path):
    import netcontrol_host.main as host
    monkeypatch.setattr(host, "AUTH_DB", tmp_path / "missing-auth.sqlite3")
    monkeypatch.setattr(host, "DB_PATH", str(tmp_path / "network.sqlite3"))
    # Readiness checks are read-only: a missing database is not silently created.
    response = TestClient(host.app).get("/health/ready")
    assert response.status_code == 503
    assert response.json()["detail"]["checks"]["auth_store"] is False
    assert not (tmp_path / "missing-auth.sqlite3").exists()


def test_postgres_auth_readiness_fails_closed_without_database_url(monkeypatch, tmp_path):
    import netcontrol_host.main as host
    monkeypatch.setattr(host, "AUTH_DB", tmp_path / "auth.sqlite3")
    monkeypatch.setattr(host, "DB_PATH", str(tmp_path / "network.sqlite3"))
    for path in (host.AUTH_DB, tmp_path / "network.sqlite3"):
        import sqlite3
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE readiness_probe(value INTEGER)")
    monkeypatch.setenv("NETCONTROL_AUTH_STORAGE", "postgres")
    monkeypatch.delenv("NETCONTROL_DATABASE_URL", raising=False)
    response = TestClient(host.app).get("/health/ready")
    assert response.status_code == 503
    assert response.json()["detail"]["checks"]["postgres_auth"] is False
    assert "NETCONTROL_DATABASE_URL" not in response.text
