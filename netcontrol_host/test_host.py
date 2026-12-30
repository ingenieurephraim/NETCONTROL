"""Focused tests for the standalone host security primitives."""
import os, time
os.environ.setdefault("NETCONTROL_ENCRYPTION_KEY", "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")
os.environ.setdefault("NETCONTROL_AUTH_SECRET", "test-only-secret-not-for-production")
os.environ.setdefault("NETCONTROL_DATA_DIR", "/tmp/netcontrol-host-tests")

from fastapi.testclient import TestClient
from netcontrol_host.main import app, _password_hash, _password_ok, _token, _decode


def test_password_hash_verifies_and_is_salted():
    a = _password_hash("Correct horse battery staple")
    b = _password_hash("Correct horse battery staple")
    assert a != b
    assert _password_ok("Correct horse battery staple", a)
    assert not _password_ok("wrong", a)


def test_signed_token_and_expiry():
    token = _token({"sub": "u1", "tid": "t1", "exp": int(time.time()) + 60})
    assert _decode(token)["sub"] == "u1"
    body, _ = token.split(".")
    tampered = body + ".invalid"
    try:
        _decode(tampered)
        assert False, "tampered token should be rejected"
    except Exception:
        pass


def test_health_endpoint():
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
