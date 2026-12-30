import pytest
from cryptography.fernet import Fernet
from netcontrol_mikrotik.registry import RouterRegistry, RouterNotFound, SecretConfigurationError

@pytest.fixture
def registry(tmp_path):
    return RouterRegistry(tmp_path / "registry.sqlite3", Fernet.generate_key())

def create(registry, tenant="tenant-a", name="Edge", host="192.0.2.1"):
    return registry.create_router(tenant_id=tenant, name=name, host=host, port=443,
        username="api-user", password="s3cret")

def test_credentials_encrypted_and_not_returned(registry):
    item = create(registry)
    assert "password" not in item
    secret = registry.get_router("tenant-a", item["id"], include_secret=True)
    assert secret["password"] == "s3cret"
    raw = open(registry.database_path, "rb").read()
    assert b"s3cret" not in raw

def test_tenant_isolation(registry):
    item = create(registry)
    assert registry.list_routers("tenant-b") == []
    with pytest.raises(RouterNotFound):
        registry.get_router("tenant-b", item["id"])
    assert not registry.delete_router("tenant-b", item["id"])

def test_duplicate_router_rejected_within_tenant(registry):
    create(registry)
    with pytest.raises(ValueError):
        create(registry, name="Other")

def test_audit_is_tenant_scoped(registry):
    item = create(registry)
    registry.record_audit(tenant_id="tenant-a", router_id=item["id"], actor_id="u1",
        action="device.block", target="192.0.2.8", success=True, detail="blocked")
    assert len(registry.list_audit("tenant-a", item["id"])) == 1
    assert registry.list_audit("tenant-b", item["id"]) == []

def test_encryption_key_required(tmp_path, monkeypatch):
    monkeypatch.delenv("NETCONTROL_ENCRYPTION_KEY", raising=False)
    with pytest.raises(SecretConfigurationError):
        RouterRegistry(tmp_path / "db.sqlite3")

def test_delete_router(registry):
    item = create(registry)
    assert registry.delete_router("tenant-a", item["id"])
    with pytest.raises(RouterNotFound):
        registry.get_router("tenant-a", item["id"])
