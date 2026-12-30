from fastapi import FastAPI
from fastapi.testclient import TestClient
from cryptography.fernet import Fernet
from netcontrol_mikrotik.registry import RouterRegistry
from netcontrol_mikrotik.management_api import build_router_management_router

def test_management_api_tenant_scoping_and_audit(tmp_path):
    registry = RouterRegistry(tmp_path / "db.sqlite3", Fernet.generate_key())
    app = FastAPI()
    app.include_router(build_router_management_router(registry=registry,
        get_tenant_context=lambda: {"tenant_id": "org-1"},
        get_current_user=lambda: {"id": "user-1"},
        authorize_action=lambda tenant, router, action, user: True))
    client = TestClient(app)
    created = client.post("/routers", json={"name":"HQ","host":"192.0.2.5","username":"api","password":"secret"})
    assert created.status_code == 201
    data = created.json()
    assert "password" not in data
    rid = data["id"]
    assert client.get("/routers").json()["items"][0]["id"] == rid
    registry.record_audit(tenant_id="org-1", router_id=rid, actor_id="user-1", action="router.health", target=None, success=True)
    assert len(client.get(f"/routers/{rid}/audit").json()["items"]) == 1
    assert client.delete(f"/routers/{rid}").status_code == 204
    assert client.get(f"/routers/{rid}/audit").status_code == 404

def test_management_api_rejects_extra_fields(tmp_path):
    registry = RouterRegistry(tmp_path / "db.sqlite3", Fernet.generate_key())
    app = FastAPI()
    app.include_router(build_router_management_router(registry=registry,
        get_tenant_context=lambda: {"tenant_id":"org-1"}, get_current_user=lambda: {"id":"u"},
        authorize_action=lambda *args: True))
    response = TestClient(app).post("/routers", json={"name":"HQ","host":"router.local","username":"api","password":"secret","tenant_id":"org-evil"})
    assert response.status_code == 422


def test_onboarding_assessment_endpoint_is_read_only_and_tenant_authorized(tmp_path):
    registry = RouterRegistry(tmp_path / "db.sqlite3", Fernet.generate_key())
    app = FastAPI()
    app.include_router(build_router_management_router(registry=registry,
        get_tenant_context=lambda: {"tenant_id": "org-1"},
        get_current_user=lambda: {"id": "user-1"},
        authorize_action=lambda tenant, router, action, user: action in {"router.create", "router.read"}))
    client = TestClient(app)
    result = client.post("/routers/onboarding/assess", json={
        "name": "RB5009", "host": "192.0.2.1", "port": 443,
        "vendor": "MikroTik", "model": "RB5009UG+S+", "firmware": "7.15.3",
        "protocol": "routeros-rest", "tls_enabled": True, "tls_verify": True,
    })
    assert result.status_code == 200
    assert result.json()["ready_for_connection"] is True
    assert result.json()["network_contacted"] is False
    assert client.get("/routers").json()["items"] == []
    assert client.post("/routers/onboarding/assess", json={
        "name": "bad", "host": "router.local", "tenant_id": "org-evil"
    }).status_code == 422


def test_router_site_assignment_validates_site_and_is_tenant_scoped(tmp_path):
    registry = RouterRegistry(tmp_path / "db.sqlite3", Fernet.generate_key())
    app = FastAPI()
    app.include_router(build_router_management_router(registry=registry,
        get_tenant_context=lambda: {"tenant_id": "org-1"},
        get_current_user=lambda: {"id": "user-1"},
        authorize_action=lambda *args: True,
        site_exists=lambda tenant, site: tenant == "org-1" and site == "a" * 36))
    client = TestClient(app)
    router = client.post("/routers", json={"name":"HQ","host":"192.0.2.10","username":"api","password":"secret"}).json()
    rid = router["id"]
    assert router["site_id"] is None
    assert client.patch(f"/routers/{rid}/site", json={"site_id":"b" * 36}).status_code == 404
    assigned = client.patch(f"/routers/{rid}/site", json={"site_id":"a" * 36})
    assert assigned.status_code == 200 and assigned.json()["site_id"] == "a" * 36
    cleared = client.patch(f"/routers/{rid}/site", json={"site_id":None})
    assert cleared.status_code == 200 and cleared.json()["site_id"] is None
