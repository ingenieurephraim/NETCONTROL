from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx

from netcontrol_mikrotik import MikroTikConnector, RouterOSConfig
from netcontrol_mikrotik.api import build_routeros_router


def make_app(*, tenant_id="tenant-a", allowed=True):
    def handler(request):
        if request.url.path.endswith("/system/resource"):
            return httpx.Response(200, json=[{"version": "7.16"}])
        if request.url.path.endswith("/system/identity"):
            return httpx.Response(200, json=[{"name": "lab-router"}])
        if request.url.path.endswith("/ip/firewall/raw"):
            return httpx.Response(200, json=[{"chain": "prerouting", "action": "drop",
                "src-address-list": "NETCONTROL_BLOCKED", "disabled": "false"}])
        if request.url.path.endswith("/ip/firewall/address-list") and request.method == "GET":
            return httpx.Response(200, json=[])
        if request.method == "PUT":
            return httpx.Response(201, json={".id": "*1"})
        return httpx.Response(200, json=[])

    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://router.local")
    connector = MikroTikConnector(RouterOSConfig("https://router.local", "nc", "secret"), client=client)
    app = FastAPI()
    app.include_router(build_routeros_router(
        get_tenant_context=lambda: {"tenant_id": tenant_id},
        get_current_user=lambda: {"id": "user-1"},
        resolve_connector=lambda tid, rid: connector if tid == tenant_id and rid == "router-1" else None,
        authorize_action=lambda tid, rid, action, user: allowed,
    ))
    return TestClient(app)


def test_health_route_uses_injected_connector():
    response = make_app().get("/routers/router-1/mikrotik/health")
    assert response.status_code == 200
    assert response.json()["rest_api"] == "available"


def test_block_route_calls_connector():
    response = make_app().post("/routers/router-1/mikrotik/devices/block", json={"device_ip": "192.168.88.22"})
    assert response.status_code == 200
    assert response.json()["status"] == "blocked"


def test_invalid_ip_and_extra_credentials_rejected():
    client = make_app()
    invalid = client.post("/routers/router-1/mikrotik/devices/block", json={"device_ip": "2001:db8::1"})
    assert invalid.status_code == 422
    extra = client.post("/routers/router-1/mikrotik/devices/block", json={
        "device_ip": "192.168.1.2", "username": "admin", "password": "secret"})
    assert extra.status_code == 422


def test_permission_denied():
    response = make_app(allowed=False).post("/routers/router-1/mikrotik/devices/block", json={"device_ip": "192.168.88.22"})
    assert response.status_code == 403


def test_router_is_scoped_to_tenant():
    response = make_app(tenant_id="tenant-a").get("/routers/router-2/mikrotik/health")
    assert response.status_code == 404


def test_bandwidth_route_maps_download_and_upload():
    calls = []
    def handler(request):
        if request.method == "GET":
            return httpx.Response(200, json=[])
        calls.append(request.read().decode())
        return httpx.Response(201, json={".id": "*2"})

    client_http = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://router.local")
    connector = MikroTikConnector(RouterOSConfig("https://router.local", "nc", "secret"), client=client_http)
    app = FastAPI()
    app.include_router(build_routeros_router(
        get_tenant_context=lambda: {"tenant_id": "tenant-a"},
        get_current_user=lambda: {"id": "user-1"},
        resolve_connector=lambda tid, rid: connector,
        authorize_action=lambda tid, rid, action, user: action == "device.qos.manage",
    ))
    response = TestClient(app).put("/routers/router-1/mikrotik/devices/bandwidth", json={
        "device_ip": "192.168.88.30", "download_mbps": 25, "upload_mbps": 4,
    })
    assert response.status_code == 200
    assert '"max-limit":"4M/25M"' in calls[0]

# Management API integration is exercised separately to keep connector tests focused.


def test_bandwidth_list_route_requires_qos_permission_and_returns_managed_rules():
    connector_http = httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(200, json=[{"name":"nc-x", "target":"10.0.0.5/32",
            "max-limit":"2M/8M", "comment":"NETCONTROL-QOS | Managed by NETCONTROL"}])
    ), base_url="https://router.local")
    connector = MikroTikConnector(RouterOSConfig("https://router.local", "nc", "secret"), client=connector_http)
    app = FastAPI()
    app.include_router(build_routeros_router(
        get_tenant_context=lambda: {"tenant_id":"tenant-a"},
        get_current_user=lambda: {"id":"user-1"},
        resolve_connector=lambda tid, rid: connector,
        authorize_action=lambda tid, rid, action, user: action == "device.qos.manage",
    ))
    response = TestClient(app).get("/routers/router-1/mikrotik/devices/bandwidth")
    assert response.status_code == 200
    assert response.json()["count"] == 1
    assert response.json()["items"][0]["device_ip"] == "10.0.0.5"


def test_batch_bandwidth_route_applies_profile_to_multiple_devices():
    writes = []
    def handler(request):
        if request.method == "GET":
            return httpx.Response(200, json=[])
        if request.method == "PUT":
            writes.append(request.read().decode())
            return httpx.Response(201, json={".id": f"*{len(writes)}"})
        return httpx.Response(404)

    http = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://router.local")
    connector = MikroTikConnector(RouterOSConfig("https://router.local", "nc", "secret"), client=http)
    app = FastAPI()
    app.include_router(build_routeros_router(
        get_tenant_context=lambda: {"tenant_id": "tenant-a"},
        get_current_user=lambda: {"id": "user-1"},
        resolve_connector=lambda tid, rid: connector,
        authorize_action=lambda tid, rid, action, user: action == "device.qos.manage",
    ))
    response = TestClient(app).post("/routers/router-1/mikrotik/devices/bandwidth/batch", json={
        "devices": [
            {"device_ip": "192.168.88.31", "download_mbps": 10, "upload_mbps": 2},
            {"device_ip": "192.168.88.32", "download_mbps": 10, "upload_mbps": 2},
        ]
    })
    assert response.status_code == 200
    assert response.json()["succeeded"] == 2
    assert len(writes) == 2
    assert all('"max-limit":"2M/10M"' in item for item in writes)


def test_batch_bandwidth_rejects_duplicate_ips():
    connector = MikroTikConnector(RouterOSConfig("https://router.local", "nc", "secret"),
        client=httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=[])), base_url="https://router.local"))
    app = FastAPI()
    app.include_router(build_routeros_router(
        get_tenant_context=lambda: {"tenant_id": "tenant-a"},
        get_current_user=lambda: {"id": "user-1"},
        resolve_connector=lambda tid, rid: connector,
        authorize_action=lambda *args: True,
    ))
    response = TestClient(app).post("/routers/router-1/mikrotik/devices/bandwidth/batch", json={
        "devices": [
            {"device_ip": "192.168.88.31", "download_mbps": 10, "upload_mbps": 2},
            {"device_ip": "192.168.88.31", "download_mbps": 5, "upload_mbps": 1},
        ]
    })
    assert response.status_code == 422


def test_connection_check_verifies_router_identity_and_firmware_without_writes():
    methods = []
    def handler(request):
        methods.append((request.method, request.url.path))
        if request.url.path.endswith("/system/resource"):
            return httpx.Response(200, json=[{"version": "7.16.2", "board-name": "RB5009", "architecture-name": "arm64"}])
        if request.url.path.endswith("/system/identity"):
            return httpx.Response(200, json=[{"name": "branch-router"}])
        return httpx.Response(404)

    http = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://router.local")
    connector = MikroTikConnector(RouterOSConfig("https://router.local", "nc", "secret"), client=http)
    app = FastAPI()
    app.include_router(build_routeros_router(
        get_tenant_context=lambda: {"tenant_id": "tenant-a"},
        get_current_user=lambda: {"id": "user-1"},
        resolve_connector=lambda tid, rid: connector if tid == "tenant-a" and rid == "router-1" else None,
        authorize_action=lambda tid, rid, action, user: action == "router.read",
    ))
    response = TestClient(app).post("/routers/router-1/mikrotik/connection-check")
    assert response.status_code == 200
    result = response.json()
    assert result["status"] == "connected"
    assert result["identity"] == "branch-router"
    assert result["firmware_version"] == "7.16.2"
    assert result["capabilities"]["ipv4_blocking"] is False
    assert result["write_operations_tested"] is False
    assert methods == [
        ("GET", "/rest/system/resource"),
        ("GET", "/rest/system/identity"),
    ]


def test_connection_check_rejects_non_routeros7_firmware():
    def handler(request):
        if request.url.path.endswith("/system/resource"):
            return httpx.Response(200, json=[{"version": "6.49.10"}])
        return httpx.Response(200, json=[{"name": "legacy-router"}])
    http = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://router.local")
    connector = MikroTikConnector(RouterOSConfig("https://router.local", "nc", "secret"), client=http)
    try:
        connector.verify_connection()
    except Exception as exc:
        assert "version 7 is required" in str(exc)
    else:
        raise AssertionError("RouterOS v6 must not pass connection verification")
