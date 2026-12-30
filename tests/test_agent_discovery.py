import os, time
from cryptography.fernet import Fernet
os.environ.setdefault("NETCONTROL_AUTH_SECRET", "test-only-secret-that-is-longer-than-32-characters")
os.environ.setdefault("NETCONTROL_ENCRYPTION_KEY", Fernet.generate_key().decode())
os.environ.setdefault("NETCONTROL_DATA_DIR", "/tmp/netcontrol-host-tests-suite")
from fastapi.testclient import TestClient
from netcontrol_host.main import app
from netcontrol_host.discovery import parse_proc_net_arp
from test_host_app import _auth_user


def test_arp_parser_ignores_incomplete_and_invalid_rows():
    sample = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0
192.168.1.2      0x1         0x0         aa:bb:cc:dd:ee:02     *        eth0
bad              0x1         0x2         aa:bb:cc:dd:ee:03     *        eth0
"""
    rows = parse_proc_net_arp(sample)
    assert len(rows) == 1 and rows[0]["ip_address"] == "192.168.1.1"


def test_discovery_report_and_tenant_scoped_listing():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    agent = client.post("/admin/agents", headers=owner, json={"name":"LAN Kinshasa"}).json()
    payload = {"agent_id":agent["id"], "sequence":1, "sent_at":int(time.time()), "devices":[
        {"ip_address":"192.168.10.5", "mac_address":"AA:BB:CC:DD:EE:01", "interface":"eth0"}]}
    auth = {"Authorization":"Bearer "+agent["agent_secret"]}
    result = client.post("/agents/discovery", headers=auth, json=payload)
    assert result.status_code == 200 and result.json()["devices_received"] == 1
    listed = client.get("/admin/agents/devices", headers=owner)
    assert listed.status_code == 200 and listed.json()["items"][0]["ip_address"] == "192.168.10.5"
    assert client.post("/agents/discovery", headers=auth, json=payload).status_code == 409


def test_discovery_rejects_invalid_mac_and_revoked_agent():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    agent = client.post("/admin/agents", headers=owner, json={"name":"LAN Site"}).json()
    payload = {"agent_id":agent["id"], "sequence":1, "sent_at":int(time.time()), "devices":[
        {"ip_address":"10.0.0.2", "mac_address":"not-a-mac"}]}
    auth = {"Authorization":"Bearer "+agent["agent_secret"]}
    assert client.post("/agents/discovery", headers=auth, json=payload).status_code == 422
    assert client.patch(f"/admin/agents/{agent['id']}/revoke", headers=owner).status_code == 200
    payload["devices"] = []
    assert client.post("/agents/discovery", headers=auth, json=payload).status_code == 401


def test_mac_vendor_lookup_is_conservative_and_enriches_inventory():
    from netcontrol_host.discovery import lookup_mac_vendor
    assert lookup_mac_vendor("3c:22:fb:00:00:01") == "Apple"
    assert lookup_mac_vendor("02:22:fb:00:00:01") is None  # locally administered
    assert lookup_mac_vendor("ff:ff:ff:ff:ff:ff") is None  # multicast
    assert lookup_mac_vendor("not-a-mac") is None

    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    agent = client.post("/admin/agents", headers=owner, json={"name":"LAN OUI"}).json()
    payload = {"agent_id":agent["id"], "sequence":1, "sent_at":int(time.time()), "devices":[
        {"ip_address":"192.168.10.8", "mac_address":"3c:22:fb:00:00:01", "interface":"eth0"}]}
    auth = {"Authorization":"Bearer "+agent["agent_secret"]}
    assert client.post("/agents/discovery", headers=auth, json=payload).status_code == 200
    listed = client.get("/admin/agents/devices", headers=owner)
    assert listed.status_code == 200
    assert listed.json()["items"][0]["manufacturer"] == "Apple"


def test_discovered_device_can_be_assigned_to_tenant_router_and_unassigned():
    from netcontrol_host.main import registry
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    agent = client.post("/admin/agents", headers=owner, json={"name": "LAN association"}).json()
    auth = {"Authorization": "Bearer " + agent["agent_secret"]}
    payload = {"agent_id": agent["id"], "sequence": 1, "sent_at": int(time.time()), "devices": [
        {"ip_address": "192.168.20.9", "mac_address": "aa:bb:cc:dd:ee:09", "interface": "eth0"}]}
    assert client.post("/agents/discovery", headers=auth, json=payload).status_code == 200
    tenant_id = client.get("/auth/me", headers=owner).json()["tenant_id"]
    router = registry.create_router(tenant_id=tenant_id, name="Routeur principal", host="192.168.20.1",
                                    port=8729, username="api", password="secret")
    url = f"/admin/agents/{agent['id']}/devices/aa:bb:cc:dd:ee:09/router"
    assigned = client.patch(url, headers=owner, json={"router_id": router["id"]})
    assert assigned.status_code == 200, assigned.text
    assert assigned.json()["router_id"] == router["id"]
    listed = client.get("/admin/agents/devices", headers=owner).json()["items"]
    assert listed[0]["router_id"] == router["id"]
    cleared = client.patch(url, headers=owner, json={"router_id": None})
    assert cleared.status_code == 200 and cleared.json()["router_id"] is None


def test_device_router_assignment_rejects_router_from_another_tenant():
    from netcontrol_host.main import registry
    client = TestClient(app)
    owner_a, _, _ = _auth_user("owner")
    owner_b, _, _ = _auth_user("owner")
    agent = client.post("/admin/agents", headers=owner_a, json={"name": "LAN tenant A"}).json()
    auth = {"Authorization": "Bearer " + agent["agent_secret"]}
    payload = {"agent_id": agent["id"], "sequence": 1, "sent_at": int(time.time()), "devices": [
        {"ip_address": "10.0.0.8", "mac_address": "aa:bb:cc:dd:ee:08"}]}
    assert client.post("/agents/discovery", headers=auth, json=payload).status_code == 200
    tenant_b = client.get("/auth/me", headers=owner_b).json()["tenant_id"]
    foreign = registry.create_router(tenant_id=tenant_b, name="Routeur privé B", host="10.0.0.1",
                                     port=8729, username="api", password="secret")
    response = client.patch(f"/admin/agents/{agent['id']}/devices/aa:bb:cc:dd:ee:08/router", headers=owner_a,
                            json={"router_id": foreign["id"]})
    assert response.status_code == 404


def test_new_device_event_created_once_and_tenant_scoped():
    client = TestClient(app)
    owner_a, _, _ = _auth_user("owner")
    owner_b, _, _ = _auth_user("owner")
    agent = client.post("/admin/agents", headers=owner_a, json={"name": "LAN events"}).json()
    auth = {"Authorization": "Bearer " + agent["agent_secret"]}
    device = {"ip_address": "192.168.40.7", "mac_address": "aa:bb:cc:dd:ee:40", "interface": "eth0"}
    for sequence in (1, 2):
        response = client.post("/agents/discovery", headers=auth, json={
            "agent_id": agent["id"], "sequence": sequence, "sent_at": int(time.time()), "devices": [device]})
        assert response.status_code == 200, response.text
    events_a = client.get("/admin/agents/events", headers=owner_a)
    events_b = client.get("/admin/agents/events", headers=owner_b)
    assert events_a.status_code == 200 and len(events_a.json()["items"]) == 1
    assert events_a.json()["items"][0]["event_type"] == "new_device"
    assert events_b.status_code == 200 and events_b.json()["items"] == []


def test_inventory_exposes_cautious_presence_state():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    agent = client.post("/admin/agents", headers=owner, json={"name": "LAN freshness"}).json()
    auth = {"Authorization": "Bearer " + agent["agent_secret"]}
    payload = {"agent_id": agent["id"], "sequence": 1, "sent_at": int(time.time()), "devices": [
        {"ip_address": "192.168.50.7", "mac_address": "aa:bb:cc:dd:ee:50"}]}
    assert client.post("/agents/discovery", headers=auth, json=payload).status_code == 200
    inventory = client.get("/admin/agents/devices", headers=owner).json()
    assert inventory["items"][0]["presence_state"] == "recent"
    assert "ne prouve pas une déconnexion" in inventory["presence_note"]


def test_new_device_creates_alert_and_admin_can_acknowledge_tenant_safely():
    client = TestClient(app)
    owner_a, _, _ = _auth_user("owner")
    owner_b, _, _ = _auth_user("owner")
    agent = client.post("/admin/agents", headers=owner_a, json={"name": "LAN alerting"}).json()
    auth = {"Authorization": "Bearer " + agent["agent_secret"]}
    payload = {"agent_id": agent["id"], "sequence": 1, "sent_at": int(time.time()), "devices": [
        {"ip_address": "192.168.60.7", "mac_address": "aa:bb:cc:dd:ee:60"}]}
    assert client.post("/agents/discovery", headers=auth, json=payload).status_code == 200
    alerts_a = client.get("/admin/alerts?status=open", headers=owner_a)
    alerts_b = client.get("/admin/alerts", headers=owner_b)
    assert alerts_a.status_code == 200 and alerts_a.json()["open_count"] == 1
    assert alerts_b.status_code == 200 and alerts_b.json()["items"] == []
    alert_id = alerts_a.json()["items"][0]["id"]
    assert client.patch(f"/admin/alerts/{alert_id}/acknowledge", headers=owner_b).status_code == 404
    acknowledged = client.patch(f"/admin/alerts/{alert_id}/acknowledge", headers=owner_a)
    assert acknowledged.status_code == 200 and acknowledged.json()["status"] == "acknowledged"
    assert client.get("/admin/alerts?status=open", headers=owner_a).json()["open_count"] == 0


def test_alert_filters_and_limits_are_validated():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    assert client.get("/admin/alerts?status=invalid", headers=owner).status_code == 422
    assert client.get("/admin/alerts?limit=500", headers=owner).status_code == 422


def test_ip_neigh_parser_supports_ipv4_ipv6_and_skips_incomplete_rows():
    from netcontrol_host.discovery import parse_ip_neigh_json
    sample = '''[
      {"dst":"192.168.1.10","lladdr":"aa:bb:cc:dd:ee:10","dev":"eth0","state":["REACHABLE"]},
      {"dst":"2001:db8::10","lladdr":"aa:bb:cc:dd:ee:11","dev":"br0","state":["STALE"]},
      {"dst":"192.168.1.12","dev":"eth0","state":["INCOMPLETE"]},
      {"dst":"192.168.1.13","lladdr":"aa:bb:cc:dd:ee:13","dev":"eth0","state":["FAILED"]},
      {"dst":"not-an-ip","lladdr":"aa:bb:cc:dd:ee:14","dev":"eth0","state":["REACHABLE"]}
    ]'''
    rows = parse_ip_neigh_json(sample)
    assert len(rows) == 2
    assert rows[0]["ip_address"] == "192.168.1.10"
    assert rows[1]["ip_address"] == "2001:db8::10"
    assert all(row["source"] == "ip_neigh" for row in rows)


def test_ip_neigh_parser_rejects_malformed_or_non_array_json():
    from netcontrol_host.discovery import parse_ip_neigh_json
    assert parse_ip_neigh_json("not-json") == []
    assert parse_ip_neigh_json('{"dst":"192.0.2.1"}') == []


def test_discovery_command_is_fixed_read_only_and_falls_back_to_proc(monkeypatch, tmp_path):
    import subprocess
    import netcontrol_host.discovery as discovery
    arp = tmp_path / "arp"
    arp.write_text("IP address HW type Flags HW address Mask Device\n"
                   "192.0.2.20 0x1 0x2 aa:bb:cc:dd:ee:20 * eth0\n")
    monkeypatch.setattr(discovery.shutil, "which", lambda _: "/usr/sbin/ip")
    def failed_run(*args, **kwargs):
        assert args[0] == ["ip", "-j", "neigh", "show"]
        assert kwargs.get("shell") is False
        raise subprocess.TimeoutExpired(args[0], 3)
    monkeypatch.setattr(discovery.subprocess, "run", failed_run)
    rows = discovery.discover_neighbors(str(arp))
    assert len(rows) == 1 and rows[0]["ip_address"] == "192.0.2.20"


def test_windows_arp_parser_reads_french_windows_output_and_filters_broadcast():
    from netcontrol_host.discovery import parse_windows_arp
    sample = """Interface : 192.168.1.71 --- 0xa
      Adresse Internet      Adresse physique      Type
      192.168.1.64          de-d1-b8-45-7f-3a     dynamique
      192.168.1.70          ca-31-c9-c0-23-c2     dynamique
      192.168.1.254         38-91-48-8b-4c-70     dynamique
      192.168.1.255         ff-ff-ff-ff-ff-ff     statique
      224.0.0.22            01-00-5e-00-00-16     statique
      255.255.255.255       ff-ff-ff-ff-ff-ff     statique
"""
    rows = parse_windows_arp(sample)
    assert len(rows) == 3
    assert rows[0]["ip_address"] == "192.168.1.64"
    assert rows[0]["mac_address"] == "de:d1:b8:45:7f:3a"
    assert rows[0]["interface"] == "192.168.1.71"
    assert all(row["source"] == "windows_arp_table" for row in rows)


def test_windows_discovery_uses_fixed_arp_command(monkeypatch):
    import netcontrol_host.discovery as discovery
    captured = {}
    class Result:
        returncode = 0
        stdout = ("Interface : 192.168.1.71 --- 0xa\\n"
                  "192.168.1.64 de-d1-b8-45-7f-3a dynamique\\n")
    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return Result()
    monkeypatch.setattr(discovery.sys, "platform", "win32")
    monkeypatch.setattr(discovery.subprocess, "run", fake_run)
    rows = discovery.discover_neighbors()
    assert captured["command"] == ["arp", "-a"]
    assert captured["kwargs"]["shell"] is False
    assert rows[0]["ip_address"] == "192.168.1.64"
