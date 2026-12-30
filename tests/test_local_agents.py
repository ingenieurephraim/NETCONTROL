import time
from fastapi.testclient import TestClient
from netcontrol_host.main import app
from test_host_app import _auth_user


def test_agent_enrollment_heartbeat_replay_and_revocation():
    client = TestClient(app)
    headers, _, _ = _auth_user("owner")
    created = client.post("/admin/agents", headers=headers, json={"name":"Agence locale"})
    assert created.status_code == 201
    data = created.json()
    assert len(data["agent_secret"]) > 40
    assert "agent_secret" not in client.get("/admin/agents", headers=headers).text
    payload = {"agent_id":data["id"],"sequence":1,"sent_at":int(time.time()),"version":"0.1.0"}
    auth = {"Authorization":"Bearer " + data["agent_secret"]}
    ok = client.post("/agents/heartbeat", headers=auth, json=payload)
    assert ok.status_code == 200 and ok.json()["accepted"] is True
    assert client.post("/agents/heartbeat", headers=auth, json=payload).status_code == 409
    assert client.patch(f"/admin/agents/{data['id']}/revoke", headers=headers).status_code == 200
    payload["sequence"] = 2
    assert client.post("/agents/heartbeat", headers=auth, json=payload).status_code == 401


def test_agent_routes_require_admin_and_reject_stale_heartbeat():
    client = TestClient(app)
    viewer, _, _ = _auth_user("viewer")
    assert client.post("/admin/agents", headers=viewer, json={"name":"Nope"}).status_code == 403
    owner, _, _ = _auth_user("owner")
    created = client.post("/admin/agents", headers=owner, json={"name":"Site B"}).json()
    payload = {"agent_id":created["id"],"sequence":1,"sent_at":1,"version":"0.1.0"}
    assert client.post("/agents/heartbeat", headers={"Authorization":"Bearer "+created["agent_secret"]}, json=payload).status_code == 401


def test_agent_silence_creates_one_offline_alert_and_heartbeat_recovers(monkeypatch):
    import sqlite3
    from datetime import datetime, timedelta, timezone
    from netcontrol_host.main import AUTH_DB

    monkeypatch.setenv("NETCONTROL_AGENT_TIMEOUT_SECONDS", "60")
    client = TestClient(app)
    headers, _, _ = _auth_user("owner")
    created = client.post("/admin/agents", headers=headers, json={"name": "Agent surveillance"}).json()
    secret_headers = {"Authorization": "Bearer " + created["agent_secret"]}
    heartbeat = {"agent_id": created["id"], "sequence": 1,
                 "sent_at": int(time.time()), "version": "0.1.0"}
    assert client.post("/agents/heartbeat", headers=secret_headers, json=heartbeat).status_code == 200

    old_seen = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    with sqlite3.connect(AUTH_DB) as db:
        db.execute("UPDATE local_agents SET last_seen=?,status='online' WHERE id=?", (old_seen, created["id"]))

    listed = client.get("/admin/agents", headers=headers)
    item = next(x for x in listed.json()["items"] if x["id"] == created["id"])
    assert item["status"] == "offline"
    alerts = client.get("/admin/alerts?status=all", headers=headers).json()["items"]
    offline = [x for x in alerts if x["category"] == "agent" and x["title"] == "Agent local injoignable"]
    assert len(offline) == 1

    client.get("/admin/agents", headers=headers)
    alerts_again = client.get("/admin/alerts?status=all", headers=headers).json()["items"]
    assert len([x for x in alerts_again if x["title"] == "Agent local injoignable"]) == 1

    heartbeat["sequence"] = 2
    heartbeat["sent_at"] = int(time.time())
    recovered = client.post("/agents/heartbeat", headers=secret_headers, json=heartbeat)
    assert recovered.status_code == 200 and recovered.json()["status"] == "online"
    alerts_final = client.get("/admin/alerts?status=all", headers=headers).json()["items"]
    assert any(x["title"] == "Agent local rétabli" for x in alerts_final)


def test_background_agent_sweep_marks_offline_and_emits_single_alert(monkeypatch):
    import sqlite3
    from datetime import datetime, timedelta, timezone
    from netcontrol_host.main import AUTH_DB
    from netcontrol_host.agents import sweep_agent_status_db

    monkeypatch.setenv("NETCONTROL_AGENT_TIMEOUT_SECONDS", "60")
    client = TestClient(app)
    headers, _, _ = _auth_user("owner")
    created = client.post("/admin/agents", headers=headers, json={"name": "Agent worker"}).json()
    old_seen = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    with sqlite3.connect(AUTH_DB) as db:
        db.execute("UPDATE local_agents SET last_seen=?,status='online' WHERE id=?", (old_seen, created["id"]))

    assert sweep_agent_status_db(str(AUTH_DB)) >= 1
    assert sweep_agent_status_db(str(AUTH_DB)) == 0
    with sqlite3.connect(AUTH_DB) as db:
        status = db.execute("SELECT status FROM local_agents WHERE id=?", (created["id"],)).fetchone()[0]
        count = db.execute("SELECT COUNT(*) FROM alerts WHERE tenant_id=(SELECT tenant_id FROM local_agents WHERE id=?) AND title='Agent local injoignable'", (created["id"],)).fetchone()[0]
    assert status == "offline"
    assert count == 1


def test_agent_diagnostics_are_tenant_scoped_and_read_only():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    viewer, _, _ = _auth_user("viewer")
    created = client.post("/admin/agents", headers=owner, json={"name": "Site diagnostic"}).json()

    response = client.get(f"/admin/agents/{created['id']}/diagnostics", headers=owner)
    assert response.status_code == 200
    payload = response.json()
    assert payload["agent"]["id"] == created["id"]
    assert payload["heartbeat"]["sequence"] == 0
    assert payload["heartbeat"]["last_seen_age_seconds"] is None
    assert payload["inventory"]["known_devices"] == 0
    assert payload["inventory"]["recent_devices"] == []
    assert client.get(f"/admin/agents/{created['id']}/diagnostics", headers=viewer).status_code == 403

    other_owner, _, _ = _auth_user("owner")
    assert client.get(f"/admin/agents/{created['id']}/diagnostics", headers=other_owner).status_code == 404
    # Diagnostics never expose the stored token digest or the one-time bearer secret.
    assert "token_hash" not in response.text
    assert "agent_secret" not in response.text


def test_agent_overview_is_tenant_scoped_and_summarizes_inventory():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    created = client.post("/admin/agents", headers=owner, json={"name": "Dashboard site"}).json()
    heartbeat = {"agent_id": created["id"], "sequence": 1, "sent_at": int(time.time()), "version": "1.2.3"}
    assert client.post("/agents/heartbeat", headers={"Authorization": "Bearer " + created["agent_secret"]}, json=heartbeat).status_code == 200

    response = client.get("/admin/agents/overview", headers=owner)
    assert response.status_code == 200
    payload = response.json()
    assert payload["summary"]["total_agents"] >= 1
    assert payload["summary"]["online_agents"] >= 1
    item = next(x for x in payload["items"] if x["id"] == created["id"])
    assert item["agent_version"] == "1.2.3"
    assert item["heartbeat_within_timeout"] is True
    assert "token_hash" not in response.text and "agent_secret" not in response.text

    other_owner, _, _ = _auth_user("owner")
    other = client.get("/admin/agents/overview", headers=other_owner)
    assert other.status_code == 200
    assert created["id"] not in [x["id"] for x in other.json()["items"]]


def test_agent_overview_requires_admin():
    client = TestClient(app)
    viewer, _, _ = _auth_user("viewer")
    assert client.get("/admin/agents/overview", headers=viewer).status_code == 403


def test_agent_connection_history_records_first_connection_loss_and_recovery(monkeypatch):
    import sqlite3
    from datetime import datetime, timedelta, timezone
    from netcontrol_host.main import AUTH_DB

    monkeypatch.setenv("NETCONTROL_AGENT_TIMEOUT_SECONDS", "60")
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    created = client.post("/admin/agents", headers=owner, json={"name": "Agent historique"}).json()
    auth = {"Authorization": "Bearer " + created["agent_secret"]}
    heartbeat = {"agent_id": created["id"], "sequence": 1, "sent_at": int(time.time()), "version": "0.1.0"}
    assert client.post("/agents/heartbeat", headers=auth, json=heartbeat).status_code == 200

    old_seen = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    with sqlite3.connect(AUTH_DB) as db:
        db.execute("UPDATE local_agents SET last_seen=?,status='online' WHERE id=?", (old_seen, created["id"]))
    overview = client.get("/admin/agents/overview", headers=owner)
    assert overview.status_code == 200
    heartbeat["sequence"] = 2
    heartbeat["sent_at"] = int(time.time())
    assert client.post("/agents/heartbeat", headers=auth, json=heartbeat).status_code == 200

    history = client.get("/admin/agents/status-history?hours=168&limit=50", headers=owner)
    assert history.status_code == 200
    events = history.json()["items"]
    assert [e["event_type"] for e in events][:2] == ["connection_restored", "connection_lost"]
    assert events[-1]["event_type"] == "first_connection"
    assert all(e["agent_id"] == created["id"] for e in events)
    assert "token_hash" not in history.text and "agent_secret" not in history.text


def test_agent_connection_history_is_tenant_scoped_and_validates_limits():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    viewer, _, _ = _auth_user("viewer")
    created = client.post("/admin/agents", headers=owner, json={"name": "Agent privé"}).json()
    assert client.get("/admin/agents/status-history", headers=viewer).status_code == 403
    other_owner, _, _ = _auth_user("owner")
    response = client.get(f"/admin/agents/status-history?agent_id={created['id']}", headers=other_owner)
    assert response.status_code == 200 and response.json()["items"] == []
    assert client.get("/admin/agents/status-history?hours=721", headers=owner).status_code == 422
    assert client.get("/admin/agents/status-history?limit=501", headers=owner).status_code == 422


def test_agent_availability_calculates_observed_uptime_downtime_and_mttr():
    import sqlite3
    import uuid
    from datetime import datetime, timedelta, timezone
    from netcontrol_host.main import AUTH_DB

    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    created = client.post("/admin/agents", headers=owner,
                          json={"name": "Agent disponibilité"}).json()
    heartbeat = {"agent_id": created["id"], "sequence": 1,
                 "sent_at": int(time.time()), "version": "1.0.0"}
    assert client.post("/agents/heartbeat",
                       headers={"Authorization": "Bearer " + created["agent_secret"]},
                       json=heartbeat).status_code == 200

    now = datetime.now(timezone.utc)
    first, lost, restored = (now - timedelta(hours=3),
                             now - timedelta(hours=2),
                             now - timedelta(hours=1))
    with sqlite3.connect(AUTH_DB) as db:
        tenant_id = db.execute("SELECT tenant_id FROM local_agents WHERE id=?",
                               (created["id"],)).fetchone()[0]
        db.execute("UPDATE agent_status_events SET occurred_at=? WHERE agent_id=? AND event_type='first_connection'",
                   (first.isoformat(), created["id"]))
        db.executemany(
            """INSERT INTO agent_status_events
               (id,tenant_id,agent_id,previous_status,status,event_type,occurred_at)
               VALUES(?,?,?,?,?,?,?)""",
            [(str(uuid.uuid4()), tenant_id, created["id"], "online", "offline",
              "connection_lost", lost.isoformat()),
             (str(uuid.uuid4()), tenant_id, created["id"], "offline", "online",
              "connection_restored", restored.isoformat())],
        )

    response = client.get("/admin/agents/availability?hours=168", headers=owner)
    assert response.status_code == 200
    item = next(x for x in response.json()["items"] if x["agent_id"] == created["id"])
    assert item["availability_percent"] == 66.67
    assert item["interruptions"] == 1
    assert item["completed_outages"] == 1
    assert item["mttr_seconds"] == 3600
    assert 3590 <= item["offline_seconds"] <= 3610
    assert 10790 <= item["observed_seconds"] <= 10810
    assert "token_hash" not in response.text and "agent_secret" not in response.text

    exported = client.get("/admin/agents/availability.csv?hours=168", headers=owner)
    assert exported.status_code == 200
    assert "text/csv" in exported.headers["content-type"]
    assert "availability_percent" in exported.text
    assert created["id"] in exported.text


def test_agent_availability_is_tenant_scoped_and_validates_access_and_window():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    viewer, _, _ = _auth_user("viewer")
    created = client.post("/admin/agents", headers=owner,
                          json={"name": "Agent privé disponibilité"}).json()
    assert client.get("/admin/agents/availability", headers=viewer).status_code == 403
    assert client.get("/admin/agents/availability?hours=721", headers=owner).status_code == 422
    other_owner, _, _ = _auth_user("owner")
    assert client.get(f"/admin/agents/availability?agent_id={created['id']}",
                      headers=other_owner).status_code == 404
    assert client.get(f"/admin/agents/availability.csv?agent_id={created['id']}",
                      headers=other_owner).status_code == 404
    no_history = client.get("/admin/agents/availability", headers=owner)
    item = next(x for x in no_history.json()["items"] if x["agent_id"] == created["id"])
    assert item["availability_percent"] is None
    assert item["observed_seconds"] == 0


def test_agent_site_assignment_and_site_availability_are_tenant_scoped():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    other_owner, _, _ = _auth_user("owner")
    viewer, _, _ = _auth_user("viewer")
    a = client.post("/admin/agents", headers=owner, json={"name": "Agent A", "site_name": "Kinshasa Centre"}).json()
    b = client.post("/admin/agents", headers=owner, json={"name": "Agent B", "site_name": "Kinshasa Centre"}).json()
    c = client.post("/admin/agents", headers=owner, json={"name": "Agent C", "site_name": "Lubumbashi"}).json()
    assert a["site_name"] == "Kinshasa Centre"
    assert client.patch(f"/admin/agents/{c['id']}/site", headers=owner,
                        json={"site_name": "Lubumbashi Nord"}).json()["site_name"] == "Lubumbashi Nord"
    assert client.patch(f"/admin/agents/{a['id']}/site", headers=viewer,
                        json={"site_name": "Forbidden"}).status_code == 403
    assert client.patch(f"/admin/agents/{a['id']}/site", headers=other_owner,
                        json={"site_name": "Intrusion"}).status_code == 404
    assert client.patch(f"/admin/agents/{a['id']}/site", headers=owner,
                        json={"site_name": "x"}).status_code == 422
    report = client.get("/admin/agents/sites/availability?hours=168", headers=owner)
    assert report.status_code == 200
    sites = {x["site_name"]: x for x in report.json()["sites"]}
    assert sites["Kinshasa Centre"]["agents_total"] == 2
    assert sites["Lubumbashi Nord"]["agents_total"] == 1
    assert client.get("/admin/agents/sites/availability", headers=viewer).status_code == 403
    exported = client.get("/admin/agents/sites/availability.csv", headers=owner)
    assert exported.status_code == 200 and "site_name" in exported.text


def test_legacy_agent_registry_gets_default_site_name():
    import sqlite3
    from netcontrol_host.main import AUTH_DB
    from netcontrol_host.agents import init_agent_db
    init_agent_db(str(AUTH_DB))
    with sqlite3.connect(AUTH_DB) as db:
        columns = {row[1] for row in db.execute("PRAGMA table_info(local_agents)")}
    assert "site_name" in columns


def test_site_name_migration_adds_default_to_legacy_agents(tmp_path):
    import sqlite3
    from netcontrol_host.agents import init_agent_db
    legacy_db = tmp_path / "legacy-agents.sqlite3"
    with sqlite3.connect(legacy_db) as db:
        db.execute("""CREATE TABLE local_agents(
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL,
            token_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
            last_seen TEXT, last_sequence INTEGER NOT NULL DEFAULT 0,
            agent_version TEXT, created_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'unknown', status_changed_at TEXT)""")
        db.execute("INSERT INTO local_agents(id,tenant_id,name,token_hash,created_at) VALUES('legacy','tenant','Legacy','hash','2026-01-01')")
    init_agent_db(str(legacy_db))
    with sqlite3.connect(legacy_db) as db:
        row = db.execute("SELECT site_name FROM local_agents WHERE id='legacy'").fetchone()
    assert row[0] == "Site principal"


def test_site_availability_csv_neutralizes_formula_like_site_names():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    created = client.post("/admin/agents", headers=owner, json={"name": "CSV agent"}).json()
    response = client.patch(f"/admin/agents/{created['id']}/site", headers=owner,
                            json={"site_name": "=SUM(1,1)"})
    assert response.status_code == 200
    exported = client.get("/admin/agents/sites/availability.csv", headers=owner)
    assert "'=SUM(1,1)" in exported.text


def test_first_class_site_crud_contacts_agent_counts_and_tenant_isolation():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    other_owner, _, _ = _auth_user("owner")
    viewer, _, _ = _auth_user("viewer")
    created = client.post("/admin/sites", headers=owner, json={
        "name": "Agence Gombe", "address": "Boulevard du 30 Juin", "city": "Kinshasa",
        "country": "RDC", "contact_name": "Responsable réseau",
        "contact_email": "reseau@example.test", "contact_phone": "+243800000000",
        "notes": "Salle technique au premier étage"})
    assert created.status_code == 201, created.text
    site = created.json()
    assert site["city"] == "Kinshasa" and site["agents_total"] == 0
    assert client.get("/admin/sites", headers=viewer).status_code == 403
    valid_site_update = {k: site[k] for k in ("name", "address", "city", "country", "contact_name", "contact_email", "contact_phone", "notes")}
    assert client.patch(f"/admin/sites/{site['id']}", headers=viewer, json=valid_site_update).status_code == 403
    assert client.patch(f"/admin/sites/{site['id']}", headers=other_owner, json=valid_site_update).status_code == 404
    assert client.post("/admin/sites", headers=owner, json={"name": "Agence Gombe"}).status_code == 409

    agent = client.post("/admin/agents", headers=owner, json={"name": "Agent Gombe", "site_name": "Agence Gombe"}).json()
    listed = client.get("/admin/sites", headers=owner).json()["items"]
    current = next(x for x in listed if x["id"] == site["id"])
    assert current["agents_total"] == 1
    assert client.delete(f"/admin/sites/{site['id']}", headers=owner).status_code == 409

    update = {**{k: site[k] for k in ("address", "city", "country", "contact_name", "contact_email", "contact_phone", "notes")}, "name": "Agence Gombe Nord"}
    changed = client.patch(f"/admin/sites/{site['id']}", headers=owner, json=update)
    assert changed.status_code == 200 and changed.json()["name"] == "Agence Gombe Nord"
    agents = client.get("/admin/agents", headers=owner).json()["items"]
    assert next(x for x in agents if x["id"] == agent["id"])["site_name"] == "Agence Gombe Nord"
    assert client.patch(f"/admin/sites/{site['id']}", headers=owner, json={**update, "name": "x"}).status_code == 422

    # A site can be removed once every agent has been moved elsewhere.
    moved = client.patch(f"/admin/agents/{agent['id']}/site", headers=owner, json={"site_name": "Site secondaire"})
    assert moved.status_code == 200
    assert client.delete(f"/admin/sites/{site['id']}", headers=owner).status_code == 204
    assert client.get("/admin/sites", headers=owner).status_code == 200


def test_site_migration_backfills_site_records_and_agent_foreign_keys(tmp_path):
    import sqlite3
    from netcontrol_host.agents import init_agent_db
    legacy = tmp_path / "legacy-site-registry.sqlite3"
    with sqlite3.connect(legacy) as db:
        db.execute("""CREATE TABLE local_agents(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,name TEXT NOT NULL,
            token_hash TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,last_seen TEXT,last_sequence INTEGER NOT NULL DEFAULT 0,
            agent_version TEXT,created_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'unknown',status_changed_at TEXT,
            site_name TEXT NOT NULL DEFAULT 'Site principal')""")
        db.executemany("INSERT INTO local_agents(id,tenant_id,name,token_hash,created_at,site_name) VALUES(?,?,?,?,?,?)", [
            ("a1", "t1", "Agent 1", "hash", "2026-01-01", "Kinshasa"),
            ("a2", "t1", "Agent 2", "hash", "2026-01-01", "Kinshasa"),
            ("a3", "t2", "Agent 3", "hash", "2026-01-01", "Kinshasa")])
    init_agent_db(str(legacy))
    with sqlite3.connect(legacy) as db:
        rows = db.execute("SELECT tenant_id,site_name,site_id FROM local_agents ORDER BY id").fetchall()
        assert rows[0][2] == rows[1][2] and rows[0][2] != rows[2][2]
        assert db.execute("SELECT COUNT(*) FROM network_sites").fetchone()[0] == 2


def test_site_network_inventory_includes_only_routers_assigned_to_site():
    client = TestClient(app)
    headers, _, _ = _auth_user("owner")
    site = client.post("/admin/sites", headers=headers, json={"name":"Agence réseau test","city":"Kinshasa"})
    assert site.status_code == 201
    site_id = site.json()["id"]
    router = client.post("/routers", headers=headers, json={"name":"Routeur site test","host":"192.0.2.88","username":"api","password":"secret"})
    assert router.status_code == 201
    router_id = router.json()["id"]
    assigned = client.patch(f"/routers/{router_id}/site", headers=headers, json={"site_id":site_id})
    assert assigned.status_code == 200 and assigned.json()["site_id"] == site_id
    report = client.get(f"/admin/sites/{site_id}/network", headers=headers)
    assert report.status_code == 200
    body = report.json()
    assert body["site"]["id"] == site_id
    assert [item["id"] for item in body["routers"]] == [router_id]
    assert body["summary"]["routers_total"] == 1
    assert body["summary"]["devices_total"] == 0
    viewer, _, _ = _auth_user("viewer")
    assert client.get(f"/admin/sites/{site_id}/network", headers=viewer).status_code == 403


def test_site_cannot_be_deleted_while_router_is_assigned():
    client = TestClient(app)
    headers, _, _ = _auth_user("owner")
    site = client.post("/admin/sites", headers=headers, json={"name":"Site protégé routeur"}).json()
    router = client.post("/routers", headers=headers, json={"name":"Routeur protégé","host":"192.0.2.89","username":"api","password":"secret"}).json()
    assert client.patch(f"/routers/{router['id']}/site", headers=headers, json={"site_id":site['id']}).status_code == 200
    assert client.delete(f"/admin/sites/{site['id']}", headers=headers).status_code == 409
    assert client.patch(f"/routers/{router['id']}/site", headers=headers, json={"site_id":None}).status_code == 200
    assert client.delete(f"/admin/sites/{site['id']}", headers=headers).status_code == 204


def test_site_device_inventory_history_and_csv_are_scoped_to_assigned_routers():
    from netcontrol_host.main import inventory
    client = TestClient(app)
    headers, tenant_id, _ = _auth_user("owner")
    site = client.post("/admin/sites", headers=headers, json={"name": "Site inventaire appareils"}).json()
    router = client.post("/routers", headers=headers, json={
        "name": "Routeur inventaire appareils", "host": "192.0.2.151",
        "username": "api", "password": "secret"}).json()
    assert client.patch(f"/routers/{router['id']}/site", headers=headers,
                        json={"site_id": site["id"]}).status_code == 200
    mac = "02:00:00:00:32:01"
    inventory.record_snapshot(tenant_id, router["id"], [{
        "mac": mac, "ip": "192.0.2.21", "hostname": "poste-test", "interface": "bridge",
        "sources": ["arp"]}])

    response = client.get(f"/admin/sites/{site['id']}/devices", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["summary"]["devices_total"] == 1
    assert body["devices"][0]["mac"] == mac
    assert body["devices"][0]["router_name"] == router["name"]
    assert body["events"][0]["event_type"] == "device_discovered"

    history = client.get(f"/admin/sites/{site['id']}/devices/{mac}/history?router_id={router['id']}", headers=headers)
    assert history.status_code == 200 and history.json()["items"][0]["ip"] == "192.0.2.21"
    export = client.get(f"/admin/sites/{site['id']}/devices.csv", headers=headers)
    assert export.status_code == 200 and "poste-test" in export.text
    assert "text/csv" in export.headers["content-type"]

    other_headers, _, _ = _auth_user("owner")
    assert client.get(f"/admin/sites/{site['id']}/devices", headers=other_headers).status_code == 404
    assert client.get(f"/admin/sites/{site['id']}/devices/{mac}/history?router_id={router['id']}",
                      headers=other_headers).status_code == 404
    viewer, _, _ = _auth_user("viewer")
    assert client.get(f"/admin/sites/{site['id']}/devices", headers=viewer).status_code == 403


def test_site_device_history_rejects_router_not_assigned_to_site():
    client = TestClient(app)
    headers, _, _ = _auth_user("owner")
    site = client.post("/admin/sites", headers=headers, json={"name": "Site historique protégé"}).json()
    router = client.post("/routers", headers=headers, json={
        "name": "Routeur hors site", "host": "192.0.2.152", "username": "api", "password": "secret"}).json()
    response = client.get(f"/admin/sites/{site['id']}/devices/02:00:00:00:32:02/history?router_id={router['id']}",
                          headers=headers)
    assert response.status_code == 404


def test_agent_can_upload_and_admin_can_read_sanitized_network_snapshot():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    created = client.post("/admin/agents", headers=owner,
                          json={"name": "Agent diagnostic upload"}).json()
    auth = {"Authorization": "Bearer " + created["agent_secret"]}
    payload = {
        "agent_id": created["id"], "sequence": 1, "sent_at": int(time.time()),
        "diagnostics": {
            "schema_version": 1, "hostname": "lan-agent", "platform": {
                "system": "Linux", "release": "6.x", "machine": "x86_64"},
            "interfaces": [{"name": "eth0", "operstate": "UP", "addresses": [
                {"address": "192.168.1.10", "prefix_length": 24, "family": "ipv4"}]}],
            "default_gateways": [{"address": "192.168.1.254", "interface": "eth0", "family": "ipv4"}],
            "dns_servers": ["192.168.1.254"], "neighbor_cache_entries": 4,
            "neighbor_cache_source": "kernel_cache_only",
            "collection_mode": "read_only_local_metadata", "network_probes_performed": False,
            "credentials_collected": False, "configuration_changed": False,
            "limitations": ["Cache du noyau uniquement"],
            "unexpected_private_field": "must not be persisted"
        }
    }
    uploaded = client.post("/agents/diagnostics", headers=auth, json=payload)
    assert uploaded.status_code == 200, uploaded.text
    assert uploaded.json()["stored"] is True
    read = client.get(f"/admin/agents/{created['id']}/network-snapshot", headers=owner)
    assert read.status_code == 200
    data = read.json()
    assert data["snapshot"]["default_gateways"][0]["address"] == "192.168.1.254"
    assert "unexpected_private_field" not in read.text
    assert "token_hash" not in read.text and "agent_secret" not in read.text
    assert client.post("/agents/diagnostics", headers=auth, json=payload).status_code == 409


def test_agent_diagnostics_upload_requires_valid_secret_and_safe_flags():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    created = client.post("/admin/agents", headers=owner,
                          json={"name": "Agent diagnostic security"}).json()
    safe_snapshot = {
        "schema_version": 1, "hostname": "host", "platform": {}, "interfaces": [],
        "default_gateways": [], "dns_servers": [], "neighbor_cache_entries": 0,
        "collection_mode": "read_only_local_metadata", "network_probes_performed": False,
        "credentials_collected": False, "configuration_changed": False, "limitations": []}
    body = {"agent_id": created["id"], "sequence": 1, "sent_at": int(time.time()),
            "diagnostics": safe_snapshot}
    assert client.post("/agents/diagnostics", json=body).status_code == 401
    auth = {"Authorization": "Bearer " + created["agent_secret"]}
    body["diagnostics"] = {
        "schema_version": 1, "hostname": "host", "platform": {}, "interfaces": [],
        "default_gateways": [], "dns_servers": [], "neighbor_cache_entries": 0,
        "collection_mode": "read_only_local_metadata", "network_probes_performed": True,
        "credentials_collected": False, "configuration_changed": False, "limitations": []}
    assert client.post("/agents/diagnostics", headers=auth, json=body).status_code == 422


def test_agent_network_snapshot_is_tenant_scoped_and_requires_admin():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    viewer, _, _ = _auth_user("viewer")
    created = client.post("/admin/agents", headers=owner,
                          json={"name": "Agent réseau privé"}).json()
    path = f"/admin/agents/{created['id']}/network-snapshot"
    assert client.get(path, headers=viewer).status_code == 403
    other_owner, _, _ = _auth_user("owner")
    assert client.get(path, headers=other_owner).status_code == 404
    assert client.get(path, headers=owner).json()["snapshot"] is None


def test_discovery_tracks_only_distinct_ip_changes_and_scopes_history():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    viewer, _, _ = _auth_user("viewer")
    created = client.post("/admin/agents", headers=owner, json={"name": "Agent IP history"}).json()
    auth = {"Authorization": "Bearer " + created["agent_secret"]}
    mac = "02:11:22:33:44:55"
    def report(sequence, ip):
        return client.post("/agents/discovery", headers=auth, json={
            "agent_id": created["id"], "sequence": sequence, "sent_at": int(time.time()),
            "devices": [{"ip_address": ip, "mac_address": mac, "interface": "wlan0", "source": "ip_neigh"}],
        })
    assert report(1, "192.168.1.10").status_code == 200
    assert report(2, "192.168.1.10").status_code == 200
    assert report(3, "192.168.1.25").status_code == 200
    response = client.get(f"/admin/agents/{created['id']}/devices/{mac}/ip-history", headers=owner)
    assert response.status_code == 200
    history = response.json()["items"]
    assert len(history) == 2
    assert history[0]["previous_ip"] == "192.168.1.10"
    assert history[0]["ip_address"] == "192.168.1.25"
    assert history[1]["previous_ip"] is None
    assert history[1]["ip_address"] == "192.168.1.10"
    alerts = client.get("/admin/alerts?status=all", headers=owner).json()["items"]
    changes = [a for a in alerts if a["title"] == "Adresse IP modifiée"]
    assert len(changes) == 1
    assert "192.168.1.10" in changes[0]["message"]
    assert "192.168.1.25" in changes[0]["message"]
    # Returning the same address in a later report must not duplicate the alert.
    assert report(4, "192.168.1.25").status_code == 200
    alerts_again = client.get("/admin/alerts?status=all", headers=owner).json()["items"]
    assert len([a for a in alerts_again if a["title"] == "Adresse IP modifiée"]) == 1
    assert client.get(f"/admin/agents/{created['id']}/devices/{mac}/ip-history", headers=viewer).status_code == 403
    other_owner, _, _ = _auth_user("owner")
    assert client.get(f"/admin/agents/{created['id']}/devices/{mac}/ip-history", headers=other_owner).status_code == 404
    assert client.get(f"/admin/agents/{created['id']}/devices/{mac}/ip-history?limit=0", headers=owner).status_code == 422


def test_discovered_devices_expose_tenant_routers_and_support_safe_assignment():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    viewer, _, _ = _auth_user("viewer")
    agent = client.post("/admin/agents", headers=owner,
                         json={"name": "Agent association routeur"}).json()
    auth = {"Authorization": "Bearer " + agent["agent_secret"]}
    mac = "02:aa:bb:cc:dd:ee"
    discovered = client.post("/agents/discovery", headers=auth, json={
        "agent_id": agent["id"], "sequence": 1, "sent_at": int(time.time()),
        "devices": [{"ip_address": "192.168.1.20", "mac_address": mac,
                      "interface": "eth0", "source": "ip_neigh"}],
    })
    assert discovered.status_code == 200
    router = client.post("/routers", headers=owner, json={
        "name": "Routeur agence", "host": "192.168.1.1", "port": 8728,
        "username": "netcontrol", "password": "test-password",
    })
    assert router.status_code == 201, router.text
    router_id = router.json()["id"]
    listed = client.get("/admin/agents/devices", headers=owner)
    assert listed.status_code == 200
    assert any(item["id"] == router_id for item in listed.json()["routers"])
    item = next(item for item in listed.json()["items"] if item["mac_address"] == mac)
    assert item["router_id"] is None
    assigned = client.patch(f"/admin/agents/{agent['id']}/devices/{mac}/router", headers=owner,
                            json={"router_id": router_id})
    assert assigned.status_code == 200
    assert assigned.json()["router_id"] == router_id
    # The same MAC can be observed by two different agents/sites. Assignment
    # must affect only the selected agent's inventory row.
    second_agent = client.post("/admin/agents", headers=owner,
                               json={"name": "Agent second site"}).json()
    second_auth = {"Authorization": "Bearer " + second_agent["agent_secret"]}
    assert client.post("/agents/discovery", headers=second_auth, json={
        "agent_id": second_agent["id"], "sequence": 1, "sent_at": int(time.time()),
        "devices": [{"ip_address": "10.0.0.20", "mac_address": mac,
                     "interface": "eth0", "source": "ip_neigh"}],
    }).status_code == 200
    listed_items = client.get("/admin/agents/devices", headers=owner).json()["items"]
    assert next(d for d in listed_items if d["agent_id"] == agent["id"] and d["mac_address"] == mac)["router_id"] == router_id
    assert next(d for d in listed_items if d["agent_id"] == second_agent["id"] and d["mac_address"] == mac)["router_id"] is None
    assert client.patch(f"/admin/agents/{second_agent['id']}/devices/02:00:00:00:00:01/router",
                        headers=owner, json={"router_id": router_id}).status_code == 404
    assert client.patch(f"/admin/agents/{agent['id']}/devices/{mac}/router", headers=viewer,
                        json={"router_id": None}).status_code == 403
    other_owner, _, _ = _auth_user("owner")
    assert client.patch(f"/admin/agents/{agent['id']}/devices/{mac}/router", headers=other_owner,
                        json={"router_id": router_id}).status_code == 404
    assert client.patch(f"/admin/agents/{agent['id']}/devices/{mac}/router", headers=owner,
                        json={"router_id": "00000000-0000-0000-0000-000000000000"}).status_code == 404
    cleared = client.patch(f"/admin/agents/{agent['id']}/devices/{mac}/router", headers=owner,
                           json={"router_id": None})
    assert cleared.status_code == 200 and cleared.json()["router_id"] is None


def test_discovered_device_classification_is_explicit_validated_and_tenant_scoped():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    viewer, _, _ = _auth_user("viewer")
    agent = client.post("/admin/agents", headers=owner, json={"name": "Agent classification"}).json()
    auth = {"Authorization": "Bearer " + agent["agent_secret"]}
    mac = "02:12:34:56:78:9a"
    discovered = client.post("/agents/discovery", headers=auth, json={
        "agent_id": agent["id"], "sequence": 1, "sent_at": int(time.time()),
        "devices": [{"ip_address": "192.168.50.10", "mac_address": mac}],
    })
    assert discovered.status_code == 200
    path = f"/admin/agents/{agent['id']}/devices/{mac}/classification"
    listed = client.get("/admin/agents/devices", headers=owner).json()["items"]
    item = next(row for row in listed if row["mac_address"] == mac)
    assert item["device_type"] == "unknown"
    assert client.patch(path, headers=viewer, json={"device_type": "smartphone"}).status_code == 403
    assert client.patch(path, headers=owner, json={"device_type": "toaster"}).status_code == 422
    other_owner, _, _ = _auth_user("owner")
    assert client.patch(path, headers=other_owner, json={"device_type": "smartphone"}).status_code == 404
    response = client.patch(path, headers=owner, json={"device_type": "smartphone"})
    assert response.status_code == 200
    assert response.json()["classification_source"] == "administrator"
    listed = client.get("/admin/agents/devices", headers=owner).json()["items"]
    item = next(row for row in listed if row["mac_address"] == mac)
    assert item["device_type"] == "smartphone"
    assert client.patch(path, headers=owner, json={"device_type": "unknown"}).json()["device_type"] == "unknown"


def test_discovered_device_usage_aggregates_cumulative_counters_and_scopes_access():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    viewer, _, _ = _auth_user("viewer")
    agent = client.post("/admin/agents", headers=owner,
                        json={"name": "Agent compteurs trafic"}).json()
    auth = {"Authorization": "Bearer " + agent["agent_secret"]}
    mac = "02:33:44:55:66:77"

    def report(sequence, rx, tx):
        return client.post("/agents/discovery", headers=auth, json={
            "agent_id": agent["id"], "sequence": sequence, "sent_at": int(time.time()),
            "devices": [{"ip_address": "192.168.8.20", "mac_address": mac,
                         "interface": "wlan0", "source": "router_counter",
                         "rx_bytes": rx, "tx_bytes": tx}],
        })

    assert report(1, 1000, 500).status_code == 200
    first = client.get(f"/admin/agents/{agent['id']}/devices/{mac}/usage", headers=owner)
    assert first.status_code == 200
    assert first.json()["measurement_status"] == "insufficient_samples"
    assert first.json()["total_bytes"] == 0

    assert report(2, 1600, 900).status_code == 200
    second = client.get(f"/admin/agents/{agent['id']}/devices/{mac}/usage?hours=24", headers=owner)
    assert second.status_code == 200
    assert second.json()["received_bytes"] == 600
    assert second.json()["sent_bytes"] == 400
    assert second.json()["total_bytes"] == 1000
    assert second.json()["measurement_status"] == "measured"
    assert second.json()["freshness"] == "fresh"
    assert second.json()["latest_sample_at"]
    assert second.json()["latest_sample_age_seconds"] <= 300

    # Router counter reset starts a new epoch; it must not produce negative usage.
    assert report(3, 100, 50).status_code == 200
    reset = client.get(f"/admin/agents/{agent['id']}/devices/{mac}/usage", headers=owner)
    assert reset.status_code == 200
    assert reset.json()["received_bytes"] == 700
    assert reset.json()["sent_bytes"] == 450
    assert reset.json()["total_bytes"] == 1150

    assert client.get(f"/admin/agents/{agent['id']}/devices/{mac}/usage", headers=viewer).status_code == 403
    other_owner, _, _ = _auth_user("owner")
    assert client.get(f"/admin/agents/{agent['id']}/devices/{mac}/usage", headers=other_owner).status_code == 404
    assert client.get(f"/admin/agents/{agent['id']}/devices/{mac}/usage?hours=0", headers=owner).status_code == 422
    assert client.get(f"/admin/agents/{agent['id']}/devices/{mac}/usage?hours=721", headers=owner).status_code == 422



def test_discovered_device_usage_reports_stale_counter_samples():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    agent = client.post("/admin/agents", headers=owner,
                        json={"name": "Agent trafic ancien"}).json()
    auth = {"Authorization": "Bearer " + agent["agent_secret"]}
    mac = "02:33:44:55:66:88"
    for sequence, rx, tx in ((1, 100, 50), (2, 300, 150)):
        response = client.post("/agents/discovery", headers=auth, json={
            "agent_id": agent["id"], "sequence": sequence, "sent_at": int(time.time()),
            "devices": [{"ip_address": "192.168.8.21", "mac_address": mac,
                         "interface": "wlan0", "source": "router_counter",
                         "rx_bytes": rx, "tx_bytes": tx}],
        })
        assert response.status_code == 200
    import sqlite3
    from datetime import datetime, timedelta, timezone
    from netcontrol_host.main import AUTH_DB
    with sqlite3.connect(AUTH_DB) as db:
        db.execute("UPDATE agent_device_traffic_samples SET observed_at=? WHERE agent_id=? AND mac_address=?",
                   ((datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat(), agent["id"], mac))
    usage = client.get(f"/admin/agents/{agent['id']}/devices/{mac}/usage", headers=owner)
    assert usage.status_code == 200
    assert usage.json()["measurement_status"] == "measured"
    assert usage.json()["freshness"] == "stale"
    assert usage.json()["latest_sample_age_seconds"] >= 1190

def test_discovery_rejects_unpaired_or_invalid_device_traffic_counters():
    client = TestClient(app)
    owner, _, _ = _auth_user("owner")
    agent = client.post("/admin/agents", headers=owner,
                        json={"name": "Agent compteurs invalides"}).json()
    auth = {"Authorization": "Bearer " + agent["agent_secret"]}
    base = {"agent_id": agent["id"], "sequence": 1, "sent_at": int(time.time())}
    unpaired = client.post("/agents/discovery", headers=auth, json={
        **base, "devices": [{"ip_address": "10.0.0.4", "mac_address": "02:aa:bb:cc:dd:01",
                             "rx_bytes": 100}],
    })
    assert unpaired.status_code == 422
    negative = client.post("/agents/discovery", headers=auth, json={
        **base, "devices": [{"ip_address": "10.0.0.4", "mac_address": "02:aa:bb:cc:dd:01",
                             "rx_bytes": -1, "tx_bytes": 2}],
    })
    assert negative.status_code == 422
