from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_notification_center_is_integrated_into_dashboard():
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
    css = (ROOT / "web" / "styles.css").read_text(encoding="utf-8")
    for element_id in (
        "notification-jump", "notification-center", "notification-unread",
        "notification-filter", "notification-unread-only", "notification-list",
        "notification-feedback", "notification-refresh",
    ):
        assert f'id="{element_id}"' in html
    assert "actionRequest('/notifications?limit=100')" in js
    assert "'/notifications/preferences'" in js
    assert "data-notification-read" in js
    assert ".notification-item" in css


def test_notification_center_has_french_and_english_labels():
    js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
    for label in ("notificationCenter", "notificationPreferences", "unreadOnly", "markAsRead"):
        assert js.count(label) >= 2


def test_health_version_matches_release():
    source = (ROOT / "netcontrol_host" / "main.py").read_text(encoding="utf-8")
    assert 'HEALTH_VERSION = "1.44.0"' in source


def test_external_delivery_admin_dashboard_is_integrated_and_bilingual():
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
    css = (ROOT / "web" / "styles.css").read_text(encoding="utf-8")
    for element_id in ("notification-admin", "delivery-rule-form", "delivery-rule-rows",
                       "delivery-test-form", "delivery-history-rows", "delivery-refresh"):
        assert f'id="{element_id}"' in html
    for endpoint in ("/notifications/delivery-rules", "/notifications/deliveries"):
        assert endpoint in js
    assert "data-delivery-toggle" in js and "data-delivery-delete" in js
    assert "deliveryAdminTitle" in js and "deliveryAdministration" not in js
    assert ".delivery-rule-form" in css and ".delivery-history-head" in css


def test_agent_availability_dashboard_is_bilingual_and_exportable():
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
    css = (ROOT / "web" / "styles.css").read_text(encoding="utf-8")
    for element_id in ("agent-availability-hours", "agent-availability-refresh",
                       "agent-availability-export", "agent-availability-overall",
                       "agent-availability-rows", "agent-availability-feedback"):
        assert f'id="{element_id}"' in html
    assert "/admin/agents/availability?hours=" in js
    assert "/admin/agents/availability.csv?hours=" in js
    assert js.count("agentAvailabilityTitle:") == 2
    assert ".agent-availability-kpis" in css


def test_multi_site_agent_supervision_dashboard_is_bilingual_and_exportable():
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
    css = (ROOT / "web" / "styles.css").read_text(encoding="utf-8")
    for element_id in ("site-availability-refresh", "site-availability-export",
                       "site-availability-rows", "site-availability-feedback"):
        assert f'id="{element_id}"' in html
    for endpoint in ("/admin/agents/sites/availability?hours=", "/admin/agents/sites/availability.csv?hours=",
                     "/admin/agents/${encodeURIComponent(id)}/site"):
        assert endpoint in js
    assert js.count("siteAvailabilityTitle") >= 2
    assert ".agent-site-edit" in css


def test_first_class_site_directory_is_bilingual_and_crud_enabled():
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
    css = (ROOT / "web" / "styles.css").read_text(encoding="utf-8")
    for element_id in ("site-form", "site-name", "site-address", "site-city", "site-country",
                       "site-contact", "site-email", "site-phone", "site-notes", "sites-rows"):
        assert f'id="{element_id}"' in html
    for endpoint in ("/admin/sites", "`/admin/sites/${encodeURIComponent(id)}`"):
        assert endpoint in js
    assert "siteDirectoryTitle" in js and "siteDeleteConfirm" in js
    assert ".site-form" in css
    assert "V1.44.0" in html


def test_site_network_inventory_and_router_assignment_ui_are_bilingual():
    from pathlib import Path
    html = Path("web/index.html").read_text()
    js = Path("web/app.js").read_text()
    assert 'id="site-network-panel"' in html
    assert 'data-site-network' in js
    assert '/admin/sites/${encodeURIComponent(siteId)}/network' in js
    assert '/routers/${encodeURIComponent(select.dataset.routerSite)}/site' in js
    assert "siteNetworkLoadError" in js and "siteRouterAssignError" in js


def test_site_device_inventory_ui_is_bilingual_and_exposes_history_and_csv():
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
    assert 'id="site-device-rows"' in html
    assert 'id="site-device-event-rows"' in html
    assert 'id="site-device-history-rows"' in html
    assert 'id="site-device-export"' in html
    assert "siteDeviceInventory" in js and "siteDeviceHistoryOpen" in js
    assert "/devices.csv" in js and "/history?router_id=" in js
    assert "credentials:'include'" in js


def test_agent_network_diagnostics_dashboard_is_bilingual_and_safe():
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
    css = (ROOT / "web" / "styles.css").read_text(encoding="utf-8")
    for element_id in ("agent-network-snapshot", "agent-network-host", "agent-network-platform",
                       "agent-network-neighbors", "agent-network-gateways", "agent-network-interfaces",
                       "agent-network-dns", "agent-network-limitations"):
        assert f'id="{element_id}"' in html
    assert "/admin/agents/${encodeURIComponent(btn.dataset.agentDiagnostics)}/network-snapshot" in js
    assert "agentNetworkDiagnostics" in js and "agentNetworkReadOnly" in js
    assert "textContent=(snapshot.limitations||[]).join(' ')" in js
    assert ".agent-network-grid" in css
