import pytest

from netcontrol_mikrotik.adapters import (
    RouterCapabilities, identify_model, normalize_device, normalize_ip, normalize_mac,
)
from netcontrol_mikrotik.adapter_registry import (
    AdapterNotSupported, AdapterRegistry, default_adapter_registry,
)


def test_device_normalization_accepts_common_aliases():
    result = normalize_device({"mac-address": "aa-bb-cc-dd-ee-ff", "address": "192.0.2.10",
                               "host-name": "camera", "ifname": "br0"}, source="dhcp")
    assert result == {"mac": "AA:BB:CC:DD:EE:FF", "ip": "192.0.2.10", "hostname": "camera",
                      "interface": "br0", "vendor": None, "source": "dhcp"}


def test_device_normalization_rejects_empty_or_invalid_identifiers():
    assert normalize_device({"hostname": "no network identity"}) is None
    assert normalize_mac("not-a-mac") is None
    assert normalize_ip("999.1.1.1") is None
    assert normalize_ip("2001:db8::1") == "2001:db8::1"


def test_model_catalog_does_not_claim_unverified_vendor_support():
    mikrotik = identify_model("RB5009UG+S+", vendor_hint="MikroTik")
    assert mikrotik["verified"] is True
    assert mikrotik["management_supported"] is True
    assert mikrotik["protocol"] == "routeros-rest"

    huawei = identify_model("B535-932", vendor_hint="Huawei")
    assert huawei["verified"] is False
    assert huawei["management_supported"] is False
    assert not any(huawei["capabilities"].values())

    zte = identify_model("ZXHN F670L", vendor_hint="ZTE")
    assert zte["vendor"] == "ZTE"
    assert zte["family"] == "ZXHN F670L GPON ONT"
    assert zte["verified"] is False
    assert zte["management_supported"] is False
    assert zte["protocol"] is None
    assert not any(zte["capabilities"].values())
    assert "not verified" in zte["notes"].lower()


def test_unknown_model_fails_closed_and_keeps_vendor_hint():
    result = identify_model("CanalBox", vendor_hint="CanalBox")
    assert result["vendor"] == "CanalBox"
    assert result["management_supported"] is False
    assert result["protocol"] is None


def test_capability_defaults_are_all_disabled():
    assert not any(RouterCapabilities().to_dict().values())


def test_adapter_registry_only_creates_registered_adapters():
    registry = AdapterRegistry()
    registry.register("fake", lambda **kwargs: {"config": kwargs})
    assert registry.create("FAKE", endpoint="test") == {"config": {"endpoint": "test"}}
    with pytest.raises(AdapterNotSupported):
        registry.create("huawei")
    with pytest.raises(ValueError):
        registry.register("fake", lambda: None)


def test_default_registry_exposes_only_operational_mikrotik_adapter():
    registry = default_adapter_registry()
    assert registry.providers() == ["mikrotik-routeros"]
    with pytest.raises(AdapterNotSupported):
        registry.create("ubiquiti")


def test_router_onboarding_assessment_is_passive_and_fails_closed():
    from netcontrol_mikrotik.onboarding import assess_router_onboarding, validate_router_host
    assert validate_router_host("192.168.88.1")
    assert validate_router_host("router.lan")
    assert not validate_router_host("https://router.lan/path")
    result = assess_router_onboarding(name="Routeur", host="192.168.88.1", port=443,
        vendor="Huawei", model="B535-932", firmware="11.0", protocol="http", tls_enabled=False)
    assert result["assessment_only"] is True
    assert result["network_contacted"] is False
    assert result["credentials_requested"] is False
    assert result["ready_for_connection"] is False
    assert not any(result["capabilities"].values())


def test_router_onboarding_accepts_only_complete_mikrotik_v7_declaration():
    from netcontrol_mikrotik.onboarding import assess_router_onboarding
    result = assess_router_onboarding(name="RB5009", host="router.lan", port=443,
        vendor="MikroTik", model="RB5009UG+S+", firmware="7.15.3",
        protocol="routeros-rest", tls_enabled=True, tls_verify=True)
    assert result["ready_for_connection"] is True
    assert result["capabilities"]["block_device"] is True
    assert result["network_contacted"] is False


def test_router_onboarding_blocks_routeros_v6_and_unverified_tls():
    from netcontrol_mikrotik.onboarding import assess_router_onboarding
    kwargs = dict(name="Router", host="10.0.0.1", port=443, vendor="MikroTik",
                  model="hAP ac2", protocol="routeros-rest")
    old = assess_router_onboarding(**kwargs, firmware="6.49.10")
    assert not old["ready_for_connection"]
    weak_tls = assess_router_onboarding(**kwargs, firmware="7.12.1", tls_verify=False)
    assert not weak_tls["ready_for_connection"]
    assert not any(weak_tls["capabilities"].values())


def test_zte_f670l_access_assessment_fails_closed_without_operator_access():
    from netcontrol_mikrotik.onboarding import assess_zte_f670l_access
    result = assess_zte_f670l_access(gateway="192.168.1.254", admin_http="forbidden")
    assert result["model"]["family"] == "ZXHN F670L GPON ONT"
    assert result["admin_interface_state"] == "forbidden"
    assert result["assessment_only"] is True
    assert result["network_contacted"] is False
    assert result["credentials_requested"] is False
    assert result["write_actions_enabled"] is False
    assert result["ready_for_connection"] is False
    assert not any(result["capabilities"].values())


def test_zte_f670l_access_assessment_never_enables_commands_even_when_reachable():
    from netcontrol_mikrotik.onboarding import assess_zte_f670l_access
    result = assess_zte_f670l_access(gateway="192.168.1.254", admin_http="reachable",
                                     firmware="V9.0.11", operator_authorized=True)
    assert result["checks"][0]["ok"] is True
    assert result["checks"][1]["ok"] is True
    assert result["checks"][2]["ok"] is True
    assert result["checks"][3]["ok"] is False
    assert result["firmware"] == "V9.0.11"
    assert result["ready_for_connection"] is False
    assert not any(result["capabilities"].values())


def test_zte_f670l_access_assessment_rejects_url_as_gateway():
    from netcontrol_mikrotik.onboarding import assess_zte_f670l_access
    result = assess_zte_f670l_access(gateway="http://192.168.1.254/admin", admin_http="reachable")
    assert result["gateway"] is None
    assert result["checks"][0]["ok"] is False
    assert result["admin_interface_state"] == "reachable"



def test_canalbox_portal_assessment_records_only_observed_ui_capabilities():
    from netcontrol_mikrotik.onboarding import assess_canalbox_portal_capabilities

    result = assess_canalbox_portal_capabilities(
        portal_access_confirmed=True,
        wifi_24_settings_visible=True,
        wifi_5_settings_visible=True,
        dhcp_pool_visible=True,
        dhcp_static_reservation_visible=True,
    )
    assert result["provider"] == "CanalBox"
    assert result["assessment_only"] is True
    assert result["portal_ui_observed"]["wifi_24_settings"] is True
    assert result["portal_ui_observed"]["wifi_5_settings"] is True
    assert result["portal_ui_observed"]["dhcp_static_reservation_form"] is True
    assert result["capabilities"]["portal_dhcp_static_reservation"] is True
    assert result["capabilities"]["discover_connected_devices"] is False
    assert result["capabilities"]["block_device"] is False
    assert result["capabilities"]["per_device_bandwidth_limit"] is False
    assert result["capabilities"]["programmatic_portal_control"] is False
    assert result["network_contacted"] is False
    assert result["portal_login_attempted"] is False
    assert result["credentials_requested"] is False
    assert result["configuration_changed"] is False
    assert result["ready_for_programmatic_integration"] is False


def test_canalbox_api_requires_both_official_documentation_and_authorization():
    from netcontrol_mikrotik.onboarding import assess_canalbox_portal_capabilities

    documented_only = assess_canalbox_portal_capabilities(
        official_api_documented=True,
        operator_authorized_api_access=False,
    )
    authorized_only = assess_canalbox_portal_capabilities(
        official_api_documented=False,
        operator_authorized_api_access=True,
    )
    ready = assess_canalbox_portal_capabilities(
        official_api_documented=True,
        operator_authorized_api_access=True,
    )
    assert not documented_only["ready_for_programmatic_integration"]
    assert not authorized_only["ready_for_programmatic_integration"]
    assert ready["ready_for_programmatic_integration"] is True
    assert ready["capabilities"]["programmatic_portal_control"] is True
    assert ready["undocumented_api_used"] is False
