
from netcontrol_host import agent_diagnostics as diag


def test_collect_host_diagnostics_is_bounded_and_marks_read_only(monkeypatch):
    monkeypatch.setattr(diag, "_interfaces", lambda: [{"name": "eth0", "operstate": "UP", "addresses": []}])
    monkeypatch.setattr(diag, "_default_gateways", lambda: [{"address": "192.168.1.1", "interface": "eth0", "family": "ipv4"}])
    monkeypatch.setattr(diag, "_dns_servers", lambda _: ["1.1.1.1"])
    monkeypatch.setattr("netcontrol_host.discovery.discover_neighbors", lambda: [{"ip_address": "192.168.1.2"}])
    result = diag.collect_host_diagnostics(resolv_conf="unused")
    assert result["schema_version"] == 1
    assert result["default_gateways"][0]["address"] == "192.168.1.1"
    assert result["neighbor_cache_entries"] == 1
    assert result["network_probes_performed"] is False
    assert result["credentials_collected"] is False
    assert result["configuration_changed"] is False


def test_dns_parser_validates_addresses_and_deduplicates(tmp_path):
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("nameserver 1.1.1.1\nnameserver invalid\nnameserver 2001:4860:4860::8888\nnameserver 1.1.1.1\n")
    assert diag._dns_servers(str(resolv)) == ["1.1.1.1", "2001:4860:4860::8888"]


def test_ip_json_command_is_fixed_and_never_uses_shell(monkeypatch):
    import subprocess
    calls = []
    monkeypatch.setattr(diag.shutil, "which", lambda _: "/usr/sbin/ip")
    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, '[{"ifname":"eth0","addr_info":[]}]', "")
    monkeypatch.setattr(diag.subprocess, "run", fake_run)
    assert diag._run_ip_json(["address", "show"])[0]["ifname"] == "eth0"
    command, kwargs = calls[0]
    assert command == ["ip", "-j", "address", "show"]
    assert kwargs["shell"] is False and kwargs["timeout"] == 3


def test_interface_parser_ignores_malformed_addresses(monkeypatch):
    monkeypatch.setattr(diag, "_run_ip_json", lambda _: [{
        "ifname": "eth0", "operstate": "UP", "addr_info": [
            {"local": "192.168.1.5", "prefixlen": 24, "scope": "global"},
            {"local": "bad", "prefixlen": 24, "scope": "global"},
            {"local": "127.0.0.1", "prefixlen": 8, "scope": "host"},
        ]}])
    result = diag._interfaces()
    assert result == [{"name": "eth0", "operstate": "UP", "addresses": [
        {"address": "192.168.1.5", "prefix_length": 24, "family": "ipv4"}]}]


def test_gateway_parser_ignores_invalid_and_direct_routes(monkeypatch):
    monkeypatch.setattr(diag, "_run_ip_json", lambda _: [
        {"gateway": "192.168.1.1", "dev": "wlan0"},
        {"gateway": "invalid", "dev": "eth0"},
        {"dev": "eth1"},
    ])
    assert diag._default_gateways() == [{"address": "192.168.1.1", "interface": "wlan0", "family": "ipv4"}]
