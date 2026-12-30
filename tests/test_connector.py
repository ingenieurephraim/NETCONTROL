import httpx
import pytest
from netcontrol_mikrotik import MikroTikConnector, RouterOSConfig, CapabilityError


def make_connector(handler, audit=None):
    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://router.local",
                          auth=("nc", "secret"), headers={"Accept": "application/json"})
    return MikroTikConnector(RouterOSConfig("https://router.local", "nc", "secret"),
                             client=client, audit=audit)


def test_requires_https_and_tls_verification():
    with pytest.raises(ValueError):
        RouterOSConfig("http://router.local", "nc", "secret")
    with pytest.raises(ValueError):
        RouterOSConfig("https://router.local", "nc", "secret", verify_tls=False)


def test_block_requires_preconfigured_firewall_drop_rule():
    def handler(request):
        assert request.url.path == "/rest/ip/firewall/raw"
        return httpx.Response(200, json=[])
    connector = make_connector(handler)
    with pytest.raises(CapabilityError):
        connector.block_device("192.168.88.20")


def test_block_device_adds_address_after_capability_check():
    calls = []
    def handler(request):
        calls.append((request.method, request.url.path))
        if request.url.path.endswith("/ip/firewall/raw"):
            return httpx.Response(200, json=[{"chain":"prerouting", "action":"drop",
                "src-address-list":"NETCONTROL_BLOCKED", "disabled":"false"}])
        if request.url.path.endswith("/ip/firewall/address-list") and request.method == "GET":
            return httpx.Response(200, json=[])
        if request.method == "PUT":
            return httpx.Response(201, json={".id":"*1"})
        raise AssertionError(request)
    connector = make_connector(handler)
    result = connector.block_device("192.168.88.20")
    assert result["status"] == "blocked"
    assert calls[-1] == ("PUT", "/rest/ip/firewall/address-list")


def test_bandwidth_queue_uses_upload_then_download():
    def handler(request):
        if request.method == "GET":
            return httpx.Response(200, json=[])
        assert request.method == "PUT"
        body = request.read().decode()
        assert '"max-limit":"5M/20M"' in body
        assert '"target":"192.168.88.21/32"' in body
        return httpx.Response(201, json={".id":"*2"})
    connector = make_connector(handler)
    result = connector.set_bandwidth_limit("192.168.88.21", download_mbps=20, upload_mbps=5)
    assert result["status"] == "created"


def test_rejects_ipv6_and_invalid_bandwidth():
    connector = make_connector(lambda request: httpx.Response(200, json=[]))
    with pytest.raises(ValueError):
        connector.set_bandwidth_limit("2001:db8::1", download_mbps=5, upload_mbps=1)
    with pytest.raises(ValueError):
        connector.set_bandwidth_limit("192.168.1.2", download_mbps=0, upload_mbps=1)


def test_list_bandwidth_limits_only_returns_marked_host_queues():
    rows = [
        {"name":"nc-a1", "target":"192.168.1.10/32", "max-limit":"2M/10M",
         "comment":"NETCONTROL-QOS | Managed by NETCONTROL", ".id":"*1"},
        {"name":"nc-a2", "target":"192.168.1.0/24", "max-limit":"2M/10M",
         "comment":"NETCONTROL-QOS | Managed by NETCONTROL", ".id":"*2"},
        {"name":"manual", "target":"192.168.1.11/32", "max-limit":"1M/5M",
         "comment":"Administrator queue", ".id":"*3"},
    ]
    connector = make_connector(lambda request: httpx.Response(200, json=rows))
    result = connector.list_bandwidth_limits()
    assert len(result) == 1
    assert result[0]["device_ip"] == "192.168.1.10"
    assert result[0]["upload_limit"] == "2M"
    assert result[0]["download_limit"] == "10M"


def test_remove_bandwidth_never_deletes_unmarked_or_mismatched_queue():
    deleted = []
    rows = [
        {"name":"nc-" + __import__("hashlib").sha256(b"192.168.1.20").hexdigest()[:12],
         "target":"192.168.1.20/32", "comment":"admin-owned", ".id":"*1"},
    ]
    def handler(request):
        if request.method == "GET": return httpx.Response(200, json=rows)
        deleted.append(request.url.path)
        return httpx.Response(204)
    connector = make_connector(handler)
    result = connector.remove_bandwidth_limit("192.168.1.20")
    assert result["status"] == "not_configured"
    assert deleted == []
