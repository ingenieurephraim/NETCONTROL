import json

from netcontrol_host import agent_discovery


def test_run_discovery_requires_https_and_all_agent_variables():
    try:
        agent_discovery.run_discovery({})
        assert False, "missing variables should fail"
    except ValueError as exc:
        assert "NETCONTROL_API_URL" in str(exc)

    env = {
        "NETCONTROL_API_URL": "http://netcontrol.example",
        "NETCONTROL_AGENT_ID": "agent-id",
        "NETCONTROL_AGENT_SECRET": "do-not-print-this",
    }
    try:
        agent_discovery.run_discovery(env)
        assert False, "non-HTTPS URL should fail"
    except ValueError as exc:
        assert "HTTPS" in str(exc)


def test_run_discovery_uses_agent_client(monkeypatch):
    captured = {}

    class FakeClient:
        def __init__(self, api_url, agent_id, secret):
            captured.update(api_url=api_url, agent_id=agent_id, secret=secret)

        def discover_local_network(self):
            return {"accepted": True, "devices_received": 3}

    monkeypatch.setattr(agent_discovery, "AgentClient", FakeClient)
    result = agent_discovery.run_discovery({
        "NETCONTROL_API_URL": "https://netcontrol.example",
        "NETCONTROL_AGENT_ID": "agent-id",
        "NETCONTROL_AGENT_SECRET": "private-secret",
    })
    assert result == {"accepted": True, "devices_received": 3}
    assert captured["api_url"] == "https://netcontrol.example"
    assert captured["agent_id"] == "agent-id"
    assert captured["secret"] == "private-secret"


def test_cli_json_output_reports_server_result(monkeypatch, capsys):
    monkeypatch.setattr(agent_discovery, "run_discovery",
                        lambda: {"accepted": True, "devices_received": 2})
    assert agent_discovery.main(["--json"]) == 0
    output = capsys.readouterr().out
    assert json.loads(output)["devices_received"] == 2
