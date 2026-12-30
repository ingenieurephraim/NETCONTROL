from pathlib import Path


def test_local_agent_dashboard_has_bilingual_controls_and_status_fields():
    root = Path(__file__).resolve().parents[1]
    html = (root / "web" / "index.html").read_text(encoding="utf-8")
    js = (root / "web" / "app.js").read_text(encoding="utf-8")
    css = (root / "web" / "styles.css").read_text(encoding="utf-8")

    for element_id in (
        "local-agents", "agents-total", "agents-online", "agents-offline",
        "agents-unknown", "agents-inactive", "agents-devices", "agents-alerts",
        "agents-search", "agents-status-filter", "agents-rows", "agents-refresh",
    ):
        assert f'id="{element_id}"' in html

    for text in (
        "Local agent supervision", "Supervision des agents locaux",
        "heartbeat_within_timeout", "last_seen_age_seconds",
        "known_devices", "agent_version", "last_sequence",
        "agents-status-filter", "/admin/agents/overview",
    ):
        assert text in js
    assert ".agent-kpis" in css and ".agent-state.offline" in css
