from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_reports_dashboard_has_bilingual_controls_and_authenticated_exports():
    html = (ROOT / "web" / "index.html").read_text()
    js = (ROOT / "web" / "app.js").read_text()
    assert 'id="reports"' in html
    assert 'id="reports-start"' in html and 'id="reports-end"' in html
    assert 'id="reports-pdf"' in html and 'id="reports-xlsx"' in html
    assert "reportsTitle:'Rapports opérationnels et financiers'" in js
    assert "reportsTitle:'Operational and financial reports'" in js
    assert "Authorization=`Bearer ${state.token}`" in js
    assert "/reports.${kind}?start_date=" in js
    assert "renderReports(data)" in js


def test_reports_dashboard_uses_escaped_dynamic_report_values():
    js = (ROOT / "web" / "app.js").read_text()
    assert "esc(r.router_name||r.router_id)" in js
    assert "esc(r.queue_name)" in js
    assert "esc(r.target)" in js
    assert "esc(r.payment_status)" in js
