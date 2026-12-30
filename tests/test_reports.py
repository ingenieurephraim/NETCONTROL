import sqlite3
from fastapi import FastAPI
from fastapi.testclient import TestClient
from netcontrol_host.reports import build_reports_router


class Registry:
    def list_routers(self, tenant_id):
        return [{"id": "r1", "name": "Router one"}] if tenant_id == "tenant-a" else []


class Hotspot:
    def financial_report(self, tenant_id, start, end):
        return {"start_date": start, "end_date": end,
                "sales": [{"currency": "USD", "payment_status": "paid", "payment_method": "cash", "sales_count": 2, "vouchers_count": 3, "total_minor": 900}],
                "daily": [], "sellers": [], "refunds": [], "cash_movements": []}


def _app(tmp_path, role="owner", tenant="tenant-a"):
    path = tmp_path / f"network-{role}-{tenant}.sqlite3"
    with sqlite3.connect(path) as db:
        db.executescript("""
        CREATE TABLE monitoring_daily_traffic(tenant_id TEXT,router_id TEXT,usage_date TEXT,bytes_total INTEGER);
        CREATE TABLE monitoring_device_daily_traffic(tenant_id TEXT,router_id TEXT,usage_date TEXT,queue_name TEXT,target TEXT,bytes_total INTEGER);
        CREATE TABLE monitoring_samples(tenant_id TEXT,router_id TEXT,status TEXT,collected_at TEXT);
        INSERT INTO monitoring_daily_traffic VALUES('tenant-a','r1','2026-12-01',1073741824);
        INSERT INTO monitoring_daily_traffic VALUES('tenant-b','r2','2026-12-01',9999999999);
        INSERT INTO monitoring_device_daily_traffic VALUES('tenant-a','r1','2026-12-01','client-a','192.0.2.10',512);
        INSERT INTO monitoring_samples VALUES('tenant-a','r1','online','2026-12-01T10:00:00+00:00');
        INSERT INTO monitoring_samples VALUES('tenant-a','r1','offline','2026-12-01T11:00:00+00:00');
        """)
    app = FastAPI()
    async def user(): return {"tenant_id": tenant, "role": role}
    app.include_router(build_reports_router(database_path=path, registry=Registry(), hotspot_store=Hotspot(), get_current_user=user))
    return TestClient(app)


def test_report_is_tenant_scoped_and_calculates_measured_availability(tmp_path):
    client = _app(tmp_path)
    response = client.get('/reports?start_date=2026-12-01&end_date=2026-12-01')
    assert response.status_code == 200
    data = response.json()
    assert len(data['network']['routers']) == 1
    row = data['network']['routers'][0]
    assert row['router_id'] == 'r1' and row['gigabytes'] == 1.0
    assert row['availability_percent'] == 50.0
    assert data['hotspot']['sales'][0]['total_minor'] == 900


def test_report_exports_pdf_and_xlsx(tmp_path):
    client = _app(tmp_path)
    params = {'start_date': '2026-12-01', 'end_date': '2026-12-01'}
    pdf = client.get('/reports.pdf', params=params)
    xlsx = client.get('/reports.xlsx', params=params)
    assert pdf.status_code == 200 and pdf.headers['content-type'] == 'application/pdf'
    assert pdf.content.startswith(b'%PDF')
    assert xlsx.status_code == 200 and 'spreadsheetml' in xlsx.headers['content-type']
    assert xlsx.content.startswith(b'PK')


def test_report_requires_owner_or_admin_and_valid_period(tmp_path):
    assert _app(tmp_path, role='viewer').get('/reports', params={'start_date':'2026-12-01','end_date':'2026-12-01'}).status_code == 403
    client = _app(tmp_path)
    assert client.get('/reports', params={'start_date':'2026-01-01','end_date':'2027-01-03'}).status_code == 400
    assert client.get('/reports', params={'start_date':'not-a-date','end_date':'2026-12-01'}).status_code == 400


def test_xlsx_export_neutralizes_formula_like_router_and_device_text(tmp_path):
    from openpyxl import load_workbook
    from io import BytesIO
    path = tmp_path / "injection.sqlite3"
    with sqlite3.connect(path) as db:
        db.executescript("""
        CREATE TABLE monitoring_daily_traffic(tenant_id TEXT,router_id TEXT,usage_date TEXT,bytes_total INTEGER);
        CREATE TABLE monitoring_device_daily_traffic(tenant_id TEXT,router_id TEXT,usage_date TEXT,queue_name TEXT,target TEXT,bytes_total INTEGER);
        CREATE TABLE monitoring_samples(tenant_id TEXT,router_id TEXT,status TEXT,collected_at TEXT);
        INSERT INTO monitoring_daily_traffic VALUES('tenant-a','r1','2026-12-01',100);
        INSERT INTO monitoring_device_daily_traffic VALUES('tenant-a','r1','2026-12-01','=HYPERLINK("https://bad")','+SUM(1,1)',10);
        """)
    app = FastAPI()
    async def user(): return {"tenant_id": "tenant-a", "role": "owner"}
    class InjectRegistry:
        def list_routers(self, tenant_id): return [{"id": "r1", "name": "=1+1"}]
    app.include_router(build_reports_router(database_path=path, registry=InjectRegistry(), hotspot_store=Hotspot(), get_current_user=user))
    response = TestClient(app).get('/reports.xlsx', params={'start_date':'2026-12-01','end_date':'2026-12-01'})
    book = load_workbook(BytesIO(response.content), data_only=False)
    assert book['Résumé']['A3'].value == "'=1+1"
    assert book['Appareils']['C2'].value.startswith("'=")
    assert book['Appareils']['D2'].value.startswith("'+")


def test_report_schedules_are_tenant_scoped_and_validated(tmp_path):
    client = _app(tmp_path)
    created = client.post('/reports/schedules', json={
        'recipient': 'reports@example.com', 'frequency': 'weekly', 'time_utc': '08:30'
    })
    assert created.status_code == 201
    schedule_id = created.json()['id']
    assert created.json()['frequency'] == 'weekly'
    listed = client.get('/reports/schedules')
    assert listed.status_code == 200 and len(listed.json()['schedules']) == 1
    assert client.post('/reports/schedules', json={
        'recipient': 'not-an-email', 'frequency': 'yearly', 'time_utc': '99:99'
    }).status_code == 422
    other_tenant = _app(tmp_path, tenant='tenant-b')
    assert other_tenant.get('/reports/schedules').json()['schedules'] == []
    assert other_tenant.delete(f'/reports/schedules/{schedule_id}').status_code == 404
    assert client.delete(f'/reports/schedules/{schedule_id}').status_code == 204
    assert client.get('/reports/schedules').json()['schedules'] == []


def test_report_schedule_can_be_paused_and_resumed_with_tenant_isolation(tmp_path):
    client = _app(tmp_path)
    created = client.post('/reports/schedules', json={
        'recipient': 'reports@example.com', 'frequency': 'daily', 'time_utc': '07:00'
    })
    schedule_id = created.json()['id']
    paused = client.patch(f'/reports/schedules/{schedule_id}', json={'enabled': False})
    assert paused.status_code == 200 and paused.json()['enabled'] is False
    listed = client.get('/reports/schedules').json()['schedules']
    assert listed[0]['enabled'] == 0
    resumed = client.patch(f'/reports/schedules/{schedule_id}', json={'enabled': True})
    assert resumed.status_code == 200 and resumed.json()['enabled'] is True
    other_tenant = _app(tmp_path, tenant='tenant-b')
    assert other_tenant.patch(f'/reports/schedules/{schedule_id}', json={'enabled': False}).status_code == 404
    viewer = _app(tmp_path, role='viewer')
    assert viewer.patch(f'/reports/schedules/{schedule_id}', json={'enabled': False}).status_code == 403


def test_report_schedules_require_admin_role(tmp_path):
    client = _app(tmp_path, role='viewer')
    assert client.get('/reports/schedules').status_code == 403
    assert client.post('/reports/schedules', json={
        'recipient': 'reports@example.com', 'frequency': 'daily'
    }).status_code == 403


def test_due_report_schedule_sends_csv_attachment_and_advances(monkeypatch, tmp_path):
    from datetime import datetime, timedelta, timezone
    path = tmp_path / 'scheduled.sqlite3'
    with sqlite3.connect(path) as db:
        db.executescript('''
        CREATE TABLE monitoring_daily_traffic(tenant_id TEXT,router_id TEXT,usage_date TEXT,bytes_total INTEGER);
        CREATE TABLE monitoring_device_daily_traffic(tenant_id TEXT,router_id TEXT,usage_date TEXT,queue_name TEXT,target TEXT,bytes_total INTEGER);
        CREATE TABLE monitoring_samples(tenant_id TEXT,router_id TEXT,status TEXT,collected_at TEXT);
        ''')
    sent = []
    class FakeSMTP:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def ehlo(self): pass
        def starttls(self): pass
        def send_message(self, message): sent.append(message)
    monkeypatch.setattr('netcontrol_host.reports.smtplib.SMTP', FakeSMTP)
    monkeypatch.setenv('NETCONTROL_SMTP_HOST', 'smtp.example.com')
    monkeypatch.setenv('NETCONTROL_SMTP_FROM', 'netcontrol@example.com')
    api = build_reports_router(database_path=path, registry=Registry(), hotspot_store=Hotspot(), get_current_user=lambda: None)
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO report_schedules VALUES('s1','tenant-a','reports@example.com','daily','07:00',1,'2026-12-01T00:00:00+00:00',NULL,'2000-01-01T00:00:00+00:00')")
    result = api.run_due_schedules()
    assert result['results'][0]['status'] == 'sent'
    assert len(sent) == 1 and sent[0]['To'] == 'reports@example.com'
    assert any(part.get_content_type() == 'text/csv' for part in sent[0].iter_attachments())
    with sqlite3.connect(path) as db:
        last_run, next_run = db.execute("SELECT last_run_at,next_run_at FROM report_schedules WHERE id='s1'").fetchone()
    assert last_run and next_run > last_run
    with sqlite3.connect(path) as db:
        run = db.execute("SELECT tenant_id,schedule_id,recipient,status,error_message FROM report_schedule_runs").fetchone()
    assert run == ('tenant-a', 's1', 'reports@example.com', 'sent', None)


def test_report_schedule_history_is_tenant_scoped_and_requires_admin(tmp_path):
    client = _app(tmp_path)
    with sqlite3.connect(tmp_path / 'network-owner-tenant-a.sqlite3') as db:
        db.execute("INSERT INTO report_schedule_runs VALUES(?,?,?,?,?,?,?,?,?,?)",
                   ('run-a','tenant-a','schedule-a','reports@example.com','daily','2026-12-01','2026-12-01','2026-12-02T07:00:00+00:00','error','SMTP unavailable'))
        db.execute("INSERT INTO report_schedule_runs VALUES(?,?,?,?,?,?,?,?,?,?)",
                   ('run-b','tenant-b','schedule-b','private@example.com','daily','2026-12-01','2026-12-01','2026-12-02T07:00:00+00:00','sent',None))
    history = client.get('/reports/schedules/history')
    assert history.status_code == 200
    assert len(history.json()['items']) == 1
    assert history.json()['items'][0]['id'] == 'run-a'
    assert _app(tmp_path, role='viewer').get('/reports/schedules/history').status_code == 403


def test_report_schedule_history_records_smtp_failure(monkeypatch, tmp_path):
    path = tmp_path / 'scheduled-failure.sqlite3'
    with sqlite3.connect(path) as db:
        db.executescript("""
        CREATE TABLE monitoring_daily_traffic(tenant_id TEXT,router_id TEXT,usage_date TEXT,bytes_total INTEGER);
        CREATE TABLE monitoring_device_daily_traffic(tenant_id TEXT,router_id TEXT,usage_date TEXT,queue_name TEXT,target TEXT,bytes_total INTEGER);
        CREATE TABLE monitoring_samples(tenant_id TEXT,router_id TEXT,status TEXT,collected_at TEXT);
        """)
    monkeypatch.delenv('NETCONTROL_SMTP_HOST', raising=False)
    monkeypatch.delenv('NETCONTROL_SMTP_FROM', raising=False)
    api = build_reports_router(database_path=path, registry=Registry(), hotspot_store=Hotspot(), get_current_user=lambda: None)
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO report_schedules VALUES('s-fail','tenant-a','reports@example.com','daily','07:00',1,'2026-12-01T00:00:00+00:00',NULL,'2000-01-01T00:00:00+00:00')")
    result = api.run_due_schedules()
    assert result['results'][0]['status'] == 'error'
    with sqlite3.connect(path) as db:
        row = db.execute("SELECT status,error_message FROM report_schedule_runs WHERE schedule_id='s-fail'").fetchone()
    assert row[0] == 'error' and 'SMTP is not configured' in row[1]


def test_schedule_attachment_format_can_be_changed_and_is_tenant_scoped(tmp_path):
    client = _app(tmp_path)
    created = client.post('/reports/schedules', json={
        'recipient': 'reports@example.com', 'frequency': 'weekly',
        'attachment_format': 'pdf'
    })
    assert created.status_code == 201
    schedule_id = created.json()['id']
    assert created.json()['attachment_format'] == 'pdf'
    listed = client.get('/reports/schedules').json()['schedules'][0]
    assert listed['attachment_format'] == 'pdf'
    changed = client.patch(f'/reports/schedules/{schedule_id}', json={'attachment_format': 'all'})
    assert changed.status_code == 200
    assert changed.json()['attachment_format'] == 'all'
    assert client.patch(f'/reports/schedules/{schedule_id}', json={'attachment_format': 'doc'}).status_code == 422
    other = _app(tmp_path, tenant='tenant-b')
    assert other.patch(f'/reports/schedules/{schedule_id}', json={'attachment_format': 'xlsx'}).status_code == 404


def test_due_schedule_can_attach_pdf_and_xlsx(monkeypatch, tmp_path):
    path = tmp_path / 'scheduled-multi-format.sqlite3'
    with sqlite3.connect(path) as db:
        db.executescript("""
        CREATE TABLE monitoring_daily_traffic(tenant_id TEXT,router_id TEXT,usage_date TEXT,bytes_total INTEGER);
        CREATE TABLE monitoring_device_daily_traffic(tenant_id TEXT,router_id TEXT,usage_date TEXT,queue_name TEXT,target TEXT,bytes_total INTEGER);
        CREATE TABLE monitoring_samples(tenant_id TEXT,router_id TEXT,status TEXT,collected_at TEXT);
        """)
    sent = []
    class FakeSMTP:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def ehlo(self): pass
        def starttls(self): pass
        def send_message(self, message): sent.append(message)
    monkeypatch.setattr('netcontrol_host.reports.smtplib.SMTP', FakeSMTP)
    monkeypatch.setenv('NETCONTROL_SMTP_HOST', 'smtp.example.com')
    monkeypatch.setenv('NETCONTROL_SMTP_FROM', 'netcontrol@example.com')
    api = build_reports_router(database_path=path, registry=Registry(), hotspot_store=Hotspot(), get_current_user=lambda: None)
    client = TestClient(FastAPI())
    # Use the API factory's router endpoints to create a tenant-owned schedule.
    app = FastAPI()
    async def owner(): return {'tenant_id': 'tenant-a', 'role': 'owner'}
    app.include_router(build_reports_router(database_path=path, registry=Registry(), hotspot_store=Hotspot(), get_current_user=owner))
    client = TestClient(app)
    created = client.post('/reports/schedules', json={
        'recipient': 'reports@example.com', 'frequency': 'daily', 'attachment_format': 'all'
    })
    assert created.status_code == 201
    schedule_id = created.json()['id']
    with sqlite3.connect(path) as db:
        db.execute("UPDATE report_schedules SET next_run_at='2000-01-01T00:00:00+00:00' WHERE id=?", (schedule_id,))
    result = api.run_due_schedules()
    assert result['results'][0]['status'] == 'sent'
    parts = {part.get_content_type(): part.get_payload(decode=True) for part in sent[0].iter_attachments()}
    assert 'text/csv' in parts and parts['application/pdf'].startswith(b'%PDF')
    assert parts['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'].startswith(b'PK')
