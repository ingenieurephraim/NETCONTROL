"""Tenant-scoped operational and financial reports with PDF/XLSX exports."""
from __future__ import annotations
import io, sqlite3, os, smtplib, uuid, csv
from datetime import date, timedelta, datetime, timezone
from pathlib import Path
from typing import Any, Callable
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator, model_validator
from email.message import EmailMessage
from openpyxl import Workbook
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle


def _period(start_date: str, end_date: str):
    try:
        start, end = date.fromisoformat(start_date), date.fromisoformat(end_date)
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, "Dates must use YYYY-MM-DD format") from exc
    if start.isoformat() != start_date or end.isoformat() != end_date or end < start:
        raise HTTPException(400, "Invalid report date range")
    if (end - start).days > 366:
        raise HTTPException(400, "Report range cannot exceed 367 calendar days")
    return start, end, (end + timedelta(days=1)).isoformat()


def _admin(user):
    if not isinstance(user, dict) or user.get("role") not in {"owner", "admin"}:
        raise HTTPException(403, "Owner or admin role required")
    if not user.get("tenant_id"):
        raise HTTPException(401, "Tenant context is missing")
    return str(user["tenant_id"])



class ScheduleInput(BaseModel):
    recipient: str = Field(min_length=5, max_length=254)
    frequency: str
    time_utc: str = "07:00"
    enabled: bool = True
    attachment_format: str = "csv"

    @field_validator("attachment_format")
    @classmethod
    def valid_attachment_format(cls, value):
        if value not in {"csv", "pdf", "xlsx", "all"}:
            raise ValueError("attachment_format must be csv, pdf, xlsx or all")
        return value

    @field_validator("recipient")
    @classmethod
    def valid_email(cls, value):
        value = value.strip()
        if value.count("@") != 1 or any(ch.isspace() for ch in value):
            raise ValueError("A valid email address is required")
        return value

    @field_validator("frequency")
    @classmethod
    def valid_frequency(cls, value):
        if value not in {"daily", "weekly", "monthly"}:
            raise ValueError("frequency must be daily, weekly or monthly")
        return value

    @field_validator("time_utc")
    @classmethod
    def valid_time(cls, value):
        try:
            datetime.strptime(value, "%H:%M")
        except ValueError as exc:
            raise ValueError("time_utc must use HH:MM (UTC)") from exc
        return value


class ScheduleUpdate(BaseModel):
    enabled: bool | None = None
    attachment_format: str | None = None

    @field_validator("attachment_format")
    @classmethod
    def valid_attachment_format(cls, value):
        if value is not None and value not in {"csv", "pdf", "xlsx", "all"}:
            raise ValueError("attachment_format must be csv, pdf, xlsx or all")
        return value

    @model_validator(mode="after")
    def require_change(self):
        if self.enabled is None and self.attachment_format is None:
            raise ValueError("At least one schedule setting must be provided")
        return self

def _scheduled_xlsx(data: dict) -> bytes:
    """Build a compact but useful XLSX attachment for scheduled delivery."""
    def safe_cell(value):
        if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\\t", "\\r")):
            return "'" + value
        return value

    book = Workbook()
    summary = book.active
    summary.title = "Résumé"
    summary.append(["NETCONTROL — Rapport programmé", data["start_date"], data["end_date"]])
    summary.append(["Routeur", "Trafic (octets)", "Trafic (Go)", "Disponibilité (%)"])
    for row in data["network"]["routers"]:
        summary.append([safe_cell(row["router_name"]), row["bytes_total"], row["gigabytes"], row.get("availability_percent")])
    traffic = book.create_sheet("Trafic quotidien")
    traffic.append(["Routeur", "Date", "Octets"])
    for row in data["network"]["daily_traffic"]:
        traffic.append([row["router_id"], row["usage_date"], row["bytes_total"]])
    devices = book.create_sheet("Appareils")
    devices.append(["Routeur", "Date", "File", "Cible", "Octets"])
    for row in data["network"]["device_traffic"]:
        cells = [row["router_id"], row["usage_date"], row["queue_name"], row["target"], row["bytes_total"]]
        devices.append([safe_cell(v) for v in cells])
    sales = book.create_sheet("Ventes Hotspot")
    sales.append(["Devise", "Statut", "Méthode", "Ventes", "Tickets", "Montant minor"])
    for row in data["hotspot"].get("sales", []):
        sales.append([safe_cell(row.get("currency")), safe_cell(row.get("payment_status")), safe_cell(row.get("payment_method")),
                      row.get("sales_count"), row.get("vouchers_count"), row.get("total_minor")])
    for ws in book.worksheets:
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
        for col in ws.columns:
            letter = col[0].column_letter
            ws.column_dimensions[letter].width = min(42, max(12, max(len(str(c.value or "")) for c in col) + 2))
    stream = io.BytesIO()
    book.save(stream)
    return stream.getvalue()


def _scheduled_pdf(data: dict) -> bytes:
    """Build a compact PDF attachment for scheduled delivery."""
    stream = io.BytesIO()
    doc = SimpleDocTemplate(stream, pagesize=landscape(A4))
    styles = getSampleStyleSheet()
    story = [
        Paragraph("NETCONTROL — Rapport opérationnel", styles["Title"]),
        Paragraph(f"Période : {data['start_date']} au {data['end_date']}", styles["Normal"]),
        Spacer(1, 14),
        Paragraph("Trafic et disponibilité réseau", styles["Heading2"]),
    ]
    rows = [["Routeur", "Trafic (Go)", "Disponibilité", "En ligne", "Hors ligne"]]
    for row in data["network"]["routers"]:
        availability = f"{row['availability_percent']}%" if row.get("availability_percent") is not None else "—"
        rows.append([str(row["router_name"])[:100], str(row["gigabytes"]), availability,
                     str(row["online_samples"]), str(row["offline_samples"])])
    if len(rows) == 1:
        rows.append(["Aucune donnée pour cette période", "", "", "", ""])
    table = Table(rows, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#183153")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), .4, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(table)
    sales_rows = [["Devise", "Statut", "Méthode", "Ventes", "Tickets", "Montant minor"]]
    for row in data["hotspot"].get("sales", []):
        sales_rows.append([str(row.get("currency", ""))[:20], str(row.get("payment_status", ""))[:30],
                           str(row.get("payment_method", ""))[:30], str(row.get("sales_count", 0)),
                           str(row.get("vouchers_count", 0)), str(row.get("total_minor", 0))])
    if len(sales_rows) > 1:
        story.extend([Spacer(1, 14), Paragraph("Synthèse Hotspot", styles["Heading2"])])
        sales_table = Table(sales_rows, repeatRows=1)
        sales_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#183153")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), .4, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(sales_table)
    doc.build(story)
    return stream.getvalue()


def build_reports_router(*, database_path: str | Path, registry, hotspot_store,
                         get_current_user: Callable[..., Any]):
    api = APIRouter(prefix="/reports", tags=["Reports"])

    def generate(tid: str, start_date: str, end_date: str):
        start, end, exclusive = _period(start_date, end_date)
        with sqlite3.connect(str(database_path), timeout=10) as db:
            db.row_factory = sqlite3.Row
            traffic = [dict(r) for r in db.execute(
                "SELECT router_id,usage_date,bytes_total FROM monitoring_daily_traffic WHERE tenant_id=? AND usage_date>=? AND usage_date<? ORDER BY usage_date,router_id",
                (tid, start.isoformat(), exclusive)).fetchall()]
            devices = [dict(r) for r in db.execute(
                "SELECT router_id,usage_date,queue_name,target,bytes_total FROM monitoring_device_daily_traffic WHERE tenant_id=? AND usage_date>=? AND usage_date<? ORDER BY bytes_total DESC LIMIT 5000",
                (tid, start.isoformat(), exclusive)).fetchall()]
            availability = [dict(r) for r in db.execute(
                "SELECT router_id,status,COUNT(*) AS samples FROM monitoring_samples WHERE tenant_id=? AND collected_at>=? AND collected_at<? GROUP BY router_id,status ORDER BY router_id,status",
                (tid, start.isoformat(), exclusive)).fetchall()]
        router_names = {r["id"]: r["name"] for r in registry.list_routers(tid)}
        traffic_totals = {}
        for row in traffic:
            key = row["router_id"]
            traffic_totals[key] = traffic_totals.get(key, 0) + int(row["bytes_total"])
        availability_summary = {}
        for row in availability:
            item = availability_summary.setdefault(row["router_id"], {"online_samples": 0, "offline_samples": 0, "unknown_samples": 0})
            item["online_samples" if row["status"] == "online" else "offline_samples" if row["status"] == "offline" else "unknown_samples"] += int(row["samples"])
        for rid, item in availability_summary.items():
            total = sum(item.values())
            item["availability_percent"] = round(item["online_samples"] * 100 / total, 2) if total else None
        try:
            financial = hotspot_store.financial_report(tid, start.isoformat(), end.isoformat())
        except (ValueError, sqlite3.Error):
            financial = {"start_date": start.isoformat(), "end_date": end.isoformat(), "sales": [], "daily": [], "sellers": [], "refunds": [], "cash_movements": []}
        return {
            "tenant_id": tid, "start_date": start.isoformat(), "end_date": end.isoformat(),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "network": {
                "routers": [{"router_id": rid, "router_name": router_names.get(rid, rid),
                             "bytes_total": value, "megabytes": round(value / 1024**2, 3),
                             "gigabytes": round(value / 1024**3, 6),
                             **availability_summary.get(rid, {"online_samples": 0, "offline_samples": 0, "unknown_samples": 0, "availability_percent": None})}
                            for rid, value in sorted(traffic_totals.items())],
                "daily_traffic": traffic, "device_traffic": devices,
                "availability": [{"router_id": rid, "router_name": router_names.get(rid, rid), **summary}
                                 for rid, summary in sorted(availability_summary.items())],
            },
            "hotspot": financial,
        }

    @api.get("")
    def report(start_date: str = Query(...), end_date: str = Query(...), user=Depends(get_current_user)):
        return generate(_admin(user), start_date, end_date)

    @api.get(".xlsx")
    def report_xlsx(start_date: str = Query(...), end_date: str = Query(...), user=Depends(get_current_user)):
        data = generate(_admin(user), start_date, end_date)
        def safe_text(value):
            text = str(value or "")
            return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text
        book = Workbook(); summary = book.active; summary.title = "Résumé"
        summary.append(["NETCONTROL report", data["start_date"], data["end_date"]])
        summary.append(["Routeur", "Trafic (octets)", "Disponibilité (%)", "Échantillons en ligne", "Échantillons hors ligne"])
        for row in data["network"]["routers"]:
            summary.append([safe_text(row["router_name"]), row["bytes_total"], row.get("availability_percent"), row["online_samples"], row["offline_samples"]])
        traffic = book.create_sheet("Trafic quotidien"); traffic.append(["Routeur", "Date", "Octets"])
        for row in data["network"]["daily_traffic"]: traffic.append([safe_text(row["router_id"]), row["usage_date"], row["bytes_total"]])
        devices = book.create_sheet("Appareils"); devices.append(["Routeur", "Date", "File", "Cible", "Octets"])
        for row in data["network"]["device_traffic"]: devices.append([safe_text(row["router_id"]), row["usage_date"], safe_text(row["queue_name"]), safe_text(row["target"]), row["bytes_total"]])
        sales = book.create_sheet("Ventes Hotspot"); sales.append(["Devise", "Statut", "Méthode", "Ventes", "Tickets", "Montant (minor)"])
        for row in data["hotspot"].get("sales", []): sales.append([safe_text(row["currency"]), safe_text(row["payment_status"]), safe_text(row["payment_method"]), row["sales_count"], row["vouchers_count"], row["total_minor"]])
        refunds = book.create_sheet("Remboursements"); refunds.append(["Devise", "Nombre", "Montant (minor)"])
        for row in data["hotspot"].get("refunds", []): refunds.append([safe_text(row["currency"]), row["refunds_count"], row["amount_minor"]])
        for ws in book.worksheets:
            ws.freeze_panes = "A2"; ws.auto_filter.ref = ws.dimensions
            for col in ws.columns:
                letter = col[0].column_letter
                ws.column_dimensions[letter].width = min(42, max(12, max(len(str(c.value or "")) for c in col) + 2))
        stream = io.BytesIO(); book.save(stream)
        filename = f"netcontrol-report-{data['start_date']}-{data['end_date']}.xlsx"
        return Response(stream.getvalue(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"})

    @api.get(".pdf")
    def report_pdf(start_date: str = Query(...), end_date: str = Query(...), user=Depends(get_current_user)):
        data = generate(_admin(user), start_date, end_date)
        stream = io.BytesIO(); doc = SimpleDocTemplate(stream, pagesize=landscape(A4))
        styles = getSampleStyleSheet(); story = [Paragraph("NETCONTROL — Rapport opérationnel", styles["Title"]),
            Paragraph(f"Période : {data['start_date']} au {data['end_date']}", styles["Normal"]), Spacer(1, 14),
            Paragraph("Trafic et disponibilité réseau", styles["Heading2"])]
        rows = [["Routeur", "Trafic (Go)", "Disponibilité", "En ligne", "Hors ligne"]]
        for row in data["network"]["routers"]:
            rows.append([row["router_name"], str(row["gigabytes"]), f"{row.get('availability_percent', '—')}%" if row.get("availability_percent") is not None else "—", str(row["online_samples"]), str(row["offline_samples"])])
        if len(rows) == 1: rows.append(["Aucune donnée pour cette période", "", "", "", ""])
        table = Table(rows, repeatRows=1); table.setStyle(TableStyle([("BACKGROUND", (0,0),(-1,0),colors.HexColor("#183153")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.grey),("PADDING",(0,0),(-1,-1),6)])); story.extend([table, Spacer(1, 14), Paragraph("Synthèse Hotspot", styles["Heading2"])])
        sales_rows = [["Devise", "Statut", "Méthode", "Ventes", "Tickets", "Montant (minor)"]]
        for row in data["hotspot"].get("sales", []): sales_rows.append([row["currency"], row["payment_status"], row["payment_method"], str(row["sales_count"]), str(row["vouchers_count"]), str(row["total_minor"])])
        if len(sales_rows) == 1: sales_rows.append(["Aucune vente", "", "", "", "", ""])
        table2 = Table(sales_rows, repeatRows=1); table2.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#183153")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.grey),("PADDING",(0,0),(-1,-1),6)])); story.append(table2)
        doc.build(story)
        filename = f"netcontrol-report-{data['start_date']}-{data['end_date']}.pdf"
        return Response(stream.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"})

    # Scheduled delivery configuration lives in the network database and is tenant-scoped.
    with sqlite3.connect(str(database_path), timeout=10) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS report_schedules(
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, recipient TEXT NOT NULL,
            frequency TEXT NOT NULL CHECK(frequency IN ('daily','weekly','monthly')),
            time_utc TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL, last_run_at TEXT, next_run_at TEXT NOT NULL)""")
        db.execute("CREATE INDEX IF NOT EXISTS ix_report_schedules_due ON report_schedules(enabled,next_run_at)")
        db.execute("""CREATE TABLE IF NOT EXISTS report_schedule_runs(
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, schedule_id TEXT NOT NULL,
            recipient TEXT NOT NULL, frequency TEXT NOT NULL,
            period_start TEXT, period_end TEXT, attempted_at TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('sent','error')),
            error_message TEXT)""")
        db.execute("CREATE INDEX IF NOT EXISTS ix_report_schedule_runs_tenant_date ON report_schedule_runs(tenant_id,attempted_at DESC)")
        db.execute("""CREATE TABLE IF NOT EXISTS report_schedule_options(
            schedule_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
            attachment_format TEXT NOT NULL DEFAULT 'csv'
            CHECK(attachment_format IN ('csv','pdf','xlsx','all')))""")


    def next_occurrence(frequency: str, time_utc: str, after: datetime):
        candidate = datetime.fromisoformat(after.astimezone(timezone.utc).date().isoformat() + "T" + time_utc + ":00+00:00")
        if candidate <= after:
            candidate += timedelta(days=1)
        while frequency == "weekly" and candidate.weekday() != 0:
            candidate += timedelta(days=1)
        if frequency == "monthly":
            while candidate.day != 1:
                candidate += timedelta(days=1)
        return candidate

    @api.get("/schedules")
    def list_report_schedules(user=Depends(get_current_user)):
        tid = _admin(user)
        with sqlite3.connect(str(database_path), timeout=10) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("SELECT s.id,s.recipient,s.frequency,s.time_utc,s.enabled,s.created_at,s.last_run_at,s.next_run_at,COALESCE(o.attachment_format,'csv') AS attachment_format FROM report_schedules s LEFT JOIN report_schedule_options o ON o.schedule_id=s.id AND o.tenant_id=s.tenant_id WHERE s.tenant_id=? ORDER BY s.created_at DESC", (tid,)).fetchall()
        return {"schedules": [dict(r) for r in rows]}

    @api.get("/schedules/history")
    def list_report_schedule_history(limit: int = Query(100, ge=1, le=200), user=Depends(get_current_user)):
        tid = _admin(user)
        with sqlite3.connect(str(database_path), timeout=10) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT id,schedule_id,recipient,frequency,period_start,period_end,attempted_at,status,error_message "
                "FROM report_schedule_runs WHERE tenant_id=? ORDER BY attempted_at DESC LIMIT ?",
                (tid, limit)).fetchall()
        return {"items": [dict(row) for row in rows]}

    @api.post("/schedules", status_code=201)
    def create_report_schedule(payload: ScheduleInput, user=Depends(get_current_user)):
        tid = _admin(user)
        now = datetime.now(timezone.utc)
        schedule_id = str(uuid.uuid4())
        nxt = next_occurrence(payload.frequency, payload.time_utc, now)
        with sqlite3.connect(str(database_path), timeout=10) as db:
            db.execute("INSERT INTO report_schedules(id,tenant_id,recipient,frequency,time_utc,enabled,created_at,next_run_at) VALUES(?,?,?,?,?,?,?,?)",
                       (schedule_id, tid, payload.recipient, payload.frequency, payload.time_utc, int(payload.enabled), now.isoformat(), nxt.isoformat()))
            db.execute("INSERT INTO report_schedule_options(schedule_id,tenant_id,attachment_format) VALUES(?,?,?)",
                       (schedule_id, tid, payload.attachment_format))
        return {"id": schedule_id, "recipient": payload.recipient, "frequency": payload.frequency,
                "time_utc": payload.time_utc, "enabled": payload.enabled, "attachment_format": payload.attachment_format,
                "next_run_at": nxt.isoformat()}

    @api.patch("/schedules/{schedule_id}")
    def update_report_schedule(schedule_id: str, payload: ScheduleUpdate, user=Depends(get_current_user)):
        tid = _admin(user)
        now = datetime.now(timezone.utc)
        with sqlite3.connect(str(database_path), timeout=10) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT s.id,s.recipient,s.frequency,s.time_utc,s.enabled,s.next_run_at,COALESCE(o.attachment_format,'csv') AS attachment_format FROM report_schedules s LEFT JOIN report_schedule_options o ON o.schedule_id=s.id AND o.tenant_id=s.tenant_id WHERE s.id=? AND s.tenant_id=?", (schedule_id, tid)).fetchone()
            if row is None:
                raise HTTPException(404, "Report schedule not found")
            next_run = row["next_run_at"]
            enabled = bool(row["enabled"]) if payload.enabled is None else payload.enabled
            attachment_format = payload.attachment_format or row["attachment_format"]
            if payload.enabled is True:
                try:
                    previous = datetime.fromisoformat(next_run)
                except (TypeError, ValueError):
                    previous = now
                if not row["enabled"] or previous <= now:
                    next_run = next_occurrence(row["frequency"], row["time_utc"], now).isoformat()
            db.execute("UPDATE report_schedules SET enabled=?,next_run_at=? WHERE id=? AND tenant_id=?", (int(enabled), next_run, schedule_id, tid))
            db.execute("INSERT INTO report_schedule_options(schedule_id,tenant_id,attachment_format) VALUES(?,?,?) ON CONFLICT(schedule_id) DO UPDATE SET attachment_format=excluded.attachment_format WHERE tenant_id=excluded.tenant_id",
                       (schedule_id, tid, attachment_format))
        return {"id": schedule_id, "recipient": row["recipient"], "frequency": row["frequency"],
                "time_utc": row["time_utc"], "enabled": enabled, "attachment_format": attachment_format,
                "next_run_at": next_run}

    @api.delete("/schedules/{schedule_id}", status_code=204)
    def delete_report_schedule(schedule_id: str, user=Depends(get_current_user)):
        tid = _admin(user)
        with sqlite3.connect(str(database_path), timeout=10) as db:
            changed = db.execute("DELETE FROM report_schedules WHERE id=? AND tenant_id=?", (schedule_id, tid)).rowcount
            if changed:
                db.execute("DELETE FROM report_schedule_options WHERE schedule_id=? AND tenant_id=?", (schedule_id, tid))
        if not changed:
            raise HTTPException(404, "Report schedule not found")

    def run_due_schedules(limit: int = 20):
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        now = datetime.now(timezone.utc)
        with sqlite3.connect(str(database_path), timeout=10) as db:
            db.row_factory = sqlite3.Row
            due = [dict(r) for r in db.execute("SELECT s.*,COALESCE(o.attachment_format,'csv') AS attachment_format FROM report_schedules s LEFT JOIN report_schedule_options o ON o.schedule_id=s.id AND o.tenant_id=s.tenant_id WHERE s.enabled=1 AND s.next_run_at<=? ORDER BY s.next_run_at LIMIT ?", (now.isoformat(), limit)).fetchall()]
        results = []
        for item in due:
            # Claim the schedule before generating/sending to prevent concurrent workers duplicating mail.
            claimed_next = (now + timedelta(minutes=10)).isoformat()
            with sqlite3.connect(str(database_path), timeout=10) as db:
                claimed = db.execute("UPDATE report_schedules SET next_run_at=? WHERE id=? AND enabled=1 AND next_run_at=?",
                                     (claimed_next, item["id"], item["next_run_at"])).rowcount
            if not claimed:
                continue
            start = end = None
            run_id = str(uuid.uuid4())
            try:
                today = now.date()
                if item["frequency"] == "daily":
                    end = today - timedelta(days=1); start = end
                elif item["frequency"] == "weekly":
                    end = today - timedelta(days=1); start = end - timedelta(days=6)
                else:
                    first = today.replace(day=1); end = first - timedelta(days=1); start = end.replace(day=1)
                data = generate(item["tenant_id"], start.isoformat(), end.isoformat())
                smtp_host, sender = os.getenv("NETCONTROL_SMTP_HOST", ""), os.getenv("NETCONTROL_SMTP_FROM", "")
                if not smtp_host or not sender:
                    raise RuntimeError("SMTP is not configured (NETCONTROL_SMTP_HOST / NETCONTROL_SMTP_FROM)")
                message = EmailMessage()
                message["From"], message["To"] = sender, item["recipient"]
                message["Subject"] = f"NETCONTROL — Rapport {item['frequency']} ({start.isoformat()} au {end.isoformat()})"
                routers = data["network"]["routers"]
                sales = data["hotspot"].get("sales", [])
                body = ["Votre rapport NETCONTROL est prêt.", f"Période : {start.isoformat()} au {end.isoformat()}",
                        f"Routeurs avec mesures : {len(routers)}", f"Ventes Hotspot agrégées : {len(sales)} lignes",
                        "La pièce jointe CSV contient le trafic et la disponibilité par routeur."]
                message.set_content("\n".join(body))
                output = io.StringIO(); writer = csv.writer(output)
                writer.writerow(["router_id", "router_name", "bytes_total", "gigabytes", "availability_percent", "online_samples", "offline_samples"])
                def csv_safe(value):
                    text = str(value) if value is not None else ""
                    return "'" + text if text.startswith(("=", "+", "-", "@", "\\t", "\\r")) else text
                for row in routers:
                    writer.writerow([csv_safe(row["router_id"]), csv_safe(row["router_name"]), row["bytes_total"], row["gigabytes"], row.get("availability_percent"), row["online_samples"], row["offline_samples"]])
                attachment_format = item.get("attachment_format", "csv")
                if attachment_format in {"csv", "all"}:
                    message.add_attachment(output.getvalue().encode("utf-8-sig"), maintype="text", subtype="csv", filename=f"netcontrol-{start.isoformat()}-{end.isoformat()}.csv")
                if attachment_format in {"pdf", "all"}:
                    message.add_attachment(_scheduled_pdf(data), maintype="application", subtype="pdf",
                                           filename=f"netcontrol-{start.isoformat()}-{end.isoformat()}.pdf")
                if attachment_format in {"xlsx", "all"}:
                    message.add_attachment(_scheduled_xlsx(data), maintype="application",
                                           subtype="vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                           filename=f"netcontrol-{start.isoformat()}-{end.isoformat()}.xlsx")
                port = int(os.getenv("NETCONTROL_SMTP_PORT", "587")); timeout = float(os.getenv("NETCONTROL_SMTP_TIMEOUT", "10"))
                if os.getenv("NETCONTROL_SMTP_SSL", "false").lower() == "true":
                    with smtplib.SMTP_SSL(smtp_host, port, timeout=timeout) as smtp:
                        username, password = os.getenv("NETCONTROL_SMTP_USER", ""), os.getenv("NETCONTROL_SMTP_PASSWORD", "")
                        if username: smtp.login(username, password)
                        smtp.send_message(message)
                else:
                    with smtplib.SMTP(smtp_host, port, timeout=timeout) as smtp:
                        smtp.ehlo()
                        if os.getenv("NETCONTROL_SMTP_STARTTLS", "true").lower() == "true": smtp.starttls(); smtp.ehlo()
                        username, password = os.getenv("NETCONTROL_SMTP_USER", ""), os.getenv("NETCONTROL_SMTP_PASSWORD", "")
                        if username: smtp.login(username, password)
                        smtp.send_message(message)
                next_run = next_occurrence(item["frequency"], item["time_utc"], now + timedelta(minutes=10))
                with sqlite3.connect(str(database_path), timeout=10) as db:
                    db.execute("UPDATE report_schedules SET last_run_at=?,next_run_at=? WHERE id=?", (now.isoformat(), next_run.isoformat(), item["id"]))
                    db.execute("INSERT INTO report_schedule_runs(id,tenant_id,schedule_id,recipient,frequency,period_start,period_end,attempted_at,status,error_message) VALUES(?,?,?,?,?,?,?,?,?,NULL)",
                               (run_id, item["tenant_id"], item["id"], item["recipient"], item["frequency"], start.isoformat(), end.isoformat(), now.isoformat(), "sent"))
                    db.execute("DELETE FROM report_schedule_runs WHERE tenant_id=? AND id NOT IN (SELECT id FROM report_schedule_runs WHERE tenant_id=? ORDER BY attempted_at DESC LIMIT 500)", (item["tenant_id"], item["tenant_id"]))
                results.append({"id": item["id"], "status": "sent"})
            except Exception as exc:
                retry = (now + timedelta(hours=1)).isoformat()
                error_message = str(exc)[:300]
                with sqlite3.connect(str(database_path), timeout=10) as db:
                    db.execute("UPDATE report_schedules SET next_run_at=? WHERE id=?", (retry, item["id"]))
                    db.execute("INSERT INTO report_schedule_runs(id,tenant_id,schedule_id,recipient,frequency,period_start,period_end,attempted_at,status,error_message) VALUES(?,?,?,?,?,?,?,?,?,?)",
                               (run_id, item["tenant_id"], item["id"], item["recipient"], item["frequency"], start.isoformat() if start else None, end.isoformat() if end else None, now.isoformat(), "error", error_message))
                    db.execute("DELETE FROM report_schedule_runs WHERE tenant_id=? AND id NOT IN (SELECT id FROM report_schedule_runs WHERE tenant_id=? ORDER BY attempted_at DESC LIMIT 500)", (item["tenant_id"], item["tenant_id"]))
                results.append({"id": item["id"], "status": "error", "error": error_message})
        return {"checked": len(due), "results": results}

    api.run_due_schedules = run_due_schedules
    return api
