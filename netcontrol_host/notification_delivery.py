"""Tenant-scoped notification delivery outbox with SMTP, Telegram and WhatsApp transports."""
from __future__ import annotations

import json
import os
import smtplib
import sqlite3
import ssl
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Callable

CHANNELS = {"email", "telegram", "whatsapp"}


def _now():
    return datetime.now(timezone.utc)


class DeliveryOutbox:
    def __init__(self, database: str):
        self.database = str(database)
        with sqlite3.connect(self.database, timeout=10) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS notification_delivery_outbox(
                id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, channel TEXT NOT NULL,
                recipient TEXT NOT NULL, subject TEXT NOT NULL, message TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL, next_attempt_at TEXT NOT NULL,
                sent_at TEXT, last_error TEXT NOT NULL DEFAULT '')""")
            db.execute("CREATE INDEX IF NOT EXISTS ix_notification_outbox_due ON notification_delivery_outbox(status,next_attempt_at)")
            db.execute("CREATE INDEX IF NOT EXISTS ix_notification_outbox_tenant ON notification_delivery_outbox(tenant_id,created_at DESC)")
            db.executescript("""
            CREATE TABLE IF NOT EXISTS notification_delivery_rules(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, category TEXT NOT NULL,
              channel TEXT NOT NULL, recipient TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
              UNIQUE(tenant_id,category,channel,recipient));
            CREATE INDEX IF NOT EXISTS ix_notification_delivery_rules_tenant
              ON notification_delivery_rules(tenant_id,category,enabled);
            CREATE TABLE IF NOT EXISTS notification_delivery_automation_seen(
              rule_id TEXT NOT NULL, source TEXT NOT NULL, source_id TEXT NOT NULL,
              queued_at TEXT NOT NULL, PRIMARY KEY(rule_id,source,source_id));
            """)

    def enqueue(self, tenant_id: str, channel: str, recipient: str, subject: str, message: str):
        if channel not in CHANNELS:
            raise ValueError("Unsupported delivery channel")
        recipient = recipient.strip()
        if not recipient or len(recipient) > 320:
            raise ValueError("Recipient is required and must be at most 320 characters")
        if not subject.strip() or len(subject) > 200:
            raise ValueError("Subject is required and must be at most 200 characters")
        if not message.strip() or len(message) > 10000:
            raise ValueError("Message is required and must be at most 10000 characters")
        now = _now().isoformat()
        item_id = str(uuid.uuid4())
        with sqlite3.connect(self.database, timeout=10) as db:
            db.execute("""INSERT INTO notification_delivery_outbox
                (id,tenant_id,channel,recipient,subject,message,status,attempts,created_at,next_attempt_at)
                VALUES(?,?,?,?,?,?,'pending',0,?,?)""",
                (item_id, tenant_id, channel, recipient, subject.strip(), message.strip(), now, now))
        return {"id": item_id, "status": "pending", "channel": channel, "created_at": now}

    def list(self, tenant_id: str, limit: int = 50):
        if not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        with sqlite3.connect(self.database, timeout=5) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("""SELECT id,channel,recipient,subject,status,attempts,created_at,sent_at,last_error
                FROM notification_delivery_outbox WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?""",
                (tenant_id, limit)).fetchall()
        return [dict(r) for r in rows]


    def list_rules(self, tenant_id: str):
        with sqlite3.connect(self.database, timeout=5) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("""SELECT id,category,channel,recipient,enabled,created_at,updated_at
                FROM notification_delivery_rules WHERE tenant_id=? ORDER BY category,channel,recipient""", (tenant_id,)).fetchall()
        return [dict(r) for r in rows]

    def create_rule(self, tenant_id: str, category: str, channel: str, recipient: str, enabled: bool = True):
        categories = {"network", "agent", "billing", "hotspot"}
        if category not in categories:
            raise ValueError("Unsupported notification category")
        if channel not in CHANNELS:
            raise ValueError("Unsupported delivery channel")
        recipient = recipient.strip()
        if not recipient or len(recipient) > 320:
            raise ValueError("Recipient is required and must be at most 320 characters")
        now, rule_id = _now().isoformat(), str(uuid.uuid4())
        with sqlite3.connect(self.database, timeout=10) as db:
            existing = db.execute("SELECT id FROM notification_delivery_rules WHERE tenant_id=? AND category=? AND channel=? AND recipient=?",
                                  (tenant_id, category, channel, recipient)).fetchone()
            if existing:
                db.execute("UPDATE notification_delivery_rules SET enabled=?,updated_at=? WHERE id=?",
                           (int(enabled), now, existing[0]))
                rule_id = existing[0]
            else:
                db.execute("INSERT INTO notification_delivery_rules(id,tenant_id,category,channel,recipient,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                           (rule_id, tenant_id, category, channel, recipient, int(enabled), now, now))
        return next(x for x in self.list_rules(tenant_id) if x["id"] == rule_id)

    def delete_rule(self, tenant_id: str, rule_id: str):
        with sqlite3.connect(self.database, timeout=10) as db:
            return db.execute("DELETE FROM notification_delivery_rules WHERE id=? AND tenant_id=?", (rule_id, tenant_id)).rowcount == 1

    def automate_events(self, auth_database: str, network_database: str, limit_per_rule: int = 100):
        """Route newly observed in-app events to enabled tenant delivery rules exactly once."""
        if not 1 <= limit_per_rule <= 500:
            raise ValueError("limit_per_rule must be between 1 and 500")
        sources = {
            "network": (network_database, "SELECT id,router_id AS resource_id,message,created_at FROM monitoring_alert_events WHERE tenant_id=? AND created_at>=? ORDER BY created_at,id LIMIT ?"),
            "agent": (auth_database, "SELECT id,title AS resource_id,message,created_at FROM alerts WHERE tenant_id=? AND created_at>=? ORDER BY created_at,id LIMIT ?"),
            "billing": (auth_database, "SELECT id,event_type AS resource_id,message,created_at FROM saas_lifecycle_events WHERE tenant_id=? AND created_at>=? ORDER BY created_at,id LIMIT ?"),
            "hotspot": (network_database, "SELECT id,resource_type || ':' || resource_id AS resource_id,action AS message,occurred_at AS created_at FROM hotspot_audit_events WHERE tenant_id=? AND occurred_at>=? ORDER BY occurred_at,id LIMIT ?"),
        }
        with sqlite3.connect(self.database, timeout=10) as db:
            db.row_factory = sqlite3.Row
            rules = [dict(r) for r in db.execute("SELECT * FROM notification_delivery_rules WHERE enabled=1 ORDER BY created_at,id").fetchall()]
        queued = 0
        for rule in rules:
            source = rule["category"]
            if source not in sources:
                continue
            path, sql = sources[source]
            try:
                with sqlite3.connect(path, timeout=5) as source_db:
                    source_db.row_factory = sqlite3.Row
                    events = [dict(r) for r in source_db.execute(sql, (rule["tenant_id"], rule["created_at"], limit_per_rule)).fetchall()]
            except sqlite3.OperationalError as exc:
                if "no such table" in str(exc).lower():
                    continue
                raise
            for event in events:
                event_id = str(event["id"])
                now = _now().isoformat()
                subject = f"NETCONTROL · {source} · {event.get('resource_id') or event_id}"
                message = str(event.get("message") or "Nouvel événement NETCONTROL")[:10000]
                with sqlite3.connect(self.database, timeout=10) as db:
                    try:
                        db.execute("BEGIN IMMEDIATE")
                        inserted = db.execute("INSERT OR IGNORE INTO notification_delivery_automation_seen(rule_id,source,source_id,queued_at) VALUES(?,?,?,?)",
                                              (rule["id"], source, event_id, now)).rowcount
                        if inserted:
                            db.execute("INSERT INTO notification_delivery_outbox(id,tenant_id,channel,recipient,subject,message,status,attempts,created_at,next_attempt_at) VALUES(?,?,?,?,?,?,'pending',0,?,?)",
                                       (str(uuid.uuid4()), rule["tenant_id"], rule["channel"], rule["recipient"], subject, message, now, now))
                            queued += 1
                        db.commit()
                    except Exception:
                        db.rollback()
                        raise
        return {"queued": queued, "rules_checked": len(rules)}

    def _send(self, row):
        channel = row["channel"]
        if channel == "email":
            host, sender = os.getenv("NETCONTROL_SMTP_HOST", ""), os.getenv("NETCONTROL_SMTP_FROM", "")
            if not host or not sender:
                raise RuntimeError("SMTP is not configured")
            port = int(os.getenv("NETCONTROL_SMTP_PORT", "587"))
            msg = EmailMessage()
            msg["From"], msg["To"], msg["Subject"] = sender, row["recipient"], row["subject"]
            msg.set_content(row["message"])
            timeout = float(os.getenv("NETCONTROL_SMTP_TIMEOUT", "10"))
            if os.getenv("NETCONTROL_SMTP_SSL", "false").lower() == "true":
                with smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context()) as smtp:
                    self._smtp_auth(smtp)
                    smtp.send_message(msg)
            else:
                with smtplib.SMTP(host, port, timeout=timeout) as smtp:
                    smtp.ehlo()
                    if os.getenv("NETCONTROL_SMTP_STARTTLS", "true").lower() == "true":
                        smtp.starttls(context=ssl.create_default_context())
                        smtp.ehlo()
                    self._smtp_auth(smtp)
                    smtp.send_message(msg)
            return
        if channel == "telegram":
            token = os.getenv("NETCONTROL_TELEGRAM_BOT_TOKEN", "")
            if not token:
                raise RuntimeError("Telegram is not configured")
            url = f"https://api.telegram.org/bot{token}/sendMessage"
            payload = urllib.parse.urlencode({"chat_id": row["recipient"], "text": f"{row['subject']}\n\n{row['message']}"}).encode()
            self._post(url, payload)
            return
        if channel == "whatsapp":
            token = os.getenv("NETCONTROL_WHATSAPP_TOKEN", "")
            phone_id = os.getenv("NETCONTROL_WHATSAPP_PHONE_NUMBER_ID", "")
            version = os.getenv("NETCONTROL_WHATSAPP_API_VERSION", "v21.0")
            if not token or not phone_id:
                raise RuntimeError("WhatsApp Business is not configured")
            payload = json.dumps({"messaging_product": "whatsapp", "to": row["recipient"],
                "type": "text", "text": {"preview_url": False, "body": f"{row['subject']}\n\n{row['message']}"}}).encode()
            self._post(f"https://graph.facebook.com/{version}/{phone_id}/messages", payload,
                       {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
            return
        raise RuntimeError("Unsupported delivery channel")

    @staticmethod
    def _smtp_auth(smtp):
        username, password = os.getenv("NETCONTROL_SMTP_USER", ""), os.getenv("NETCONTROL_SMTP_PASSWORD", "")
        if username:
            smtp.login(username, password)

    @staticmethod
    def _post(url, payload, headers=None):
        request = urllib.request.Request(url, data=payload, headers=headers or {}, method="POST")
        with urllib.request.urlopen(request, timeout=15) as response:
            if response.status < 200 or response.status >= 300:
                raise RuntimeError(f"Provider returned HTTP {response.status}")
            data = response.read(65536)
            if not data:
                raise RuntimeError("Provider returned an empty response")
            try:
                parsed = json.loads(data)
                if parsed.get("ok") is False or parsed.get("error"):
                    raise RuntimeError("Provider rejected the notification")
            except json.JSONDecodeError:
                pass

    def dispatch_due(self, limit: int = 20, sender: Callable | None = None):
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        sender = sender or self._send
        now = _now()
        with sqlite3.connect(self.database, timeout=10) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("""SELECT * FROM notification_delivery_outbox
                WHERE status IN ('pending','retry') AND next_attempt_at<=?
                ORDER BY created_at LIMIT ?""", (now.isoformat(), limit)).fetchall()
        results = []
        for row in rows:
            # Atomically claim a row so concurrent workers cannot send it twice.
            with sqlite3.connect(self.database, timeout=10) as db:
                claimed = db.execute("UPDATE notification_delivery_outbox SET status='sending' WHERE id=? AND status IN ('pending','retry')",
                                     (row["id"],)).rowcount
            if not claimed:
                continue
            try:
                sender(dict(row))
                with sqlite3.connect(self.database, timeout=10) as db:
                    db.execute("UPDATE notification_delivery_outbox SET status='sent',sent_at=?,last_error='' WHERE id=? AND status='sending'",
                               (_now().isoformat(), row["id"]))
                results.append({"id": row["id"], "status": "sent"})
            except Exception as exc:
                attempts = int(row["attempts"]) + 1
                status = "failed" if attempts >= 5 else "retry"
                delay = min(3600, 30 * (2 ** (attempts - 1)))
                next_at = (_now() + timedelta(seconds=delay)).isoformat()
                # Store only the exception class: provider errors can contain tokens or URLs.
                error = type(exc).__name__[:80]
                with sqlite3.connect(self.database, timeout=10) as db:
                    db.execute("UPDATE notification_delivery_outbox SET status=?,attempts=?,next_attempt_at=?,last_error=? WHERE id=? AND status='sending'",
                               (status, attempts, next_at, error, row["id"]))
                results.append({"id": row["id"], "status": status, "attempts": attempts})
        return {"processed": len(results), "results": results}

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field


class DeliveryRuleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    category: str = Field(min_length=1, max_length=32)
    channel: str = Field(min_length=1, max_length=16)
    recipient: str = Field(min_length=1, max_length=320)
    enabled: bool = True


class DeliveryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    channel: str = Field(min_length=1, max_length=16)
    recipient: str = Field(min_length=1, max_length=320)
    subject: str = Field(min_length=1, max_length=200)
    message: str = Field(min_length=1, max_length=10000)


def build_delivery_router(outbox: DeliveryOutbox, get_current_user):
    router = APIRouter()

    def require_admin(user):
        if user.get("role") not in {"owner", "admin"}:
            raise HTTPException(403, "Administrator role required")

    @router.post("/notifications/deliveries", status_code=202)
    def enqueue_delivery(body: DeliveryInput, user=Depends(get_current_user)):
        require_admin(user)
        try:
            return outbox.enqueue(user["tenant_id"], body.channel, body.recipient, body.subject, body.message)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @router.get("/notifications/deliveries")
    def list_deliveries(limit: int = Query(default=50, ge=1, le=200), user=Depends(get_current_user)):
        require_admin(user)
        return {"items": outbox.list(user["tenant_id"], limit)}

    @router.get("/notifications/delivery-rules")
    def list_delivery_rules(user=Depends(get_current_user)):
        require_admin(user)
        return {"items": outbox.list_rules(user["tenant_id"])}

    @router.post("/notifications/delivery-rules", status_code=201)
    def create_delivery_rule(body: DeliveryRuleInput, user=Depends(get_current_user)):
        require_admin(user)
        try:
            return outbox.create_rule(user["tenant_id"], body.category, body.channel, body.recipient, body.enabled)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @router.delete("/notifications/delivery-rules/{rule_id}", status_code=204)
    def delete_delivery_rule(rule_id: str, user=Depends(get_current_user)):
        require_admin(user)
        if not outbox.delete_rule(user["tenant_id"], rule_id):
            raise HTTPException(404, "Delivery rule not found")

    return router
