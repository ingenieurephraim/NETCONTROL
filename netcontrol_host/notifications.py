"""Tenant-scoped in-app notification center with per-user read state/preferences."""
from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

CATEGORIES = {"network", "agent", "billing", "hotspot"}


class PreferenceInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    category: str = Field(min_length=1, max_length=32)
    enabled: bool


class NotificationCenter:
    def __init__(self, auth_db: str, network_db: str):
        self.auth_db, self.network_db = str(auth_db), str(network_db)
        with sqlite3.connect(self.auth_db) as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS notification_receipts(
              user_id TEXT NOT NULL, source TEXT NOT NULL, source_id TEXT NOT NULL,
              read_at TEXT NOT NULL, PRIMARY KEY(user_id,source,source_id));
            CREATE TABLE IF NOT EXISTS notification_preferences(
              user_id TEXT NOT NULL, category TEXT NOT NULL, enabled INTEGER NOT NULL,
              updated_at TEXT NOT NULL, PRIMARY KEY(user_id,category));
            """)

    @staticmethod
    def _rows(path, sql, params):
        try:
            with sqlite3.connect(path, timeout=5) as db:
                db.row_factory = sqlite3.Row
                return [dict(r) for r in db.execute(sql, params).fetchall()]
        except sqlite3.OperationalError as exc:
            # A feature database may not yet have been initialized on a fresh install.
            if "no such table" in str(exc).lower():
                return []
            raise

    def preferences(self, user_id: str) -> dict[str, bool]:
        rows = self._rows(self.auth_db,
            "SELECT category,enabled FROM notification_preferences WHERE user_id=?", (user_id,))
        return {c: True for c in CATEGORIES} | {r["category"]: bool(r["enabled"]) for r in rows}

    def set_preference(self, user_id: str, category: str, enabled: bool):
        if category not in CATEGORIES:
            raise ValueError("Unsupported notification category")
        now = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(self.auth_db, timeout=5) as db:
            db.execute("""INSERT INTO notification_preferences(user_id,category,enabled,updated_at)
              VALUES(?,?,?,?) ON CONFLICT(user_id,category) DO UPDATE SET
              enabled=excluded.enabled,updated_at=excluded.updated_at""",
              (user_id, category, int(enabled), now))
        return {"category": category, "enabled": bool(enabled), "updated_at": now}

    def mark_read(self, user_id: str, source: str, source_id: str):
        if source not in {"network", "agent", "billing", "hotspot"}:
            raise ValueError("Unsupported notification source")
        # Confirm that the event belongs to the user's tenant before recording a receipt.
        return source, source_id

    def list(self, tenant_id: str, user_id: str, limit: int = 100):
        if not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        items = []
        for r in self._rows(self.network_db,
            "SELECT id,router_id,metric,message,created_at FROM monitoring_alert_events WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
            (tenant_id, limit)):
            items.append({"id": str(r["id"]), "source": "network", "category": "network",
                "severity": "warning", "title": "Alerte réseau", "message": r["message"],
                "resource_id": r["router_id"], "created_at": r["created_at"]})
        for r in self._rows(self.auth_db,
            "SELECT id,category,severity,title,message,status,created_at FROM alerts WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?",
            (tenant_id, limit)):
            items.append({"id": r["id"], "source": "agent", "category": "agent",
                "severity": r["severity"], "title": r["title"], "message": r["message"],
                "status": r["status"], "created_at": r["created_at"]})
        for r in self._rows(self.auth_db,
            "SELECT id,event_type,message,created_at,period_end FROM saas_lifecycle_events WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?",
            (tenant_id, limit)):
            items.append({"id": r["id"], "source": "billing", "category": "billing",
                "severity": "warning" if r["event_type"] in {"past_due", "suspended"} else "info",
                "title": r["event_type"], "message": r["message"],
                "created_at": r["created_at"], "period_end": r["period_end"]})
        for r in self._rows(self.network_db,
            "SELECT id,actor,action,resource_type,resource_id,occurred_at FROM hotspot_audit_events WHERE tenant_id=? ORDER BY occurred_at DESC LIMIT ?",
            (tenant_id, limit)):
            items.append({"id": r["id"], "source": "hotspot", "category": "hotspot",
                "severity": "info", "title": r["action"],
                "message": f"{r['resource_type']} · {r['resource_id']} · {r['actor']}",
                "created_at": r["occurred_at"]})
        prefs = self.preferences(user_id)
        items = [x for x in items if prefs.get(x["category"], True)]
        items.sort(key=lambda x: x.get("created_at") or "", reverse=True)
        items = items[:limit]
        receipts = self._rows(self.auth_db,
            "SELECT source,source_id,read_at FROM notification_receipts WHERE user_id=?", (user_id,))
        read = {(r["source"], r["source_id"]): r["read_at"] for r in receipts}
        for item in items:
            item["read_at"] = read.get((item["source"], item["id"]))
            item["is_read"] = item["read_at"] is not None
        return {"items": items, "unread_count": sum(not x["is_read"] for x in items),
                "preferences": prefs, "limit": limit}

    def mark_read_for_tenant(self, tenant_id: str, user_id: str, source: str, source_id: str):
        tables = {
            "network": (self.network_db, "SELECT 1 FROM monitoring_alert_events WHERE id=? AND tenant_id=?"),
            "agent": (self.auth_db, "SELECT 1 FROM alerts WHERE id=? AND tenant_id=?"),
            "billing": (self.auth_db, "SELECT 1 FROM saas_lifecycle_events WHERE id=? AND tenant_id=?"),
            "hotspot": (self.network_db, "SELECT 1 FROM hotspot_audit_events WHERE id=? AND tenant_id=?"),
        }
        if source not in tables:
            raise ValueError("Unsupported notification source")
        path, sql = tables[source]
        if not self._rows(path, sql, (source_id, tenant_id)):
            raise LookupError("Notification not found")
        now = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(self.auth_db, timeout=5) as db:
            db.execute("INSERT OR IGNORE INTO notification_receipts(user_id,source,source_id,read_at) VALUES(?,?,?,?)",
                       (user_id, source, source_id, now))
        return {"source": source, "id": source_id, "is_read": True, "read_at": now}


def build_notification_router(center: NotificationCenter, get_current_user):
    router = APIRouter()

    @router.get("/notifications")
    def list_notifications(limit: int = Query(default=100, ge=1, le=200), user=Depends(get_current_user)):
        try:
            return center.list(user["tenant_id"], user["id"], limit)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @router.patch("/notifications/{source}/{notification_id}/read")
    def mark_notification_read(source: str, notification_id: str, user=Depends(get_current_user)):
        try:
            return center.mark_read_for_tenant(user["tenant_id"], user["id"], source, notification_id)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        except LookupError as exc:
            raise HTTPException(404, "Notification not found") from exc

    @router.put("/notifications/preferences")
    def update_notification_preference(body: PreferenceInput, user=Depends(get_current_user)):
        try:
            return center.set_preference(user["id"], body.category, body.enabled)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    return router
