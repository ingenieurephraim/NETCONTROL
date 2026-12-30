"""Tenant-scoped router registry with encrypted credentials and durable audit."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken


class SecretConfigurationError(RuntimeError):
    pass


class RouterNotFound(LookupError):
    pass


class RouterRegistry:
    """Small SQLite registry; suitable for a single API instance or local agent.

    Supply a stable Fernet key through NETCONTROL_ENCRYPTION_KEY. Never generate
    a new key at startup: losing it makes stored router credentials unrecoverable.
    """
    def __init__(self, database_path: str | Path, encryption_key: str | bytes | None = None):
        key = encryption_key or os.getenv("NETCONTROL_ENCRYPTION_KEY")
        if not key:
            raise SecretConfigurationError("NETCONTROL_ENCRYPTION_KEY is required")
        if isinstance(key, str):
            key = key.encode("ascii")
        try:
            self._fernet = Fernet(key)
        except (ValueError, TypeError) as exc:
            raise SecretConfigurationError("NETCONTROL_ENCRYPTION_KEY must be a valid Fernet key") from exc
        self.database_path = str(database_path)
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._initialize()

    def _connect(self):
        db = sqlite3.connect(self.database_path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def _initialize(self):
        with self._connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS routers (
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL,
              host TEXT NOT NULL, port INTEGER NOT NULL, username TEXT NOT NULL,
              encrypted_password BLOB NOT NULL, tls_ca_file TEXT, site_id TEXT,
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
              UNIQUE(tenant_id, name), UNIQUE(tenant_id, host, port)
            );
            CREATE INDEX IF NOT EXISTS ix_routers_tenant ON routers(tenant_id);
            CREATE TABLE IF NOT EXISTS command_audit (
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
              router_id TEXT NOT NULL, actor_id TEXT, action TEXT NOT NULL,
              target TEXT, success INTEGER NOT NULL, detail TEXT NOT NULL,
              created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_audit_tenant_router
              ON command_audit(tenant_id, router_id, id DESC);
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(routers)")}
            if "site_id" not in columns:
                db.execute("ALTER TABLE routers ADD COLUMN site_id TEXT")

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).isoformat()

    def _public(self, row):
        return {k: row[k] for k in ("id", "tenant_id", "name", "host", "port", "username", "tls_ca_file", "site_id", "created_at", "updated_at")}

    def create_router(self, *, tenant_id: str, name: str, host: str, port: int,
                      username: str, password: str, tls_ca_file: str | None = None) -> dict[str, Any]:
        if not all(isinstance(x, str) and x.strip() for x in (tenant_id, name, host, username, password)):
            raise ValueError("tenant, name, host, username and password are required")
        if not (1 <= int(port) <= 65535):
            raise ValueError("port must be between 1 and 65535")
        rid, now = str(uuid.uuid4()), self._now()
        encrypted = self._fernet.encrypt(password.encode("utf-8"))
        try:
            with self._lock, self._connect() as db:
                db.execute("""INSERT INTO routers(id,tenant_id,name,host,port,username,encrypted_password,tls_ca_file,site_id,created_at,updated_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (rid, tenant_id, name.strip(), host.strip(), int(port), username.strip(), encrypted, tls_ca_file, None, now, now))
                row = db.execute("SELECT * FROM routers WHERE id=?", (rid,)).fetchone()
            return self._public(row)
        except sqlite3.IntegrityError as exc:
            raise ValueError("A router with this name or host/port already exists in this tenant") from exc

    def list_tenant_ids(self) -> list[str]:
        """Tenant identifiers for trusted background workers only; never expose publicly."""
        with self._connect() as db:
            rows = db.execute("SELECT DISTINCT tenant_id FROM routers ORDER BY tenant_id").fetchall()
        return [str(r[0]) for r in rows]

    def list_routers(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute("SELECT * FROM routers WHERE tenant_id=? ORDER BY name", (tenant_id,)).fetchall()
        return [self._public(r) for r in rows]

    def get_router(self, tenant_id: str, router_id: str, *, include_secret: bool = False) -> dict[str, Any]:
        with self._connect() as db:
            row = db.execute("SELECT * FROM routers WHERE tenant_id=? AND id=?", (tenant_id, router_id)).fetchone()
        if row is None:
            raise RouterNotFound(router_id)
        result = self._public(row)
        if include_secret:
            try:
                result["password"] = self._fernet.decrypt(row["encrypted_password"]).decode("utf-8")
            except InvalidToken as exc:
                raise SecretConfigurationError("Unable to decrypt router credential; check encryption key") from exc
        return result

    def assign_site(self, tenant_id: str, router_id: str, site_id: str | None) -> dict[str, Any]:
        """Assign a router to a tenant-owned site ID after the API validates ownership."""
        with self._lock, self._connect() as db:
            cur = db.execute("UPDATE routers SET site_id=?,updated_at=? WHERE tenant_id=? AND id=?",
                             (site_id, self._now(), tenant_id, router_id))
            if cur.rowcount != 1:
                raise RouterNotFound(router_id)
        return self.get_router(tenant_id, router_id)

    def delete_router(self, tenant_id: str, router_id: str) -> bool:
        with self._lock, self._connect() as db:
            cur = db.execute("DELETE FROM routers WHERE tenant_id=? AND id=?", (tenant_id, router_id))
            return cur.rowcount == 1

    def record_audit(self, *, tenant_id: str, router_id: str, actor_id: str | None,
                     action: str, target: str | None, success: bool, detail: str = "") -> int:
        # Prevent accidental persistence of credentials in audit detail.
        safe_detail = str(detail).replace("\n", " ")[:500]
        with self._connect() as db:
            cur = db.execute("""INSERT INTO command_audit
              (tenant_id,router_id,actor_id,action,target,success,detail,created_at)
              VALUES (?,?,?,?,?,?,?,?)""",
              (tenant_id, router_id, actor_id, action[:100], target[:100] if target else None,
               int(success), safe_detail, self._now()))
            return int(cur.lastrowid)

    def list_audit(self, tenant_id: str, router_id: str, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._connect() as db:
            rows = db.execute("""SELECT id,tenant_id,router_id,actor_id,action,target,success,detail,created_at
              FROM command_audit WHERE tenant_id=? AND router_id=? ORDER BY id DESC LIMIT ?""",
              (tenant_id, router_id, limit)).fetchall()
        return [dict(r) for r in rows]
