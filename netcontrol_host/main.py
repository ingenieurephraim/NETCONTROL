"""NETCONTROL host application: tenant auth + MikroTik modules.

Bootstrap an owner with NETCONTROL_BOOTSTRAP_EMAIL and
NETCONTROL_BOOTSTRAP_PASSWORD. Set stable NETCONTROL_AUTH_SECRET and
NETCONTROL_ENCRYPTION_KEY before production use.
"""
from __future__ import annotations
import base64, hashlib, hmac, json, os, secrets, sqlite3, time, uuid, smtplib
from datetime import datetime, timezone, timedelta
from email.message import EmailMessage
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator

from netcontrol_mikrotik.api import build_routeros_router
from netcontrol_mikrotik.dashboard_api import build_dashboard_router
from netcontrol_mikrotik.devices import DeviceInventoryStore
from netcontrol_mikrotik.management_api import build_router_management_router
from netcontrol_mikrotik.monitoring import MonitoringStore
from netcontrol_mikrotik.monitoring_api import build_monitoring_router
from netcontrol_mikrotik.registry import RouterRegistry, RouterNotFound
from netcontrol_mikrotik.traffic import TrafficAlertStore
from netcontrol_mikrotik.connector import MikroTikConnector, RouterOSConfig
from netcontrol_mikrotik.monitoring_service import MonitoringWorker
from netcontrol_mikrotik.qos_schedule import QosScheduleStore, QosScheduleWorker, build_qos_schedule_router
from netcontrol_hotspot.store import HotspotStore
from netcontrol_hotspot.gateways import PaymentProviderConfigStore, RestPaymentGateway, GatewayError, GatewayNotConfigured
from netcontrol_hotspot.payments import SUPPORTED_PROVIDERS, parse_webhook, verify_webhook_signature
from netcontrol_hotspot.api import build_hotspot_router
from netcontrol_host.agents import init_agent_db, build_agent_router, sweep_agent_status_db
from netcontrol_host.postgres_auth import PostgresAuthRepository
from netcontrol_host.rbac import (ROLE_PERMISSIONS, can_assign_role, has_permission, role_catalog)
from netcontrol_host.notifications import NotificationCenter, build_notification_router
from netcontrol_host.notification_delivery import DeliveryOutbox, build_delivery_router
from netcontrol_host.reports import build_reports_router

ROOT = Path(__file__).resolve().parents[1]
DATA = Path(os.getenv("NETCONTROL_DATA_DIR", "/var/lib/netcontrol"))
DATA.mkdir(parents=True, exist_ok=True)
AUTH_DB = DATA / "auth.sqlite3"
DB_PATH = str(DATA / "network.sqlite3")
AUTH_SECRET = os.getenv("NETCONTROL_AUTH_SECRET", "")
if len(AUTH_SECRET) < 32:
    raise RuntimeError("NETCONTROL_AUTH_SECRET must be configured with at least 32 characters")
TOKEN_TTL = int(os.getenv("NETCONTROL_TOKEN_TTL", "28800"))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def _token(payload: dict[str, Any]) -> str:
    body = _b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64(hmac.new(AUTH_SECRET.encode(), body.encode(), hashlib.sha256).digest())
    return body + "." + sig

def _decode(token: str) -> dict[str, Any]:
    try:
        body, sig = token.split(".", 1)
        expected = _b64(hmac.new(AUTH_SECRET.encode(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected): raise ValueError
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if int(payload["exp"]) < int(time.time()): raise ValueError
        return payload
    except Exception as exc:
        raise HTTPException(401, "Invalid or expired access token") from exc

def _db():
    db = sqlite3.connect(AUTH_DB, timeout=10); db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db

def _password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return _b64(salt) + "$" + _b64(digest)

def _password_ok(password: str, encoded: str) -> bool:
    try:
        salt_s, digest_s = encoded.split("$", 1)
        salt = base64.urlsafe_b64decode(salt_s + "=" * (-len(salt_s) % 4))
        expected = base64.urlsafe_b64decode(digest_s + "=" * (-len(digest_s) % 4))
        actual = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False

with _db() as db:
    db.executescript("""
    CREATE TABLE IF NOT EXISTS tenants(id TEXT PRIMARY KEY,name TEXT NOT NULL,created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,role TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,FOREIGN KEY(tenant_id) REFERENCES tenants(id));
    """)
    user_cols = {r["name"] for r in db.execute("PRAGMA table_info(users)").fetchall()}
    if "seller_id" not in user_cols:
        db.execute("ALTER TABLE users ADD COLUMN seller_id TEXT")
    if "auth_version" not in user_cols:
        db.execute("ALTER TABLE users ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 0")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS auth_events(
      id TEXT PRIMARY KEY, tenant_id TEXT, user_id TEXT, email TEXT NOT NULL,
      event_type TEXT NOT NULL, success INTEGER NOT NULL, ip_address TEXT NOT NULL DEFAULT '',
      user_agent TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS ix_auth_events_tenant_created ON auth_events(tenant_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS auth_login_limits(
      bucket_key TEXT PRIMARY KEY, failures INTEGER NOT NULL,
      window_started_at INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS ix_auth_login_limits_updated ON auth_login_limits(updated_at);
    CREATE TABLE IF NOT EXISTS auth_sessions(
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
      created_at TEXT NOT NULL, expires_at TEXT NOT NULL, last_seen_at TEXT NOT NULL,
      ip_address TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '',
      revoked_at TEXT);
    CREATE INDEX IF NOT EXISTS ix_auth_sessions_user ON auth_sessions(tenant_id,user_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS auth_password_reset_tokens(
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
      used_at TEXT, revoked_at TEXT);
    CREATE INDEX IF NOT EXISTS ix_password_reset_user ON auth_password_reset_tokens(tenant_id,user_id,created_at DESC);
    """)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS saas_subscriptions(
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL UNIQUE, plan_id TEXT NOT NULL,
      status TEXT NOT NULL, started_at TEXT NOT NULL, current_period_end TEXT NOT NULL,
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      FOREIGN KEY(tenant_id) REFERENCES tenants(id));
    CREATE INDEX IF NOT EXISTS ix_saas_subscriptions_status ON saas_subscriptions(status,current_period_end);
    CREATE TABLE IF NOT EXISTS saas_invoices(
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, subscription_id TEXT NOT NULL,
      plan_id TEXT NOT NULL, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL,
      status TEXT NOT NULL, payment_reference TEXT NOT NULL DEFAULT '',
      period_start TEXT NOT NULL, period_end TEXT NOT NULL, created_at TEXT NOT NULL,
      paid_at TEXT, FOREIGN KEY(tenant_id) REFERENCES tenants(id));
    CREATE INDEX IF NOT EXISTS ix_saas_invoices_tenant ON saas_invoices(tenant_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS saas_payment_intents(
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, plan_id TEXT NOT NULL,
      provider TEXT NOT NULL, customer_msisdn TEXT NOT NULL, amount_minor INTEGER NOT NULL,
      currency TEXT NOT NULL, status TEXT NOT NULL, provider_reference TEXT NOT NULL DEFAULT '',
      checkout_url TEXT NOT NULL DEFAULT '', invoice_id TEXT NOT NULL, period_days INTEGER NOT NULL,
      expires_at TEXT NOT NULL, created_at TEXT NOT NULL, confirmed_at TEXT
      );
    CREATE UNIQUE INDEX IF NOT EXISTS ux_saas_payment_provider_ref ON saas_payment_intents(provider,provider_reference) WHERE provider_reference != '';
    CREATE INDEX IF NOT EXISTS ix_saas_payment_intents_tenant ON saas_payment_intents(tenant_id,created_at DESC);
    """)
    subscription_cols = {r["name"] for r in db.execute("PRAGMA table_info(saas_subscriptions)").fetchall()}
    if "grace_until" not in subscription_cols:
        db.execute("ALTER TABLE saas_subscriptions ADD COLUMN grace_until TEXT")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS saas_lifecycle_events(
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, event_type TEXT NOT NULL,
      period_end TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL,
      UNIQUE(tenant_id,event_type,period_end), FOREIGN KEY(tenant_id) REFERENCES tenants(id));
    CREATE INDEX IF NOT EXISTS ix_saas_lifecycle_events_tenant ON saas_lifecycle_events(tenant_id,created_at DESC);
    """)
    # Backward-compatible 14-day Starter trial for existing organizations.
    now_dt = datetime.now(timezone.utc)
    for tenant_row in db.execute("SELECT id FROM tenants").fetchall():
        if not db.execute("SELECT 1 FROM saas_subscriptions WHERE tenant_id=?", (tenant_row['id'],)).fetchone():
            start = now_dt.isoformat(); end = (now_dt + __import__('datetime').timedelta(days=14)).isoformat()
            db.execute("INSERT INTO saas_subscriptions(id,tenant_id,plan_id,status,started_at,current_period_end,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), tenant_row['id'], 'starter', 'trialing', start, end, start, start))
    bootstrap_email = os.getenv("NETCONTROL_BOOTSTRAP_EMAIL", "").strip().lower()
    bootstrap_password = os.getenv("NETCONTROL_BOOTSTRAP_PASSWORD", "")
    if bootstrap_email and bootstrap_password and len(bootstrap_password) < 12:
        raise RuntimeError("NETCONTROL_BOOTSTRAP_PASSWORD must contain at least 12 characters")
    if bootstrap_email and bootstrap_password and not db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        tid = str(uuid.uuid4())
        db.execute("INSERT INTO tenants VALUES(?,?,?)", (tid, "Organisation principale", datetime.now(timezone.utc).isoformat()))
        db.execute("INSERT INTO users(id,tenant_id,email,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,?)", (str(uuid.uuid4()), tid, bootstrap_email,
            _password_hash(bootstrap_password), "owner", 1, datetime.now(timezone.utc).isoformat()))

SAAS_PLANS = {
    "starter": {"name": "Starter", "price_minor": 0, "currency": "USD", "period_days": 30,
        "limits": {"routers": 3, "users": 5, "monthly_vouchers": 100}},
    "business": {"name": "Business", "price_minor": 4900, "currency": "USD", "period_days": 30,
        "limits": {"routers": 20, "users": 25, "monthly_vouchers": 5000}},
    "enterprise": {"name": "Enterprise", "price_minor": 19900, "currency": "USD", "period_days": 30,
        "limits": {"routers": 1000, "users": 1000, "monthly_vouchers": 1000000}},
}
SUPERADMIN_EMAILS = {x.strip().lower() for x in os.getenv("NETCONTROL_SUPERADMIN_EMAILS", "").split(",") if x.strip()}

def _is_superadmin(user: dict[str, Any]) -> bool:
    return user.get("email", "").lower() in SUPERADMIN_EMAILS

SAAS_GRACE_DAYS = max(0, min(30, int(os.getenv("NETCONTROL_SAAS_GRACE_DAYS", "3"))))
SAAS_REMINDER_DAYS = max(1, min(30, int(os.getenv("NETCONTROL_SAAS_REMINDER_DAYS", "3"))))


def process_saas_lifecycle(now: datetime | None = None) -> dict[str, int]:
    """Advance subscription states and create idempotent in-app notifications."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc)
    counts = {"upcoming": 0, "past_due": 0, "suspended": 0, "expired_trials": 0}
    with _db() as db:
        rows = db.execute("SELECT * FROM saas_subscriptions").fetchall()
        for row in rows:
            end = datetime.fromisoformat(row["current_period_end"])
            if end.tzinfo is None: end = end.replace(tzinfo=timezone.utc)
            end = end.astimezone(timezone.utc)
            status = row["status"]
            event_type = None
            if status in {"active", "trialing"} and now < end <= now + __import__('datetime').timedelta(days=SAAS_REMINDER_DAYS):
                event_type = "upcoming"
                message = f"Votre abonnement arrive à échéance le {end.date().isoformat()}. Renouvelez-le pour éviter une interruption."
                cur = db.execute("INSERT OR IGNORE INTO saas_lifecycle_events VALUES(?,?,?,?,?,?)",
                    (str(uuid.uuid4()), row["tenant_id"], event_type, row["current_period_end"], message, now.isoformat()))
                counts[event_type] += cur.rowcount
            if status == "trialing" and now >= end:
                db.execute("UPDATE saas_subscriptions SET status='expired',updated_at=?,grace_until=NULL WHERE tenant_id=?", (now.isoformat(), row["tenant_id"]))
                counts["expired_trials"] += 1
            elif status == "active" and now >= end:
                grace_until = now + __import__('datetime').timedelta(days=SAAS_GRACE_DAYS)
                db.execute("UPDATE saas_subscriptions SET status='past_due',grace_until=?,updated_at=? WHERE tenant_id=?", (grace_until.isoformat(), now.isoformat(), row["tenant_id"]))
                event_type = "past_due"
                message = f"Votre abonnement est arrivé à échéance. Une période de grâce se termine le {grace_until.date().isoformat()}."
                cur = db.execute("INSERT OR IGNORE INTO saas_lifecycle_events VALUES(?,?,?,?,?,?)",
                    (str(uuid.uuid4()), row["tenant_id"], event_type, row["current_period_end"], message, now.isoformat()))
                counts[event_type] += cur.rowcount
            elif status == "past_due":
                grace = datetime.fromisoformat(row["grace_until"]) if row["grace_until"] else end + __import__('datetime').timedelta(days=SAAS_GRACE_DAYS)
                if grace.tzinfo is None: grace = grace.replace(tzinfo=timezone.utc)
                if now >= grace:
                    db.execute("UPDATE saas_subscriptions SET status='suspended',updated_at=? WHERE tenant_id=?", (now.isoformat(), row["tenant_id"]))
                    message = "Votre abonnement est suspendu après expiration de la période de grâce. Le paiement confirmé ou une intervention Super Admin est nécessaire pour rétablir le service."
                    cur = db.execute("INSERT OR IGNORE INTO saas_lifecycle_events VALUES(?,?,?,?,?,?)",
                        (str(uuid.uuid4()), row["tenant_id"], "suspended", row["current_period_end"], message, now.isoformat()))
                    counts["suspended"] += cur.rowcount
    return counts


def _subscription(tenant_id: str):
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        database_url = os.getenv("NETCONTROL_DATABASE_URL", "")
        repo = PostgresAuthRepository(database_url)
        now = datetime.now(timezone.utc).isoformat()
        status = repo.advance_subscription_lifecycle(
            tenant_id=tenant_id, now=now, grace_days=SAAS_GRACE_DAYS
        )
        row = repo.get_subscription(tenant_id=tenant_id)
        if not row:
            return None
        plan = SAAS_PLANS.get(row["plan_id"], SAAS_PLANS["starter"])
        row["plan"] = plan["name"]
        row["limits"] = plan["limits"]
        row["price_minor"] = plan["price_minor"]
        row["currency"] = plan["currency"]
        return row
    with _db() as db:
        row = db.execute("SELECT * FROM saas_subscriptions WHERE tenant_id=?", (tenant_id,)).fetchone()
        if not row:
            now = datetime.now(timezone.utc); start = now.isoformat(); end = (now + __import__('datetime').timedelta(days=14)).isoformat()
            db.execute("INSERT OR IGNORE INTO saas_subscriptions(id,tenant_id,plan_id,status,started_at,current_period_end,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), tenant_id, "starter", "trialing", start, end, start, start))
            row = db.execute("SELECT * FROM saas_subscriptions WHERE tenant_id=?", (tenant_id,)).fetchone()
    if not row: return None
    item = dict(row); plan = SAAS_PLANS.get(item["plan_id"], SAAS_PLANS["starter"])
    item["plan"] = plan["name"]; item["limits"] = plan["limits"]; item["price_minor"] = plan["price_minor"]; item["currency"] = plan["currency"]
    process_saas_lifecycle()
    with _db() as db:
        refreshed = db.execute("SELECT * FROM saas_subscriptions WHERE tenant_id=?", (tenant_id,)).fetchone()
    if refreshed:
        item = dict(refreshed)
        item["plan"] = plan["name"]; item["limits"] = plan["limits"]; item["price_minor"] = plan["price_minor"]; item["currency"] = plan["currency"]
    return item

def _enforce_quota(tenant_id: str, resource: str, quantity: int = 1):
    sub = _subscription(tenant_id)
    grace_active = False
    if sub and sub["status"] == "past_due" and sub.get("grace_until"):
        grace_end = datetime.fromisoformat(sub["grace_until"])
        if grace_end.tzinfo is None: grace_end = grace_end.replace(tzinfo=timezone.utc)
        grace_active = grace_end > datetime.now(timezone.utc)
    if not sub or (sub["status"] not in {"active", "trialing"} and not grace_active):
        raise HTTPException(402, "Subscription inactive or expired; renew the organization plan")
    limit = int(sub["limits"].get(resource, 0))
    if limit >= 1000000: return
    if resource == "routers":
        used = len(registry.list_routers(tenant_id))
    elif resource == "users":
        if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
            used = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).count_active_users(tenant_id=tenant_id)
        else:
            with _db() as db: used = db.execute("SELECT COUNT(*) FROM users WHERE tenant_id=? AND active=1", (tenant_id,)).fetchone()[0]
    elif resource == "monthly_vouchers":
        used = hotspot.monthly_voucher_count(tenant_id)
        if used + int(quantity) > limit:
            raise HTTPException(402, f"Plan {sub['plan']} monthly voucher quota reached ({limit})")
        return
    else: return
    if used >= limit:
        raise HTTPException(402, f"Plan {sub['plan']} limit reached for {resource} ({limit})")

registry = RouterRegistry(DB_PATH)
monitoring = MonitoringStore(DB_PATH)
alerts = TrafficAlertStore(DB_PATH)
inventory = DeviceInventoryStore(DB_PATH)
hotspot = HotspotStore(DB_PATH)
saas_provider_configs = PaymentProviderConfigStore(DB_PATH, database_url=os.getenv("NETCONTROL_DATABASE_URL", "") if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres" else None)
qos_schedules = QosScheduleStore(DB_PATH)
init_agent_db(str(AUTH_DB))

MONITORING_INTERVAL = int(os.getenv("NETCONTROL_MONITORING_INTERVAL_SECONDS", "60"))
MONITORING_ENABLED = os.getenv("NETCONTROL_MONITORING_ENABLED", "true").strip().lower() in {"1", "true", "yes", "on"}
if MONITORING_INTERVAL < 15:
    raise RuntimeError("NETCONTROL_MONITORING_INTERVAL_SECONDS must be at least 15")

@asynccontextmanager
async def lifespan(application: FastAPI):
    worker = None
    lifecycle_task = None
    async def lifecycle_loop():
        import asyncio
        interval = max(30, int(os.getenv("NETCONTROL_SAAS_LIFECYCLE_INTERVAL_SECONDS", "300")))
        while True:
            await asyncio.to_thread(process_saas_lifecycle)
            await asyncio.sleep(interval)
    import asyncio
    lifecycle_task = asyncio.create_task(lifecycle_loop())
    qos_worker = QosScheduleWorker(qos_schedules, resolve_connector, interval_seconds=int(os.getenv("NETCONTROL_QOS_INTERVAL_SECONDS", "30")))
    await qos_worker.start()
    if MONITORING_ENABLED:
        worker = MonitoringWorker(registry=registry, sample_store=monitoring,
            alert_store=alerts, interval_seconds=MONITORING_INTERVAL,
            agent_sweeper=lambda: sweep_agent_status_db(str(AUTH_DB)))
        await worker.start()
    try:
        yield
    finally:
        if lifecycle_task is not None:
            lifecycle_task.cancel()
            try: await lifecycle_task
            except asyncio.CancelledError: pass
        if worker is not None:
            await worker.stop()
        await qos_worker.stop()

app = FastAPI(title="NETCONTROL API", version="0.99.0", docs_url="/api/docs", redoc_url=None, lifespan=lifespan)
origins = [x.strip() for x in os.getenv("NETCONTROL_CORS_ORIGINS", "").split(",") if x.strip()]
if origins:
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True,
                       allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                       allow_headers=["Authorization", "Content-Type"])

class CreateUserInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=256)
    role: str = Field(default="viewer", pattern="^(admin|operator|viewer)$")

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        value = value.strip().lower()
        if value.count("@") != 1 or "." not in value.rsplit("@", 1)[-1]:
            raise ValueError("A valid email address is required")
        return value

class UserRoleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str = Field(pattern="^(admin|operator|viewer)$")

class UserStatusInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    active: bool

class SellerAccountInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    seller_id: str = Field(min_length=1, max_length=64)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=256)

class LoginInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    tenant_id: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        value = value.strip().lower()
        if value.count("@") != 1 or "." not in value.rsplit("@", 1)[-1]:
            raise ValueError("A valid email address is required")
        return value

class ChangePasswordInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)

class AdminPasswordResetInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    new_password: str = Field(min_length=12, max_length=256)

class PasswordRecoveryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=5, max_length=254)
    tenant_id: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        value = value.strip().lower()
        if value.count("@") != 1 or "." not in value.rsplit("@", 1)[-1]:
            raise ValueError("A valid email address is required")
        return value

class PasswordRecoveryComplete(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str = Field(min_length=1, max_length=128)
    token: str = Field(min_length=32, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)

async def current_user(request: Request) -> dict[str, Any]:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        raise HTTPException(401, "Bearer token required")
    claims = _decode(header[7:].strip())
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        repository = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", ""))
        row = repository.get_user(tenant_id=str(claims.get("tid", "")), user_id=str(claims.get("sub", "")))
    else:
        with _db() as db:
            row = db.execute("SELECT id,tenant_id,email,role,active,seller_id,auth_version FROM users WHERE id=?", (claims.get("sub"),)).fetchone()
        row = dict(row) if row else None
    if not row or not row["active"] or row["tenant_id"] != claims.get("tid"):
        raise HTTPException(401, "User session is no longer valid")
    if int(row.get("auth_version", 0)) != int(claims.get("ver", 0)):
        raise HTTPException(401, "Session revoked; please sign in again")
    session_id = claims.get("jti")
    if session_id:
        now_iso = datetime.now(timezone.utc).isoformat()
        if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
            repository = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", ""))
            session = repository.get_session(tenant_id=row["tenant_id"], user_id=row["id"], session_id=session_id)
            expires_value = session.get("expires_at") if session else None
            try:
                expired = not expires_value or datetime.fromisoformat(str(expires_value).replace("Z", "+00:00")) <= datetime.now(timezone.utc)
            except (TypeError, ValueError):
                expired = True
            if not session or session.get("revoked_at") or expired:
                raise HTTPException(401, "Session revoked or expired")
            repository.touch_session(tenant_id=row["tenant_id"], user_id=row["id"], session_id=session_id, last_seen_at=now_iso)
        else:
            with _db() as db:
                session = db.execute("SELECT revoked_at,expires_at FROM auth_sessions WHERE id=? AND tenant_id=? AND user_id=?",
                    (session_id, row["tenant_id"], row["id"])).fetchone()
                if not session or session["revoked_at"] or session["expires_at"] <= now_iso:
                    raise HTTPException(401, "Session revoked or expired")
                db.execute("UPDATE auth_sessions SET last_seen_at=? WHERE id=?", (now_iso, session_id))
    return dict(row)

async def tenant_context(user=Depends(current_user)) -> dict[str, str]:
    return {"tenant_id": user["tenant_id"]}

# Compatibility alias for modules that inspect the policy; all checks use rbac.has_permission.
ROLE_ACTIONS = ROLE_PERMISSIONS
async def authorize_action(tenant_id: str, router_id: str, action: str, user: Any) -> bool:
    if not isinstance(user, dict) or user.get("tenant_id") != tenant_id: return False
    if not has_permission(user.get("role", ""), action): return False
    if action == "router.create": _enforce_quota(tenant_id, "routers")
    if router_id != "*":
        try: registry.get_router(tenant_id, router_id)
        except RouterNotFound: return False
    return True

def resolve_connector(tenant_id: str, router_id: str):
    try: router = registry.get_router(tenant_id, router_id, include_secret=True)
    except RouterNotFound: return None
    config = RouterOSConfig(base_url=f"https://{router['host']}:{router['port']}",
        username=router["username"], password=router["password"],
        verify_tls=router.get("tls_ca_file") or True)
    return MikroTikConnector(config)

def _site_exists(tenant_id: str, site_id: str) -> bool:
    with sqlite3.connect(AUTH_DB) as db:
        return db.execute("SELECT 1 FROM network_sites WHERE tenant_id=? AND id=? AND active=1",
                          (tenant_id, site_id)).fetchone() is not None

app.include_router(build_router_management_router(registry=registry, get_tenant_context=tenant_context,
    get_current_user=current_user, authorize_action=authorize_action,
    site_exists=lambda tenant_id, site_id: _site_exists(tenant_id, site_id)))
app.include_router(build_monitoring_router(registry=registry, store=monitoring,
    get_tenant_context=tenant_context, get_current_user=current_user,
    authorize_action=authorize_action, alert_store=alerts))
app.include_router(build_dashboard_router(registry=registry, store=monitoring, alert_store=alerts,
    get_tenant_context=tenant_context, get_current_user=current_user, authorize_action=authorize_action))
app.include_router(build_routeros_router(get_tenant_context=tenant_context, get_current_user=current_user,
    resolve_connector=resolve_connector, authorize_action=authorize_action, inventory_store=inventory))
app.include_router(build_qos_schedule_router(store=qos_schedules, get_tenant_context=tenant_context, get_current_user=current_user, authorize_action=authorize_action))
app.include_router(build_hotspot_router(store=hotspot, get_current_user=current_user, enforce_voucher_quota=lambda tenant_id, quantity: _enforce_quota(tenant_id, "monthly_vouchers", quantity)))
app.include_router(build_agent_router(str(AUTH_DB), current_user, registry, inventory, monitoring, alerts))
notification_center = NotificationCenter(str(AUTH_DB), DB_PATH)
app.include_router(build_notification_router(notification_center, current_user))
notification_outbox = DeliveryOutbox(str(AUTH_DB))
app.include_router(build_delivery_router(notification_outbox, current_user))
reports_router = build_reports_router(database_path=DB_PATH, registry=registry, hotspot_store=hotspot, get_current_user=current_user)
app.include_router(reports_router)
app.state.run_due_report_schedules = reports_router.run_due_schedules

HEALTH_VERSION = "1.44.0"


def _sqlite_health(path: Path) -> bool:
    """Check an existing SQLite store without creating or modifying it."""
    try:
        uri = path.resolve().as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True, timeout=2) as db:
            return db.execute("SELECT 1").fetchone() == (1,)
    except (sqlite3.Error, OSError, ValueError):
        return False


def _postgres_auth_health() -> bool:
    """Check PostgreSQL only when it is the configured auth source."""
    database_url = os.getenv("NETCONTROL_DATABASE_URL", "").strip()
    if not database_url.startswith(("postgresql://", "postgres://")):
        return False
    try:
        import psycopg
        with psycopg.connect(database_url, connect_timeout=2) as connection:
            return connection.execute("SELECT 1").fetchone() == (1,)
    except Exception:
        # Health responses deliberately hide DSNs, hostnames and driver errors.
        return False


@app.get("/health/live")
def health_live():
    # Liveness must not depend on databases: a live process should not be
    # restarted merely because a dependency is temporarily unavailable.
    return {"status": "ok", "service": "netcontrol-api", "version": HEALTH_VERSION}


@app.get("/health/ready")
def health_ready():
    checks = {
        "auth_store": _sqlite_health(AUTH_DB),
        "network_store": _sqlite_health(Path(DB_PATH)),
    }
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        checks["postgres_auth"] = _postgres_auth_health()
    if not all(checks.values()):
        # Names/statuses only; never return paths, credentials or exception text.
        raise HTTPException(503, detail={"status": "not_ready", "checks": checks})
    return {"status": "ready", "service": "netcontrol-api",
            "version": HEALTH_VERSION, "checks": checks}


@app.get("/health")
def health():
    return health_live()

class TenantRegistrationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=256)

    @field_validator("organization_name")
    @classmethod
    def clean_organization_name(cls, value: str) -> str:
        value = " ".join(value.split())
        if len(value) < 2:
            raise ValueError("Organization name is required")
        return value

    @field_validator("email")
    @classmethod
    def clean_registration_email(cls, value: str) -> str:
        value = value.strip().lower()
        if value.count("@") != 1 or "." not in value.rsplit("@", 1)[-1]:
            raise ValueError("A valid email address is required")
        return value

class SaaSPaymentIntentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan_id: str = Field(pattern="^(business|enterprise)$")
    provider: str = Field(pattern="^(orange_money|airtel_money|mpesa|afrimoney)$")
    customer_msisdn: str = Field(min_length=9, max_length=20)

class SubscriptionAssignInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan_id: str = Field(pattern="^(starter|business|enterprise)$")
    status: str = Field(default="active", pattern="^(trialing|active|past_due|suspended)$")
    period_days: int = Field(default=30, ge=1, le=366)
    payment_status: str = Field(default="pending", pattern="^(pending|paid|waived)$")
    payment_reference: str = Field(default="", max_length=128)

@app.get("/billing/plans")
async def billing_plans(user=Depends(current_user)):
    return {"items": [{"id": key, **value} for key, value in SAAS_PLANS.items()]}

@app.get("/billing/subscription")
async def billing_subscription(user=Depends(current_user)):
    sub = _subscription(user["tenant_id"])
    if not sub: raise HTTPException(404, "Subscription not found")
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        active_users = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).count_active_users(tenant_id=user["tenant_id"])
    else:
        with _db() as db:
            active_users = db.execute("SELECT COUNT(*) FROM users WHERE tenant_id=? AND active=1", (user["tenant_id"],)).fetchone()[0]
    usage = {
        "routers": len(registry.list_routers(user["tenant_id"])),
        "users": active_users,
        "monthly_vouchers": hotspot.monthly_voucher_count(user["tenant_id"])
    }
    return {"subscription": sub, "usage": usage}

@app.get("/billing/invoices")
async def billing_invoices(user=Depends(current_user)):
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        rows = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).list_saas_invoices(
            tenant_id=user["tenant_id"], limit=100
        )
    else:
        with _db() as db:
            rows = db.execute("SELECT id,plan_id,amount_minor,currency,status,payment_reference,period_start,period_end,created_at,paid_at FROM saas_invoices WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100", (user["tenant_id"],)).fetchall()
        rows = [dict(x) for x in rows]
    return {"items": rows}

@app.get("/billing/notifications")
async def billing_notifications(user=Depends(current_user)):
    with _db() as db:
        rows = db.execute("SELECT id,event_type,message,created_at,period_end FROM saas_lifecycle_events WHERE tenant_id=? ORDER BY created_at DESC LIMIT 50", (user["tenant_id"],)).fetchall()
    return {"items": [dict(x) for x in rows]}


@app.post("/billing/payment-intents", status_code=201)
async def create_saas_payment_intent(body: SaaSPaymentIntentInput, user=Depends(current_user)):
    if user["role"] not in {"owner", "admin"}:
        raise HTTPException(403, "Organization administrator role required")
    plan = SAAS_PLANS[body.plan_id]
    now = datetime.now(timezone.utc)
    intent_id, invoice_id = str(uuid.uuid4()), str(uuid.uuid4())
    expires = now + __import__('datetime').timedelta(minutes=15)
    postgres_storage = os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres"
    repository = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")) if postgres_storage else None
    sub = repository.get_subscription(tenant_id=user["tenant_id"]) if repository else _subscription(user["tenant_id"])
    period_start = max(now, datetime.fromisoformat(sub["current_period_end"])) if sub and sub.get("status") in {"active", "trialing"} else now
    period_end = period_start + __import__('datetime').timedelta(days=plan["period_days"])
    if repository:
        repository.create_saas_invoice_and_payment_intent(
            tenant_id=user["tenant_id"],
            invoice={"id": invoice_id, "tenant_id": user["tenant_id"], "subscription_id": sub["id"] if sub else "",
                     "plan_id": body.plan_id, "amount_minor": plan["price_minor"], "currency": plan["currency"],
                     "period_start": period_start.isoformat(), "period_end": period_end.isoformat(), "created_at": now.isoformat()},
            intent={"id": intent_id, "tenant_id": user["tenant_id"], "plan_id": body.plan_id, "provider": body.provider,
                    "customer_msisdn": body.customer_msisdn, "amount_minor": plan["price_minor"], "currency": plan["currency"],
                    "invoice_id": invoice_id, "period_days": plan["period_days"], "expires_at": expires.isoformat(),
                    "created_at": now.isoformat()},
        )
    else:
        with _db() as db:
            db.execute("INSERT INTO saas_invoices(id,tenant_id,subscription_id,plan_id,amount_minor,currency,status,payment_reference,period_start,period_end,created_at,paid_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)",
                (invoice_id,user["tenant_id"],sub["id"],body.plan_id,plan["price_minor"],plan["currency"],"pending",intent_id,period_start.isoformat(),period_end.isoformat(),now.isoformat()))
            db.execute("INSERT INTO saas_payment_intents(id,tenant_id,plan_id,provider,customer_msisdn,amount_minor,currency,status,invoice_id,period_days,expires_at,created_at) VALUES(?,?,?,?,?,?,?,'pending',?,?,?,?)",
                (intent_id,user["tenant_id"],body.plan_id,body.provider,body.customer_msisdn,plan["price_minor"],plan["currency"],invoice_id,plan["period_days"],expires.isoformat(),now.isoformat()))
    intent={"id":intent_id,"tenant_id":user["tenant_id"],"seller_id":"saas_subscription","plan_id":body.plan_id,"quantity":1,
        "amount_minor":plan["price_minor"],"currency":plan["currency"],"customer_msisdn":body.customer_msisdn,"expires_at":expires.isoformat()}
    config=saas_provider_configs.get(user["tenant_id"],body.provider)
    gateway=RestPaymentGateway(body.provider,config=config) if config and config["enabled"] else RestPaymentGateway(body.provider)
    # SaaS billing has its own callback path; hotspot sales keep their existing callback.
    gateway.callback_url=os.getenv("NETCONTROL_SAAS_MOBILE_MONEY_CALLBACK_URL", "").strip()
    initiated=False; checkout_url=None
    if gateway.configured:
        try:
            result=await gateway.initiate(intent); initiated=True; checkout_url=result.get("checkout_url")
            if repository:
                repository.update_saas_payment_gateway(tenant_id=user["tenant_id"], intent_id=intent_id,
                    provider_reference=result.get("provider_reference", ""), checkout_url=checkout_url or "")
            else:
                with _db() as db: db.execute("UPDATE saas_payment_intents SET provider_reference=?,checkout_url=? WHERE id=? AND tenant_id=?",(result.get("provider_reference", ""),checkout_url or "",intent_id,user["tenant_id"]))
                with _db() as db: db.execute("UPDATE saas_invoices SET payment_reference=? WHERE id=?",(result.get("provider_reference") or intent_id,invoice_id))
        except (GatewayError,GatewayNotConfigured,ValueError) as exc:
            if repository:
                repository.fail_saas_payment_intent(tenant_id=user["tenant_id"], intent_id=intent_id)
            else:
                with _db() as db:
                    db.execute("UPDATE saas_payment_intents SET status='gateway_error' WHERE id=?",(intent_id,))
                    db.execute("UPDATE saas_invoices SET status='failed' WHERE id=?",(invoice_id,))
            raise HTTPException(502,"Mobile Money provider could not initiate the subscription payment") from exc
    return {"id":intent_id,"invoice_id":invoice_id,"plan_id":body.plan_id,"amount_minor":plan["price_minor"],"currency":plan["currency"],
        "provider":body.provider,"status":"pending","expires_at":expires.isoformat(),"checkout_url":checkout_url,
        "gateway_initiated":initiated,"integration_mode":"outbound_rest" if initiated else "webhook_only"}

@app.get("/billing/payment-intents/{intent_id}")
async def get_saas_payment_intent(intent_id:str,user=Depends(current_user)):
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        item = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).get_saas_payment_intent(
            tenant_id=user["tenant_id"], intent_id=intent_id, now=datetime.now(timezone.utc).isoformat())
        if not item: raise HTTPException(404,"Subscription payment not found")
        return item
    with _db() as db:
        row=db.execute("SELECT id,invoice_id,plan_id,provider,amount_minor,currency,status,provider_reference,checkout_url,expires_at,created_at,confirmed_at FROM saas_payment_intents WHERE id=? AND tenant_id=?",(intent_id,user["tenant_id"])).fetchone()
    if not row: raise HTTPException(404,"Subscription payment not found")
    item=dict(row)
    if item["status"]=="pending" and datetime.fromisoformat(item["expires_at"])<=datetime.now(timezone.utc):
        with _db() as db:
            db.execute("UPDATE saas_payment_intents SET status='expired' WHERE id=? AND status='pending'",(intent_id,))
            db.execute("UPDATE saas_invoices SET status='expired' WHERE id=? AND status='pending'",(item["invoice_id"],))
        item["status"]="expired"
    return item

@app.post("/billing/payments/webhooks/{provider}")
async def saas_payment_webhook(provider:str,request:Request):
    if provider not in SUPPORTED_PROVIDERS: raise HTTPException(404,"Unsupported provider")
    raw=await request.body()
    try: payload=parse_webhook(raw)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    intent_id=str(payload.get("intent_id", ""))
    postgres_storage = os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres"
    now=datetime.now(timezone.utc)
    if postgres_storage:
        tenant_id=str(payload.get("tenant_id", ""))
        if not tenant_id:
            raise HTTPException(400,"tenant_id is required in signed PostgreSQL webhook payloads")
        repository=PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", ""))
        row=repository.get_saas_payment_intent(tenant_id=tenant_id,intent_id=intent_id,now=now.isoformat())
        if not row or row["provider"] != provider: raise HTTPException(404,"Subscription payment intent not found")
        config=saas_provider_configs.get(tenant_id,provider)
        secret=config["webhook_secret"] if config and config["enabled"] else os.getenv(f"NETCONTROL_{provider.upper()}_WEBHOOK_SECRET","")
    else:
        with _db() as db:
            row=db.execute("SELECT * FROM saas_payment_intents WHERE id=? AND provider=?",(intent_id,provider)).fetchone()
        if not row: raise HTTPException(404,"Subscription payment intent not found")
        config=saas_provider_configs.get(row["tenant_id"],provider)
        secret=config["webhook_secret"] if config and config["enabled"] else os.getenv(f"NETCONTROL_{provider.upper()}_WEBHOOK_SECRET","")
    if not verify_webhook_signature(raw,request.headers.get("x-netcontrol-signature",""),secret):
        raise HTTPException(401,"Invalid webhook signature")
    if payload.get("status") not in {"confirmed","success","paid"}: raise HTTPException(400,"Only successful payment confirmations are accepted")
    try: received_amount=int(payload.get("amount_minor",-1))
    except (TypeError,ValueError): raise HTTPException(400,"Invalid payment amount")
    if received_amount != int(row["amount_minor"]) or str(payload.get("currency","")) != row["currency"]:
        raise HTTPException(409,"Payment amount or currency does not match the invoice")
    reference=str(payload.get("provider_reference", ""))[:128]
    if not reference: raise HTTPException(400,"Provider transaction reference is required")
    if postgres_storage:
        result=repository.confirm_saas_payment_intent(tenant_id=tenant_id,intent_id=intent_id,provider=provider,provider_reference=reference,now=now.isoformat())
        if result["result"] == "not_found": raise HTTPException(404,"Subscription payment intent not found")
        if result["result"] == "duplicate_reference": raise HTTPException(409,"Provider transaction reference has already been used")
        if result["result"] == "not_pending": raise HTTPException(409,"Subscription payment intent is no longer pending")
        return {"accepted":True,"intent_id":intent_id,"status":"confirmed","duplicate":bool(result.get("duplicate"))}
    with _db() as db:
        current=db.execute("SELECT * FROM saas_payment_intents WHERE id=?",(intent_id,)).fetchone()
        if current["status"]=="confirmed": return {"accepted":True,"intent_id":intent_id,"status":"confirmed","duplicate":True}
        if current["status"]!="pending" or datetime.fromisoformat(current["expires_at"])<=now:
            db.execute("UPDATE saas_payment_intents SET status='expired' WHERE id=? AND status='pending'",(intent_id,))
            db.execute("UPDATE saas_invoices SET status='expired' WHERE id=? AND status='pending'",(row["invoice_id"],))
            raise HTTPException(409,"Subscription payment intent is no longer pending")
        sub=db.execute("SELECT id,current_period_end FROM saas_subscriptions WHERE tenant_id=?",(row["tenant_id"],)).fetchone()
        start=max(now,datetime.fromisoformat(sub["current_period_end"])) if sub and datetime.fromisoformat(sub["current_period_end"])>now else now
        end=start+__import__('datetime').timedelta(days=int(row["period_days"]))
        duplicate_ref=db.execute("SELECT id FROM saas_payment_intents WHERE provider=? AND provider_reference=? AND id!=?",(provider,reference,intent_id)).fetchone()
        if duplicate_ref: raise HTTPException(409,"Provider transaction reference has already been used")
        if sub:
            db.execute("UPDATE saas_subscriptions SET plan_id=?,status='active',started_at=?,current_period_end=?,updated_at=?,grace_until=NULL WHERE tenant_id=?",(row["plan_id"],start.isoformat(),end.isoformat(),now.isoformat(),row["tenant_id"]))
        else:
            db.execute("INSERT INTO saas_subscriptions(id,tenant_id,plan_id,status,started_at,current_period_end,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),row["tenant_id"],row["plan_id"],"active",start.isoformat(),end.isoformat(),now.isoformat(),now.isoformat()))
        try:
            db.execute("UPDATE saas_payment_intents SET status='confirmed',provider_reference=?,confirmed_at=? WHERE id=?",(reference,now.isoformat(),intent_id))
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409,"Provider transaction reference has already been used") from exc
        db.execute("UPDATE saas_invoices SET status='paid',payment_reference=?,paid_at=?,period_start=?,period_end=? WHERE id=?",(reference,now.isoformat(),start.isoformat(),end.isoformat(),row["invoice_id"]))
    return {"accepted":True,"intent_id":intent_id,"status":"confirmed","duplicate":False}

@app.get("/superadmin/overview")
async def superadmin_overview(q: str = "", plan_id: str = "", status: str = "",
                              limit: int = 50, offset: int = 0, user=Depends(current_user)):
    """Searchable, bounded tenant directory and SaaS revenue summary."""
    if not _is_superadmin(user): raise HTTPException(403, "NETCONTROL Super Admin access required")
    limit = max(1, min(200, int(limit))); offset = max(0, int(offset))
    clauses, params = [], []
    if q.strip():
        clauses.append("(LOWER(t.name) LIKE ? OR LOWER(t.id) LIKE ?)")
        needle = "%" + q.strip().lower() + "%"; params.extend([needle, needle])
    if plan_id:
        if plan_id not in SAAS_PLANS: raise HTTPException(422, "Unknown SaaS plan")
        clauses.append("s.plan_id=?"); params.append(plan_id)
    if status:
        if status not in {"trialing", "active", "past_due", "suspended", "expired"}:
            raise HTTPException(422, "Unknown subscription status")
        clauses.append("s.status=?"); params.append(status)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with _db() as db:
        total = db.execute("SELECT COUNT(*) FROM tenants t LEFT JOIN saas_subscriptions s ON s.tenant_id=t.id" + where, params).fetchone()[0]
        tenants = db.execute("SELECT t.id,t.name,t.created_at,s.plan_id,s.status,s.current_period_end FROM tenants t LEFT JOIN saas_subscriptions s ON s.tenant_id=t.id" + where + " ORDER BY t.created_at DESC LIMIT ? OFFSET ?", [*params, limit, offset]).fetchall()
        paid = db.execute("SELECT currency,COALESCE(SUM(amount_minor),0) total FROM saas_invoices WHERE status='paid' GROUP BY currency").fetchall()
        pending = db.execute("SELECT COUNT(*) FROM saas_invoices WHERE status='pending'").fetchone()[0]
        tenant_total = db.execute("SELECT COUNT(*) FROM tenants").fetchone()[0]
        active_total = db.execute("SELECT COUNT(*) FROM saas_subscriptions WHERE status IN ('active','trialing')").fetchone()[0]
    return {"tenants": [dict(x) for x in tenants], "tenant_count": tenant_total,
            "filtered_count": total, "limit": limit, "offset": offset,
            "active_subscriptions": active_total, "paid_revenue": [dict(x) for x in paid],
            "pending_invoices": pending}

@app.get("/superadmin/tenants/{tenant_id}")
async def superadmin_tenant_detail(tenant_id: str, user=Depends(current_user)):
    """Return one tenant's subscription, usage and recent SaaS invoices."""
    if not _is_superadmin(user): raise HTTPException(403, "NETCONTROL Super Admin access required")
    with _db() as db:
        tenant = db.execute("SELECT id,name,created_at FROM tenants WHERE id=?", (tenant_id,)).fetchone()
        if not tenant: raise HTTPException(404, "Organization not found")
        subscription = db.execute("SELECT * FROM saas_subscriptions WHERE tenant_id=?", (tenant_id,)).fetchone()
        invoices = db.execute("SELECT id,plan_id,amount_minor,currency,status,payment_reference,period_start,period_end,created_at,paid_at FROM saas_invoices WHERE tenant_id=? ORDER BY created_at DESC LIMIT 20", (tenant_id,)).fetchall()
        users = db.execute("SELECT COUNT(*) FROM users WHERE tenant_id=? AND active=1", (tenant_id,)).fetchone()[0]
    sub = _subscription(tenant_id)
    usage = {"users": users, "routers": len(registry.list_routers(tenant_id)),
             "monthly_vouchers": hotspot.monthly_voucher_count(tenant_id)}
    return {"tenant": dict(tenant), "subscription": sub or (dict(subscription) if subscription else None),
            "usage": usage, "invoices": [dict(x) for x in invoices]}

@app.put("/superadmin/tenants/{tenant_id}/subscription")
async def superadmin_assign_subscription(tenant_id: str, body: SubscriptionAssignInput, user=Depends(current_user)):
    if not _is_superadmin(user): raise HTTPException(403, "NETCONTROL Super Admin access required")
    now = datetime.now(timezone.utc); end = now + __import__('datetime').timedelta(days=body.period_days)
    sid, invoice_id = str(uuid.uuid4()), str(uuid.uuid4()); plan = SAAS_PLANS[body.plan_id]
    with _db() as db:
        if not db.execute("SELECT 1 FROM tenants WHERE id=?", (tenant_id,)).fetchone(): raise HTTPException(404, "Organization not found")
        previous = db.execute("SELECT id FROM saas_subscriptions WHERE tenant_id=?", (tenant_id,)).fetchone()
        if previous:
            sid = previous["id"]
            db.execute("UPDATE saas_subscriptions SET plan_id=?,status=?,started_at=?,current_period_end=?,updated_at=?,grace_until=NULL WHERE tenant_id=?",
                (body.plan_id, body.status, now.isoformat(), end.isoformat(), now.isoformat(), tenant_id))
        else:
            db.execute("INSERT INTO saas_subscriptions(id,tenant_id,plan_id,status,started_at,current_period_end,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)", (sid,tenant_id,body.plan_id,body.status,now.isoformat(),end.isoformat(),now.isoformat(),now.isoformat()))
        invoice_status = "paid" if body.payment_status == "paid" else body.payment_status
        db.execute("INSERT INTO saas_invoices(id,tenant_id,subscription_id,plan_id,amount_minor,currency,status,payment_reference,period_start,period_end,created_at,paid_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (invoice_id,tenant_id,sid,body.plan_id,plan["price_minor"],plan["currency"],invoice_status,body.payment_reference,now.isoformat(),end.isoformat(),now.isoformat(),now.isoformat() if invoice_status in {"paid","waived"} else None))
    return {"subscription_id": sid, "invoice_id": invoice_id, "plan_id": body.plan_id, "status": body.status, "current_period_end": end.isoformat(), "invoice_status": invoice_status}

@app.get("/admin/tenant")
async def get_tenant(user=Depends(current_user)):
    if user["role"] not in {"owner", "admin"}:
        raise HTTPException(403, "Administrator role required")
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        row = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).get_tenant_summary(tenant_id=user["tenant_id"])
        if not row: raise HTTPException(404, "Organization not found")
        return row
    with _db() as db:
        row = db.execute("SELECT id,name,created_at FROM tenants WHERE id=?", (user["tenant_id"],)).fetchone()
        count = db.execute("SELECT COUNT(*) FROM users WHERE tenant_id=? AND active=1", (user["tenant_id"],)).fetchone()[0]
    if not row: raise HTTPException(404, "Organization not found")
    return {**dict(row), "active_users": count}

@app.get("/admin/permissions")
async def get_permission_catalog(user=Depends(current_user)):
    if user["role"] not in {"owner", "admin"}:
        raise HTTPException(403, "Administrator role required")
    return {"current_role": user["role"], "roles": role_catalog(),
            "permission_descriptions": dict(__import__("netcontrol_host.rbac", fromlist=["PERMISSION_DESCRIPTIONS"]).PERMISSION_DESCRIPTIONS)}

@app.get("/admin/users")
async def list_tenant_users(user=Depends(current_user)):
    if user["role"] not in {"owner", "admin"}:
        raise HTTPException(403, "Administrator role required")
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        rows = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).list_admin_users(tenant_id=user["tenant_id"])
        return {"items": rows}
    with _db() as db:
        rows = db.execute("SELECT id,email,role,active,created_at FROM users WHERE tenant_id=? ORDER BY created_at,email", (user["tenant_id"],)).fetchall()
    return {"items": [dict(row) for row in rows]}

@app.post("/admin/users", status_code=201)
async def create_tenant_user(body: CreateUserInput, user=Depends(current_user)):
    if user["role"] not in {"owner", "admin"}:
        raise HTTPException(403, "Administrator role required")
    if body.role == "admin" and user["role"] != "owner":
        raise HTTPException(403, "Only the organization owner can grant admin role")
    _enforce_quota(user["tenant_id"], "users")
    uid = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    try:
        if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
            PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).create_user(
                tenant_id=user["tenant_id"], user_id=uid, email=body.email,
                password_hash=_password_hash(body.password), role=body.role, created_at=created_at)
        else:
            with _db() as db:
                db.execute("INSERT INTO users(id,tenant_id,email,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,?)", (uid, user["tenant_id"], body.email,
                    _password_hash(body.password), body.role, 1, created_at))
    except Exception as exc:
        if isinstance(exc, sqlite3.IntegrityError) or "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
            raise HTTPException(409, "A user with this email already exists") from exc
        raise
    return {"id": uid, "email": body.email, "role": body.role, "active": True}

@app.patch("/admin/users/{user_id}/status")
async def set_tenant_user_status(user_id: str, body: UserStatusInput, user=Depends(current_user)):
    if user["role"] not in {"owner", "admin"}:
        raise HTTPException(403, "Administrator role required")
    if user_id == user["id"] and not body.active:
        raise HTTPException(400, "You cannot deactivate your own account")
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        repository = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", ""))
        target = repository.get_user(tenant_id=user["tenant_id"], user_id=user_id)
        if not target: raise HTTPException(404, "User not found")
        if target["role"] == "owner": raise HTTPException(403, "The organization owner cannot be deactivated here")
        if target["role"] == "admin" and user["role"] != "owner":
            raise HTTPException(403, "Only the owner can change an admin account")
        if not repository.set_user_active(tenant_id=user["tenant_id"], user_id=user_id, active=body.active):
            raise HTTPException(404, "User not found")
    else:
        with _db() as db:
            target = db.execute("SELECT id,role FROM users WHERE id=? AND tenant_id=?", (user_id, user["tenant_id"])).fetchone()
            if not target: raise HTTPException(404, "User not found")
            if target["role"] == "owner": raise HTTPException(403, "The organization owner cannot be deactivated here")
            if target["role"] == "admin" and user["role"] != "owner":
                raise HTTPException(403, "Only the owner can change an admin account")
            db.execute("UPDATE users SET active=? WHERE id=? AND tenant_id=?", (1 if body.active else 0, user_id, user["tenant_id"]))
    return {"id": user_id, "active": body.active}

@app.patch("/admin/users/{user_id}/role")
async def change_tenant_user_role(user_id: str, body: UserRoleInput, user=Depends(current_user)):
    if user["role"] not in {"owner", "admin"}:
        raise HTTPException(403, "Administrator role required")
    if user_id == user["id"]:
        raise HTTPException(400, "You cannot change your own role")
    if not can_assign_role(user["role"], body.role):
        raise HTTPException(403, "Insufficient permission to grant this role")
    postgres_storage = os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres"
    if postgres_storage:
        repository = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", ""))
        target = repository.get_user(tenant_id=user["tenant_id"], user_id=user_id)
        if not target:
            raise HTTPException(404, "User not found")
        if target["role"] == "owner":
            raise HTTPException(403, "The organization owner role is immutable")
        if target["role"] == "hotspot_seller":
            raise HTTPException(403, "Hotspot seller roles must be managed through the seller workflow")
        if target["role"] == "admin" and user["role"] != "owner":
            raise HTTPException(403, "Only the owner can change an admin role")
        if not repository.set_user_role(tenant_id=user["tenant_id"], user_id=user_id, role=body.role):
            raise HTTPException(404, "User not found")
    else:
        with _db() as db:
            target = db.execute("SELECT id,role FROM users WHERE id=? AND tenant_id=?", (user_id, user["tenant_id"])).fetchone()
            if not target:
                raise HTTPException(404, "User not found")
            if target["role"] == "owner":
                raise HTTPException(403, "The organization owner role is immutable")
            if target["role"] == "hotspot_seller":
                raise HTTPException(403, "Hotspot seller roles must be managed through the seller workflow")
            if target["role"] == "admin" and user["role"] != "owner":
                raise HTTPException(403, "Only the owner can change an admin role")
            db.execute("UPDATE users SET role=? WHERE id=? AND tenant_id=?", (body.role, user_id, user["tenant_id"]))
    return {"id": user_id, "role": body.role}

@app.post("/admin/hotspot/seller-accounts", status_code=201)
async def create_hotspot_seller_account(body: SellerAccountInput, user=Depends(current_user)):
    if user["role"] not in {"owner", "admin"}:
        raise HTTPException(403, "Administrator role required")
    email = body.email.strip().lower()
    if email.count("@") != 1 or "." not in email.rsplit("@", 1)[-1]:
        raise HTTPException(400, "A valid email address is required")
    seller = hotspot.get_seller(user["tenant_id"], body.seller_id)
    if not seller or not seller["active"]:
        raise HTTPException(404, "Active seller not found in this organization")
    if seller.get("email") and seller["email"].lower() != email:
        raise HTTPException(400, "Account email must match the seller email")
    uid = str(uuid.uuid4())
    try:
        password_hash = _password_hash(body.password)
        created_at = datetime.now(timezone.utc).isoformat()
        if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
            PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).create_seller_account(
                tenant_id=user["tenant_id"], user_id=uid, seller_id=body.seller_id,
                email=email, password_hash=password_hash, created_at=created_at)
        else:
            with _db() as db:
                db.execute("INSERT INTO users(id,tenant_id,email,password_hash,role,active,created_at,seller_id) VALUES(?,?,?,?,?,?,?,?)",
                    (uid, user["tenant_id"], email, password_hash, "hotspot_seller", 1,
                     created_at, body.seller_id))
    except Exception as exc:
        if isinstance(exc, sqlite3.IntegrityError) or "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
            raise HTTPException(409, "An account with this email already exists") from exc
        raise
    return {"id": uid, "seller_id": body.seller_id, "email": email, "role": "hotspot_seller", "active": True}

@app.post("/auth/register", status_code=201)
def register_tenant(body: TenantRegistrationInput):
    """Public SaaS registration; enabled only with PostgreSQL auth storage."""
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() != "postgres":
        raise HTTPException(404, "Registration is not enabled for this storage mode")
    database_url = os.getenv("NETCONTROL_DATABASE_URL", "")
    now = datetime.now(timezone.utc)
    tenant_id, user_id, subscription_id = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    try:
        PostgresAuthRepository(database_url).register_tenant_owner_trial(
            tenant_id=tenant_id, tenant_name=body.organization_name, user_id=user_id,
            email=body.email, password_hash=_password_hash(body.password),
            now=now.isoformat(), trial_ends_at=(now + __import__("datetime").timedelta(days=14)).isoformat(),
            subscription_id=subscription_id,
        )
    except Exception as exc:
        message = str(exc).lower()
        if any(term in message for term in ("unique", "duplicate", "already exists")):
            raise HTTPException(409, "An account with this email may already exist") from exc
        if isinstance(exc, ValueError):
            raise HTTPException(400, str(exc)) from exc
        raise HTTPException(503, "Registration service is temporarily unavailable") from exc
    return {"tenant_id": tenant_id, "user_id": user_id, "email": body.email,
            "role": "owner", "plan": "starter", "subscription_status": "trialing",
            "trial_ends_at": (now + __import__("datetime").timedelta(days=14)).isoformat()}

def _record_auth_event(*, tenant_id: str | None, user_id: str | None, email: str,
                       event_type: str, success: bool, request: Request | None) -> None:
    # Store only bounded metadata; never store credentials or bearer tokens.
    ip_address = ((request.client.host if request.client else "") if request else "")[:64]
    user_agent = (request.headers.get("user-agent", "") if request else "")[:256]
    created_at = datetime.now(timezone.utc).isoformat()
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres" and tenant_id:
        PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).record_auth_event(
            tenant_id=tenant_id, event_id=str(uuid.uuid4()), user_id=user_id, email=email,
            event_type=event_type, success=success, ip_address=ip_address,
            user_agent=user_agent, created_at=created_at)
        return
    with _db() as db:
        db.execute("""INSERT INTO auth_events
            (id,tenant_id,user_id,email,event_type,success,ip_address,user_agent,created_at)
            VALUES(?,?,?,?,?,?,?,?,?)""",
            (str(uuid.uuid4()), tenant_id, user_id, email[:254], event_type, int(success),
             ip_address, user_agent, created_at))

def _login_limit_keys(email: str, ip_address: str) -> tuple[str, str]:
    normalized = email.strip().lower()
    pair = hashlib.sha256((ip_address + "\0" + normalized).encode()).hexdigest()
    ip_only = hashlib.sha256(ip_address.encode()).hexdigest()
    return "pair:" + pair, "ip:" + ip_only

def _login_lock_remaining(email: str, ip_address: str, *, tenant_id: str | None = None,
                          now: int | None = None) -> int:
    now = int(time.time()) if now is None else int(now)
    pair_key, ip_key = _login_limit_keys(email, ip_address)
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres" and tenant_id:
        return PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).login_lock_remaining(
            tenant_id=tenant_id, pair_key=pair_key, ip_key=ip_key, now=now)
    with _db() as db:
        row = db.execute("SELECT MAX(locked_until) AS until_ts FROM auth_login_limits WHERE bucket_key IN (?,?)",
                         (pair_key, ip_key)).fetchone()
    return max(0, int((row["until_ts"] if row and row["until_ts"] else 0) - now))

def _record_login_failure(email: str, ip_address: str, *, tenant_id: str | None = None,
                          now: int | None = None) -> int:
    now = int(time.time()) if now is None else int(now)
    window = max(60, int(os.getenv("NETCONTROL_LOGIN_WINDOW_SECONDS", "900")))
    lock_seconds = max(60, int(os.getenv("NETCONTROL_LOGIN_LOCK_SECONDS", "900")))
    pair_max = max(2, int(os.getenv("NETCONTROL_LOGIN_PAIR_MAX_FAILURES", "8")))
    ip_max = max(pair_max, int(os.getenv("NETCONTROL_LOGIN_IP_MAX_FAILURES", "40")))
    pair_key, ip_key = _login_limit_keys(email, ip_address)
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres" and tenant_id:
        return PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).record_login_failure(
            tenant_id=tenant_id, pair_key=pair_key, ip_key=ip_key, now=now,
            window=window, lock_seconds=lock_seconds, pair_max=pair_max, ip_max=ip_max)
    with _db() as db:
        db.execute("BEGIN IMMEDIATE")
        # Expired buckets no longer affect authentication. Prune them during
        # failed-login writes so random email/IP pairs cannot grow this table forever.
        retention_seconds = max(window, lock_seconds) * 4
        db.execute("DELETE FROM auth_login_limits WHERE updated_at < ?", (now - retention_seconds,))
        locked_until = 0
        for key, maximum in ((pair_key, pair_max), (ip_key, ip_max)):
            row = db.execute("SELECT failures,window_started_at,locked_until FROM auth_login_limits WHERE bucket_key=?", (key,)).fetchone()
            if row and int(row["locked_until"]) > now:
                locked_until = max(locked_until, int(row["locked_until"]))
                continue
            if not row or now - int(row["window_started_at"]) >= window:
                failures, started = 1, now
            else:
                failures, started = int(row["failures"]) + 1, int(row["window_started_at"])
            until = now + lock_seconds if failures >= maximum else 0
            db.execute("""INSERT INTO auth_login_limits(bucket_key,failures,window_started_at,locked_until,updated_at)
                VALUES(?,?,?,?,?) ON CONFLICT(bucket_key) DO UPDATE SET failures=excluded.failures,
                window_started_at=excluded.window_started_at,locked_until=excluded.locked_until,updated_at=excluded.updated_at""",
                (key, failures, started, until, now))
            locked_until = max(locked_until, until)
    return max(0, locked_until - now)

def _clear_login_pair(email: str, ip_address: str, *, tenant_id: str | None = None) -> None:
    pair_key, _ = _login_limit_keys(email, ip_address)
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres" and tenant_id:
        PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).clear_login_pair(
            tenant_id=tenant_id, pair_key=pair_key)
        return
    with _db() as db:
        db.execute("DELETE FROM auth_login_limits WHERE bucket_key=?", (pair_key,))

@app.post("/auth/login")
def login(body: LoginInput, request: Request):
    ip_address = request.client.host if request.client else "unknown"
    postgres_auth = os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres"
    if postgres_auth and not body.tenant_id:
        raise HTTPException(400, "tenant_id is required when PostgreSQL authentication is enabled")
    remaining = _login_lock_remaining(body.email, ip_address, tenant_id=body.tenant_id)
    if remaining:
        _record_auth_event(tenant_id=body.tenant_id, user_id=None, email=body.email,
            event_type="login_rate_limited", success=False, request=request)
        raise HTTPException(429, "Too many login attempts; try again later",
                           headers={"Retry-After": str(remaining)})
    if postgres_auth:
        repository = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", ""))
        user = repository.get_login_user(tenant_id=body.tenant_id, email=body.email)
    else:
        with _db() as db:
            user = db.execute("SELECT * FROM users WHERE email=?", (body.email,)).fetchone()
            user = dict(user) if user else None
    valid = bool(user and user["active"] and _password_ok(body.password, user["password_hash"]))
    if not valid:
        _record_login_failure(body.email, ip_address, tenant_id=body.tenant_id)
        _record_auth_event(tenant_id=(user["tenant_id"] if user else body.tenant_id),
            user_id=(user["id"] if user else None), email=body.email,
            event_type="login", success=False, request=request)
        raise HTTPException(401, "Invalid email or password")
    _clear_login_pair(body.email, ip_address, tenant_id=user["tenant_id"])
    _record_auth_event(tenant_id=user["tenant_id"], user_id=user["id"], email=user["email"],
        event_type="login", success=True, request=request)
    now = int(time.time())
    session_id = str(uuid.uuid4())
    issued_at = datetime.now(timezone.utc).isoformat()
    expires_at = datetime.fromtimestamp(now + TOKEN_TTL, timezone.utc).isoformat()
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).create_session(
            tenant_id=user["tenant_id"], user_id=user["id"], session_id=session_id,
            created_at=issued_at, expires_at=expires_at, ip_address=ip_address,
            user_agent=request.headers.get("user-agent", "")[:500])
    else:
        with _db() as db:
            db.execute("INSERT INTO auth_sessions(id,tenant_id,user_id,created_at,expires_at,last_seen_at,ip_address,user_agent) VALUES(?,?,?,?,?,?,?,?)",
                (session_id, user["tenant_id"], user["id"], issued_at, expires_at, issued_at,
                 ip_address, request.headers.get("user-agent", "")[:500]))
    token = _token({"sub": user["id"], "tid": user["tenant_id"], "ver": int(user.get("auth_version", 0)),
                    "jti": session_id, "iat": now, "exp": now + TOKEN_TTL})
    return {"access_token": token, "token_type": "bearer", "expires_in": TOKEN_TTL,
            "user": {"id": user["id"], "email": user["email"], "role": user["role"], "tenant_id": user["tenant_id"], "seller_id": user.get("seller_id")}}

@app.post("/auth/change-password")
async def change_own_password(body: ChangePasswordInput, request: Request, user=Depends(current_user)):
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        repository = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", ""))
        credentials = repository.get_login_user(tenant_id=user["tenant_id"], email=user["email"])
        if not credentials or not _password_ok(body.current_password, credentials["password_hash"]):
            raise HTTPException(400, "Current password is incorrect")
        repository.change_password(tenant_id=user["tenant_id"], user_id=user["id"], password_hash=_password_hash(body.new_password))
    else:
        with _db() as db:
            row = db.execute("SELECT password_hash FROM users WHERE id=? AND tenant_id=?", (user["id"], user["tenant_id"])).fetchone()
            if not row or not _password_ok(body.current_password, row["password_hash"]):
                raise HTTPException(400, "Current password is incorrect")
            db.execute("UPDATE users SET password_hash=?,auth_version=auth_version+1 WHERE id=? AND tenant_id=?",
                       (_password_hash(body.new_password), user["id"], user["tenant_id"]))
    _record_auth_event(tenant_id=user["tenant_id"], user_id=user["id"], email=user["email"],
        event_type="password_change", success=True, request=request)
    return {"ok": True, "sessions_revoked": True, "message": "Password changed; sign in again"}

@app.post("/admin/users/{user_id}/reset-password")
async def admin_reset_user_password(user_id: str, body: AdminPasswordResetInput, request: Request,
                                    user=Depends(current_user)):
    if user["role"] not in {"owner", "admin"}:
        raise HTTPException(403, "Administrator role required")
    if user_id == user["id"]:
        raise HTTPException(400, "Use the change-password endpoint for your own account")
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        repository = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", ""))
        target = repository.get_user(tenant_id=user["tenant_id"], user_id=user_id)
        if not target: raise HTTPException(404, "User not found")
        if target["role"] in {"owner", "admin"} and user["role"] != "owner":
            raise HTTPException(403, "Only the owner can reset an administrator password")
        if not repository.change_password(tenant_id=user["tenant_id"], user_id=user_id,
                                          password_hash=_password_hash(body.new_password)):
            raise HTTPException(404, "User not found")
        target_email = target["email"]
    else:
        with _db() as db:
            target = db.execute("SELECT id,email,role FROM users WHERE id=? AND tenant_id=?",
                                (user_id, user["tenant_id"])).fetchone()
            if not target: raise HTTPException(404, "User not found")
            if target["role"] == "owner": raise HTTPException(403, "The organization owner password cannot be reset here")
            if target["role"] == "admin" and user["role"] != "owner":
                raise HTTPException(403, "Only the owner can reset an administrator password")
            db.execute("UPDATE users SET password_hash=?,auth_version=auth_version+1 WHERE id=? AND tenant_id=?",
                       (_password_hash(body.new_password), user_id, user["tenant_id"]))
            target_email = target["email"]
    _record_auth_event(tenant_id=user["tenant_id"], user_id=user_id, email=target_email,
        event_type="admin_password_reset", success=True, request=request)
    return {"id": user_id, "password_reset": True, "sessions_revoked": True}

@app.get("/admin/auth-events")
async def list_auth_events(limit: int = 50, user=Depends(current_user)):
    if user["role"] not in {"owner", "admin"}:
        raise HTTPException(403, "Administrator role required")
    if not 1 <= limit <= 200: raise HTTPException(400, "limit must be between 1 and 200")
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        rows = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).list_auth_events(
            tenant_id=user["tenant_id"], limit=limit)
    else:
        with _db() as db:
            rows = db.execute("""SELECT id,user_id,email,event_type,success,ip_address,user_agent,created_at
                FROM auth_events WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?""",
                (user["tenant_id"], limit)).fetchall()
        rows = [dict(row) for row in rows]
    return {"items": rows}

@app.delete("/admin/auth-events")
async def prune_auth_events(older_than_days: int = 90, dry_run: bool = True,
                            user=Depends(current_user)):
    if user["role"] not in {"owner", "admin"}:
        raise HTTPException(403, "Administrator role required")
    if not 30 <= older_than_days <= 3650:
        raise HTTPException(400, "older_than_days must be between 30 and 3650")
    cutoff = (datetime.now(timezone.utc) - __import__("datetime").timedelta(days=older_than_days)).isoformat()
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        count = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).prune_auth_events(
            tenant_id=user["tenant_id"], cutoff=cutoff, dry_run=dry_run)
    else:
        with _db() as db:
            count = db.execute("SELECT COUNT(*) FROM auth_events WHERE tenant_id=? AND created_at<?",
                               (user["tenant_id"], cutoff)).fetchone()[0]
            if not dry_run:
                db.execute("DELETE FROM auth_events WHERE tenant_id=? AND created_at<?",
                           (user["tenant_id"], cutoff))
    return {"tenant_id": user["tenant_id"], "older_than_days": older_than_days,
            "cutoff": cutoff, "matched_events": count, "deleted": 0 if dry_run else count,
            "dry_run": dry_run}

@app.get("/auth/sessions")
async def list_own_sessions(request: Request, user=Depends(current_user)):
    claims = _decode(request.headers["authorization"][7:].strip())
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        rows = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).list_sessions(
            tenant_id=user["tenant_id"], user_id=user["id"], limit=100)
    else:
        with _db() as db:
            rows = db.execute("""SELECT id,created_at,expires_at,last_seen_at,ip_address,user_agent,revoked_at
                FROM auth_sessions WHERE tenant_id=? AND user_id=? ORDER BY created_at DESC LIMIT 100""",
                (user["tenant_id"], user["id"])).fetchall()
            rows = [dict(row) for row in rows]
    return {"items": [{**dict(row), "current": row["id"] == claims.get("jti")} for row in rows]}

@app.delete("/auth/sessions/{session_id}")
async def revoke_own_session(session_id: str, user=Depends(current_user)):
    now = datetime.now(timezone.utc).isoformat()
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        changed = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).revoke_session(
            tenant_id=user["tenant_id"], user_id=user["id"], session_id=session_id, revoked_at=now)
    else:
        with _db() as db:
            cur = db.execute("UPDATE auth_sessions SET revoked_at=? WHERE id=? AND tenant_id=? AND user_id=? AND revoked_at IS NULL",
                (now, session_id, user["tenant_id"], user["id"]))
            changed = cur.rowcount == 1
    if not changed:
        raise HTTPException(404, "Active session not found")
    return {"session_id": session_id, "revoked": True}

@app.delete("/auth/sessions")
async def revoke_other_sessions(request: Request, user=Depends(current_user)):
    claims = _decode(request.headers["authorization"][7:].strip())
    if not claims.get("jti"):
        raise HTTPException(400, "Current session cannot be identified")
    now = datetime.now(timezone.utc).isoformat()
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        count = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).revoke_other_sessions(
            tenant_id=user["tenant_id"], user_id=user["id"], current_session_id=claims["jti"], revoked_at=now)
    else:
        with _db() as db:
            cur = db.execute("UPDATE auth_sessions SET revoked_at=? WHERE tenant_id=? AND user_id=? AND id<>? AND revoked_at IS NULL",
                (now, user["tenant_id"], user["id"], claims["jti"]))
            count = cur.rowcount
    return {"revoked_sessions": count, "current_session_preserved": True}

def _send_recovery_email(recipient: str, token: str) -> None:
    """Send a one-time recovery link; never log or return the token."""
    host = os.getenv("NETCONTROL_SMTP_HOST", "").strip()
    sender = os.getenv("NETCONTROL_SMTP_FROM", "").strip()
    if not host or not sender:
        raise RuntimeError("Password recovery email delivery is not configured")
    port = int(os.getenv("NETCONTROL_SMTP_PORT", "465"))
    username = os.getenv("NETCONTROL_SMTP_USER", "")
    password = os.getenv("NETCONTROL_SMTP_PASSWORD", "")
    base_url = os.getenv("NETCONTROL_PASSWORD_RESET_URL", "").strip()
    if not base_url.startswith("https://"):
        raise RuntimeError("NETCONTROL_PASSWORD_RESET_URL must be an HTTPS URL")
    message = EmailMessage()
    message["Subject"] = "NETCONTROL — récupération du compte"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        "Une demande de réinitialisation du mot de passe a été effectuée. "
        "Si vous êtes à l'origine de cette demande, ouvrez ce lien :\n\n"
        f"{base_url}?token={token}\n\n"
        "Ce lien expire dans 20 minutes et ne peut être utilisé qu'une seule fois. "
        "Ignorez ce message si vous n'avez pas demandé cette opération."
    )
    with smtplib.SMTP_SSL(host, port, timeout=10) as smtp:
        if username:
            smtp.login(username, password)
        smtp.send_message(message)

@app.post("/auth/password-recovery/request")
def request_password_recovery(body: PasswordRecoveryRequest):
    """Always return a generic response to avoid account enumeration."""
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        if not body.tenant_id:
            raise HTTPException(400, "tenant_id is required when PostgreSQL authentication is enabled")
        repository = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", ""))
        user = repository.get_login_user(tenant_id=body.tenant_id, email=body.email)
    else:
        with _db() as db:
            row = db.execute("SELECT id,tenant_id,email,active FROM users WHERE email=?", (body.email,)).fetchone()
            user = dict(row) if row else None
    generic = {"ok": True, "message": "If the account exists, recovery instructions will be sent."}
    if not user or not user.get("active"):
        return generic
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=20)
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        repository.create_password_reset_token(tenant_id=user["tenant_id"], user_id=user["id"],
            token_hash=token_hash, created_at=now.isoformat(), expires_at=expires.isoformat())
    else:
        with _db() as db:
            db.execute("UPDATE auth_password_reset_tokens SET revoked_at=? WHERE tenant_id=? AND user_id=? AND used_at IS NULL AND revoked_at IS NULL",
                       (now.isoformat(), user["tenant_id"], user["id"]))
            db.execute("INSERT INTO auth_password_reset_tokens(id,tenant_id,user_id,token_hash,created_at,expires_at) VALUES(?,?,?,?,?,?)",
                       (str(uuid.uuid4()), user["tenant_id"], user["id"], token_hash, now.isoformat(), expires.isoformat()))
    try:
        _send_recovery_email(user["email"], raw_token)
    except Exception as exc:
        # Invalidate the undispatched token. Do not expose SMTP details or account state.
        if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
            repository.revoke_password_reset_token(tenant_id=user["tenant_id"], token_hash=token_hash)
        else:
            with _db() as db:
                db.execute("UPDATE auth_password_reset_tokens SET revoked_at=? WHERE token_hash=? AND tenant_id=?",
                           (datetime.now(timezone.utc).isoformat(), token_hash, user["tenant_id"]))
        # Keep the same public response for known and unknown accounts. Delivery
        # failures are deliberately not reflected to the requester.
        return generic
    _record_auth_event(tenant_id=user["tenant_id"], user_id=user["id"], email=user["email"],
        event_type="password_recovery_requested", success=True, request=None)
    return generic

@app.post("/auth/password-recovery/complete")
def complete_password_recovery(body: PasswordRecoveryComplete):
    token_hash = hashlib.sha256(body.token.encode()).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    if os.getenv("NETCONTROL_AUTH_STORAGE", "sqlite").strip().lower() == "postgres":
        ok = PostgresAuthRepository(os.getenv("NETCONTROL_DATABASE_URL", "")).complete_password_recovery(
            tenant_id=body.tenant_id, token_hash=token_hash,
            password_hash=_password_hash(body.new_password), now=now)
        if not ok:
            raise HTTPException(400, "Invalid or expired recovery token")
        return {"ok": True, "password_reset": True, "sessions_revoked": True}
    with _db() as db:
        row = db.execute("SELECT id,tenant_id,user_id,expires_at FROM auth_password_reset_tokens "
            "WHERE token_hash=? AND used_at IS NULL AND revoked_at IS NULL", (token_hash,)).fetchone()
        if not row or row["expires_at"] <= now:
            raise HTTPException(400, "Invalid or expired recovery token")
        changed = db.execute("UPDATE auth_password_reset_tokens SET used_at=? WHERE id=? AND used_at IS NULL AND revoked_at IS NULL",
            (now, row["id"]))
        if changed.rowcount != 1:
            raise HTTPException(400, "Invalid or expired recovery token")
        db.execute("UPDATE users SET password_hash=?,auth_version=auth_version+1 WHERE id=? AND tenant_id=?",
            (_password_hash(body.new_password), row["user_id"], row["tenant_id"]))
        db.execute("UPDATE auth_sessions SET revoked_at=? WHERE tenant_id=? AND user_id=? AND revoked_at IS NULL",
            (now, row["tenant_id"], row["user_id"]))
        db.execute("UPDATE auth_password_reset_tokens SET revoked_at=? WHERE tenant_id=? AND user_id=? AND id<>? AND used_at IS NULL AND revoked_at IS NULL",
            (now, row["tenant_id"], row["user_id"], row["id"]))
    return {"ok": True, "password_reset": True, "sessions_revoked": True}

@app.get("/auth/me")
async def me(user=Depends(current_user)):
    return {"id": user["id"], "email": user["email"], "role": user["role"], "tenant_id": user["tenant_id"], "seller_id": user.get("seller_id")}

@app.get('/seller')
def seller_portal_page():
    return FileResponse(ROOT / 'web' / 'seller.html')

@app.get('/portal')
def captive_portal_page():
    return FileResponse(ROOT / 'web' / 'captive-portal.html')

@app.get("/")
def web_index():
    return FileResponse(ROOT / "web" / "index.html")
app.mount("/web", StaticFiles(directory=ROOT / "web"), name="web")
