from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken
from urllib.parse import urlparse
import httpx

PROVIDER_ENV = {
    "orange_money": "ORANGE_MONEY",
    "airtel_money": "AIRTEL_MONEY",
    "mpesa": "MPESA",
    "afrimoney": "AFRIMONEY",
}


class GatewayNotConfigured(RuntimeError):
    pass


class GatewayError(RuntimeError):
    pass


class PaymentProviderConfigStore:
    """Encrypted tenant-scoped provider credentials; requires a stable Fernet key."""
    def __init__(self, database_path, encryption_key=None, database_url=None):
        self.path = str(database_path)
        self.database_url = database_url or ""
        key = encryption_key or os.getenv("NETCONTROL_SECRETS_KEY", "")
        if not key:
            self.fernet = None
        else:
            try:
                self.fernet = Fernet(key.encode() if isinstance(key, str) else key)
            except Exception as exc:
                raise ValueError("NETCONTROL_SECRETS_KEY must be a valid Fernet key") from exc
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS hotspot_provider_configs (
                tenant_id TEXT NOT NULL, provider TEXT NOT NULL, payment_url TEXT NOT NULL,
                health_url TEXT NOT NULL DEFAULT '', merchant_id TEXT NOT NULL,
                api_token_enc BLOB NOT NULL, webhook_secret_enc BLOB NOT NULL,
                callback_url TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL, PRIMARY KEY(tenant_id,provider))""")

    def _seal(self, value):
        if not self.fernet:
            raise RuntimeError("Provider secrets cannot be saved until NETCONTROL_SECRETS_KEY is configured")
        return self.fernet.encrypt(value.encode())

    def _open(self, value):
        if not self.fernet:
            raise RuntimeError("NETCONTROL_SECRETS_KEY is not configured")
        try:
            return self.fernet.decrypt(value).decode()
        except InvalidToken as exc:
            raise RuntimeError("Stored provider secret cannot be decrypted; check NETCONTROL_SECRETS_KEY") from exc

    def save(self, tenant_id, provider, *, payment_url, health_url, merchant_id, api_token, webhook_secret, callback_url, enabled):
        from datetime import datetime, timezone
        if provider not in PROVIDER_ENV:
            raise ValueError("Unsupported Mobile Money provider")
        for label, url in (("payment", payment_url), ("health", health_url), ("callback", callback_url)):
            parsed = urlparse(url)
            if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1"}:
                raise ValueError(f"{label.title()} URL must use HTTPS")
        if not merchant_id.strip() or not api_token.strip() or not webhook_secret.strip():
            raise ValueError("Merchant ID, API token and webhook secret are required")
        if self.database_url:
            from netcontrol_host.postgres_auth import PostgresAuthRepository
            from datetime import datetime, timezone
            PostgresAuthRepository(self.database_url).save_saas_provider_config(
                tenant_id=tenant_id, provider=provider, payment_url=payment_url, health_url=health_url,
                merchant_id=merchant_id, api_token_enc=self._seal(api_token), webhook_secret_enc=self._seal(webhook_secret),
                callback_url=callback_url, enabled=enabled, updated_at=datetime.now(timezone.utc).isoformat())
            return self.get(tenant_id, provider)
        with sqlite3.connect(self.path) as db:
            db.execute("""INSERT INTO hotspot_provider_configs VALUES(?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(tenant_id,provider) DO UPDATE SET payment_url=excluded.payment_url,
                health_url=excluded.health_url,merchant_id=excluded.merchant_id,
                api_token_enc=excluded.api_token_enc,webhook_secret_enc=excluded.webhook_secret_enc,
                callback_url=excluded.callback_url,enabled=excluded.enabled,updated_at=excluded.updated_at""",
                (tenant_id, provider, payment_url, health_url, merchant_id, self._seal(api_token),
                 self._seal(webhook_secret), callback_url, int(enabled), datetime.now(timezone.utc).isoformat()))
        return self.get(tenant_id, provider)

    def get(self, tenant_id, provider):
        if self.database_url:
            from netcontrol_host.postgres_auth import PostgresAuthRepository
            row = PostgresAuthRepository(self.database_url).get_saas_provider_config(tenant_id=tenant_id, provider=provider)
            if not row:
                return None
            row["api_token"] = self._open(row.pop("api_token_enc"))
            row["webhook_secret"] = self._open(row.pop("webhook_secret_enc"))
            row["enabled"] = bool(row["enabled"])
            return row
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT * FROM hotspot_provider_configs WHERE tenant_id=? AND provider=?", (tenant_id, provider)).fetchone()
        if not row:
            return None
        result = dict(row)
        result["api_token"] = self._open(result.pop("api_token_enc"))
        result["webhook_secret"] = self._open(result.pop("webhook_secret_enc"))
        result["enabled"] = bool(result["enabled"])
        return result

    def list_public(self, tenant_id):
        if self.database_url:
            from netcontrol_host.postgres_auth import PostgresAuthRepository
            rows = PostgresAuthRepository(self.database_url).list_saas_provider_configs(tenant_id=tenant_id)
            return [{**dict(row), "enabled": bool(row["enabled"])} for row in rows]
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("SELECT provider,payment_url,health_url,merchant_id,callback_url,enabled,updated_at FROM hotspot_provider_configs WHERE tenant_id=? ORDER BY provider", (tenant_id,)).fetchall()
        return [dict(r) for r in rows]

    def set_enabled(self, tenant_id, provider, enabled):
        if self.database_url:
            from datetime import datetime, timezone
            from netcontrol_host.postgres_auth import PostgresAuthRepository
            ok = PostgresAuthRepository(self.database_url).set_saas_provider_enabled(tenant_id=tenant_id, provider=provider, enabled=enabled, updated_at=datetime.now(timezone.utc).isoformat())
            if not ok:
                raise ValueError("Provider is not configured")
            return next((x for x in self.list_public(tenant_id) if x["provider"] == provider), None)
        with sqlite3.connect(self.path) as db:
            cur = db.execute("UPDATE hotspot_provider_configs SET enabled=?,updated_at=datetime('now') WHERE tenant_id=? AND provider=?",
                             (int(bool(enabled)), tenant_id, provider))
            if cur.rowcount != 1:
                raise ValueError("Provider is not configured")
        result = next((x for x in self.list_public(tenant_id) if x['provider'] == provider), None)
        if result is not None:
            result['enabled'] = bool(result['enabled'])
        return result

    def webhook_secret_for_intent(self, intent_id, provider):
        with sqlite3.connect(self.path) as db:
            row = db.execute("SELECT tenant_id FROM hotspot_payment_intents WHERE id=? AND provider=?", (intent_id, provider)).fetchone()
        if not row:
            return None
        config = self.get(row[0], provider)
        return config["webhook_secret"] if config and config["enabled"] else None


class RestPaymentGateway:
    """Configurable outbound REST adapter for a provider or licensed aggregator.

    The remote endpoint must implement NETCONTROL's documented JSON contract;
    this is not a claim of native compatibility with each operator's private API.
    """
    def __init__(self, provider: str, *, environ=None, transport=None, config=None):
        if provider not in PROVIDER_ENV:
            raise ValueError("Unsupported Mobile Money provider")
        self.provider = provider
        self.transport = transport
        self.env = os.environ if environ is None else environ
        prefix = "NETCONTROL_" + PROVIDER_ENV[provider]
        self.url = self.env.get(prefix + "_PAYMENT_CREATE_URL", "").strip()
        self.token = self.env.get(prefix + "_API_TOKEN", "").strip()
        self.merchant_id = self.env.get(prefix + "_MERCHANT_ID", "").strip()
        self.callback_url = self.env.get("NETCONTROL_MOBILE_MONEY_CALLBACK_URL", "").strip()
        self.timeout = float(self.env.get("NETCONTROL_MOBILE_MONEY_TIMEOUT_SECONDS", "12"))
        self.config = config or {}
        if self.config:
            self.url = self.config.get("payment_url", self.url)
            self.token = self.config.get("api_token", self.token)
            self.merchant_id = self.config.get("merchant_id", self.merchant_id)
            self.callback_url = self.config.get("callback_url", self.callback_url)
            self.health_url = self.config.get("health_url", "")
        else:
            self.health_url = ""

    @property
    def configured(self):
        return bool(self.url and self.token and self.merchant_id and self.callback_url)

    async def test_connection(self) -> dict:
        if not self.configured or not self.health_url:
            raise GatewayNotConfigured("Provider health-check URL is not configured")
        parsed = urlparse(self.health_url)
        if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1"}:
            raise GatewayError("Provider health-check URL must use HTTPS")
        try:
            async with httpx.AsyncClient(timeout=self.timeout, transport=self.transport) as client:
                response = await client.get(self.health_url, headers={"Authorization": f"Bearer {self.token}", "Accept": "application/json"})
                response.raise_for_status()
        except httpx.HTTPError as exc:
            raise GatewayError("Provider health check failed") from exc
        return {"reachable": True, "http_status": response.status_code}

    async def initiate(self, intent: dict) -> dict:
        if not self.configured:
            raise GatewayNotConfigured(f"{self.provider} payment gateway is not configured")
        parsed = urlparse(self.url)
        if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1"}:
            raise GatewayError("Payment gateway URL must use HTTPS")
        if not 1 <= self.timeout <= 30:
            raise GatewayError("Payment gateway timeout must be between 1 and 30 seconds")
        payload = {
            "merchant_id": self.merchant_id,
            "merchant_reference": intent["id"],
            "amount_minor": int(intent["amount_minor"]),
            "currency": intent["currency"],
            "customer_msisdn": intent["customer_msisdn"],
            "callback_url": f"{self.callback_url.rstrip('/')}/{self.provider}",
            "expires_at": intent["expires_at"],
            "metadata": {"tenant_id": intent["tenant_id"], "seller_id": intent["seller_id"],
                         "plan_id": intent["plan_id"], "quantity": int(intent["quantity"])},
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout, transport=self.transport) as client:
                response = await client.post(self.url, json=payload, headers={
                    "Authorization": f"Bearer {self.token}",
                    "Idempotency-Key": intent["id"],
                    "Accept": "application/json",
                })
                response.raise_for_status()
                data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise GatewayError("Payment provider request failed") from exc
        if not isinstance(data, dict):
            raise GatewayError("Payment provider returned an invalid response")
        reference = str(data.get("provider_reference", data.get("transaction_id", "")))[:128]
        checkout_url = str(data.get("checkout_url", data.get("payment_url", "")))[:2048]
        if not reference:
            raise GatewayError("Payment provider response has no transaction reference")
        if checkout_url:
            checkout = urlparse(checkout_url)
            if checkout.scheme != "https":
                raise GatewayError("Provider checkout URL must use HTTPS")
        return {"provider_reference": reference, "checkout_url": checkout_url,
                "provider_status": str(data.get("status", "pending"))[:40]}
