from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path

SUPPORTED_PROVIDERS = {"orange_money", "airtel_money", "mpesa", "afrimoney"}


class MobileMoneyStore:
    """Tenant- and seller-scoped Mobile Money intents plus signed webhook ledger."""
    def __init__(self, database_path: str | Path):
        self.path = str(database_path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS hotspot_payment_intents (
                id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, seller_id TEXT NOT NULL,
                plan_id TEXT NOT NULL, quantity INTEGER NOT NULL, provider TEXT NOT NULL,
                customer_msisdn TEXT NOT NULL, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL,
                status TEXT NOT NULL, provider_reference TEXT NOT NULL DEFAULT '',
                sale_id TEXT, expires_at TEXT NOT NULL, created_at TEXT NOT NULL,
                confirmed_at TEXT, updated_at TEXT NOT NULL,
                checkout_url TEXT NOT NULL DEFAULT '', gateway_status TEXT NOT NULL DEFAULT ''
            )""")
            columns = {r["name"] for r in db.execute("PRAGMA table_info(hotspot_payment_intents)").fetchall()}
            if "checkout_url" not in columns:
                db.execute("ALTER TABLE hotspot_payment_intents ADD COLUMN checkout_url TEXT NOT NULL DEFAULT ''")
            if "gateway_status" not in columns:
                db.execute("ALTER TABLE hotspot_payment_intents ADD COLUMN gateway_status TEXT NOT NULL DEFAULT ''")
            db.execute("CREATE INDEX IF NOT EXISTS ix_payment_intents_seller ON hotspot_payment_intents(tenant_id,seller_id,created_at DESC)")

    def _db(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def _now():
        return datetime.now(timezone.utc)

    def create_intent(self, tenant_id, seller_id, plan, quantity, provider, customer_msisdn):
        if provider not in SUPPORTED_PROVIDERS:
            raise ValueError("Unsupported Mobile Money provider")
        if not customer_msisdn or len(customer_msisdn) < 9 or len(customer_msisdn) > 20:
            raise ValueError("A valid customer phone number is required")
        quantity = int(quantity)
        if not 1 <= quantity <= 100:
            raise ValueError("Quantity must be between 1 and 100")
        amount = int(plan["price_minor"]) * quantity
        if amount <= 0 or amount > 9_000_000_000_000_000:
            raise ValueError("Mobile Money requires a positive amount within supported range")
        now = self._now()
        intent_id = str(uuid.uuid4())
        expires = now + timedelta(minutes=15)
        with self._db() as db:
            db.execute("""INSERT INTO hotspot_payment_intents
                (id,tenant_id,seller_id,plan_id,quantity,provider,customer_msisdn,amount_minor,currency,status,expires_at,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,'pending',?,?,?)""",
                (intent_id, tenant_id, seller_id, plan["id"], quantity, provider, customer_msisdn,
                 amount, plan["currency"], expires.isoformat(), now.isoformat(), now.isoformat()))
        return self.get_intent(tenant_id, seller_id, intent_id)

    def get_intent(self, tenant_id, seller_id, intent_id):
        with self._db() as db:
            row = db.execute("SELECT * FROM hotspot_payment_intents WHERE tenant_id=? AND seller_id=? AND id=?",
                             (tenant_id, seller_id, intent_id)).fetchone()
            if row and row["status"] == "pending" and datetime.fromisoformat(row["expires_at"]) < self._now():
                db.execute("UPDATE hotspot_payment_intents SET status='expired',updated_at=? WHERE id=? AND status='pending'",
                           (self._now().isoformat(), intent_id))
                row = db.execute("SELECT * FROM hotspot_payment_intents WHERE id=?", (intent_id,)).fetchone()
        return dict(row) if row else None

    def list_intents(self, tenant_id, seller_id, limit=50):
        with self._db() as db:
            rows = db.execute("SELECT * FROM hotspot_payment_intents WHERE tenant_id=? AND seller_id=? ORDER BY created_at DESC LIMIT ?",
                              (tenant_id, seller_id, min(max(int(limit), 1), 100))).fetchall()
        return [dict(r) for r in rows]


    def list_tenant_intents(self, tenant_id, limit=100):
        limit = min(max(int(limit), 1), 200)
        with self._db() as db:
            rows = db.execute("""SELECT id,seller_id,plan_id,quantity,provider,customer_msisdn,
                amount_minor,currency,status,provider_reference,sale_id,expires_at,created_at,
                confirmed_at,updated_at,gateway_status FROM hotspot_payment_intents
                WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?""", (tenant_id, limit)).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            phone = item.pop('customer_msisdn', '')
            item['customer_phone_masked'] = ('*' * max(0, len(phone)-4) + phone[-4:]) if phone else ''
            items.append(item)
        return items

    def attach_gateway_result(self, tenant_id, seller_id, intent_id, result):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT status FROM hotspot_payment_intents WHERE tenant_id=? AND seller_id=? AND id=?",
                             (tenant_id, seller_id, intent_id)).fetchone()
            if not row or row["status"] != "pending":
                raise ValueError("Payment intent is no longer pending")
            duplicate = db.execute("SELECT id FROM hotspot_payment_intents WHERE provider_reference=? AND provider_reference<>'' AND id<>?",
                                   (result["provider_reference"], intent_id)).fetchone()
            if duplicate:
                raise ValueError("Provider transaction reference has already been used")
            db.execute("UPDATE hotspot_payment_intents SET provider_reference=?,checkout_url=?,gateway_status=?,updated_at=? WHERE id=? AND status='pending'",
                       (result["provider_reference"], result.get("checkout_url", ""), result.get("provider_status", "pending"),
                        self._now().isoformat(), intent_id))
            row = db.execute("SELECT * FROM hotspot_payment_intents WHERE id=?", (intent_id,)).fetchone()
        return dict(row)

    def mark_gateway_error(self, tenant_id, seller_id, intent_id):
        with self._db() as db:
            db.execute("UPDATE hotspot_payment_intents SET status='failed',gateway_status='initiation_failed',updated_at=? WHERE tenant_id=? AND seller_id=? AND id=? AND status='pending'",
                       (self._now().isoformat(), tenant_id, seller_id, intent_id))

    def apply_webhook(self, provider, payload):
        if provider not in SUPPORTED_PROVIDERS:
            raise ValueError("Unsupported Mobile Money provider")
        intent_id = str(payload.get("intent_id", ""))
        status = str(payload.get("status", ""))
        provider_reference = str(payload.get("provider_reference", ""))[:128]
        if not intent_id or not provider_reference or status not in {"confirmed", "failed"}:
            raise ValueError("Webhook payload is incomplete")
        now = self._now().isoformat()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM hotspot_payment_intents WHERE id=? AND provider=?", (intent_id, provider)).fetchone()
            if not row:
                raise ValueError("Payment intent not found for this provider")
            if int(payload.get("amount_minor", -1)) != int(row["amount_minor"]) or payload.get("currency") != row["currency"]:
                raise ValueError("Webhook amount or currency does not match the intent")
            if row["provider_reference"] and row["provider_reference"] != provider_reference:
                raise ValueError("Webhook provider reference does not match the initiated transaction")
            duplicate = db.execute("SELECT id FROM hotspot_payment_intents WHERE provider=? AND provider_reference=? AND provider_reference<>'' AND id<>?",
                                   (provider, provider_reference, intent_id)).fetchone()
            if duplicate:
                raise ValueError("Provider transaction reference has already been used")
            if row["status"] in {"confirmed", "processing", "consumed"}:
                if status == "confirmed" and row["provider_reference"] == provider_reference:
                    return dict(row)
                raise ValueError("A confirmed payment cannot be changed")
            if row["status"] in {"failed", "expired"}:
                raise ValueError("Payment intent is no longer payable")
            if datetime.fromisoformat(row["expires_at"]) < self._now():
                db.execute("UPDATE hotspot_payment_intents SET status='expired',updated_at=? WHERE id=?", (now, intent_id))
                raise ValueError("Payment intent has expired")
            db.execute("""UPDATE hotspot_payment_intents SET status=?,provider_reference=?,confirmed_at=?,updated_at=? WHERE id=?""",
                       (status, provider_reference, now if status == "confirmed" else None, now, intent_id))
            updated = db.execute("SELECT * FROM hotspot_payment_intents WHERE id=?", (intent_id,)).fetchone()
        return dict(updated)

    def reconciliation_report(self, tenant_id, start_date=None, end_date=None):
        """Cross-check payment intents and sales by both immutable ID and provider reference."""
        clauses = ["tenant_id=?"]
        params = [tenant_id]
        if start_date:
            clauses.append("created_at>=?")
            params.append(start_date + "T00:00:00")
        if end_date:
            clauses.append("created_at<?")
            params.append(end_date + "T23:59:59.999999")
        where = " AND ".join(clauses)
        with self._db() as db:
            intents = db.execute(f"SELECT * FROM hotspot_payment_intents WHERE {where} ORDER BY created_at DESC LIMIT 10000", params).fetchall()
            sales = db.execute("""SELECT id,tenant_id,plan_id,quantity,total_minor,currency,payment_method,payment_status,
                payment_reference,created_at,seller_id FROM hotspot_sales
                WHERE tenant_id=? AND payment_method IN ('mobile_money','mobile_money_manual')
                AND created_at>=COALESCE(?, '0000') AND created_at<?
                ORDER BY created_at DESC LIMIT 10000""",
                (tenant_id, (start_date + "T00:00:00") if start_date else None,
                 (end_date + "T23:59:59.999999") if end_date else '9999')).fetchall()
        sales = [dict(x) for x in sales]
        by_id = {x['id']: x for x in sales}
        by_ref = {}
        for sale in sales:
            ref = (sale.get('payment_reference') or '').strip()
            if ref:
                by_ref.setdefault(ref, []).append(sale)
        items, linked_sale_ids = [], set()
        for raw in intents:
            item = dict(raw)
            ref = (item.get('provider_reference') or '').strip()
            sale = by_id.get(item.get('sale_id')) if item.get('sale_id') else None
            ref_matches = by_ref.get(ref, []) if ref else []
            duplicate_ref = len(ref_matches) > 1
            if sale is None and len(ref_matches) == 1:
                sale = ref_matches[0]
            if sale:
                linked_sale_ids.add(sale['id'])
            if duplicate_ref:
                linked_sale_ids.update(x['id'] for x in ref_matches)
                state = 'duplicate_sale_reference'
            elif item['status'] == 'consumed' and sale:
                exact = (int(sale['total_minor']) == int(item['amount_minor'])
                         and sale['currency'] == item['currency']
                         and sale['payment_reference'] == ref
                         and int(sale['quantity']) == int(item['quantity'])
                         and sale['plan_id'] == item['plan_id']
                         and sale['payment_status'] == 'paid')
                state = 'matched' if exact else 'mismatch'
            elif sale and item.get('sale_id') is None and item['status'] in {'confirmed', 'processing', 'consumed'}:
                state = 'sale_link_missing' if (int(sale['total_minor']) == int(item['amount_minor'])
                    and sale['currency'] == item['currency'] and int(sale['quantity']) == int(item['quantity'])
                    and sale['plan_id'] == item['plan_id'] and sale['payment_status'] == 'paid') else 'mismatch'
            elif item['status'] in {'confirmed', 'processing'} and not item.get('sale_id'):
                state = 'confirmed_not_sold'
            elif item['status'] == 'consumed' and not sale:
                state = 'missing_sale'
            else:
                state = 'not_settled'
            items.append({'record_type':'payment_intent', 'id':item['id'], 'provider':item['provider'],
                'provider_reference':ref, 'sale_id':item.get('sale_id'), 'amount_minor':item['amount_minor'],
                'currency':item['currency'], 'quantity':item['quantity'], 'payment_status':item['status'],
                'created_at':item['created_at'], 'reconciliation_status':state})
        for sale in sales:
            if sale['id'] not in linked_sale_ids:
                items.append({'record_type':'sale', 'id':sale['id'], 'provider':'',
                    'provider_reference':sale['payment_reference'], 'sale_id':sale['id'],
                    'amount_minor':sale['total_minor'], 'currency':sale['currency'],
                    'quantity':sale['quantity'], 'payment_status':sale['payment_status'],
                    'created_at':sale['created_at'], 'reconciliation_status':'sale_without_confirmed_intent'})
        keys = ('matched','mismatch','confirmed_not_sold','missing_sale','sale_without_confirmed_intent',
                'not_settled','sale_link_missing','duplicate_sale_reference')
        return {'tenant_id':tenant_id, 'start_date':start_date, 'end_date':end_date,
                'generated_at':self._now().isoformat(), 'summary':{k:sum(1 for x in items if x['reconciliation_status']==k) for k in keys},
                'items':items}

    def claim_confirmed(self, tenant_id, seller_id, intent_id):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute("""UPDATE hotspot_payment_intents SET status='processing',updated_at=?
                WHERE tenant_id=? AND seller_id=? AND id=? AND status='confirmed' AND sale_id IS NULL""",
                (self._now().isoformat(), tenant_id, seller_id, intent_id))
            return cur.rowcount == 1

    def finish_consumed(self, tenant_id, seller_id, intent_id, sale_id):
        with self._db() as db:
            cur = db.execute("""UPDATE hotspot_payment_intents SET status='consumed',sale_id=?,updated_at=?
                WHERE tenant_id=? AND seller_id=? AND id=? AND status='processing' AND sale_id IS NULL""",
                (sale_id, self._now().isoformat(), tenant_id, seller_id, intent_id))
            return cur.rowcount == 1

    def release_claim(self, tenant_id, seller_id, intent_id):
        with self._db() as db:
            db.execute("UPDATE hotspot_payment_intents SET status='confirmed',updated_at=? WHERE tenant_id=? AND seller_id=? AND id=? AND status='processing' AND sale_id IS NULL",
                       (self._now().isoformat(), tenant_id, seller_id, intent_id))


def verify_webhook_signature(raw_body: bytes, supplied_signature: str, secret: str) -> bool:
    if not secret or not supplied_signature:
        return False
    signature = supplied_signature.strip()
    if signature.startswith("sha256="):
        signature = signature[7:]
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def parse_webhook(raw_body: bytes) -> dict:
    try:
        value = json.loads(raw_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid webhook JSON") from exc
    if not isinstance(value, dict):
        raise ValueError("Webhook body must be a JSON object")
    return value
