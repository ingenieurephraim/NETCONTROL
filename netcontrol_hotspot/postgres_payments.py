"""Tenant-scoped PostgreSQL storage for Hotspot Mobile Money intents.

Voucher issuance and sales remain in the existing HotspotStore until their
multi-table transaction can be moved as a unit. This repository deliberately
covers only the payment-intent lifecycle.
"""
from __future__ import annotations
import uuid
import sqlite3
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import Any
from netcontrol_host.postgres_runtime import tenant_transaction


class PostgresMobileMoneyStore:
    def __init__(self, database_url: str, sqlite_path: str | None = None):
        self.database_url = database_url
        self.sqlite_path = sqlite_path

    @staticmethod
    def _now():
        return datetime.now(timezone.utc)

    @staticmethod
    def _dict(row):
        if row is None:
            return None
        return dict(row) if hasattr(row, "keys") else dict(zip((
            "id","tenant_id","seller_id","plan_id","quantity","provider","customer_msisdn",
            "amount_minor","currency","status","provider_reference","sale_id","expires_at",
            "created_at","confirmed_at","updated_at","checkout_url","gateway_status"), row))

    def create_intent(self, tenant_id, seller_id, plan, quantity, provider, customer_msisdn):
        from netcontrol_hotspot.payments import SUPPORTED_PROVIDERS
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
        now = self._now(); intent_id = str(uuid.uuid4()); expires = now + timedelta(minutes=15)
        with tenant_transaction(self.database_url, tenant_id) as db:
            db.execute("""INSERT INTO hotspot_payment_intents
                (id,tenant_id,seller_id,plan_id,quantity,provider,customer_msisdn,amount_minor,currency,status,
                 expires_at,created_at,updated_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,'pending',%s,%s,%s)""",
                (intent_id,tenant_id,seller_id,plan["id"],quantity,provider,customer_msisdn,amount,
                 plan["currency"],expires.isoformat(),now.isoformat(),now.isoformat()))
            row=db.execute("SELECT * FROM hotspot_payment_intents WHERE tenant_id=%s AND id=%s",(tenant_id,intent_id)).fetchone()
        return self._dict(row)

    def get_intent(self, tenant_id, seller_id, intent_id):
        now=self._now()
        with tenant_transaction(self.database_url,tenant_id) as db:
            row=db.execute("SELECT * FROM hotspot_payment_intents WHERE tenant_id=%s AND seller_id=%s AND id=%s FOR UPDATE",(tenant_id,seller_id,intent_id)).fetchone()
            item=self._dict(row)
            if item and item['status']=='pending' and datetime.fromisoformat(item['expires_at']) < now:
                db.execute("UPDATE hotspot_payment_intents SET status='expired',updated_at=%s WHERE tenant_id=%s AND id=%s AND status='pending'",(now.isoformat(),tenant_id,intent_id))
                item['status']='expired'; item['updated_at']=now.isoformat()
        return item

    def list_intents(self, tenant_id, seller_id, limit=50):
        limit=min(max(int(limit),1),100)
        with tenant_transaction(self.database_url,tenant_id) as db:
            rows=db.execute("SELECT * FROM hotspot_payment_intents WHERE tenant_id=%s AND seller_id=%s ORDER BY created_at DESC LIMIT %s",(tenant_id,seller_id,limit)).fetchall()
        return [self._dict(r) for r in rows]

    def list_tenant_intents(self, tenant_id, limit=100):
        limit=min(max(int(limit),1),10000)
        with tenant_transaction(self.database_url,tenant_id) as db:
            rows=db.execute("""SELECT id,seller_id,plan_id,quantity,provider,customer_msisdn,amount_minor,currency,
                status,provider_reference,sale_id,expires_at,created_at,confirmed_at,updated_at,gateway_status
                FROM hotspot_payment_intents WHERE tenant_id=%s ORDER BY created_at DESC LIMIT %s""",(tenant_id,limit)).fetchall()
        items=[]
        for row in rows:
            item=dict(row) if hasattr(row,'keys') else dict(zip(("id","seller_id","plan_id","quantity","provider","customer_msisdn","amount_minor","currency","status","provider_reference","sale_id","expires_at","created_at","confirmed_at","updated_at","gateway_status"),row))
            phone=item.pop('customer_msisdn',''); item['customer_phone_masked']=('*'*max(0,len(phone)-4)+phone[-4:]) if phone else ''; items.append(item)
        return items

    def attach_gateway_result(self,tenant_id,seller_id,intent_id,result):
        now=self._now().isoformat()
        reference=str(result.get('provider_reference','')).strip()[:128]
        if not reference: raise ValueError('Gateway provider reference is required')
        with tenant_transaction(self.database_url,tenant_id) as db:
            row=db.execute("SELECT status,provider FROM hotspot_payment_intents WHERE tenant_id=%s AND seller_id=%s AND id=%s FOR UPDATE",(tenant_id,seller_id,intent_id)).fetchone()
            if not row or row[0] != 'pending': raise ValueError('Payment intent is no longer pending')
            duplicate=db.execute("SELECT id FROM hotspot_payment_intents WHERE tenant_id=%s AND provider=%s AND provider_reference=%s AND id<>%s LIMIT 1",(tenant_id,row[1],reference,intent_id)).fetchone()
            if duplicate: raise ValueError('Provider transaction reference has already been used')
            db.execute("UPDATE hotspot_payment_intents SET provider_reference=%s,checkout_url=%s,gateway_status=%s,updated_at=%s WHERE tenant_id=%s AND id=%s AND status='pending'",(reference,result.get('checkout_url',''),result.get('provider_status','pending'),now,tenant_id,intent_id))
            row=db.execute("SELECT * FROM hotspot_payment_intents WHERE tenant_id=%s AND id=%s",(tenant_id,intent_id)).fetchone()
        return self._dict(row)

    def mark_gateway_error(self,tenant_id,seller_id,intent_id):
        with tenant_transaction(self.database_url,tenant_id) as db:
            db.execute("UPDATE hotspot_payment_intents SET status='failed',gateway_status='initiation_failed',updated_at=%s WHERE tenant_id=%s AND seller_id=%s AND id=%s AND status='pending'",(self._now().isoformat(),tenant_id,seller_id,intent_id))

    def apply_webhook(self,provider,payload):
        from netcontrol_hotspot.payments import SUPPORTED_PROVIDERS
        if provider not in SUPPORTED_PROVIDERS: raise ValueError('Unsupported Mobile Money provider')
        intent_id=str(payload.get('intent_id','')); status=str(payload.get('status','')); reference=str(payload.get('provider_reference','')).strip()[:128]
        if not intent_id or not reference or status not in {'confirmed','failed'}: raise ValueError('Webhook payload is incomplete')
        # Tenant scope must be carried in the signed webhook payload. This avoids
        # an unscoped lookup that would bypass FORCE ROW LEVEL SECURITY.
        tenant_id=str(payload.get('tenant_id','')).strip()
        if not tenant_id:
            raise ValueError('Signed webhook payload must include tenant_id in PostgreSQL mode')
        now=self._now()
        with tenant_transaction(self.database_url,tenant_id) as db:
            row=db.execute("SELECT * FROM hotspot_payment_intents WHERE tenant_id=%s AND id=%s AND provider=%s FOR UPDATE",(tenant_id,intent_id,provider)).fetchone(); item=self._dict(row)
            if not item: raise ValueError('Payment intent not found for this provider')
            if int(payload.get('amount_minor',-1))!=int(item['amount_minor']) or payload.get('currency')!=item['currency']: raise ValueError('Webhook amount or currency does not match the intent')
            if item['provider_reference'] and item['provider_reference']!=reference: raise ValueError('Webhook provider reference does not match the initiated transaction')
            duplicate=db.execute("SELECT id FROM hotspot_payment_intents WHERE tenant_id=%s AND provider=%s AND provider_reference=%s AND id<>%s LIMIT 1",(tenant_id,provider,reference,intent_id)).fetchone()
            if duplicate: raise ValueError('Provider transaction reference has already been used')
            if item['status'] in {'confirmed','processing','consumed'}:
                if status=='confirmed' and item['provider_reference']==reference: return item
                raise ValueError('A confirmed payment cannot be changed')
            if item['status'] in {'failed','expired'}: raise ValueError('Payment intent is no longer payable')
            if datetime.fromisoformat(item['expires_at']) < now:
                db.execute("UPDATE hotspot_payment_intents SET status='expired',updated_at=%s WHERE tenant_id=%s AND id=%s",(now.isoformat(),tenant_id,intent_id)); raise ValueError('Payment intent has expired')
            db.execute("UPDATE hotspot_payment_intents SET status=%s,provider_reference=%s,confirmed_at=%s,updated_at=%s WHERE tenant_id=%s AND id=%s",(status,reference,now.isoformat() if status=='confirmed' else None,now.isoformat(),tenant_id,intent_id))
            item.update(status=status,provider_reference=reference,confirmed_at=now.isoformat() if status=='confirmed' else None,updated_at=now.isoformat())
        return item

    def claim_confirmed(self,tenant_id,seller_id,intent_id):
        with tenant_transaction(self.database_url,tenant_id) as db:
            cur=db.execute("UPDATE hotspot_payment_intents SET status='processing',updated_at=%s WHERE tenant_id=%s AND seller_id=%s AND id=%s AND status='confirmed' AND sale_id IS NULL",(self._now().isoformat(),tenant_id,seller_id,intent_id))
            return cur.rowcount==1

    def finish_consumed(self,tenant_id,seller_id,intent_id,sale_id):
        with tenant_transaction(self.database_url,tenant_id) as db:
            cur=db.execute("UPDATE hotspot_payment_intents SET status='consumed',sale_id=%s,updated_at=%s WHERE tenant_id=%s AND seller_id=%s AND id=%s AND status='processing' AND sale_id IS NULL",(sale_id,self._now().isoformat(),tenant_id,seller_id,intent_id))
            return cur.rowcount==1

    def reconciliation_report(self, tenant_id, start_date=None, end_date=None):
        """Reconcile PostgreSQL intents with staged SQLite sales by ID and provider reference."""
        intents=self.list_tenant_intents(tenant_id,10000)
        intents=[x for x in intents if (not start_date or x['created_at'] >= start_date+'T00:00:00') and (not end_date or x['created_at'] < end_date+'T23:59:59.999999')]
        sales=[]
        if self.sqlite_path and Path(self.sqlite_path).exists():
            with sqlite3.connect(f'file:{self.sqlite_path}?mode=ro',uri=True) as src:
                src.row_factory=sqlite3.Row
                try:
                    sales=[dict(r) for r in src.execute("""SELECT id,tenant_id,plan_id,quantity,total_minor,currency,payment_method,
                        payment_status,payment_reference,created_at,seller_id FROM hotspot_sales WHERE tenant_id=?
                        AND payment_method IN ('mobile_money','mobile_money_manual') AND created_at>=COALESCE(?, '0000')
                        AND created_at<? ORDER BY created_at DESC LIMIT 10000""",
                        (tenant_id,(start_date+'T00:00:00') if start_date else None,
                         (end_date+'T23:59:59.999999') if end_date else '9999')).fetchall()]
                except sqlite3.OperationalError: sales=[]
        by_id={x['id']:x for x in sales}; by_ref={}
        for sale in sales:
            ref=(sale.get('payment_reference') or '').strip()
            if ref: by_ref.setdefault(ref,[]).append(sale)
        items=[]; linked=set()
        for item in intents:
            ref=(item.get('provider_reference') or '').strip()
            sale=by_id.get(item.get('sale_id')) if item.get('sale_id') else None
            matches=by_ref.get(ref,[]) if ref else []
            if sale is None and len(matches)==1: sale=matches[0]
            if sale: linked.add(sale['id'])
            if len(matches)>1:
                linked.update(x['id'] for x in matches)
                state='duplicate_sale_reference'
            elif item['status']=='consumed' and sale:
                exact=int(sale['total_minor'])==int(item['amount_minor']) and sale['currency']==item['currency'] and sale['payment_reference']==ref and int(sale['quantity'])==int(item['quantity']) and sale['plan_id']==item['plan_id'] and sale['payment_status']=='paid'
                state='matched' if exact else 'mismatch'
            elif sale and item.get('sale_id') is None and item['status'] in {'confirmed','processing','consumed'}:
                exact=int(sale['total_minor'])==int(item['amount_minor']) and sale['currency']==item['currency'] and int(sale['quantity'])==int(item['quantity']) and sale['plan_id']==item['plan_id'] and sale['payment_status']=='paid'
                state='sale_link_missing' if exact else 'mismatch'
            elif item['status'] in {'confirmed','processing'} and not item.get('sale_id'): state='confirmed_not_sold'
            elif item['status']=='consumed' and not sale: state='missing_sale'
            else: state='not_settled'
            items.append({'record_type':'payment_intent','id':item['id'],'provider':item['provider'],'provider_reference':ref,'sale_id':item.get('sale_id'),'amount_minor':item['amount_minor'],'currency':item['currency'],'quantity':item['quantity'],'payment_status':item['status'],'created_at':item['created_at'],'reconciliation_status':state})
        for sale in sales:
            if sale['id'] not in linked:
                items.append({'record_type':'sale','id':sale['id'],'provider':'','provider_reference':sale['payment_reference'],'sale_id':sale['id'],'amount_minor':sale['total_minor'],'currency':sale['currency'],'quantity':sale['quantity'],'payment_status':sale['payment_status'],'created_at':sale['created_at'],'reconciliation_status':'sale_without_confirmed_intent'})
        keys=('matched','mismatch','confirmed_not_sold','missing_sale','sale_without_confirmed_intent','not_settled','sale_link_missing','duplicate_sale_reference')
        return {'tenant_id':tenant_id,'start_date':start_date,'end_date':end_date,'generated_at':self._now().isoformat(),'summary':{k:sum(1 for x in items if x['reconciliation_status']==k) for k in keys},'items':items}

    def release_claim(self,tenant_id,seller_id,intent_id):
        with tenant_transaction(self.database_url,tenant_id) as db:
            db.execute("UPDATE hotspot_payment_intents SET status='confirmed',updated_at=%s WHERE tenant_id=%s AND seller_id=%s AND id=%s AND status='processing' AND sale_id IS NULL",(self._now().isoformat(),tenant_id,seller_id,intent_id))
