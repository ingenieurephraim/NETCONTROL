from __future__ import annotations
import hashlib, secrets, sqlite3, uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path

class HotspotStore:
    """Tenant-scoped voucher and plan store. Codes are stored as SHA-256 digests."""
    def __init__(self, database_path: str | Path):
        self.path = str(database_path); Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript('''
            CREATE TABLE IF NOT EXISTS hotspot_plans(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL,
              duration_seconds INTEGER NOT NULL, data_limit_mb INTEGER NOT NULL DEFAULT 0,
              download_kbps INTEGER NOT NULL DEFAULT 0, upload_kbps INTEGER NOT NULL DEFAULT 0,
              price_minor INTEGER NOT NULL DEFAULT 0, currency TEXT NOT NULL DEFAULT 'USD',
              active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL,
              UNIQUE(tenant_id,name));
            CREATE INDEX IF NOT EXISTS ix_hotspot_plans_tenant ON hotspot_plans(tenant_id);
            CREATE TABLE IF NOT EXISTS hotspot_vouchers(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, plan_id TEXT NOT NULL,
              code_hash TEXT NOT NULL UNIQUE, status TEXT NOT NULL, created_at TEXT NOT NULL,
              redeemed_at TEXT, expires_at TEXT, client_ref TEXT,
              FOREIGN KEY(plan_id) REFERENCES hotspot_plans(id));
            CREATE INDEX IF NOT EXISTS ix_hotspot_vouchers_tenant ON hotspot_vouchers(tenant_id,status,created_at DESC);
            CREATE TABLE IF NOT EXISTS hotspot_portals(
              tenant_id TEXT PRIMARY KEY, portal_key TEXT NOT NULL UNIQUE,
              title TEXT NOT NULL DEFAULT 'Wi-Fi', welcome_text TEXT NOT NULL DEFAULT 'Connectez-vous avec votre code d’accès.',
              support_contact TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS hotspot_sessions(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, voucher_id TEXT NOT NULL UNIQUE,
              token_hash TEXT NOT NULL UNIQUE, started_at TEXT NOT NULL, expires_at TEXT NOT NULL,
              data_limit_mb INTEGER NOT NULL DEFAULT 0, data_used_mb INTEGER NOT NULL DEFAULT 0,
              status TEXT NOT NULL DEFAULT 'active', last_seen_at TEXT NOT NULL,
              FOREIGN KEY(voucher_id) REFERENCES hotspot_vouchers(id));
            CREATE INDEX IF NOT EXISTS ix_hotspot_sessions_tenant ON hotspot_sessions(tenant_id,status,expires_at);
            CREATE TABLE IF NOT EXISTS hotspot_batches(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, plan_id TEXT NOT NULL,
              quantity INTEGER NOT NULL, purpose TEXT NOT NULL DEFAULT 'stock', created_at TEXT NOT NULL,
              FOREIGN KEY(plan_id) REFERENCES hotspot_plans(id));
            CREATE INDEX IF NOT EXISTS ix_hotspot_batches_tenant ON hotspot_batches(tenant_id,created_at DESC);
            CREATE TABLE IF NOT EXISTS hotspot_sales(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, batch_id TEXT NOT NULL, plan_id TEXT NOT NULL,
              quantity INTEGER NOT NULL, unit_price_minor INTEGER NOT NULL, total_minor INTEGER NOT NULL,
              currency TEXT NOT NULL, payment_method TEXT NOT NULL, payment_status TEXT NOT NULL,
              payment_reference TEXT NOT NULL DEFAULT '', sold_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
              FOREIGN KEY(batch_id) REFERENCES hotspot_batches(id), FOREIGN KEY(plan_id) REFERENCES hotspot_plans(id));
            CREATE INDEX IF NOT EXISTS ix_hotspot_sales_tenant ON hotspot_sales(tenant_id,created_at DESC);
            CREATE TABLE IF NOT EXISTS hotspot_cash_registers(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, currency TEXT NOT NULL,
              opened_by TEXT NOT NULL DEFAULT '', opening_minor INTEGER NOT NULL,
              opened_at TEXT NOT NULL, closed_by TEXT, closed_at TEXT,
              expected_minor INTEGER, counted_minor INTEGER, variance_minor INTEGER,
              status TEXT NOT NULL DEFAULT 'open');
            CREATE UNIQUE INDEX IF NOT EXISTS ux_hotspot_cash_open ON hotspot_cash_registers(tenant_id,currency) WHERE status='open';
            CREATE INDEX IF NOT EXISTS ix_hotspot_cash_tenant ON hotspot_cash_registers(tenant_id,opened_at DESC);
            CREATE TABLE IF NOT EXISTS hotspot_cash_movements(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, register_id TEXT NOT NULL,
              movement_type TEXT NOT NULL, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL,
              description TEXT NOT NULL DEFAULT '', reference_id TEXT NOT NULL DEFAULT '',
              created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
              FOREIGN KEY(register_id) REFERENCES hotspot_cash_registers(id));
            CREATE INDEX IF NOT EXISTS ix_hotspot_cash_movements ON hotspot_cash_movements(tenant_id,register_id,created_at);
            CREATE TABLE IF NOT EXISTS hotspot_sellers(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL DEFAULT '',
              commission_bps INTEGER NOT NULL DEFAULT 0, fixed_commission_minor INTEGER NOT NULL DEFAULT 0,
              active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, UNIQUE(tenant_id,name));
            CREATE INDEX IF NOT EXISTS ix_hotspot_sellers_tenant ON hotspot_sellers(tenant_id,active,name);
            CREATE TABLE IF NOT EXISTS hotspot_commissions(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, seller_id TEXT NOT NULL, sale_id TEXT NOT NULL UNIQUE,
              currency TEXT NOT NULL, amount_minor INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'accrued',
              created_at TEXT NOT NULL, FOREIGN KEY(seller_id) REFERENCES hotspot_sellers(id),
              FOREIGN KEY(sale_id) REFERENCES hotspot_sales(id));
            CREATE INDEX IF NOT EXISTS ix_hotspot_commissions_tenant ON hotspot_commissions(tenant_id,seller_id,status);
            CREATE TABLE IF NOT EXISTS hotspot_seller_payouts(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, seller_id TEXT NOT NULL,
              currency TEXT NOT NULL, amount_minor INTEGER NOT NULL, payment_method TEXT NOT NULL,
              payment_reference TEXT NOT NULL DEFAULT '', paid_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
              FOREIGN KEY(seller_id) REFERENCES hotspot_sellers(id));
            CREATE INDEX IF NOT EXISTS ix_hotspot_seller_payouts_tenant ON hotspot_seller_payouts(tenant_id,seller_id,created_at DESC);
            CREATE TABLE IF NOT EXISTS hotspot_seller_payout_allocations(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, payout_id TEXT NOT NULL,
              commission_id TEXT NOT NULL, amount_minor INTEGER NOT NULL,
              FOREIGN KEY(payout_id) REFERENCES hotspot_seller_payouts(id),
              FOREIGN KEY(commission_id) REFERENCES hotspot_commissions(id),
              UNIQUE(payout_id,commission_id));
            CREATE INDEX IF NOT EXISTS ix_hotspot_payout_allocations_commission ON hotspot_seller_payout_allocations(tenant_id,commission_id);
            CREATE TABLE IF NOT EXISTS hotspot_refunds(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, sale_id TEXT NOT NULL UNIQUE,
              amount_minor INTEGER NOT NULL, currency TEXT NOT NULL, reason TEXT NOT NULL,
              refunded_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
              FOREIGN KEY(sale_id) REFERENCES hotspot_sales(id));
            CREATE TABLE IF NOT EXISTS hotspot_audit_events(
              id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, actor TEXT NOT NULL DEFAULT '',
              action TEXT NOT NULL, resource_type TEXT NOT NULL, resource_id TEXT NOT NULL DEFAULT '',
              details_json TEXT NOT NULL DEFAULT '{}', occurred_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_hotspot_audit_tenant_time
              ON hotspot_audit_events(tenant_id, occurred_at DESC, id);
            CREATE TRIGGER IF NOT EXISTS trg_hotspot_audit_no_update
              BEFORE UPDATE ON hotspot_audit_events BEGIN SELECT RAISE(ABORT,'Audit events are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS trg_hotspot_audit_no_delete
              BEFORE DELETE ON hotspot_audit_events BEGIN SELECT RAISE(ABORT,'Audit events are append-only'); END;
            ''')
            cols={r['name'] for r in db.execute('PRAGMA table_info(hotspot_vouchers)').fetchall()}
            if 'batch_id' not in cols: db.execute('ALTER TABLE hotspot_vouchers ADD COLUMN batch_id TEXT')
            sale_cols={r['name'] for r in db.execute('PRAGMA table_info(hotspot_sales)').fetchall()}
            if 'seller_id' not in sale_cols: db.execute('ALTER TABLE hotspot_sales ADD COLUMN seller_id TEXT')
    def _db(self):
        db=sqlite3.connect(self.path, timeout=10); db.row_factory=sqlite3.Row; db.execute('PRAGMA foreign_keys=ON'); return db
    @staticmethod
    def now(): return datetime.now(timezone.utc)
    @staticmethod
    def digest(code): return hashlib.sha256(code.strip().upper().encode()).hexdigest()
    def create_plan(self, tenant_id, *, name, duration_seconds, data_limit_mb=0, download_kbps=0, upload_kbps=0, price_minor=0, currency='USD'):
        vals=(duration_seconds,data_limit_mb,download_kbps,upload_kbps,price_minor)
        if any(int(v)<0 for v in vals) or int(duration_seconds)==0: raise ValueError('Duration must be positive; limits and price cannot be negative')
        if currency not in {'USD','CDF'}: raise ValueError('Currency must be USD or CDF')
        pid=str(uuid.uuid4()); now=self.now().isoformat()
        with self._db() as db:
            db.execute('INSERT INTO hotspot_plans VALUES(?,?,?,?,?,?,?,?,?,?,?)',(pid,tenant_id,name.strip(),int(duration_seconds),int(data_limit_mb),int(download_kbps),int(upload_kbps),int(price_minor),currency,1,now))
        return self.get_plan(tenant_id,pid)
    def get_plan(self, tenant_id, plan_id):
        with self._db() as db: row=db.execute('SELECT * FROM hotspot_plans WHERE tenant_id=? AND id=?',(tenant_id,plan_id)).fetchone()
        return dict(row) if row else None
    def list_plans(self, tenant_id):
        with self._db() as db: rows=db.execute('SELECT * FROM hotspot_plans WHERE tenant_id=? ORDER BY created_at DESC',(tenant_id,)).fetchall()
        return [dict(r) for r in rows]
    def issue(self, tenant_id, plan_id, quantity):
        if not 1 <= int(quantity) <= 500: raise ValueError('Quantity must be between 1 and 500')
        plan=self.get_plan(tenant_id,plan_id)
        if not plan or not plan['active']: raise ValueError('Active plan not found in this organization')
        created=[]; now=self.now().isoformat(); batch_id=str(uuid.uuid4())
        with self._db() as db:
            db.execute('INSERT INTO hotspot_batches(id,tenant_id,plan_id,quantity,purpose,created_at) VALUES(?,?,?,?,?,?)',(batch_id,tenant_id,plan_id,int(quantity),'stock',now))
            for _ in range(int(quantity)):
                code=''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(12)); vid=str(uuid.uuid4())
                db.execute('INSERT INTO hotspot_vouchers(id,tenant_id,plan_id,code_hash,status,created_at,batch_id) VALUES(?,?,?,?,?,?,?)',(vid,tenant_id,plan_id,self.digest(code),'unused',now,batch_id))
                created.append({'id':vid,'code':code,'plan_id':plan_id,'batch_id':batch_id,'status':'unused'})
        return created

    def create_seller(self, tenant_id, *, name, email='', commission_bps=0, fixed_commission_minor=0):
        name=str(name).strip(); email=str(email).strip().lower()
        if not 2 <= len(name) <= 100: raise ValueError('Seller name must contain 2 to 100 characters')
        if not 0 <= int(commission_bps) <= 10000: raise ValueError('Commission percentage must be between 0 and 100')
        if not 0 <= int(fixed_commission_minor) <= 9_000_000_000_000_000: raise ValueError('Invalid fixed commission')
        if int(commission_bps) and int(fixed_commission_minor): raise ValueError('Choose percentage or fixed commission, not both')
        sid=str(uuid.uuid4()); now=self.now().isoformat()
        try:
            with self._db() as db:
                db.execute('INSERT INTO hotspot_sellers(id,tenant_id,name,email,commission_bps,fixed_commission_minor,created_at) VALUES(?,?,?,?,?,?,?)',(sid,tenant_id,name,email,int(commission_bps),int(fixed_commission_minor),now))
        except sqlite3.IntegrityError as exc: raise ValueError('Seller name already exists in this organization') from exc
        return self.get_seller(tenant_id,sid)

    def get_seller(self, tenant_id, seller_id):
        with self._db() as db: row=db.execute('SELECT * FROM hotspot_sellers WHERE tenant_id=? AND id=?',(tenant_id,seller_id)).fetchone()
        return dict(row) if row else None

    def list_sellers(self, tenant_id, include_inactive=True):
        query='SELECT * FROM hotspot_sellers WHERE tenant_id=?'
        if not include_inactive: query+=' AND active=1'
        with self._db() as db: rows=db.execute(query+' ORDER BY name',(tenant_id,)).fetchall()
        return [dict(r) for r in rows]

    def set_seller_active(self, tenant_id, seller_id, active):
        with self._db() as db:
            cur=db.execute('UPDATE hotspot_sellers SET active=? WHERE tenant_id=? AND id=?',(1 if active else 0,tenant_id,seller_id))
            if not cur.rowcount: return None
        return self.get_seller(tenant_id,seller_id)

    def commission_report(self, tenant_id, start_date, end_date):
        report=self.financial_report(tenant_id,start_date,end_date)
        end_exclusive=(datetime.fromisoformat(end_date).date()+timedelta(days=1)).isoformat()
        with self._db() as db:
            rows=db.execute('SELECT c.seller_id,s.name AS seller_name,c.currency,c.status,COUNT(*) AS sales_count,COALESCE(SUM(c.amount_minor),0) AS amount_minor FROM hotspot_commissions c JOIN hotspot_sellers s ON s.id=c.seller_id WHERE c.tenant_id=? AND c.created_at>=? AND c.created_at<? GROUP BY c.seller_id,s.name,c.currency,c.status ORDER BY s.name,c.currency,c.status',(tenant_id,start_date,end_exclusive)).fetchall()
        return {'start_date':report['start_date'],'end_date':report['end_date'],'items':[dict(r) for r in rows]}

    def financial_reconciliation_summary(self, tenant_id, start_date, end_date):
        """Return tenant-scoped refund and seller-commission totals for a closed date range."""
        from datetime import date, timedelta
        try:
            start = date.fromisoformat(str(start_date)); end = date.fromisoformat(str(end_date))
        except (TypeError, ValueError) as exc:
            raise ValueError('Dates must use YYYY-MM-DD format') from exc
        if start.isoformat() != str(start_date) or end.isoformat() != str(end_date):
            raise ValueError('Dates must use YYYY-MM-DD format')
        if end < start:
            raise ValueError('End date must be on or after start date')
        if (end - start).days > 366:
            raise ValueError('Report range cannot exceed 367 calendar days')
        begin, finish = start.isoformat(), (end + timedelta(days=1)).isoformat()
        with self._db() as db:
            refunds = db.execute("""SELECT currency, COUNT(*) AS count, COALESCE(SUM(amount_minor),0) AS amount_minor
                FROM hotspot_refunds WHERE tenant_id=? AND created_at>=? AND created_at<?
                GROUP BY currency ORDER BY currency""", (tenant_id, begin, finish)).fetchall()
            commissions = db.execute("""SELECT c.currency,c.status,COUNT(*) AS count,
                COALESCE(SUM(c.amount_minor),0) AS amount_minor
                FROM hotspot_commissions c WHERE c.tenant_id=? AND c.created_at>=? AND c.created_at<?
                GROUP BY c.currency,c.status ORDER BY c.currency,c.status""", (tenant_id, begin, finish)).fetchall()
            payouts = db.execute("""SELECT currency,COUNT(*) AS count,COALESCE(SUM(amount_minor),0) AS amount_minor
                FROM hotspot_seller_payouts WHERE tenant_id=? AND created_at>=? AND created_at<?
                GROUP BY currency ORDER BY currency""", (tenant_id, begin, finish)).fetchall()
            balances = db.execute("""SELECT c.currency,
                COALESCE(SUM(CASE WHEN c.status='accrued' THEN c.amount_minor ELSE 0 END),0) AS accrued_minor,
                COALESCE(SUM(CASE WHEN c.status='reversed' THEN c.amount_minor ELSE 0 END),0) AS reversed_minor,
                COALESCE(SUM(CASE WHEN c.status='accrued' THEN COALESCE(a.paid_minor,0) ELSE 0 END),0) AS allocated_paid_minor
                FROM hotspot_commissions c LEFT JOIN
                (SELECT commission_id,SUM(amount_minor) AS paid_minor FROM hotspot_seller_payout_allocations
                 WHERE tenant_id=? GROUP BY commission_id) a ON a.commission_id=c.id
                WHERE c.tenant_id=? AND c.created_at>=? AND c.created_at<? GROUP BY c.currency ORDER BY c.currency""",
                (tenant_id, tenant_id, begin, finish)).fetchall()
        balance_items=[]
        for row in balances:
            accrued=int(row['accrued_minor']); paid=int(row['allocated_paid_minor'])
            balance_items.append({'currency':row['currency'],'accrued_minor':accrued,
                'reversed_minor':int(row['reversed_minor']),'paid_minor':paid,'due_minor':accrued-paid})
        return {'tenant_id':tenant_id,'start_date':begin,'end_date':end.isoformat(),
            'refunds':[dict(x) for x in refunds], 'commissions':[dict(x) for x in commissions],
            'payouts':[dict(x) for x in payouts], 'commission_balances':balance_items}

    def cash_closure_reconciliation(self, tenant_id, start_date, end_date):
        """Summarize closed cash registers and variances for one tenant and date range."""
        from datetime import date, timedelta
        try:
            start=date.fromisoformat(str(start_date)); end=date.fromisoformat(str(end_date))
        except (TypeError, ValueError) as exc:
            raise ValueError('Dates must use YYYY-MM-DD format') from exc
        if start.isoformat()!=str(start_date) or end.isoformat()!=str(end_date):
            raise ValueError('Dates must use YYYY-MM-DD format')
        if end < start: raise ValueError('End date must be on or after start date')
        if (end-start).days > 366: raise ValueError('Report range cannot exceed 367 calendar days')
        begin,finish=start.isoformat(),(end+timedelta(days=1)).isoformat()
        with self._db() as db:
            rows=db.execute("""SELECT id,currency,opened_by,opened_at,closed_by,closed_at,
                opening_minor,expected_minor,counted_minor,variance_minor,status
                FROM hotspot_cash_registers WHERE tenant_id=? AND status='closed'
                AND closed_at>=? AND closed_at<? ORDER BY closed_at,id""",(tenant_id,begin,finish)).fetchall()
            open_rows=db.execute("""SELECT id,currency,opened_by,opened_at,opening_minor,status
                FROM hotspot_cash_registers WHERE tenant_id=? AND status='open' ORDER BY opened_at,id""",(tenant_id,)).fetchall()
        items=[dict(r) for r in rows]
        totals={}
        for row in items:
            item=totals.setdefault(row['currency'],{'currency':row['currency'],'closures_count':0,
                'expected_minor':0,'counted_minor':0,'variance_minor':0,'shortage_count':0,'surplus_count':0})
            item['closures_count']+=1
            for key in ('expected_minor','counted_minor','variance_minor'): item[key]+=int(row.get(key) or 0)
            if int(row.get('variance_minor') or 0)<0: item['shortage_count']+=1
            elif int(row.get('variance_minor') or 0)>0: item['surplus_count']+=1
        return {'tenant_id':tenant_id,'start_date':begin,'end_date':end.isoformat(),
            'closures':items,'totals':list(totals.values()),'open_registers':[dict(r) for r in open_rows]}

    def record_audit_event(self, tenant_id, actor, action, resource_type, resource_id='', details=None):
        """Append a minimal, tenant-scoped audit event; callers must never pass secrets."""
        import json
        allowed_actions={'sale.created','sale.refunded','seller.payout.created','cash.register.opened',
                         'cash.register.closed','cash.movement.created'}
        allowed_resources={'sale','refund','seller_payout','cash_register','cash_movement'}
        if action not in allowed_actions or resource_type not in allowed_resources:
            raise ValueError('Unsupported audit event')
        payload=details or {}
        if not isinstance(payload,dict) or len(payload)>12:
            raise ValueError('Audit details must be a small object')
        encoded=json.dumps(payload,ensure_ascii=False,separators=(',',':'))
        if len(encoded)>2048: raise ValueError('Audit details are too large')
        event_id=str(uuid.uuid4()); now=self.now().isoformat()
        with self._db() as db:
            db.execute('INSERT INTO hotspot_audit_events(id,tenant_id,actor,action,resource_type,resource_id,details_json,occurred_at) VALUES(?,?,?,?,?,?,?,?)',
                       (event_id,str(tenant_id),str(actor or '')[:254],action,resource_type,str(resource_id or '')[:128],encoded,now))
        return {'id':event_id,'tenant_id':str(tenant_id),'actor':str(actor or '')[:254],
                'action':action,'resource_type':resource_type,'resource_id':str(resource_id or '')[:128],
                'details':payload,'occurred_at':now}

    def list_audit_events(self, tenant_id, *, start_date=None, end_date=None, limit=100, before=None):
        import json, re
        from datetime import date
        if not 1 <= int(limit) <= 500: raise ValueError('limit must be between 1 and 500')
        clauses=['tenant_id=?']; params=[str(tenant_id)]
        for label,value,operator in (('start_date',start_date,'>='),('end_date',end_date,'<=')):
            if value:
                if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',value): raise ValueError(f'{label} must use YYYY-MM-DD format')
                try: date.fromisoformat(value)
                except ValueError as exc: raise ValueError(f'{label} is not a valid date') from exc
                clauses.append(f"substr(occurred_at,1,10){operator}?"); params.append(value)
        if start_date and end_date and start_date>end_date: raise ValueError('start_date must be before or equal to end_date')
        if before:
            clauses.append('occurred_at<?'); params.append(str(before))
        sql='SELECT * FROM hotspot_audit_events WHERE '+' AND '.join(clauses)+' ORDER BY occurred_at DESC,id DESC LIMIT ?'
        params.append(int(limit))
        with self._db() as db: rows=db.execute(sql,params).fetchall()
        return {'items':[{'id':r['id'],'actor':r['actor'],'action':r['action'],'resource_type':r['resource_type'],
                          'resource_id':r['resource_id'],'details':json.loads(r['details_json']),'occurred_at':r['occurred_at']}
                         for r in rows], 'limit':int(limit)}

    def financial_journal(self, tenant_id, start_date, end_date, limit=500):
        """Return a tenant-scoped, read-only chronological journal of hotspot financial events.

        This is an operational event journal, not a double-entry general ledger. Cash
        movements may reference sales/refunds/payouts already present as separate source
        events; reference_id is retained so consumers can correlate related records.
        """
        from datetime import date, timedelta
        try:
            start=date.fromisoformat(str(start_date)); end=date.fromisoformat(str(end_date))
        except (TypeError, ValueError) as exc:
            raise ValueError('Dates must use YYYY-MM-DD format') from exc
        if start.isoformat()!=str(start_date) or end.isoformat()!=str(end_date):
            raise ValueError('Dates must use YYYY-MM-DD format')
        if end < start: raise ValueError('End date must be on or after start date')
        if (end-start).days > 366: raise ValueError('Report range cannot exceed 367 calendar days')
        try: limit=int(limit)
        except (TypeError,ValueError) as exc: raise ValueError('Limit must be an integer') from exc
        if not 1 <= limit <= 1000: raise ValueError('Limit must be between 1 and 1000')
        begin,finish=start.isoformat(),(end+timedelta(days=1)).isoformat()
        with self._db() as db:
            sales=db.execute("""SELECT id,created_at,currency,total_minor,payment_method,payment_status,
                payment_reference,sold_by FROM hotspot_sales WHERE tenant_id=? AND created_at>=? AND created_at<?""",
                (tenant_id,begin,finish)).fetchall()
            refunds=db.execute("""SELECT id,sale_id,created_at,currency,amount_minor,reason,refunded_by
                FROM hotspot_refunds WHERE tenant_id=? AND created_at>=? AND created_at<?""",
                (tenant_id,begin,finish)).fetchall()
            commissions=db.execute("""SELECT c.id,c.sale_id,c.created_at,c.currency,c.amount_minor,c.status,
                c.seller_id,s.name AS seller_name FROM hotspot_commissions c LEFT JOIN hotspot_sellers s
                ON s.id=c.seller_id AND s.tenant_id=c.tenant_id
                WHERE c.tenant_id=? AND c.created_at>=? AND c.created_at<?""",
                (tenant_id,begin,finish)).fetchall()
            payouts=db.execute("""SELECT p.id,p.created_at,p.currency,p.amount_minor,p.payment_method,
                p.payment_reference,p.paid_by,s.name AS seller_name FROM hotspot_seller_payouts p
                LEFT JOIN hotspot_sellers s ON s.id=p.seller_id AND s.tenant_id=p.tenant_id
                WHERE p.tenant_id=? AND p.created_at>=? AND p.created_at<?""",
                (tenant_id,begin,finish)).fetchall()
            movements=db.execute("""SELECT id,register_id,created_at,currency,amount_minor,movement_type,
                description,reference_id,created_by FROM hotspot_cash_movements
                WHERE tenant_id=? AND created_at>=? AND created_at<?""",
                (tenant_id,begin,finish)).fetchall()
        entries=[]
        def add(row, source_type, direction, description, actor, reference_id=None, status='recorded'):
            entries.append({'id':row['id'],'source_type':source_type,'occurred_at':row['created_at'],
                'direction':direction,'currency':row['currency'],'amount_minor':int(row['amount_minor'] if 'amount_minor' in row.keys() else row['total_minor'] or 0),
                'status':status,'description':str(description or '')[:240],'actor':str(actor or '')[:160],
                'reference_id':reference_id})
        for r in sales:
            status=r['payment_status']
            add(r,'sale','inflow' if status=='paid' else 'pending',
                f"Vente hotspot ({r['payment_method']})",r['sold_by'],r['payment_reference'],status)
        for r in refunds:
            add(r,'refund','outflow',r['reason'],r['refunded_by'],r['sale_id'],'refunded')
        for r in commissions:
            direction='accrual' if r['status']=='accrued' else 'reversal'
            add(r,'commission',direction,f"Commission — {r['seller_name'] or r['seller_id']}",
                r['seller_name'],r['sale_id'],r['status'])
        for r in payouts:
            add(r,'seller_payout','outflow',f"Paiement commission — {r['seller_name'] or ''} ({r['payment_method']})",
                r['paid_by'],r['payment_reference'],'paid')
        for r in movements:
            direction='inflow' if r['movement_type'] in {'sale','income'} else 'outflow'
            add(r,'cash_movement',direction,r['description'],r['created_by'],
                r['reference_id'] or r['register_id'],r['movement_type'])
        entries.sort(key=lambda item:(item['occurred_at'],item['source_type'],item['id']),reverse=True)
        total=len(entries)
        return {'tenant_id':tenant_id,'start_date':begin,'end_date':end.isoformat(),
            'limit':limit,'total_entries':total,'truncated':total>limit,'items':entries[:limit]}

    def monthly_voucher_count(self, tenant_id, at=None):
        at = at or self.now()
        start = at.replace(day=1, hour=0, minute=0, second=0, microsecond=0).isoformat()
        if at.month == 12:
            next_month = at.replace(year=at.year + 1, month=1, day=1, hour=0, minute=0, second=0, microsecond=0)
        else:
            next_month = at.replace(month=at.month + 1, day=1, hour=0, minute=0, second=0, microsecond=0)
        with self._db() as db:
            row = db.execute("SELECT COUNT(*) AS n FROM hotspot_vouchers WHERE tenant_id=? AND created_at>=? AND created_at<?", (tenant_id, start, next_month.isoformat())).fetchone()
        return int(row['n'])

    def seller_dashboard(self, tenant_id, seller_id):
        seller=self.get_seller(tenant_id,seller_id)
        if not seller or not seller['active']:
            raise ValueError('Seller not found or inactive in this organization')
        with self._db() as db:
            sales=db.execute("SELECT currency,payment_status,COUNT(*) AS sales_count,COALESCE(SUM(total_minor),0) AS total_minor,COALESCE(SUM(quantity),0) AS vouchers_count FROM hotspot_sales WHERE tenant_id=? AND seller_id=? GROUP BY currency,payment_status ORDER BY currency,payment_status",(tenant_id,seller_id)).fetchall()
            payouts=db.execute("SELECT currency,COUNT(*) AS payout_count,COALESCE(SUM(amount_minor),0) AS paid_minor FROM hotspot_seller_payouts WHERE tenant_id=? AND seller_id=? GROUP BY currency ORDER BY currency",(tenant_id,seller_id)).fetchall()
            commissions=db.execute("SELECT currency,status,COUNT(*) AS commission_count,COALESCE(SUM(amount_minor),0) AS amount_minor FROM hotspot_commissions WHERE tenant_id=? AND seller_id=? GROUP BY currency,status ORDER BY currency,status",(tenant_id,seller_id)).fetchall()
        return {'seller':{'id':seller['id'],'name':seller['name'],'email':seller['email']},'sales':[dict(r) for r in sales], 'commissions':[dict(r) for r in commissions], 'payouts':[dict(r) for r in payouts], 'balances':self.seller_commission_balance(tenant_id,seller_id)}

    def seller_commission_balance(self, tenant_id, seller_id, currency=None):
        if not self.get_seller(tenant_id, seller_id):
            raise ValueError('Seller not found in this organization')
        if currency and currency not in {'USD','CDF'}:
            raise ValueError('Currency must be USD or CDF')
        currency_sql=' AND c.currency=?' if currency else ''
        params=[tenant_id,tenant_id,seller_id]+([currency] if currency else [])
        with self._db() as db:
            rows=db.execute("""SELECT c.currency,
              COALESCE(SUM(c.amount_minor),0) AS accrued_minor,
              COALESCE(SUM(COALESCE(a.paid_minor,0)),0) AS paid_minor
              FROM hotspot_commissions c LEFT JOIN
                (SELECT commission_id,SUM(amount_minor) AS paid_minor FROM hotspot_seller_payout_allocations
                 WHERE tenant_id=? GROUP BY commission_id) a ON a.commission_id=c.id
              WHERE c.tenant_id=? AND c.seller_id=? AND c.status='accrued'""" + currency_sql + ' GROUP BY c.currency',params).fetchall()
        return [{'currency':r['currency'],'accrued_minor':int(r['accrued_minor']),
                 'paid_minor':int(r['paid_minor']),'due_minor':int(r['accrued_minor'])-int(r['paid_minor'])} for r in rows]

    def pay_seller_commission(self, tenant_id, seller_id, currency, amount_minor, *, payment_method='cash', payment_reference='', paid_by=''):
        amount=int(amount_minor)
        if currency not in {'USD','CDF'}: raise ValueError('Currency must be USD or CDF')
        if payment_method not in {'cash','mobile_money_manual','bank_transfer'}: raise ValueError('Unsupported payout method')
        if amount<=0 or amount>9_000_000_000_000_000: raise ValueError('Payout amount must be positive')
        if len(str(payment_reference))>128: raise ValueError('Payment reference is too long')
        now=self.now().isoformat(); payout_id=str(uuid.uuid4())
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            seller=db.execute('SELECT id FROM hotspot_sellers WHERE id=? AND tenant_id=?',(seller_id,tenant_id)).fetchone()
            if not seller: raise ValueError('Seller not found in this organization')
            rows=db.execute("""SELECT c.id,c.amount_minor,COALESCE(a.paid_minor,0) AS paid_minor
              FROM hotspot_commissions c LEFT JOIN
                (SELECT commission_id,SUM(amount_minor) AS paid_minor FROM hotspot_seller_payout_allocations
                 WHERE tenant_id=? GROUP BY commission_id) a ON a.commission_id=c.id
              WHERE c.tenant_id=? AND c.seller_id=? AND c.currency=? AND c.status='accrued'
              ORDER BY c.created_at,c.id""",(tenant_id,tenant_id,seller_id,currency)).fetchall()
            due=sum(int(r['amount_minor'])-int(r['paid_minor']) for r in rows)
            if amount>due: raise ValueError('Payout exceeds unpaid commission balance')
            cash_register=None
            if payment_method=='cash':
                cash_register=db.execute("SELECT id FROM hotspot_cash_registers WHERE tenant_id=? AND currency=? AND status='open'",(tenant_id,currency)).fetchone()
                if not cash_register: raise ValueError('Open cash register required for a cash commission payout')
            db.execute('INSERT INTO hotspot_seller_payouts(id,tenant_id,seller_id,currency,amount_minor,payment_method,payment_reference,paid_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)',
              (payout_id,tenant_id,seller_id,currency,amount,payment_method,str(payment_reference),str(paid_by)[:128],now))
            remaining=amount
            for row in rows:
                available=int(row['amount_minor'])-int(row['paid_minor'])
                if available<=0: continue
                allocated=min(available,remaining)
                db.execute('INSERT INTO hotspot_seller_payout_allocations(id,tenant_id,payout_id,commission_id,amount_minor) VALUES(?,?,?,?,?)',
                  (str(uuid.uuid4()),tenant_id,payout_id,row['id'],allocated))
                remaining-=allocated
                if remaining==0: break
            if cash_register:
                db.execute('INSERT INTO hotspot_cash_movements(id,tenant_id,register_id,movement_type,amount_minor,currency,description,reference_id,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
                  (str(uuid.uuid4()),tenant_id,cash_register['id'],'expense',amount,currency,'Commission vendeur',payout_id,str(paid_by)[:128],now))
        return self.get_seller_payout(tenant_id,payout_id)

    def get_seller_payout(self, tenant_id, payout_id):
        with self._db() as db:
            row=db.execute('SELECT p.*,s.name AS seller_name FROM hotspot_seller_payouts p JOIN hotspot_sellers s ON s.id=p.seller_id WHERE p.tenant_id=? AND p.id=?',(tenant_id,payout_id)).fetchone()
            if not row: return None
            result=dict(row)
            result['allocations']=[dict(r) for r in db.execute('SELECT a.commission_id,a.amount_minor FROM hotspot_seller_payout_allocations a WHERE a.tenant_id=? AND a.payout_id=? ORDER BY a.rowid',(tenant_id,payout_id)).fetchall()]
            return result

    def list_seller_payouts(self, tenant_id, seller_id=None, limit=100):
        params=[tenant_id]; where='p.tenant_id=?'
        if seller_id:
            where+=' AND p.seller_id=?'; params.append(seller_id)
        params.append(min(max(int(limit),1),500))
        with self._db() as db:
            rows=db.execute(f'SELECT p.*,s.name AS seller_name FROM hotspot_seller_payouts p JOIN hotspot_sellers s ON s.id=p.seller_id WHERE {where} ORDER BY p.created_at DESC LIMIT ?',params).fetchall()
        return [dict(r) for r in rows]

    def sell(self, tenant_id, plan_id, quantity, *, payment_method='cash', payment_status='paid', payment_reference='', sold_by='', seller_id=None):
        if not 1 <= int(quantity) <= 500: raise ValueError('Quantity must be between 1 and 500')
        if payment_method not in {'cash','mobile_money_manual','bank_transfer','complimentary'}: raise ValueError('Unsupported payment method')
        if payment_status not in {'paid','pending'}: raise ValueError('Payment status must be paid or pending')
        plan=self.get_plan(tenant_id,plan_id)
        if not plan or not plan['active']: raise ValueError('Active plan not found in this organization')
        seller=self.get_seller(tenant_id,seller_id) if seller_id else None
        if seller_id and (not seller or not seller['active']): raise ValueError('Active seller not found in this organization')
        if payment_method=='complimentary' and payment_status!='paid': raise ValueError('Complimentary sales must be marked paid')
        now=self.now().isoformat(); batch_id=str(uuid.uuid4()); sale_id=str(uuid.uuid4()); vouchers=[]
        unit=int(plan['price_minor']); total=unit*int(quantity)
        if total > 9_000_000_000_000_000: raise ValueError('Sale total exceeds supported range')
        with self._db() as db:
            db.execute('INSERT INTO hotspot_batches(id,tenant_id,plan_id,quantity,purpose,created_at) VALUES(?,?,?,?,?,?)',(batch_id,tenant_id,plan_id,int(quantity),'sale',now))
            db.execute('INSERT INTO hotspot_sales(id,tenant_id,batch_id,plan_id,quantity,unit_price_minor,total_minor,currency,payment_method,payment_status,payment_reference,sold_by,created_at,seller_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (sale_id,tenant_id,batch_id,plan_id,int(quantity),unit,total,plan['currency'],payment_method,payment_status,str(payment_reference)[:128],str(sold_by)[:128],now,seller_id))
            if seller and payment_status == 'paid' and payment_method != 'complimentary':
                commission_amount=(total*int(seller['commission_bps'])//10000) if seller['commission_bps'] else int(seller['fixed_commission_minor'])*int(quantity)
                if commission_amount:
                    db.execute('INSERT INTO hotspot_commissions(id,tenant_id,seller_id,sale_id,currency,amount_minor,status,created_at) VALUES(?,?,?,?,?,?,?,?)',(str(uuid.uuid4()),tenant_id,seller_id,sale_id,plan['currency'],commission_amount,'accrued',now))
            if payment_status == 'paid' and payment_method == 'cash':
                reg=db.execute("SELECT id FROM hotspot_cash_registers WHERE tenant_id=? AND currency=? AND status='open'",(tenant_id,plan['currency'])).fetchone()
                if reg:
                    db.execute('INSERT INTO hotspot_cash_movements(id,tenant_id,register_id,movement_type,amount_minor,currency,description,reference_id,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
                      (str(uuid.uuid4()),tenant_id,reg['id'],'sale',total,plan['currency'],'Vente Hotspot',sale_id,str(sold_by)[:128],now))
            for _ in range(int(quantity)):
                code=''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(12)); vid=str(uuid.uuid4())
                db.execute('INSERT INTO hotspot_vouchers(id,tenant_id,plan_id,code_hash,status,created_at,batch_id) VALUES(?,?,?,?,?,?,?)',(vid,tenant_id,plan_id,self.digest(code),'unused',now,batch_id))
                vouchers.append({'id':vid,'code':code,'status':'unused'})
        return {'id':sale_id,'batch_id':batch_id,'plan_id':plan_id,'plan_name':plan['name'],'quantity':int(quantity),'unit_price_minor':unit,'total_minor':total,'currency':plan['currency'],'payment_method':payment_method,'payment_status':payment_status,'payment_reference':str(payment_reference)[:128],'seller_id':seller_id,'commission_minor':((total*int(seller['commission_bps'])//10000) if seller and seller['commission_bps'] else (int(seller['fixed_commission_minor'])*int(quantity) if seller else 0)) if seller and payment_status=='paid' and payment_method!='complimentary' else 0,'created_at':now,'vouchers':vouchers}

    def list_sales(self, tenant_id, limit=100):
        with self._db() as db:
            rows=db.execute('SELECT s.id,s.batch_id,s.plan_id,p.name AS plan_name,s.quantity,s.unit_price_minor,s.total_minor,s.currency,s.payment_method,s.payment_status,s.payment_reference,s.sold_by,s.created_at,s.seller_id FROM hotspot_sales s JOIN hotspot_plans p ON p.id=s.plan_id WHERE s.tenant_id=? ORDER BY s.created_at DESC LIMIT ?',(tenant_id,min(max(int(limit),1),500))).fetchall()
        return [dict(r) for r in rows]

    def seller_sales(self, tenant_id, seller_id, limit=100):
        with self._db() as db:
            rows=db.execute('SELECT s.id,s.plan_id,p.name AS plan_name,s.quantity,s.unit_price_minor,s.total_minor,s.currency,s.payment_method,s.payment_status,s.created_at FROM hotspot_sales s JOIN hotspot_plans p ON p.id=s.plan_id WHERE s.tenant_id=? AND s.seller_id=? ORDER BY s.created_at DESC LIMIT ?',(tenant_id,seller_id,min(max(int(limit),1),200))).fetchall()
        return [dict(r) for r in rows]

    def sales_summary(self, tenant_id):
        with self._db() as db:
            rows=db.execute('SELECT currency,payment_status,COUNT(*) AS sales_count,SUM(quantity) AS vouchers_count,SUM(total_minor) AS total_minor FROM hotspot_sales WHERE tenant_id=? GROUP BY currency,payment_status ORDER BY currency,payment_status',(tenant_id,)).fetchall()
        return [dict(r) for r in rows]

    def financial_report(self, tenant_id, start_date, end_date):
        from datetime import date, timedelta
        try:
            start=date.fromisoformat(str(start_date)); end=date.fromisoformat(str(end_date))
        except (TypeError, ValueError) as exc:
            raise ValueError('Dates must use YYYY-MM-DD format') from exc
        if start.isoformat()!=str(start_date) or end.isoformat()!=str(end_date): raise ValueError('Dates must use YYYY-MM-DD format')
        if end < start: raise ValueError('End date must be on or after start date')
        if (end-start).days > 366: raise ValueError('Report range cannot exceed 367 calendar days')
        end_exclusive=(end+timedelta(days=1)).isoformat()
        with self._db() as db:
            params=(tenant_id,start.isoformat(),end_exclusive)
            sales=db.execute("SELECT currency,payment_status,payment_method,COUNT(*) AS sales_count,COALESCE(SUM(quantity),0) AS vouchers_count,COALESCE(SUM(total_minor),0) AS total_minor FROM hotspot_sales WHERE tenant_id=? AND created_at>=? AND created_at<? GROUP BY currency,payment_status,payment_method ORDER BY currency,payment_status,payment_method",params).fetchall()
            daily=db.execute("SELECT substr(created_at,1,10) AS day,currency,payment_status,COUNT(*) AS sales_count,COALESCE(SUM(quantity),0) AS vouchers_count,COALESCE(SUM(total_minor),0) AS total_minor FROM hotspot_sales WHERE tenant_id=? AND created_at>=? AND created_at<? GROUP BY day,currency,payment_status ORDER BY day,currency,payment_status",params).fetchall()
            sellers=db.execute("SELECT currency,sold_by,payment_status,COUNT(*) AS sales_count,COALESCE(SUM(quantity),0) AS vouchers_count,COALESCE(SUM(total_minor),0) AS total_minor FROM hotspot_sales WHERE tenant_id=? AND created_at>=? AND created_at<? GROUP BY currency,sold_by,payment_status ORDER BY currency,sold_by,payment_status",params).fetchall()
            refunds=db.execute("SELECT currency,COUNT(*) AS refunds_count,COALESCE(SUM(amount_minor),0) AS amount_minor FROM hotspot_refunds WHERE tenant_id=? AND created_at>=? AND created_at<? GROUP BY currency ORDER BY currency",params).fetchall()
            cash=db.execute("SELECT currency,movement_type,COUNT(*) AS movements_count,COALESCE(SUM(amount_minor),0) AS amount_minor FROM hotspot_cash_movements WHERE tenant_id=? AND created_at>=? AND created_at<? GROUP BY currency,movement_type ORDER BY currency,movement_type",params).fetchall()
        return {'start_date':start.isoformat(),'end_date':end.isoformat(),'sales':[dict(r) for r in sales], 'daily':[dict(r) for r in daily], 'sellers':[dict(r) for r in sellers], 'refunds':[dict(r) for r in refunds], 'cash_movements':[dict(r) for r in cash]}

    def open_cash_register(self, tenant_id, currency, opening_minor=0, opened_by=''):
        if currency not in {'USD','CDF'}: raise ValueError('Currency must be USD or CDF')
        if int(opening_minor) < 0 or int(opening_minor) > 9_000_000_000_000_000: raise ValueError('Invalid opening balance')
        now=self.now().isoformat(); rid=str(uuid.uuid4())
        try:
            with self._db() as db:
                db.execute("INSERT INTO hotspot_cash_registers(id,tenant_id,currency,opened_by,opening_minor,opened_at,status) VALUES(?,?,?,?,?,?, 'open')",
                  (rid,tenant_id,currency,str(opened_by)[:128],int(opening_minor),now))
        except sqlite3.IntegrityError as exc:
            raise ValueError('An open cash register already exists for this currency') from exc
        return self.get_open_cash_register(tenant_id,currency)

    def get_open_cash_register(self, tenant_id, currency=None):
        with self._db() as db:
            if currency:
                row=db.execute("SELECT * FROM hotspot_cash_registers WHERE tenant_id=? AND currency=? AND status='open'",(tenant_id,currency)).fetchone()
            else:
                row=db.execute("SELECT * FROM hotspot_cash_registers WHERE tenant_id=? AND status='open' ORDER BY opened_at DESC",(tenant_id,)).fetchall()
                return [self._cash_register_dict(db,r) for r in row]
            return self._cash_register_dict(db,row) if row else None

    def _cash_register_dict(self, db, row):
        result=dict(row)
        totals=db.execute("SELECT COALESCE(SUM(CASE WHEN movement_type IN ('sale','income') THEN amount_minor ELSE -amount_minor END),0) AS net FROM hotspot_cash_movements WHERE register_id=?",(row['id'],)).fetchone()
        result['movement_net_minor']=int(totals['net']); result['expected_minor']=int(row['opening_minor'])+result['movement_net_minor']
        return result

    def cash_movement(self, tenant_id, register_id, movement_type, amount_minor, description='', created_by=''):
        if movement_type not in {'income','expense'}: raise ValueError('Movement must be income or expense')
        if int(amount_minor)<=0 or int(amount_minor)>9_000_000_000_000_000: raise ValueError('Amount must be positive')
        now=self.now().isoformat(); mid=str(uuid.uuid4())
        with self._db() as db:
            reg=db.execute("SELECT * FROM hotspot_cash_registers WHERE id=? AND tenant_id=? AND status='open'",(register_id,tenant_id)).fetchone()
            if not reg: raise ValueError('Open cash register not found in this organization')
            db.execute('INSERT INTO hotspot_cash_movements(id,tenant_id,register_id,movement_type,amount_minor,currency,description,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)',
              (mid,tenant_id,register_id,movement_type,int(amount_minor),reg['currency'],str(description)[:200],str(created_by)[:128],now))
        return {'id':mid,'register_id':register_id,'movement_type':movement_type,'amount_minor':int(amount_minor),'currency':reg['currency'],'created_at':now}

    def close_cash_register(self, tenant_id, register_id, counted_minor, closed_by=''):
        if int(counted_minor)<0 or int(counted_minor)>9_000_000_000_000_000: raise ValueError('Invalid counted balance')
        now=self.now().isoformat()
        with self._db() as db:
            row=db.execute("SELECT * FROM hotspot_cash_registers WHERE id=? AND tenant_id=? AND status='open'",(register_id,tenant_id)).fetchone()
            if not row: raise ValueError('Open cash register not found in this organization')
            net=db.execute("SELECT COALESCE(SUM(CASE WHEN movement_type IN ('sale','income') THEN amount_minor ELSE -amount_minor END),0) AS net FROM hotspot_cash_movements WHERE register_id=?",(register_id,)).fetchone()['net']
            expected=int(row['opening_minor'])+int(net); variance=int(counted_minor)-expected
            db.execute("UPDATE hotspot_cash_registers SET status='closed',closed_by=?,closed_at=?,expected_minor=?,counted_minor=?,variance_minor=? WHERE id=? AND status='open'",
              (str(closed_by)[:128],now,expected,int(counted_minor),variance,register_id))
            closed=db.execute('SELECT * FROM hotspot_cash_registers WHERE id=?',(register_id,)).fetchone()
        return dict(closed)

    def refund_sale(self, tenant_id, sale_id, reason, refunded_by=''):
        reason=str(reason).strip()
        if not reason or len(reason)>240: raise ValueError('Refund reason is required (max 240 characters)')
        now=self.now().isoformat(); refund_id=str(uuid.uuid4())
        with self._db() as db:
            sale=db.execute("SELECT * FROM hotspot_sales WHERE id=? AND tenant_id=?",(sale_id,tenant_id)).fetchone()
            if not sale: raise ValueError('Sale not found in this organization')
            if sale['payment_status']!='paid' or sale['payment_method']=='complimentary': raise ValueError('Only paid sales can be refunded')
            used=db.execute("SELECT COUNT(*) AS n FROM hotspot_vouchers WHERE batch_id=? AND status!='unused'",(sale['batch_id'],)).fetchone()['n']
            if used: raise ValueError('Refund refused: one or more vouchers have already been redeemed or changed')
            db.execute("UPDATE hotspot_sales SET payment_status='refunded' WHERE id=? AND tenant_id=? AND payment_status='paid'",(sale_id,tenant_id))
            db.execute("UPDATE hotspot_vouchers SET status='void' WHERE batch_id=? AND tenant_id=? AND status='unused'",(sale['batch_id'],tenant_id))
            db.execute('INSERT INTO hotspot_refunds(id,tenant_id,sale_id,amount_minor,currency,reason,refunded_by,created_at) VALUES(?,?,?,?,?,?,?,?)',
              (refund_id,tenant_id,sale_id,sale['total_minor'],sale['currency'],reason,str(refunded_by)[:128],now))
            db.execute("UPDATE hotspot_commissions SET status='reversed' WHERE tenant_id=? AND sale_id=? AND status='accrued'",(tenant_id,sale_id))
            reg=db.execute("SELECT id FROM hotspot_cash_registers WHERE tenant_id=? AND currency=? AND status='open'",(tenant_id,sale['currency'])).fetchone() if sale['payment_method']=='cash' else None
            if reg:
                db.execute('INSERT INTO hotspot_cash_movements(id,tenant_id,register_id,movement_type,amount_minor,currency,description,reference_id,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
                  (str(uuid.uuid4()),tenant_id,reg['id'],'refund',sale['total_minor'],sale['currency'],'Remboursement Hotspot',sale_id,str(refunded_by)[:128],now))
        return {'id':refund_id,'sale_id':sale_id,'amount_minor':sale['total_minor'],'currency':sale['currency'],'reason':reason,'created_at':now}

    def list_cash_movements(self, tenant_id, register_id):
        with self._db() as db:
            exists=db.execute('SELECT id FROM hotspot_cash_registers WHERE id=? AND tenant_id=?',(register_id,tenant_id)).fetchone()
            if not exists: return []
            rows=db.execute('SELECT id,movement_type,amount_minor,currency,description,reference_id,created_by,created_at FROM hotspot_cash_movements WHERE tenant_id=? AND register_id=? ORDER BY created_at',(tenant_id,register_id)).fetchall()
        return [dict(r) for r in rows]

    def validate_batch_codes(self, tenant_id, batch_id, vouchers):
        """Verify one-time plaintext codes against hashes for this tenant and batch."""
        if not 1 <= len(vouchers) <= 500:
            raise ValueError('PDF must contain between 1 and 500 vouchers')
        ids=[str(v.get('id','')) for v in vouchers]
        codes=[str(v.get('code','')).strip().upper() for v in vouchers]
        if any(not i or not c or len(c)>32 for i,c in zip(ids,codes)) or len(set(ids)) != len(ids):
            raise ValueError('Voucher identifiers and codes must be valid and unique')
        with self._db() as db:
            batch=db.execute('SELECT id FROM hotspot_batches WHERE id=? AND tenant_id=?',(batch_id,tenant_id)).fetchone()
            if not batch:
                raise ValueError('Batch not found in this organization')
            for vid,code in zip(ids,codes):
                row=db.execute('SELECT id FROM hotspot_vouchers WHERE id=? AND batch_id=? AND tenant_id=? AND code_hash=?',
                    (vid,batch_id,tenant_id,self.digest(code))).fetchone()
                if not row:
                    raise ValueError('Voucher does not belong to this batch or code is invalid')
        return [{'id':i,'code':c} for i,c in zip(ids,codes)]

    def list_batches(self, tenant_id, limit=100):
        with self._db() as db:
            rows=db.execute("SELECT b.id,b.plan_id,p.name AS plan_name,b.quantity,b.purpose,b.created_at,(SELECT COUNT(*) FROM hotspot_vouchers v WHERE v.batch_id=b.id AND v.status='unused') AS unused_count,(SELECT COUNT(*) FROM hotspot_vouchers v WHERE v.batch_id=b.id AND v.status='redeemed') AS redeemed_count FROM hotspot_batches b JOIN hotspot_plans p ON p.id=b.plan_id WHERE b.tenant_id=? ORDER BY b.created_at DESC LIMIT ?",(tenant_id,min(max(int(limit),1),500))).fetchall()
        return [dict(r) for r in rows]

    def list_vouchers(self, tenant_id, limit=100):
        with self._db() as db: rows=db.execute('''SELECT v.id,v.plan_id,v.batch_id,p.name AS plan_name,v.status,v.created_at,v.redeemed_at,v.expires_at,v.client_ref FROM hotspot_vouchers v JOIN hotspot_plans p ON p.id=v.plan_id WHERE v.tenant_id=? ORDER BY v.created_at DESC LIMIT ?''',(tenant_id,min(max(int(limit),1),500))).fetchall()
        return [dict(r) for r in rows]
    def configure_portal(self, tenant_id, *, title='Wi-Fi', welcome_text='Connectez-vous avec votre code d’accès.', support_contact='', active=True):
        title=str(title).strip()[:80] or 'Wi-Fi'
        welcome_text=str(welcome_text).strip()[:240] or 'Connectez-vous avec votre code d’accès.'
        support_contact=str(support_contact).strip()[:120]
        now=self.now().isoformat()
        with self._db() as db:
            row=db.execute('SELECT portal_key FROM hotspot_portals WHERE tenant_id=?',(tenant_id,)).fetchone()
            key=row['portal_key'] if row else secrets.token_urlsafe(24)
            db.execute('''INSERT INTO hotspot_portals(tenant_id,portal_key,title,welcome_text,support_contact,active,updated_at)
              VALUES(?,?,?,?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET title=excluded.title,welcome_text=excluded.welcome_text,
              support_contact=excluded.support_contact,active=excluded.active,updated_at=excluded.updated_at''',
              (tenant_id,key,title,welcome_text,support_contact,1 if active else 0,now))
        return self.get_portal_by_tenant(tenant_id)

    def get_portal_by_tenant(self, tenant_id):
        with self._db() as db: row=db.execute('SELECT portal_key,title,welcome_text,support_contact,active,updated_at FROM hotspot_portals WHERE tenant_id=?',(tenant_id,)).fetchone()
        return dict(row) if row else None

    def get_public_portal(self, portal_key):
        with self._db() as db: row=db.execute('SELECT tenant_id,portal_key,title,welcome_text,support_contact,active FROM hotspot_portals WHERE portal_key=?',(portal_key,)).fetchone()
        if not row or not row['active']: return None
        return dict(row)

    def session_status(self, token):
        token_hash=hashlib.sha256(token.encode()).hexdigest(); now=self.now()
        with self._db() as db:
            row=db.execute('''SELECT s.id,s.started_at,s.expires_at,s.data_limit_mb,s.data_used_mb,s.status,p.name AS plan_name
              FROM hotspot_sessions s JOIN hotspot_vouchers v ON v.id=s.voucher_id JOIN hotspot_plans p ON p.id=v.plan_id
              WHERE s.token_hash=?''',(token_hash,)).fetchone()
            if not row: return None
            result=dict(row)
            expired=datetime.fromisoformat(result['expires_at']) <= now
            exhausted=result['data_limit_mb'] > 0 and result['data_used_mb'] >= result['data_limit_mb']
            if result['status']=='active' and (expired or exhausted):
                db.execute("UPDATE hotspot_sessions SET status='expired' WHERE id=?",(result['id'],)); result['status']='expired'
            db.execute('UPDATE hotspot_sessions SET last_seen_at=? WHERE id=?',(now.isoformat(),result['id']))
        result['remaining_mb']=max(0,result['data_limit_mb']-result['data_used_mb']) if result['data_limit_mb'] else None
        result['remaining_seconds']=max(0,int((datetime.fromisoformat(result['expires_at'])-now).total_seconds()))
        return result

    def redeem(self, tenant_id, code, client_ref=None):
        now=self.now(); digest=self.digest(code)
        with self._db() as db:
            row=db.execute('''SELECT v.*,p.duration_seconds,p.data_limit_mb,p.download_kbps,p.upload_kbps,p.name AS plan_name FROM hotspot_vouchers v JOIN hotspot_plans p ON p.id=v.plan_id WHERE v.tenant_id=? AND v.code_hash=?''',(tenant_id,digest)).fetchone()
            if not row or row['status']!='unused': return None
            expires=now+timedelta(seconds=row['duration_seconds'])
            updated=db.execute("UPDATE hotspot_vouchers SET status='redeemed',redeemed_at=?,expires_at=?,client_ref=? WHERE id=? AND status='unused'",(now.isoformat(),expires.isoformat(),(client_ref or '')[:128],row['id']))
            if updated.rowcount != 1: return None
            session_id=str(uuid.uuid4()); session_token=secrets.token_urlsafe(32)
            db.execute('''INSERT INTO hotspot_sessions(id,tenant_id,voucher_id,token_hash,started_at,expires_at,data_limit_mb,last_seen_at)
              VALUES(?,?,?,?,?,?,?,?)''',(session_id,tenant_id,row['id'],hashlib.sha256(session_token.encode()).hexdigest(),now.isoformat(),expires.isoformat(),row['data_limit_mb'],now.isoformat()))
        return {'voucher_id':row['id'],'session_token':session_token,'plan_name':row['plan_name'],'redeemed_at':now.isoformat(),'expires_at':expires.isoformat(),'duration_seconds':row['duration_seconds'],'data_limit_mb':row['data_limit_mb'],'download_kbps':row['download_kbps'],'upload_kbps':row['upload_kbps']}
