from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
import csv, io, os
from pydantic import BaseModel, ConfigDict, Field
from netcontrol_hotspot.printing import build_voucher_pdf
from netcontrol_hotspot.payments import MobileMoneyStore, SUPPORTED_PROVIDERS, parse_webhook, verify_webhook_signature
from netcontrol_hotspot.postgres_payments import PostgresMobileMoneyStore
from netcontrol_hotspot.gateways import RestPaymentGateway, PaymentProviderConfigStore, GatewayNotConfigured, GatewayError

class PlanInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    name:str=Field(min_length=2,max_length=80)
    duration_seconds:int=Field(gt=0,le=31536000)
    data_limit_mb:int=Field(default=0,ge=0,le=10_000_000)
    download_kbps:int=Field(default=0,ge=0,le=10_000_000)
    upload_kbps:int=Field(default=0,ge=0,le=10_000_000)
    price_minor:int=Field(default=0,ge=0,le=10_000_000_000)
    currency:str=Field(default='USD',pattern='^(USD|CDF)$')
class IssueInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    plan_id:str=Field(min_length=1,max_length=64)
    quantity:int=Field(ge=1,le=500)
class SaleInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    plan_id:str=Field(min_length=1,max_length=64)
    quantity:int=Field(ge=1,le=500)
    payment_method:str=Field(default='cash',pattern='^(cash|mobile_money_manual|bank_transfer|complimentary)$')
    payment_status:str=Field(default='paid',pattern='^(paid|pending)$')
    payment_reference:str=Field(default='',max_length=128)
    seller_id:str|None=Field(default=None,max_length=64)


class SellerSaleInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    plan_id:str=Field(min_length=1,max_length=64)
    quantity:int=Field(ge=1,le=100)
    payment_method:str=Field(default='cash',pattern='^(cash|bank_transfer|mobile_money)$')
    payment_reference:str=Field(default='',max_length=128)
    payment_intent_id:str|None=Field(default=None,max_length=64)


class ProviderConfigInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    payment_url:str=Field(min_length=8,max_length=2048)
    health_url:str=Field(min_length=8,max_length=2048)
    merchant_id:str=Field(min_length=1,max_length=160)
    api_token:str=Field(min_length=8,max_length=2048)
    webhook_secret:str=Field(min_length=16,max_length=2048)
    callback_url:str=Field(min_length=8,max_length=2048)
    enabled:bool=True

class ProviderEnabledInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    enabled:bool

class SellerPaymentIntentInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    plan_id:str=Field(min_length=1,max_length=64)
    quantity:int=Field(ge=1,le=100)
    provider:str=Field(pattern='^(orange_money|airtel_money|mpesa|afrimoney)$')
    customer_msisdn:str=Field(min_length=9,max_length=20,pattern=r'^\+?[0-9]{9,19}$')


class SellerInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    name:str=Field(min_length=2,max_length=100)
    email:str=Field(default='',max_length=254)
    commission_bps:int=Field(default=0,ge=0,le=10000)
    fixed_commission_minor:int=Field(default=0,ge=0,le=9_000_000_000_000_000)

class SellerStatusInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    active:bool

class SellerPayoutInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    seller_id:str=Field(min_length=1,max_length=64)
    currency:str=Field(pattern='^(USD|CDF)$')
    amount_minor:int=Field(gt=0,le=9_000_000_000_000_000)
    payment_method:str=Field(default='cash',pattern='^(cash|mobile_money_manual|bank_transfer)$')
    payment_reference:str=Field(default='',max_length=128)

class CashRegisterOpenInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    currency:str=Field(pattern='^(USD|CDF)$')
    opening_minor:int=Field(default=0,ge=0,le=9_000_000_000_000_000)

class CashRegisterCloseInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    counted_minor:int=Field(ge=0,le=9_000_000_000_000_000)

class CashMovementInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    movement_type:str=Field(pattern='^(income|expense)$')
    amount_minor:int=Field(gt=0,le=9_000_000_000_000_000)
    description:str=Field(min_length=2,max_length=200)

class RefundInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    reason:str=Field(min_length=3,max_length=240)

class PrintVouchersInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    vouchers:list[dict[str,str]]=Field(min_length=1,max_length=500)

class PortalConfigInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    title:str=Field(default='Wi-Fi',min_length=2,max_length=80)
    welcome_text:str=Field(default='Connectez-vous avec votre code d’accès.',min_length=2,max_length=240)
    support_contact:str=Field(default='',max_length=120)
    active:bool=True

class PublicRedeemInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    code:str=Field(min_length=6,max_length=32)
    client_ref:str|None=Field(default=None,max_length=128)

class RedeemInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    code:str=Field(min_length=6,max_length=32)
    client_ref:str|None=Field(default=None,max_length=128)

def build_hotspot_router(store, get_current_user, enforce_voucher_quota=None):
    router=APIRouter(prefix='/hotspot',tags=['Hotspot'])
    payments=(PostgresMobileMoneyStore(os.getenv('NETCONTROL_DATABASE_URL',''),store.path)
              if os.getenv('NETCONTROL_AUTH_STORAGE','sqlite').lower() == 'postgres'
              else MobileMoneyStore(store.path))
    provider_configs=PaymentProviderConfigStore(store.path)
    def operator(user):
        if user.get('role') not in {'owner','admin','operator'}: raise HTTPException(403,'Operator role required')
        return user['tenant_id']
    @router.get('/providers')
    async def list_payment_providers(user=Depends(get_current_user)):
        tenant=operator(user)
        return {'items':provider_configs.list_public(tenant)}
    @router.put('/providers/{provider}')
    async def configure_payment_provider(provider:str,body:ProviderConfigInput,user=Depends(get_current_user)):
        tenant=operator(user)
        if provider not in SUPPORTED_PROVIDERS: raise HTTPException(404,'Unsupported provider')
        try:
            saved=provider_configs.save(tenant,provider,**body.model_dump())
            return {k:saved[k] for k in ('provider','payment_url','health_url','merchant_id','callback_url','enabled','updated_at')}
        except (ValueError,RuntimeError) as exc: raise HTTPException(400,str(exc)) from exc
    @router.patch('/providers/{provider}/enabled')
    async def set_payment_provider_enabled(provider:str,body:ProviderEnabledInput,user=Depends(get_current_user)):
        tenant=operator(user)
        if provider not in SUPPORTED_PROVIDERS: raise HTTPException(404,'Unsupported provider')
        try:
            return provider_configs.set_enabled(tenant,provider,body.enabled)
        except ValueError as exc: raise HTTPException(404,str(exc)) from exc
    @router.get('/payments/transactions')
    async def list_payment_transactions(limit:int=100,user=Depends(get_current_user)):
        tenant=operator(user)
        if user.get('role') not in {'owner','admin'}:
            raise HTTPException(403,'Administrator role required')
        return {'items':payments.list_tenant_intents(tenant,limit)}
    @router.get('/payments/reconciliation')
    async def reconcile_payment_transactions(start_date:str|None=None,end_date:str|None=None,user=Depends(get_current_user)):
        tenant=operator(user)
        if user.get('role') not in {'owner','admin'}:
            raise HTTPException(403,'Administrator role required')
        import re
        for label, value in (('start_date',start_date),('end_date',end_date)):
            if value and not re.fullmatch(r'\d{4}-\d{2}-\d{2}',value):
                raise HTTPException(400,f'{label} must use YYYY-MM-DD format')
        if start_date and end_date and start_date > end_date:
            raise HTTPException(400,'start_date must be before or equal to end_date')
        return payments.reconciliation_report(tenant,start_date,end_date)
    @router.get('/payments/reconciliation/financial')
    async def reconcile_financial_ledger(start_date:str|None=None,end_date:str|None=None,user=Depends(get_current_user)):
        tenant=operator(user)
        if user.get('role') not in {'owner','admin'}:
            raise HTTPException(403,'Administrator role required')
        import re
        from datetime import date
        from datetime import date
        start_date=start_date or date.today().isoformat(); end_date=end_date or start_date
        for label,value in (('start_date',start_date),('end_date',end_date)):
            if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',value):
                raise HTTPException(400,f'{label} must use YYYY-MM-DD format')
            try: date.fromisoformat(value)
            except ValueError as exc: raise HTTPException(400,f'{label} is not a valid date') from exc
        if start_date>end_date: raise HTTPException(400,'start_date must be before or equal to end_date')
        try:
            return {'payments':payments.reconciliation_report(tenant,start_date,end_date),
                    'financial':store.financial_reconciliation_summary(tenant,start_date,end_date)}
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.get('/financial/journal')
    async def financial_journal(start_date:str|None=None,end_date:str|None=None,limit:int=500,user=Depends(get_current_user)):
        tenant=operator(user)
        if user.get('role') not in {'owner','admin'}:
            raise HTTPException(403,'Administrator role required')
        from datetime import date
        start_date=start_date or date.today().isoformat(); end_date=end_date or start_date
        try: return store.financial_journal(tenant,start_date,end_date,limit)
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc

    @router.get('/financial/journal.csv')
    async def financial_journal_csv(start_date:str|None=None,end_date:str|None=None,limit:int=1000,user=Depends(get_current_user)):
        tenant=operator(user)
        if user.get('role') not in {'owner','admin'}:
            raise HTTPException(403,'Administrator role required')
        from datetime import date
        start_date=start_date or date.today().isoformat(); end_date=end_date or start_date
        try: report=store.financial_journal(tenant,start_date,end_date,limit)
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
        output=io.StringIO(newline=''); writer=csv.writer(output)
        writer.writerow(['id','source_type','occurred_at','direction','currency','amount_minor','status','description','actor','reference_id'])
        for row in report['items']:
            values=[row.get(key,'') for key in ('id','source_type','occurred_at','direction','currency','amount_minor','status','description','actor','reference_id')]
            safe=[]
            for value in values:
                cell=str(value if value is not None else '')
                if cell.lstrip().startswith(('=','+','-','@')): cell="'"+cell
                safe.append(cell)
            writer.writerow(safe)
        filename=f"netcontrol-journal-{report['start_date']}-{report['end_date']}.csv"
        return Response(output.getvalue().encode('utf-8-sig'),media_type='text/csv; charset=utf-8',
            headers={'Content-Disposition':f'attachment; filename="{filename}"','Cache-Control':'no-store'})

    @router.get('/audit/events')
    async def list_audit_events(start_date:str|None=None,end_date:str|None=None,limit:int=100,before:str|None=None,user=Depends(get_current_user)):
        tenant=operator(user)
        if user.get('role') not in {'owner','admin'}:
            raise HTTPException(403,'Administrator role required')
        try: return store.list_audit_events(tenant,start_date=start_date,end_date=end_date,limit=limit,before=before)
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc

    @router.get('/cash/reconciliation')
    async def reconcile_cash_closures(start_date:str|None=None,end_date:str|None=None,user=Depends(get_current_user)):
        tenant=operator(user)
        if user.get('role') not in {'owner','admin'}:
            raise HTTPException(403,'Administrator role required')
        from datetime import date
        start_date=start_date or date.today().isoformat(); end_date=end_date or start_date
        try:
            return store.cash_closure_reconciliation(tenant,start_date,end_date)
        except ValueError as exc:
            raise HTTPException(400,str(exc)) from exc
    @router.get('/payments/reconciliation.csv')
    async def reconcile_payment_transactions_csv(start_date:str|None=None,end_date:str|None=None,user=Depends(get_current_user)):
        tenant=operator(user)
        if user.get('role') not in {'owner','admin'}:
            raise HTTPException(403,'Administrator role required')
        import re
        from datetime import date
        for label, value in (('start_date',start_date),('end_date',end_date)):
            if value:
                if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',value):
                    raise HTTPException(400,f'{label} must use YYYY-MM-DD format')
                try: date.fromisoformat(value)
                except ValueError as exc: raise HTTPException(400,f'{label} is not a valid date') from exc
        if start_date and end_date and start_date > end_date:
            raise HTTPException(400,'start_date must be before or equal to end_date')
        report=payments.reconciliation_report(tenant,start_date,end_date)
        output=io.StringIO(newline=''); writer=csv.writer(output)
        writer.writerow(['record_type','id','provider','provider_reference','sale_id','amount_minor','currency','quantity','payment_status','created_at','reconciliation_status'])
        def safe_cell(value):
            value='' if value is None else str(value)
            return "'"+value if value.lstrip().startswith(('=','+','-','@','\t','\r')) else value
        for item in report['items']:
            writer.writerow([safe_cell(item.get(k)) for k in ('record_type','id','provider','provider_reference','sale_id','amount_minor','currency','quantity','payment_status','created_at','reconciliation_status')])
        filename=f"netcontrol-rapprochement-{start_date or 'debut'}-{end_date or 'aujourdhui'}.csv"
        return Response(output.getvalue().encode('utf-8-sig'),media_type='text/csv; charset=utf-8',headers={'Content-Disposition':f'attachment; filename=\"{filename}\"','Cache-Control':'no-store'})
    @router.post('/providers/{provider}/test')
    async def test_payment_provider(provider:str,user=Depends(get_current_user)):
        tenant=operator(user)
        if provider not in SUPPORTED_PROVIDERS: raise HTTPException(404,'Unsupported provider')
        try:
            config=provider_configs.get(tenant,provider)
            if not config or not config['enabled']: raise HTTPException(409,'Provider is not configured and enabled')
            result=await RestPaymentGateway(provider,config=config).test_connection()
            return {'provider':provider,**result}
        except GatewayNotConfigured as exc: raise HTTPException(409,str(exc)) from exc
        except GatewayError as exc: raise HTTPException(502,str(exc)) from exc
    @router.get('/seller/me')
    async def seller_self_dashboard(user=Depends(get_current_user)):
        if user.get('role') != 'hotspot_seller' or not user.get('seller_id'):
            raise HTTPException(403,'Seller account required')
        try: return store.seller_dashboard(user['tenant_id'],user['seller_id'])
        except ValueError as exc: raise HTTPException(404,str(exc)) from exc
    @router.get('/seller/me/plans')
    async def seller_self_plans(user=Depends(get_current_user)):
        if user.get('role') != 'hotspot_seller' or not user.get('seller_id'):
            raise HTTPException(403,'Seller account required')
        try: store.seller_dashboard(user['tenant_id'],user['seller_id'])
        except ValueError as exc: raise HTTPException(403,str(exc)) from exc
        return {'items':[p for p in store.list_plans(user['tenant_id']) if p['active']]}
    @router.get('/seller/me/sales')
    async def seller_self_sales(limit:int=100,user=Depends(get_current_user)):
        if user.get('role') != 'hotspot_seller' or not user.get('seller_id'):
            raise HTTPException(403,'Seller account required')
        try: store.seller_dashboard(user['tenant_id'],user['seller_id'])
        except ValueError as exc: raise HTTPException(403,str(exc)) from exc
        return {'items':store.seller_sales(user['tenant_id'],user['seller_id'],limit)}
    @router.post('/seller/me/payments',status_code=201)
    async def seller_create_payment_intent(body:SellerPaymentIntentInput,user=Depends(get_current_user)):
        if user.get('role') != 'hotspot_seller' or not user.get('seller_id'):
            raise HTTPException(403,'Seller account required')
        try:
            store.seller_dashboard(user['tenant_id'],user['seller_id'])
            plan=store.get_plan(user['tenant_id'],body.plan_id)
            if not plan or not plan['active']:
                raise ValueError('Active plan not found in this organization')
            intent=payments.create_intent(user['tenant_id'],user['seller_id'],plan,body.quantity,body.provider,body.customer_msisdn)
            config=provider_configs.get(user['tenant_id'],body.provider)
            gateway=RestPaymentGateway(body.provider,config=config) if config and config['enabled'] else RestPaymentGateway(body.provider)
            gateway_initiated=False
            if gateway.configured:
                try:
                    result=await gateway.initiate(intent)
                    intent=payments.attach_gateway_result(user['tenant_id'],user['seller_id'],intent['id'],result)
                    gateway_initiated=True
                except (GatewayError, ValueError) as exc:
                    payments.mark_gateway_error(user['tenant_id'],user['seller_id'],intent['id'])
                    raise HTTPException(502,'Payment provider could not initiate the transaction') from exc
            return {**{k:intent[k] for k in ('id','provider','amount_minor','currency','status','expires_at','created_at','plan_id','quantity')},
                    'checkout_url':intent.get('checkout_url') or None,'gateway_initiated':gateway_initiated,
                    'integration_mode':'outbound_rest' if gateway_initiated else 'webhook_only'}
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.get('/seller/me/payments/{intent_id}')
    async def seller_get_payment_intent(intent_id:str,user=Depends(get_current_user)):
        if user.get('role') != 'hotspot_seller' or not user.get('seller_id'):
            raise HTTPException(403,'Seller account required')
        intent=payments.get_intent(user['tenant_id'],user['seller_id'],intent_id)
        if not intent: raise HTTPException(404,'Payment intent not found')
        return {k:intent[k] for k in ('id','provider','amount_minor','currency','status','provider_reference','expires_at','created_at','sale_id','checkout_url','gateway_status')}
    @router.post('/seller/me/sales',status_code=201)
    async def seller_self_create_sale(body:SellerSaleInput,user=Depends(get_current_user)):
        if user.get('role') != 'hotspot_seller' or not user.get('seller_id'):
            raise HTTPException(403,'Seller account required')
        try:
            store.seller_dashboard(user['tenant_id'],user['seller_id'])
            payment_method=body.payment_method
            payment_reference=body.payment_reference
            if payment_method == 'mobile_money':
                if not body.payment_intent_id:
                    raise HTTPException(400,'A confirmed Mobile Money payment intent is required')
                intent=payments.get_intent(user['tenant_id'],user['seller_id'],body.payment_intent_id)
                if not intent or intent['status']!='confirmed' or intent['sale_id']:
                    raise HTTPException(409,'Mobile Money payment is not confirmed or has already been used')
                if intent['plan_id']!=body.plan_id or int(intent['quantity'])!=int(body.quantity):
                    raise HTTPException(400,'Sale does not match the confirmed payment')
                payment_reference=intent['provider_reference']
                payment_method='mobile_money_manual'
                if not payments.claim_confirmed(user['tenant_id'],user['seller_id'],body.payment_intent_id):
                    raise HTTPException(409,'Payment intent is already being processed or consumed')
            elif body.payment_intent_id:
                raise HTTPException(400,'Payment intent can only be used with Mobile Money')
            try:
                if enforce_voucher_quota: enforce_voucher_quota(user['tenant_id'], body.quantity)
                sale=store.sell(user['tenant_id'],body.plan_id,body.quantity,payment_method=payment_method,
                    payment_status='paid',payment_reference=payment_reference,sold_by=user.get('email',''),seller_id=user['seller_id'])
                store.record_audit_event(user['tenant_id'],user.get('email',''),'sale.created','sale',sale.get('id',''),
                    {'plan_id':body.plan_id,'quantity':body.quantity,'payment_method':payment_method,'payment_status':'paid',
                     'total_minor':sale.get('total_minor'),'currency':sale.get('currency')})
                if body.payment_intent_id and not payments.finish_consumed(user['tenant_id'],user['seller_id'],body.payment_intent_id,sale['id']):
                    raise HTTPException(409,'Payment intent could not be finalized; contact an administrator')
                return sale
            except Exception:
                if body.payment_intent_id:
                    payments.release_claim(user['tenant_id'],user['seller_id'],body.payment_intent_id)
                raise
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.post('/payments/webhooks/{provider}')
    async def mobile_money_webhook(provider:str,request:Request):
        if provider not in SUPPORTED_PROVIDERS: raise HTTPException(404,'Unsupported provider')
        raw=await request.body()
        try:
            payload=parse_webhook(raw)
            if os.getenv('NETCONTROL_AUTH_STORAGE','sqlite').lower() == 'postgres':
                # tenant_id is covered by the provider HMAC; it is used only to
                # retrieve the candidate secret before signature verification.
                tenant_hint=str(payload.get('tenant_id','')).strip()
                candidate=provider_configs.get(tenant_hint,provider) if tenant_hint else None
                secret=candidate.get('webhook_secret','') if candidate and candidate.get('enabled') else ''
            else:
                secret=provider_configs.webhook_secret_for_intent(str(payload.get('intent_id','')),provider)
            if not secret:
                secret=os.getenv(f'NETCONTROL_{provider.upper()}_WEBHOOK_SECRET','')
            if not verify_webhook_signature(raw,request.headers.get('x-netcontrol-signature',''),secret):
                raise HTTPException(401,'Invalid webhook signature')
            result=payments.apply_webhook(provider,payload)
            return {'accepted':True,'intent_id':result['id'],'status':result['status']}
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.get('/seller/me/payouts')
    async def seller_self_payouts(limit:int=100,user=Depends(get_current_user)):
        if user.get('role') != 'hotspot_seller' or not user.get('seller_id'):
            raise HTTPException(403,'Seller account required')
        return {'items':store.list_seller_payouts(user['tenant_id'],user['seller_id'],limit)}
    @router.get('/portal/config')
    async def portal_config(user=Depends(get_current_user)):
        return {'portal':store.get_portal_by_tenant(user['tenant_id'])}
    @router.put('/portal/config')
    async def save_portal_config(body:PortalConfigInput,user=Depends(get_current_user)):
        tenant=operator(user)
        return store.configure_portal(tenant,**body.model_dump())
    @router.get('/public/{portal_key}')
    async def public_portal(portal_key:str):
        portal=store.get_public_portal(portal_key)
        if not portal: raise HTTPException(404,'Captive portal not found or disabled')
        plans=[{'name':p['name'],'duration_seconds':p['duration_seconds'],'data_limit_mb':p['data_limit_mb'],
                'download_kbps':p['download_kbps'],'upload_kbps':p['upload_kbps'],'price_minor':p['price_minor'],'currency':p['currency']}
               for p in store.list_plans(portal['tenant_id']) if p['active']]
        return {'title':portal['title'],'welcome_text':portal['welcome_text'],'support_contact':portal['support_contact'],'plans':plans}
    @router.post('/public/{portal_key}/redeem')
    async def public_redeem(portal_key:str,body:PublicRedeemInput):
        portal=store.get_public_portal(portal_key)
        if not portal: raise HTTPException(404,'Captive portal not found or disabled')
        result=store.redeem(portal['tenant_id'],body.code,body.client_ref)
        if not result: raise HTTPException(409,'Code invalide, déjà utilisé ou indisponible')
        return result
    @router.get('/public/session/{session_token}')
    async def public_session_status(session_token:str):
        if len(session_token)>128: raise HTTPException(404,'Session not found')
        result=store.session_status(session_token)
        if not result: raise HTTPException(404,'Session not found')
        return result
    @router.get('/plans')
    async def plans(user=Depends(get_current_user)):
        return {'items':store.list_plans(user['tenant_id'])}
    @router.post('/plans',status_code=201)
    async def create_plan(body:PlanInput,user=Depends(get_current_user)):
        tenant=operator(user)
        try: return store.create_plan(tenant,**body.model_dump())
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.post('/vouchers',status_code=201)
    async def issue(body:IssueInput,user=Depends(get_current_user)):
        tenant=operator(user)
        try:
            if enforce_voucher_quota: enforce_voucher_quota(tenant, body.quantity)
            return {'items':store.issue(tenant,body.plan_id,body.quantity),'warning':'Codes are displayed once. Store or print them securely.'}
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.get('/sellers')
    async def sellers(user=Depends(get_current_user)):
        operator(user)
        return {'items':store.list_sellers(user['tenant_id'])}
    @router.post('/sellers',status_code=201)
    async def create_seller(body:SellerInput,user=Depends(get_current_user)):
        tenant=operator(user)
        try: return store.create_seller(tenant,**body.model_dump())
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.patch('/sellers/{seller_id}/status')
    async def seller_status(seller_id:str,body:SellerStatusInput,user=Depends(get_current_user)):
        tenant=operator(user); result=store.set_seller_active(tenant,seller_id,body.active)
        if not result: raise HTTPException(404,'Seller not found in this organization')
        return result
    @router.get('/sellers/{seller_id}/commission-balance')
    async def seller_commission_balance(seller_id:str,currency:str|None=None,user=Depends(get_current_user)):
        try: return {'seller_id':seller_id,'items':store.seller_commission_balance(user['tenant_id'],seller_id,currency)}
        except ValueError as exc: raise HTTPException(404 if 'not found' in str(exc) else 400,str(exc)) from exc
    @router.get('/seller-payouts')
    async def seller_payouts(seller_id:str|None=None,limit:int=100,user=Depends(get_current_user)):
        return {'items':store.list_seller_payouts(user['tenant_id'],seller_id,limit)}
    @router.post('/seller-payouts',status_code=201)
    async def create_seller_payout(body:SellerPayoutInput,user=Depends(get_current_user)):
        tenant=operator(user)
        try:
            result=store.pay_seller_commission(tenant,body.seller_id,body.currency,body.amount_minor,
                payment_method=body.payment_method,payment_reference=body.payment_reference,paid_by=user.get('email',''))
            store.record_audit_event(tenant,user.get('email',''),'seller.payout.created','seller_payout',result.get('id',''),
                {'seller_id':body.seller_id,'currency':body.currency,'amount_minor':body.amount_minor,'payment_method':body.payment_method})
            return result
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.get('/reports/commissions')
    async def commissions_report(start_date:str,end_date:str,user=Depends(get_current_user)):
        try: return store.commission_report(user['tenant_id'],start_date,end_date)
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.post('/sales',status_code=201)
    async def create_sale(body:SaleInput,user=Depends(get_current_user)):
        tenant=operator(user)
        try:
            if enforce_voucher_quota: enforce_voucher_quota(tenant, body.quantity)
            result=store.sell(tenant,body.plan_id,body.quantity,payment_method=body.payment_method,
                payment_status=body.payment_status,payment_reference=body.payment_reference,sold_by=user.get('email',''),seller_id=body.seller_id)
            store.record_audit_event(tenant,user.get('email',''),'sale.created','sale',result.get('id',''),
                {'plan_id':body.plan_id,'quantity':body.quantity,'payment_method':body.payment_method,
                 'payment_status':body.payment_status,'total_minor':result.get('total_minor'),'currency':result.get('currency')})
            return result
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.get('/sales')
    async def sales(limit:int=100,user=Depends(get_current_user)):
        return {'items':store.list_sales(user['tenant_id'],limit),'summary':store.sales_summary(user['tenant_id'])}
    @router.get('/reports/financial')
    async def financial_report(start_date:str,end_date:str,user=Depends(get_current_user)):
        try: return store.financial_report(user['tenant_id'],start_date,end_date)
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.get('/reports/financial.csv')
    async def financial_report_csv(start_date:str,end_date:str,user=Depends(get_current_user)):
        try: report=store.financial_report(user['tenant_id'],start_date,end_date)
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
        output=io.StringIO(newline=''); writer=csv.writer(output)
        writer.writerow(['section','date','currency','status','payment_method_or_seller','count','vouchers','amount_minor'])
        for row in report['sales']: writer.writerow(['sales','',row['currency'],row['payment_status'],row['payment_method'],row['sales_count'],row['vouchers_count'],row['total_minor']])
        for row in report['daily']: writer.writerow(['daily',row['day'],row['currency'],row['payment_status'],'',row['sales_count'],row['vouchers_count'],row['total_minor']])
        for row in report['sellers']:
            seller=str(row['sold_by'] or '')
            if seller.startswith(('=','+','-','@')): seller="'"+seller
            writer.writerow(['seller','',row['currency'],row['payment_status'],seller,row['sales_count'],row['vouchers_count'],row['total_minor']])
        for row in report['refunds']: writer.writerow(['refund','',row['currency'],'refunded','',row['refunds_count'],'',row['amount_minor']])
        for row in report['cash_movements']: writer.writerow(['cash','',row['currency'],row['movement_type'],'',row['movements_count'],'',row['amount_minor']])
        filename=f"netcontrol-finances-{report['start_date']}-{report['end_date']}.csv"
        return Response(output.getvalue().encode('utf-8-sig'),media_type='text/csv; charset=utf-8',headers={'Content-Disposition':f'attachment; filename="{filename}"','Cache-Control':'no-store'})
    @router.get('/cash/registers')
    async def cash_registers(user=Depends(get_current_user)):
        return {'items':store.get_open_cash_register(user['tenant_id'])}
    @router.post('/cash/registers',status_code=201)
    async def open_cash_register(body:CashRegisterOpenInput,user=Depends(get_current_user)):
        tenant=operator(user)
        try:
            result=store.open_cash_register(tenant,body.currency,body.opening_minor,user.get('email',''))
            store.record_audit_event(tenant,user.get('email',''),'cash.register.opened','cash_register',result.get('id',''),
                {'currency':body.currency,'opening_minor':body.opening_minor})
            return result
        except ValueError as exc: raise HTTPException(409,str(exc)) from exc
    @router.post('/cash/registers/{register_id}/close')
    async def close_cash_register(register_id:str,body:CashRegisterCloseInput,user=Depends(get_current_user)):
        tenant=operator(user)
        try:
            result=store.close_cash_register(tenant,register_id,body.counted_minor,user.get('email',''))
            store.record_audit_event(tenant,user.get('email',''),'cash.register.closed','cash_register',register_id,
                {'counted_minor':body.counted_minor,'variance_minor':result.get('variance_minor'),'currency':result.get('currency')})
            return result
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.get('/cash/registers/{register_id}/movements')
    async def cash_movements(register_id:str,user=Depends(get_current_user)):
        return {'items':store.list_cash_movements(user['tenant_id'],register_id)}
    @router.post('/cash/registers/{register_id}/movements',status_code=201)
    async def add_cash_movement(register_id:str,body:CashMovementInput,user=Depends(get_current_user)):
        tenant=operator(user)
        try:
            result=store.cash_movement(tenant,register_id,body.movement_type,body.amount_minor,body.description,user.get('email',''))
            store.record_audit_event(tenant,user.get('email',''),'cash.movement.created','cash_movement',result.get('id',''),
                {'register_id':register_id,'movement_type':body.movement_type,'amount_minor':body.amount_minor})
            return result
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.post('/sales/{sale_id}/refund',status_code=201)
    async def refund_sale(sale_id:str,body:RefundInput,user=Depends(get_current_user)):
        tenant=operator(user)
        try:
            result=store.refund_sale(tenant,sale_id,body.reason,user.get('email',''))
            store.record_audit_event(tenant,user.get('email',''),'sale.refunded','refund',result.get('id',''),
                {'sale_id':sale_id,'amount_minor':result.get('amount_minor'),'currency':result.get('currency')})
            return result
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    @router.post('/batches/{batch_id}/print')
    async def print_batch(batch_id:str,body:PrintVouchersInput,user=Depends(get_current_user)):
        tenant=operator(user)
        try:
            vouchers=store.validate_batch_codes(tenant,batch_id,body.vouchers)
            batches=store.list_batches(tenant,500)
            batch=next((b for b in batches if b['id']==batch_id),None)
            if not batch: raise ValueError('Batch not found in this organization')
            pdf=build_voucher_pdf(plan_name=batch['plan_name'],vouchers=vouchers)
        except ValueError as exc:
            raise HTTPException(400,str(exc)) from exc
        except Exception as exc:
            raise HTTPException(500,'Unable to generate voucher PDF') from exc
        return Response(content=pdf,media_type='application/pdf',headers={
            'Content-Disposition':f'attachment; filename="netcontrol-hotspot-{batch_id[:8]}.pdf"',
            'Cache-Control':'no-store'})
    @router.get('/batches')
    async def batches(limit:int=100,user=Depends(get_current_user)):
        return {'items':store.list_batches(user['tenant_id'],limit)}
    @router.get('/vouchers')
    async def vouchers(limit:int=100,user=Depends(get_current_user)):
        return {'items':store.list_vouchers(user['tenant_id'],limit)}
    @router.post('/redeem')
    async def redeem(body:RedeemInput,user=Depends(get_current_user)):
        result=store.redeem(user['tenant_id'],body.code,body.client_ref)
        if not result: raise HTTPException(409,'Voucher is invalid, already used, or unavailable')
        return result
    return router
