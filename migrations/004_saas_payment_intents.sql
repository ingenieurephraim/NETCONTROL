-- SaaS subscription payment intents for the staged PostgreSQL runtime.
-- Apply after 003_saas_invoices.sql and before the tenant RLS migration.
CREATE TABLE IF NOT EXISTS saas_payment_intents (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  plan_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  customer_msisdn TEXT NOT NULL,
  amount_minor BIGINT NOT NULL CHECK (amount_minor >= 0),
  currency VARCHAR(3) NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','confirmed','expired','gateway_error','failed')),
  provider_reference TEXT NOT NULL DEFAULT '',
  checkout_url TEXT NOT NULL DEFAULT '',
  invoice_id TEXT NOT NULL REFERENCES saas_invoices(id),
  period_days INTEGER NOT NULL CHECK (period_days > 0),
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  confirmed_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_saas_payment_provider_ref
  ON saas_payment_intents(provider, provider_reference)
  WHERE provider_reference <> '';
CREATE INDEX IF NOT EXISTS ix_saas_payment_intents_tenant_created
  ON saas_payment_intents(tenant_id, created_at DESC);
