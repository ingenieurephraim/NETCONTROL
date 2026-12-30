-- SaaS invoice storage for the staged PostgreSQL runtime.
CREATE TABLE IF NOT EXISTS saas_invoices (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  subscription_id TEXT NOT NULL,
  plan_id TEXT NOT NULL,
  amount_minor BIGINT NOT NULL CHECK (amount_minor >= 0),
  currency VARCHAR(3) NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','paid','failed','expired','waived')),
  payment_reference TEXT NOT NULL DEFAULT '',
  period_start TEXT NOT NULL,
  period_end TEXT NOT NULL,
  created_at TEXT NOT NULL,
  paid_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_saas_invoices_tenant_created
  ON saas_invoices(tenant_id, created_at DESC);
