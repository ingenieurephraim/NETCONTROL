-- Encrypted per-tenant SaaS Mobile Money provider configuration.
-- Apply after 004_saas_payment_intents.sql and before 002_tenant_row_level_security.sql.
CREATE TABLE IF NOT EXISTS saas_provider_configs (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  provider TEXT NOT NULL CHECK (provider IN ('orange_money','airtel_money','mpesa','afrimoney')),
  payment_url TEXT NOT NULL,
  health_url TEXT NOT NULL DEFAULT '',
  merchant_id TEXT NOT NULL,
  api_token_enc BYTEA NOT NULL,
  webhook_secret_enc BYTEA NOT NULL,
  callback_url TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, provider)
);
CREATE INDEX IF NOT EXISTS ix_saas_provider_configs_tenant_enabled
  ON saas_provider_configs(tenant_id, enabled);
