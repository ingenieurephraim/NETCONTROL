-- Additive operational Hotspot schema; RLS is installed separately in migration 016.
CREATE TABLE IF NOT EXISTS hotspot_plans (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL,
  duration_seconds BIGINT NOT NULL, data_limit_mb BIGINT NOT NULL DEFAULT 0,
  download_kbps BIGINT NOT NULL DEFAULT 0, upload_kbps BIGINT NOT NULL DEFAULT 0,
  price_minor BIGINT NOT NULL DEFAULT 0, currency TEXT NOT NULL DEFAULT 'USD',
  active BOOLEAN NOT NULL DEFAULT TRUE, created_at TEXT NOT NULL,
  UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS ix_hotspot_plans_tenant ON hotspot_plans(tenant_id);

CREATE TABLE IF NOT EXISTS hotspot_batches (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, plan_id TEXT NOT NULL REFERENCES hotspot_plans(id),
  quantity BIGINT NOT NULL, purpose TEXT NOT NULL DEFAULT 'stock', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_hotspot_batches_tenant ON hotspot_batches(tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS hotspot_vouchers (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, plan_id TEXT NOT NULL REFERENCES hotspot_plans(id),
  code_hash TEXT NOT NULL UNIQUE, status TEXT NOT NULL, created_at TEXT NOT NULL,
  redeemed_at TEXT, expires_at TEXT, client_ref TEXT, batch_id TEXT REFERENCES hotspot_batches(id)
);
CREATE INDEX IF NOT EXISTS ix_hotspot_vouchers_tenant ON hotspot_vouchers(tenant_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS hotspot_portals (
  tenant_id TEXT PRIMARY KEY, portal_key TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL DEFAULT 'Wi-Fi', welcome_text TEXT NOT NULL DEFAULT 'Connectez-vous avec votre code d’accès.',
  support_contact TEXT NOT NULL DEFAULT '', active BOOLEAN NOT NULL DEFAULT TRUE, updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hotspot_sessions (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, voucher_id TEXT NOT NULL UNIQUE REFERENCES hotspot_vouchers(id),
  token_hash TEXT NOT NULL UNIQUE, started_at TEXT NOT NULL, expires_at TEXT NOT NULL,
  data_limit_mb BIGINT NOT NULL DEFAULT 0, data_used_mb BIGINT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active', last_seen_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_hotspot_sessions_tenant ON hotspot_sessions(tenant_id, status, expires_at);
