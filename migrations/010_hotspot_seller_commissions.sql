-- Hotspot seller commissions and payout accounting schema.
-- Additive schema only; application runtime remains SQLite until repositories migrate.
CREATE TABLE IF NOT EXISTS hotspot_sellers (
 id TEXT PRIMARY KEY,
 tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 160),
 email TEXT NOT NULL DEFAULT '',
 commission_bps INTEGER NOT NULL DEFAULT 0 CHECK (commission_bps BETWEEN 0 AND 10000),
 fixed_commission_minor BIGINT NOT NULL DEFAULT 0 CHECK (fixed_commission_minor >= 0),
 active BOOLEAN NOT NULL DEFAULT TRUE,
 created_at TEXT NOT NULL,
 UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS ix_hotspot_sellers_tenant ON hotspot_sellers(tenant_id, active, name);

CREATE TABLE IF NOT EXISTS hotspot_commissions (
 id TEXT PRIMARY KEY,
 tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 seller_id TEXT NOT NULL REFERENCES hotspot_sellers(id) ON DELETE RESTRICT,
 sale_id TEXT NOT NULL UNIQUE REFERENCES hotspot_sales(id) ON DELETE RESTRICT,
 currency TEXT NOT NULL CHECK (currency IN ('USD','CDF')),
 amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
 status TEXT NOT NULL DEFAULT 'accrued' CHECK (status IN ('accrued','partially_paid','paid','cancelled')),
 created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_hotspot_commissions_tenant_seller_status
 ON hotspot_commissions(tenant_id,seller_id,status,created_at DESC);

CREATE TABLE IF NOT EXISTS hotspot_seller_payouts (
 id TEXT PRIMARY KEY,
 tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 seller_id TEXT NOT NULL REFERENCES hotspot_sellers(id) ON DELETE RESTRICT,
 currency TEXT NOT NULL CHECK (currency IN ('USD','CDF')),
 amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
 payment_method TEXT NOT NULL CHECK (length(payment_method) BETWEEN 1 AND 40),
 payment_reference TEXT NOT NULL DEFAULT '',
 paid_by TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_hotspot_seller_payouts_tenant_seller
 ON hotspot_seller_payouts(tenant_id,seller_id,created_at DESC);

CREATE TABLE IF NOT EXISTS hotspot_seller_payout_allocations (
 id TEXT PRIMARY KEY,
 tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 payout_id TEXT NOT NULL REFERENCES hotspot_seller_payouts(id) ON DELETE RESTRICT,
 commission_id TEXT NOT NULL REFERENCES hotspot_commissions(id) ON DELETE RESTRICT,
 amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
 UNIQUE (payout_id,commission_id)
);
CREATE INDEX IF NOT EXISTS ix_hotspot_payout_allocations_tenant_commission
 ON hotspot_seller_payout_allocations(tenant_id,commission_id);
