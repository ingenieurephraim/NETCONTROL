-- Hotspot cash registers, movements and refunds. Additive; runtime remains SQLite.
CREATE TABLE IF NOT EXISTS hotspot_cash_registers (
 id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 currency TEXT NOT NULL CHECK(currency IN ('USD','CDF')), opened_by TEXT NOT NULL DEFAULT '',
 opening_minor BIGINT NOT NULL CHECK(opening_minor >= 0), opened_at TEXT NOT NULL,
 closed_by TEXT, closed_at TEXT, expected_minor BIGINT, counted_minor BIGINT, variance_minor BIGINT,
 status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','closed'))
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_hotspot_cash_open ON hotspot_cash_registers(tenant_id,currency) WHERE status='open';
CREATE INDEX IF NOT EXISTS ix_hotspot_cash_tenant ON hotspot_cash_registers(tenant_id,opened_at DESC);
CREATE TABLE IF NOT EXISTS hotspot_cash_movements (
 id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 register_id TEXT NOT NULL REFERENCES hotspot_cash_registers(id) ON DELETE CASCADE,
 movement_type TEXT NOT NULL CHECK(movement_type IN ('sale','income','expense','refund')),
 amount_minor BIGINT NOT NULL CHECK(amount_minor > 0), currency TEXT NOT NULL CHECK(currency IN ('USD','CDF')),
 description TEXT NOT NULL DEFAULT '', reference_id TEXT NOT NULL DEFAULT '',
 created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_hotspot_cash_movements ON hotspot_cash_movements(tenant_id,register_id,created_at);
CREATE TABLE IF NOT EXISTS hotspot_refunds (
 id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 sale_id TEXT NOT NULL UNIQUE REFERENCES hotspot_sales(id) ON DELETE RESTRICT,
 amount_minor BIGINT NOT NULL CHECK(amount_minor > 0), currency TEXT NOT NULL CHECK(currency IN ('USD','CDF')),
 reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 240), refunded_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_hotspot_refunds_tenant_created ON hotspot_refunds(tenant_id,created_at DESC);
