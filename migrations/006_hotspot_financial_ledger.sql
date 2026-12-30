-- NETCONTROL Hotspot financial ledger foundation.
-- Additive schema only: the Hotspot runtime remains on SQLite until its
-- repository and webhook paths are migrated and integration-tested.
CREATE TABLE IF NOT EXISTS hotspot_sales (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    batch_id TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 500),
    unit_price_minor BIGINT NOT NULL CHECK (unit_price_minor >= 0),
    total_minor BIGINT NOT NULL CHECK (total_minor >= 0),
    currency TEXT NOT NULL CHECK (currency IN ('USD', 'CDF')),
    payment_method TEXT NOT NULL,
    payment_status TEXT NOT NULL CHECK (payment_status IN ('paid', 'pending', 'refunded')),
    payment_reference TEXT NOT NULL DEFAULT '',
    sold_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    seller_id TEXT
);
CREATE INDEX IF NOT EXISTS ix_hotspot_sales_tenant_created
    ON hotspot_sales(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_hotspot_sales_tenant_payment
    ON hotspot_sales(tenant_id, payment_method, payment_status, created_at DESC);

CREATE TABLE IF NOT EXISTS hotspot_payment_intents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    seller_id TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 100),
    provider TEXT NOT NULL CHECK (provider IN ('orange_money', 'airtel_money', 'mpesa', 'afrimoney')),
    customer_msisdn TEXT NOT NULL,
    amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
    currency TEXT NOT NULL CHECK (currency IN ('USD', 'CDF')),
    status TEXT NOT NULL CHECK (status IN ('pending', 'confirmed', 'failed', 'expired', 'processing', 'consumed')),
    provider_reference TEXT NOT NULL DEFAULT '',
    sale_id TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    confirmed_at TEXT,
    updated_at TEXT NOT NULL,
    checkout_url TEXT NOT NULL DEFAULT '',
    gateway_status TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_hotspot_payment_intents_tenant_created
    ON hotspot_payment_intents(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_hotspot_payment_intents_seller
    ON hotspot_payment_intents(tenant_id, seller_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS ux_hotspot_payment_provider_reference
    ON hotspot_payment_intents(provider, provider_reference)
    WHERE provider_reference <> '';
CREATE INDEX IF NOT EXISTS ix_hotspot_payment_intents_reconciliation
    ON hotspot_payment_intents(tenant_id, status, created_at DESC);
