-- NETCONTROL V0.94.0: invalidate existing JWTs after password changes.
ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_version INTEGER NOT NULL DEFAULT 0;

-- Authentication events are tenant scoped; retain only bounded metadata.
CREATE TABLE IF NOT EXISTS auth_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    user_id TEXT,
    email TEXT NOT NULL,
    event_type TEXT NOT NULL,
    success BOOLEAN NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_auth_events_tenant_created
    ON auth_events (tenant_id, created_at DESC);
ALTER TABLE auth_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON auth_events;
CREATE POLICY tenant_scope ON auth_events
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
