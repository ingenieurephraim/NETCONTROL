-- NETCONTROL V0.98.0: shared PostgreSQL auth audit and login throttling.
CREATE TABLE IF NOT EXISTS auth_events (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT, email TEXT NOT NULL,
  event_type TEXT NOT NULL, success BOOLEAN NOT NULL,
  ip_address TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_auth_events_tenant_created
  ON auth_events(tenant_id, created_at DESC);
ALTER TABLE auth_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON auth_events;
CREATE POLICY tenant_scope ON auth_events
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

CREATE TABLE IF NOT EXISTS auth_login_limits (
  tenant_id TEXT NOT NULL, bucket_key TEXT NOT NULL, failures INTEGER NOT NULL,
  window_started_at BIGINT NOT NULL, locked_until BIGINT NOT NULL DEFAULT 0,
  updated_at BIGINT NOT NULL, PRIMARY KEY(tenant_id, bucket_key)
);
CREATE INDEX IF NOT EXISTS ix_auth_login_limits_updated
  ON auth_login_limits(tenant_id, updated_at);
ALTER TABLE auth_login_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_login_limits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON auth_login_limits;
CREATE POLICY tenant_scope ON auth_login_limits
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
