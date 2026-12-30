-- NETCONTROL tenant isolation policies (PostgreSQL).
-- Apply only after the API has been migrated to PostgreSQL and every DB
-- transaction sets LOCAL netcontrol.tenant_id from the authenticated session.
-- Missing tenant context intentionally matches no rows.

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON tenants;
CREATE POLICY tenant_scope ON tenants
  USING (id = NULLIF(current_setting('netcontrol.tenant_id', true), ''))
  WITH CHECK (id = NULLIF(current_setting('netcontrol.tenant_id', true), ''));

DO $$
DECLARE tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'users', 'routers', 'command_audit', 'monitoring_samples', 'devices',
    'device_presence', 'monitoring_alert_rules', 'monitoring_alert_events',
    'saas_subscriptions', 'saas_invoices', 'saas_payment_intents', 'saas_provider_configs',
    'hotspot_sales', 'hotspot_payment_intents',
    'hotspot_cash_registers', 'hotspot_cash_movements', 'hotspot_refunds'
  ] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenant_scope ON %I', tbl);
    EXECUTE format(
      'CREATE POLICY tenant_scope ON %I USING (tenant_id = NULLIF(current_setting(''netcontrol.tenant_id'', true), '''')) WITH CHECK (tenant_id = NULLIF(current_setting(''netcontrol.tenant_id'', true), ''''))',
      tbl
    );
  END LOOP;
END $$;
