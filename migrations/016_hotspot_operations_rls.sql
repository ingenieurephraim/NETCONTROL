-- Tenant isolation policies for operational Hotspot tables. Apply only after tenant context is set.
DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['hotspot_plans','hotspot_batches','hotspot_vouchers','hotspot_portals','hotspot_sessions'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS tenant_scope ON %I', t);
    EXECUTE format('CREATE POLICY tenant_scope ON %I USING (tenant_id = current_setting(''netcontrol.tenant_id'', true)) WITH CHECK (tenant_id = current_setting(''netcontrol.tenant_id'', true))', t);
  END LOOP;
END $$;
