-- Incremental RLS enablement for Hotspot financial tables.
-- Run only after all runtime access paths set netcontrol.tenant_id.
DO $$
DECLARE tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['hotspot_sales', 'hotspot_payment_intents'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenant_scope ON %I', tbl);
    EXECUTE format(
      'CREATE POLICY tenant_scope ON %I USING (tenant_id = NULLIF(current_setting(''netcontrol.tenant_id'', true), '''')) WITH CHECK (tenant_id = NULLIF(current_setting(''netcontrol.tenant_id'', true), ''''))',
      tbl
    );
  END LOOP;
END $$;
