-- Opt-in only after all runtime paths use tenant_transaction.
DO $$
DECLARE tbl TEXT;
BEGIN
 FOREACH tbl IN ARRAY ARRAY['hotspot_cash_registers','hotspot_cash_movements','hotspot_refunds'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',tbl);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',tbl);
  EXECUTE format('DROP POLICY IF EXISTS tenant_scope ON %I',tbl);
  EXECUTE format('CREATE POLICY tenant_scope ON %I USING (tenant_id = NULLIF(current_setting(''netcontrol.tenant_id'',true),'''')) WITH CHECK (tenant_id = NULLIF(current_setting(''netcontrol.tenant_id'',true),''''))',tbl);
 END LOOP;
END $$;
