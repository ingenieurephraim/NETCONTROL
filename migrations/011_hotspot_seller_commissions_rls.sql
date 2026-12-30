-- Enable only after all seller/commission runtime paths set tenant context.
DO $$
DECLARE tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['hotspot_sellers','hotspot_commissions','hotspot_seller_payouts','hotspot_seller_payout_allocations'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenant_scope ON %I', tbl);
    EXECUTE format(
      'CREATE POLICY tenant_scope ON %I USING (tenant_id = NULLIF(current_setting(''netcontrol.tenant_id'', true), '''')) WITH CHECK (tenant_id = NULLIF(current_setting(''netcontrol.tenant_id'', true), ''''))',
      tbl
    );
  END LOOP;
END $$;
