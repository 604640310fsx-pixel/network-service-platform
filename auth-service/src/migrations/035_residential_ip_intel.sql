ALTER TABLE residential_exits ADD COLUMN asn_number TEXT;
ALTER TABLE residential_exits ADD COLUMN asn_name TEXT;
ALTER TABLE residential_exits ADD COLUMN asn_org TEXT;
ALTER TABLE residential_exits ADD COLUMN geo_country_code TEXT;
ALTER TABLE residential_exits ADD COLUMN geo_country TEXT;
ALTER TABLE residential_exits ADD COLUMN geo_region TEXT;
ALTER TABLE residential_exits ADD COLUMN geo_city TEXT;
ALTER TABLE residential_exits ADD COLUMN ip_usage_type TEXT NOT NULL DEFAULT 'unknown'
  CHECK (ip_usage_type IN ('unknown', 'residential_isp', 'mobile_isp', 'business_isp', 'hosting_dc'));
ALTER TABLE residential_exits ADD COLUMN is_proxy_flagged INTEGER NOT NULL DEFAULT 0
  CHECK (is_proxy_flagged IN (0, 1));
ALTER TABLE residential_exits ADD COLUMN ip_intel_checked_at TEXT;
