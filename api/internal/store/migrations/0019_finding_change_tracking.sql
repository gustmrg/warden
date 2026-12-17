-- +goose Up

-- Advisory enrichment is shared across projects and overwritten on every sync, so each finding
-- keeps the last state it was told about. Change events compare against these per-finding values.
ALTER TABLE finding
    ADD COLUMN kev_seen boolean DEFAULT false NOT NULL,
    ADD COLUMN epss_baseline real,
    ADD COLUMN fixed_version_seen text;

ALTER TABLE finding_event
    ADD COLUMN details jsonb;

-- Seed from the current state so the first evaluation after upgrading does not report
-- every KEV entry, EPSS score and fix that already existed as new.
UPDATE finding f
SET kev_seen = a.in_kev,
    epss_baseline = a.epss
FROM advisory a
WHERE a.id = f.advisory_id;

UPDATE finding f
SET fixed_version_seen = pa.fixed_version
FROM package_advisory pa
WHERE pa.package_version_id = f.package_version_id
  AND pa.advisory_id = f.advisory_id;

-- +goose Down

ALTER TABLE finding_event
    DROP COLUMN IF EXISTS details;

ALTER TABLE finding
    DROP COLUMN IF EXISTS fixed_version_seen,
    DROP COLUMN IF EXISTS epss_baseline,
    DROP COLUMN IF EXISTS kev_seen;
