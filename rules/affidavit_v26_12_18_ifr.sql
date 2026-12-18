-- Hardened SQL-RDF IFR Rules for affidavit v26.12.18 (zero floats, sqlite3).
-- Uses OID selectors (`urn:oid:1.3.6.1.4.1.0.20.6.*`), rejects missing/non-numeric
-- rows, checks ga_eligible/release_face_mode/foss/dcat/paper_code, and enforces
-- Exact 7 DISTINCT regulatory sunset timestamps (scalar subquery fails closed even on 0 rows).

CREATE TABLE IF NOT EXISTS rdf_quads (
    s TEXT NOT NULL,
    p TEXT NOT NULL,
    o TEXT NOT NULL,
    g TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ifr_violations (
    code TEXT NOT NULL,
    check_name TEXT NOT NULL,
    observed TEXT NOT NULL
);

DELETE FROM ifr_violations;

-- Helper view mapping OID -> value
DROP VIEW IF EXISTS oid_vals;
CREATE TEMP VIEW oid_vals AS
SELECT id.o AS oid, val.p AS pred, val.o AS val
FROM rdf_quads id
JOIN rdf_quads val ON val.s = id.s
WHERE id.p = 'http://purl.org/dc/terms/identifier'
  AND id.o LIKE 'urn:oid:1.3.6.1.4.1.0.20.6.%'
  AND val.p IN (
      'http://www.w3.org/1999/02/22-rdf-syntax-ns#value',
      'http://qudt.org/schema/qudt/numericValue'
  );

-- Missing or invalid numeric bounds (rejects non-numeric strings via GLOB)
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE507', 'wasm_max_bytes', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.9'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM oid_vals
    WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.9'
      AND val NOT GLOB '*[^0-9]*' AND val != ''
      AND CAST(val AS INTEGER) <= 524288
);

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE507', 'wasm_max_traps', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.10'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM oid_vals
    WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.10'
      AND val NOT GLOB '*[^0-9]*' AND val != ''
      AND CAST(val AS INTEGER) <= 64
);

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB10', 'blackboard_alignment_bytes', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.18'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM oid_vals
    WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.18'
      AND val NOT GLOB '*[^0-9]*' AND val != ''
      AND CAST(val AS INTEGER) = 64
);

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB09', 'consumer_direct_crypto_deps_allowed', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.13'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM oid_vals
    WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.13'
      AND val NOT GLOB '*[^0-9]*' AND val != ''
      AND CAST(val AS INTEGER) = 0
);

-- Policy booleans & enums (must exist and have no conflicting duplicate values)
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE812', 'duplicate_or_conflicting_oid_' || oid, CAST(COUNT(DISTINCT val) AS TEXT)
FROM oid_vals
GROUP BY oid
HAVING COUNT(DISTINCT val) != 1;

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE548', 'ga_eligible_must_be_false', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.7'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.7' AND val = 'false');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE881', 'dcat_enabled_must_be_false', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.6'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.6' AND val = 'false');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB0F', 'release_face_mode', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.15'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.15' AND val = 'PAPER_FIRST_PRIVATE_IMPL');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB0F', 'foss_steward_exemption_claimed', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.16'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.16' AND val = 'false');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB0F', 'paper_export_allow_code', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.14'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.14' AND val = 'false');

-- Exact 7 DISTINCT regulatory sunset timestamps (matches SUNSET_TABLE), zero stray values.
-- Scalar subquery ensures deleting ALL 7 triples STILL triggers 0xE88B (0 != 7).
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE88B', 'sunset_distinct_count', CAST((
    SELECT COUNT(DISTINCT o) FROM rdf_quads
    WHERE p = 'http://www.w3.org/2006/time#inXSDDate'
      AND o IN ('2027-01-01','2027-03-15','2027-05-20','2027-12-11','2028-05-20','2030-12-31','2035-12-31')
) AS TEXT)
WHERE (
    SELECT COUNT(DISTINCT o) FROM rdf_quads
    WHERE p = 'http://www.w3.org/2006/time#inXSDDate'
      AND o IN ('2027-01-01','2027-03-15','2027-05-20','2027-12-11','2028-05-20','2030-12-31','2035-12-31')
) != 7;

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE88B', 'unexpected_sunset_date', o
FROM rdf_quads
WHERE p = 'http://www.w3.org/2006/time#inXSDDate'
  AND o NOT IN ('2027-01-01','2027-03-15','2027-05-20','2027-12-11','2028-05-20','2030-12-31','2035-12-31');

-- Zero blank nodes allowed
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE880', 'blank_nodes_forbidden', s
FROM rdf_quads
WHERE s LIKE '_:%' OR o LIKE '_:%';

-- Zero private HTTP/HTTPS IRIs or DCAT namespace across s/p/o/g
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE881', 'private_iri_or_dcat', s || ' ' || p || ' ' || o
FROM rdf_quads
WHERE LOWER(s) LIKE '%aleph.fmam.dev%'
   OR LOWER(p) LIKE '%aleph.fmam.dev%'
   OR LOWER(o) LIKE '%aleph.fmam.dev%'
   OR LOWER(g) LIKE '%aleph.fmam.dev%'
   OR LOWER(p) LIKE '%w3.org/ns/dcat%'
   OR LOWER(o) LIKE '%w3.org/ns/dcat%';

SELECT COUNT(*) AS violation_count FROM ifr_violations;
