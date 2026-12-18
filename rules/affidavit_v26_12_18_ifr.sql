-- Hardened SQL-RDF IFR Rules for affidavit v26.12.18 (zero floats, sqlite3).
-- Uses OID selectors (`urn:oid:1.3.6.1.4.1.0.20.6.*`), checks term_kind/datatype,
-- enforces ALL 18 operands (0.20.6.1..18), rejects 0/missing/non-numeric WASM bounds,
-- blocks localhost/aleph.fmam.dev/DCAT, and enforces exact 7 DISTINCT sunset timestamps.

CREATE TABLE IF NOT EXISTS rdf_quads (
    s TEXT NOT NULL,
    p TEXT NOT NULL,
    o TEXT NOT NULL,
    g TEXT NOT NULL,
    term_kind TEXT NOT NULL DEFAULT 'uri',
    datatype TEXT NOT NULL DEFAULT ''
);

CREATE TEMP TABLE IF NOT EXISTS ifr_violations (
    code TEXT NOT NULL,
    check_name TEXT NOT NULL,
    observed TEXT NOT NULL
);

DELETE FROM ifr_violations;

-- Helper view mapping OID -> value + datatype
DROP VIEW IF EXISTS oid_vals;
CREATE TEMP VIEW oid_vals AS
SELECT id.o AS oid, val.p AS pred, val.o AS val, val.term_kind AS term_kind, val.datatype AS datatype
FROM rdf_quads id
JOIN rdf_quads val ON val.s = id.s
WHERE id.p = 'http://purl.org/dc/terms/identifier'
  AND id.o LIKE 'urn:oid:1.3.6.1.4.1.0.20.6.%'
  AND val.p IN (
      'http://www.w3.org/1999/02/22-rdf-syntax-ns#value',
      'http://qudt.org/schema/qudt/numericValue'
  );

-- Missing or invalid numeric bounds (rejects 0, missing, non-numeric, and wrong datatype)
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE507', 'wasm_max_bytes', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.9'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM oid_vals
    WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.9'
      AND term_kind = 'literal'
      AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
      AND val NOT GLOB '*[^0-9]*' AND val != ''
      AND CAST(val AS INTEGER) >= 1
      AND CAST(val AS INTEGER) <= 524288
);

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE507', 'wasm_max_traps', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.10'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM oid_vals
    WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.10'
      AND term_kind = 'literal'
      AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
      AND val NOT GLOB '*[^0-9]*' AND val != ''
      AND CAST(val AS INTEGER) >= 1
      AND CAST(val AS INTEGER) <= 64
);

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB10', 'blackboard_alignment_bytes', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.18'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM oid_vals
    WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.18'
      AND term_kind = 'literal'
      AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
      AND val NOT GLOB '*[^0-9]*' AND val != ''
      AND CAST(val AS INTEGER) = 64
);

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB09', 'consumer_direct_crypto_deps_allowed', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.13'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM oid_vals
    WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.13'
      AND term_kind = 'literal'
      AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
      AND val NOT GLOB '*[^0-9]*' AND val != ''
      AND CAST(val AS INTEGER) = 0
);

-- Reject duplicate or conflicting values per OID
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE812', 'duplicate_or_conflicting_oid_' || oid, CAST(COUNT(*) AS TEXT)
FROM oid_vals
GROUP BY oid
HAVING COUNT(*) != 1;

-- Reject unknown/extra OIDs outside the 18-operand allowlist (0.20.6.1..18)
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE812', 'unknown_oid_in_arc', oid
FROM oid_vals
WHERE oid NOT IN (
    'urn:oid:1.3.6.1.4.1.0.20.6.1','urn:oid:1.3.6.1.4.1.0.20.6.2',
    'urn:oid:1.3.6.1.4.1.0.20.6.3','urn:oid:1.3.6.1.4.1.0.20.6.4',
    'urn:oid:1.3.6.1.4.1.0.20.6.5','urn:oid:1.3.6.1.4.1.0.20.6.6',
    'urn:oid:1.3.6.1.4.1.0.20.6.7','urn:oid:1.3.6.1.4.1.0.20.6.8',
    'urn:oid:1.3.6.1.4.1.0.20.6.9','urn:oid:1.3.6.1.4.1.0.20.6.10',
    'urn:oid:1.3.6.1.4.1.0.20.6.11','urn:oid:1.3.6.1.4.1.0.20.6.12',
    'urn:oid:1.3.6.1.4.1.0.20.6.13','urn:oid:1.3.6.1.4.1.0.20.6.14',
    'urn:oid:1.3.6.1.4.1.0.20.6.15','urn:oid:1.3.6.1.4.1.0.20.6.16',
    'urn:oid:1.3.6.1.4.1.0.20.6.17','urn:oid:1.3.6.1.4.1.0.20.6.18'
);

-- All remaining operands 0.20.6.1..17 (exact lexical + term_kind + datatype match)
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE824', 'active_profile_oid', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.1'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.1' AND val = 'urn:oid:1.3.6.1.4.1.0.20.2' AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#string');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE548', 'key_custody_tier', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.2'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.2' AND val = 'PHASE0_WORKSTATION' AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#string');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB01', 'fips_207_finalized', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.3'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.3' AND val = 'false' AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#boolean');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB01', 'backup_kem_active', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.4'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.4' AND val = 'FRODOKEM_1344_AES' AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#string');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE820', 'crypto_mode', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.5'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.5' AND val = 'SHA-512-CHAIN-PHASE0' AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#string');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE881', 'dcat_enabled_must_be_false', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.6'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.6' AND val = 'false' AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#boolean');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE548', 'ga_eligible_must_be_false', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.7'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.7' AND val = 'false' AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#boolean');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB06', 'cbom_schema_version', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.8'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.8' AND val IN ('1.6', '1.7') AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#string');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB0A', 'edge_tls_min_openssl', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.11'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.11' AND val = '3.5.6' AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#string');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB0A', 'edge_tls_reject_branch', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.12'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.12' AND val = '3.6' AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#string');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB0F', 'paper_export_allow_code', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.14'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.14' AND val = 'false' AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#boolean');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB0F', 'release_face_mode', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.15'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.15' AND val = 'PAPER_FIRST_PRIVATE_IMPL' AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#string');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB0F', 'foss_steward_exemption_claimed', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.16'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.16' AND val = 'false' AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#boolean');

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB08', 'legacy_ctrt_352b_mode', COALESCE((SELECT val FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.17'), 'MISSING')
WHERE NOT EXISTS (SELECT 1 FROM oid_vals WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.17' AND val IN ('READ_ONLY_LEGACY', 'REMOVED') AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#string');

-- Exact 7 DISTINCT regulatory sunset timestamps (scalar subquery fails closed even on 0 rows).
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE88B', 'sunset_distinct_count', CAST((
    SELECT COUNT(DISTINCT o) FROM rdf_quads
    WHERE p = 'http://www.w3.org/2006/time#inXSDDate'
      AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#date'
      AND o IN ('2027-01-01','2027-03-15','2027-05-20','2027-12-11','2028-05-20','2030-12-31','2035-12-31')
) AS TEXT)
WHERE (
    SELECT COUNT(DISTINCT o) FROM rdf_quads
    WHERE p = 'http://www.w3.org/2006/time#inXSDDate'
      AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#date'
      AND o IN ('2027-01-01','2027-03-15','2027-05-20','2027-12-11','2028-05-20','2030-12-31','2035-12-31')
) != 7;

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE88B', 'unexpected_sunset_date', o
FROM rdf_quads
WHERE p = 'http://www.w3.org/2006/time#inXSDDate'
  AND (
      term_kind != 'literal'
      OR datatype != 'http://www.w3.org/2001/XMLSchema#date'
      OR o NOT IN ('2027-01-01','2027-03-15','2027-05-20','2027-12-11','2028-05-20','2030-12-31','2035-12-31')
  );

-- Zero blank nodes allowed (exact SUBSTR avoids SQLite LIKE '_' wildcard false positive!)
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE880', 'blank_nodes_forbidden', s
FROM rdf_quads
WHERE SUBSTR(s, 1, 2) = '_:' OR term_kind = 'bnode';

-- Zero private HTTP/HTTPS IRIs or DCAT namespace across ALL 4 quad columns (s/p/o/g)
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE881', 'private_iri_or_dcat', s || ' ' || p || ' ' || o
FROM rdf_quads
WHERE LOWER(s || ' ' || p || ' ' || o || ' ' || g) LIKE '%aleph.fmam.dev%'
   OR LOWER(s || ' ' || p || ' ' || o || ' ' || g) LIKE '%w3.org/ns/dcat%'
   OR LOWER(s || ' ' || p || ' ' || o || ' ' || g) LIKE '%http://localhost%'
   OR LOWER(s || ' ' || p || ' ' || o || ' ' || g) LIKE '%https://localhost%'
   OR LOWER(s || ' ' || p || ' ' || o || ' ' || g) LIKE '%127.0.0.1%';

SELECT COUNT(*) AS violation_count FROM ifr_violations;
