-- SQL-RDF IFR Rules for affidavit v26.12.18 (zero floats, sqlite3 compatible).
-- Expects table rdf_quads(s TEXT, p TEXT, o TEXT, g TEXT).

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

-- wasm_max_bytes <= 524288
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE507', 'wasm_max_bytes', o
FROM rdf_quads
WHERE s = 'urn:uuid:0193c8a0-af18-7000-8000-000000000109'
  AND p = 'http://qudt.org/schema/qudt/numericValue'
  AND CAST(o AS INTEGER) > 524288;

-- wasm_max_traps <= 64
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE507', 'wasm_max_traps', o
FROM rdf_quads
WHERE s = 'urn:uuid:0193c8a0-af18-7000-8000-00000000010a'
  AND p = 'http://qudt.org/schema/qudt/numericValue'
  AND CAST(o AS INTEGER) > 64;

-- blackboard_alignment_bytes = 64
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB10', 'blackboard_alignment_bytes', o
FROM rdf_quads
WHERE s = 'urn:uuid:0193c8a0-af18-7000-8000-000000000112'
  AND p = 'http://qudt.org/schema/qudt/numericValue'
  AND CAST(o AS INTEGER) != 64;

-- consumer_direct_crypto_deps_allowed = 0
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB09', 'consumer_direct_crypto_deps_allowed', o
FROM rdf_quads
WHERE s = 'urn:uuid:0193c8a0-af18-7000-8000-00000000010d'
  AND p = 'http://qudt.org/schema/qudt/numericValue'
  AND CAST(o AS INTEGER) != 0;

-- Exact 6 regulatory sunset timestamps must be present
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE88B', 'sunset_timestamp_count', CAST(COUNT(*) AS TEXT)
FROM rdf_quads
WHERE p = 'http://www.w3.org/2006/time#inXSDDate'
  AND o IN ('2027-01-01','2027-03-15','2027-12-11','2028-05-20','2030-12-31','2035-12-31')
HAVING COUNT(*) != 6;

-- Zero blank nodes allowed
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE880', 'blank_nodes_forbidden', s
FROM rdf_quads
WHERE s LIKE '_:%' OR o LIKE '_:%';

-- Zero private HTTP/HTTPS IRIs or DCAT namespace
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE881', 'private_iri_or_dcat', s || ' ' || p || ' ' || o
FROM rdf_quads
WHERE p LIKE '%aleph.fmam.dev%'
   OR o LIKE '%aleph.fmam.dev%'
   OR p LIKE 'http://www.w3.org/ns/dcat#%'
   OR o LIKE 'http://www.w3.org/ns/dcat#%';

SELECT COUNT(*) AS violation_count FROM ifr_violations;
