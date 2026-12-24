-- Hardened SQL-RDF IFR Rules for affidavit v26.12.19 (zero floats, sqlite3).
-- Extends v26.12.18 OID selectors (`urn:oid:1.3.6.1.4.1.0.20.6.1..18`) with
-- v26.12.19 Arrow Blackboard (AOSL 64 B), companion frame sizes (192 / 768 / 4800 B),
-- sibling adapter inventory (10 PRESENT / 2 MISSING), outreach human-review gate,
-- and fail-closed SQLite assertion checks.
--
-- Standing: PARTIAL_ALIVE | ga_eligible = false | PAPER_FIRST_PRIVATE_IMPL |
-- foss_steward_exemption_claimed = false | dcat_enabled = false

-- 1. Zero-float SQL-RDF Quad Store Schema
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

CREATE TEMP TABLE IF NOT EXISTS ifr_seed_gate (
    should_seed INTEGER NOT NULL
);
DELETE FROM ifr_seed_gate;
INSERT INTO ifr_seed_gate(should_seed)
SELECT CASE WHEN COUNT(*) = 0 THEN 1 ELSE 0 END FROM rdf_quads;

-- 2. Idempotent Seed Facts (runs only when rdf_quads is initially empty)
-- Root v26.12.19 Graph & Standing
INSERT INTO rdf_quads (s, p, o, g, term_kind, datatype)
SELECT s, p, o, g, term_kind, datatype FROM (
    SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000001' AS s, 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type' AS p, 'http://www.w3.org/ns/prov#Entity' AS o, 'urn:uuid:019b3949-c768-7000-8000-000000000001' AS g, 'uri' AS term_kind, '' AS datatype
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'http://purl.org/dc/terms/identifier', 'affidavit-v26.12.19', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'http://purl.org/dc/terms/conformsTo', 'urn:uuid:0193c8a0-af18-7000-8000-000000000001', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'uri', ''
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'http://open-services.net/ns/cm#status', 'PARTIAL_ALIVE', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
) seed
WHERE (SELECT should_seed FROM ifr_seed_gate) = 1;

-- All 18 Phase 0 Operands (urn:oid:1.3.6.1.4.1.0.20.6.1..18)
INSERT INTO rdf_quads (s, p, o, g, term_kind, datatype)
SELECT s, p, o, g, term_kind, datatype FROM (
    -- 0.20.6.1 active_profile_oid
    SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000101' AS s, 'http://purl.org/dc/terms/identifier' AS p, 'urn:oid:1.3.6.1.4.1.0.20.6.1' AS o, 'urn:uuid:019b3949-c768-7000-8000-000000000001' AS g, 'literal' AS term_kind, 'http://www.w3.org/2001/XMLSchema#string' AS datatype
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000101', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', 'urn:oid:1.3.6.1.4.1.0.20.2', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 0.20.6.2 key_custody_tier
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000102', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.2', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000102', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', 'PHASE0_WORKSTATION', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 0.20.6.3 fips_207_finalized
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000103', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.3', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000103', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', 'false', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#boolean'
    -- 0.20.6.4 backup_kem_active
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000104', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.4', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000104', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', 'FRODOKEM_1344_AES', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 0.20.6.5 crypto_mode
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000105', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.5', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000105', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', 'SHA-512-CHAIN-PHASE0', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 0.20.6.6 dcat_enabled (false => 0)
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000106', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.6', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000106', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', 'false', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#boolean'
    -- 0.20.6.7 ga_eligible (false => 0)
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000107', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.7', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000107', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', 'false', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#boolean'
    -- 0.20.6.8 cbom_schema_version
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000108', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.8', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000108', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', '1.7', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 0.20.6.9 wasm_max_bytes
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000109', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.9', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000109', 'http://qudt.org/schema/qudt/numericValue', '524288', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#integer'
    -- 0.20.6.10 wasm_max_traps
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-00000000010a', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.10', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-00000000010a', 'http://qudt.org/schema/qudt/numericValue', '64', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#integer'
    -- 0.20.6.11 edge_tls_min_openssl
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-00000000010b', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.11', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-00000000010b', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', '3.5.6', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 0.20.6.12 edge_tls_reject_branch
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-00000000010c', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.12', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-00000000010c', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', '3.6', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 0.20.6.13 consumer_direct_crypto_deps_allowed
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-00000000010d', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.13', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-00000000010d', 'http://qudt.org/schema/qudt/numericValue', '0', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#integer'
    -- 0.20.6.14 paper_export_allow_code
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-00000000010e', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.14', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-00000000010e', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', 'false', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#boolean'
    -- 0.20.6.15 release_face_mode
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-00000000010f', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.15', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-00000000010f', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', 'PAPER_FIRST_PRIVATE_IMPL', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 0.20.6.16 foss_steward_exemption_claimed
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000110', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.16', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000110', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', 'false', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#boolean'
    -- 0.20.6.17 legacy_ctrt_352b_mode
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000111', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.17', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000111', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', 'READ_ONLY_LEGACY', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 0.20.6.18 blackboard_alignment_bytes
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000112', 'http://purl.org/dc/terms/identifier', 'urn:oid:1.3.6.1.4.1.0.20.6.18', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000112', 'http://qudt.org/schema/qudt/numericValue', '64', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#integer'
) seed
WHERE (SELECT should_seed FROM ifr_seed_gate) = 1;

-- v26.12.19 Arrow Blackboard Companion Sizes, Flags, and Human Review Gate
INSERT INTO rdf_quads (s, p, o, g, term_kind, datatype)
SELECT s, p, o, g, term_kind, datatype FROM (
    -- flag_arrow_slab = 1 (FLAG_ARROW_SLAB = 1 << 0)
    SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000801' AS s, 'http://purl.org/dc/terms/identifier' AS p, 'flag_arrow_slab' AS o, 'urn:uuid:019b3949-c768-7000-8000-000000000001' AS g, 'literal' AS term_kind, 'http://www.w3.org/2001/XMLSchema#string' AS datatype
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000801', 'http://qudt.org/schema/qudt/numericValue', '1', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#integer'
    -- aoq1_v4 = 192 B (3 x 64 B)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000802', 'http://purl.org/dc/terms/identifier', 'aoq1_v4', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000802', 'http://qudt.org/schema/qudt/numericValue', '192', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#integer'
    -- pccf_v2 = 768 B (12 x 64 B)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000803', 'http://purl.org/dc/terms/identifier', 'pccf_v2', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000803', 'http://qudt.org/schema/qudt/numericValue', '768', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#integer'
    -- aod2 = 4800 B (75 x 64 B)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000804', 'http://purl.org/dc/terms/identifier', 'aod2', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000804', 'http://qudt.org/schema/qudt/numericValue', '4800', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#integer'
    -- human_review_required = true (=> 1)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000805', 'http://purl.org/dc/terms/identifier', 'human_review_required', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000805', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value', 'true', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#boolean'
) seed
WHERE (SELECT should_seed FROM ifr_seed_gate) = 1;

-- Sibling Fleet Adapters (10 PRESENT + 2 MISSING on local disk)
INSERT INTO rdf_quads (s, p, o, g, term_kind, datatype)
SELECT s, p, o, g, term_kind, datatype FROM (
    -- 1. planlaw (PRESENT)
    SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000901' AS s, 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type' AS p, 'urn:uuid:019b3949-c768-7000-8000-000000000017' AS o, 'urn:uuid:019b3949-c768-7000-8000-000000000001' AS g, 'uri' AS term_kind, '' AS datatype
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000901', 'http://www.w3.org/2000/01/rdf-schema#label', 'planlaw', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000901', 'http://open-services.net/ns/cm#status', 'PRESENT', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 2. stardf (PRESENT)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000902', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type', 'urn:uuid:019b3949-c768-7000-8000-000000000017', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'uri', ''
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000902', 'http://www.w3.org/2000/01/rdf-schema#label', 'stardf', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000902', 'http://open-services.net/ns/cm#status', 'PRESENT', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 3. cgap (PRESENT)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000903', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type', 'urn:uuid:019b3949-c768-7000-8000-000000000017', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'uri', ''
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000903', 'http://www.w3.org/2000/01/rdf-schema#label', 'cgap', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000903', 'http://open-services.net/ns/cm#status', 'PRESENT', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 4. ash_pplan (PRESENT)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000904', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type', 'urn:uuid:019b3949-c768-7000-8000-000000000017', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'uri', ''
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000904', 'http://www.w3.org/2000/01/rdf-schema#label', 'ash_pplan', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000904', 'http://open-services.net/ns/cm#status', 'PRESENT', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 5. ash_a2a (PRESENT)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000905', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type', 'urn:uuid:019b3949-c768-7000-8000-000000000017', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'uri', ''
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000905', 'http://www.w3.org/2000/01/rdf-schema#label', 'ash_a2a', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000905', 'http://open-services.net/ns/cm#status', 'PRESENT', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 6. smalt (PRESENT)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000906', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type', 'urn:uuid:019b3949-c768-7000-8000-000000000017', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'uri', ''
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000906', 'http://www.w3.org/2000/01/rdf-schema#label', 'smalt', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000906', 'http://open-services.net/ns/cm#status', 'PRESENT', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 7. loupe (PRESENT)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000907', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type', 'urn:uuid:019b3949-c768-7000-8000-000000000017', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'uri', ''
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000907', 'http://www.w3.org/2000/01/rdf-schema#label', 'loupe', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000907', 'http://open-services.net/ns/cm#status', 'PRESENT', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 8. fmam (PRESENT)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000908', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type', 'urn:uuid:019b3949-c768-7000-8000-000000000017', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'uri', ''
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000908', 'http://www.w3.org/2000/01/rdf-schema#label', 'fmam', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000908', 'http://open-services.net/ns/cm#status', 'PRESENT', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 9. ggen (PRESENT)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000909', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type', 'urn:uuid:019b3949-c768-7000-8000-000000000017', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'uri', ''
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000909', 'http://www.w3.org/2000/01/rdf-schema#label', 'ggen', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-000000000909', 'http://open-services.net/ns/cm#status', 'PRESENT', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 10. strata (PRESENT)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-00000000090a', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type', 'urn:uuid:019b3949-c768-7000-8000-000000000017', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'uri', ''
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-00000000090a', 'http://www.w3.org/2000/01/rdf-schema#label', 'strata', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-00000000090a', 'http://open-services.net/ns/cm#status', 'PRESENT', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 11. avec-git (MISSING)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-00000000090b', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type', 'urn:uuid:019b3949-c768-7000-8000-000000000017', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'uri', ''
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-00000000090b', 'http://www.w3.org/2000/01/rdf-schema#label', 'avec-git', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-00000000090b', 'http://open-services.net/ns/cm#status', 'MISSING', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    -- 12. temprun standalone (MISSING)
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-00000000090c', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type', 'urn:uuid:019b3949-c768-7000-8000-000000000017', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'uri', ''
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-00000000090c', 'http://www.w3.org/2000/01/rdf-schema#label', 'temprun', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
    UNION ALL SELECT 'urn:uuid:019b3949-c768-7000-8000-00000000090c', 'http://open-services.net/ns/cm#status', 'MISSING', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#string'
) seed
WHERE (SELECT should_seed FROM ifr_seed_gate) = 1;

-- 7 Regulatory Sunset Dates (2027-2035)
INSERT INTO rdf_quads (s, p, o, g, term_kind, datatype)
SELECT s, p, o, g, term_kind, datatype FROM (
    SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000201' AS s, 'http://www.w3.org/2006/time#inXSDDate' AS p, '2027-01-01' AS o, 'urn:uuid:019b3949-c768-7000-8000-000000000001' AS g, 'literal' AS term_kind, 'http://www.w3.org/2001/XMLSchema#date' AS datatype
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000202', 'http://www.w3.org/2006/time#inXSDDate', '2027-03-15', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#date'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000203', 'http://www.w3.org/2006/time#inXSDDate', '2027-12-11', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#date'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000204', 'http://www.w3.org/2006/time#inXSDDate', '2028-05-20', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#date'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000205', 'http://www.w3.org/2006/time#inXSDDate', '2030-12-31', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#date'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000206', 'http://www.w3.org/2006/time#inXSDDate', '2035-12-31', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#date'
    UNION ALL SELECT 'urn:uuid:0193c8a0-af18-7000-8000-000000000207', 'http://www.w3.org/2006/time#inXSDDate', '2027-05-20', 'urn:uuid:019b3949-c768-7000-8000-000000000001', 'literal', 'http://www.w3.org/2001/XMLSchema#date'
) seed
WHERE (SELECT should_seed FROM ifr_seed_gate) = 1;

-- 3. Helper Views (OID operands + v26.12.19 blackboard/outreach/adapter selectors)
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

DROP VIEW IF EXISTS v26_12_19_vals;
CREATE TEMP VIEW v26_12_19_vals AS
SELECT id.o AS key_name, val.p AS pred, val.o AS val, val.term_kind AS term_kind, val.datatype AS datatype
FROM rdf_quads id
JOIN rdf_quads val ON val.s = id.s
WHERE id.p = 'http://purl.org/dc/terms/identifier'
  AND id.o IN ('flag_arrow_slab', 'aoq1_v4', 'pccf_v2', 'aod2', 'human_review_required')
  AND val.p IN (
      'http://www.w3.org/1999/02/22-rdf-syntax-ns#value',
      'http://qudt.org/schema/qudt/numericValue'
  );

DROP VIEW IF EXISTS v26_12_19_adapters;
CREATE TEMP VIEW v26_12_19_adapters AS
SELECT t.s AS subject_uri,
       lbl.o AS repo_name,
       st.o AS status_val,
       st.term_kind AS status_term_kind,
       st.datatype AS status_datatype
FROM rdf_quads t
LEFT JOIN rdf_quads lbl ON lbl.s = t.s AND lbl.p = 'http://www.w3.org/2000/01/rdf-schema#label'
LEFT JOIN rdf_quads st ON st.s = t.s AND st.p = 'http://open-services.net/ns/cm#status'
WHERE t.p = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type'
  AND t.o = 'urn:uuid:019b3949-c768-7000-8000-000000000017';

-- 4. Failing-Query IFR Rules (each query inserts a row iff the invariant is violated)

-- Zero-float guard: forbid float/double/decimal datatypes anywhere in rdf_quads
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE812', 'zero_float_datatype_forbidden', datatype || ':' || o
FROM rdf_quads
WHERE datatype IN (
    'http://www.w3.org/2001/XMLSchema#float',
    'http://www.w3.org/2001/XMLSchema#double',
    'http://www.w3.org/2001/XMLSchema#decimal'
);

-- v26.12.18 Retained Phase 0 Numeric Bounds & Allowlist Checks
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

-- Reject duplicate or conflicting values per OID or v26.12.19 metric key
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE812', 'duplicate_or_conflicting_oid_' || oid, CAST(COUNT(*) AS TEXT)
FROM oid_vals
GROUP BY oid
HAVING COUNT(*) != 1;

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE812', 'duplicate_or_conflicting_key_' || key_name, CAST(COUNT(*) AS TEXT)
FROM v26_12_19_vals
GROUP BY key_name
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

-- Remaining Phase 0 Operands 0.20.6.1..17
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

-- v26.12.19 AOSL Flags, Companion Frame Geometry (exact multiples of 64 B), Standing & Human Review
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB10', 'flag_arrow_slab', COALESCE((SELECT val FROM v26_12_19_vals WHERE key_name = 'flag_arrow_slab'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM v26_12_19_vals
    WHERE key_name = 'flag_arrow_slab'
      AND term_kind = 'literal'
      AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
      AND val NOT GLOB '*[^0-9]*' AND val != ''
      AND CAST(val AS INTEGER) = 1
);

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB10', 'aoq1_v4', COALESCE((SELECT val FROM v26_12_19_vals WHERE key_name = 'aoq1_v4'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM v26_12_19_vals
    WHERE key_name = 'aoq1_v4'
      AND term_kind = 'literal'
      AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
      AND val NOT GLOB '*[^0-9]*' AND val != ''
      AND CAST(val AS INTEGER) = 192
      AND (CAST(val AS INTEGER) % 64) = 0
);

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB10', 'pccf_v2', COALESCE((SELECT val FROM v26_12_19_vals WHERE key_name = 'pccf_v2'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM v26_12_19_vals
    WHERE key_name = 'pccf_v2'
      AND term_kind = 'literal'
      AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
      AND val NOT GLOB '*[^0-9]*' AND val != ''
      AND CAST(val AS INTEGER) = 768
      AND (CAST(val AS INTEGER) % 64) = 0
);

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB10', 'aod2', COALESCE((SELECT val FROM v26_12_19_vals WHERE key_name = 'aod2'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM v26_12_19_vals
    WHERE key_name = 'aod2'
      AND term_kind = 'literal'
      AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
      AND val NOT GLOB '*[^0-9]*' AND val != ''
      AND CAST(val AS INTEGER) = 4800
      AND (CAST(val AS INTEGER) % 64) = 0
);

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xEB0F', 'human_review_required', COALESCE((SELECT val FROM v26_12_19_vals WHERE key_name = 'human_review_required'), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM v26_12_19_vals
    WHERE key_name = 'human_review_required'
      AND val = 'true'
      AND term_kind = 'literal'
      AND datatype = 'http://www.w3.org/2001/XMLSchema#boolean'
);

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE605', 'standing_must_be_partial_alive', COALESCE((
    SELECT o FROM rdf_quads
    WHERE s = 'urn:uuid:019b3949-c768-7000-8000-000000000001'
      AND p = 'http://open-services.net/ns/cm#status'
), 'MISSING')
WHERE NOT EXISTS (
    SELECT 1 FROM rdf_quads
    WHERE s = 'urn:uuid:019b3949-c768-7000-8000-000000000001'
      AND p = 'http://open-services.net/ns/cm#status'
      AND o = 'PARTIAL_ALIVE'
      AND term_kind = 'literal'
      AND datatype = 'http://www.w3.org/2001/XMLSchema#string'
);

-- v26.12.19 Sibling Fleet Adapter Inventory (10 PRESENT, 2 MISSING)
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE812', 'invalid_adapter_status_' || COALESCE(repo_name, subject_uri), COALESCE(status_val, 'MISSING')
FROM v26_12_19_adapters
WHERE status_term_kind != 'literal'
   OR status_datatype != 'http://www.w3.org/2001/XMLSchema#string'
   OR status_val NOT IN ('PRESENT', 'MISSING')
   OR repo_name IS NULL;

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE812', 'present_adapters', CAST((
    SELECT COUNT(DISTINCT subject_uri) FROM v26_12_19_adapters
    WHERE status_val = 'PRESENT'
      AND status_term_kind = 'literal'
      AND status_datatype = 'http://www.w3.org/2001/XMLSchema#string'
) AS TEXT)
WHERE (
    SELECT COUNT(DISTINCT subject_uri) FROM v26_12_19_adapters
    WHERE status_val = 'PRESENT'
      AND status_term_kind = 'literal'
      AND status_datatype = 'http://www.w3.org/2001/XMLSchema#string'
) != 10;

INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE812', 'missing_adapters', CAST((
    SELECT COUNT(DISTINCT subject_uri) FROM v26_12_19_adapters
    WHERE status_val = 'MISSING'
      AND status_term_kind = 'literal'
      AND status_datatype = 'http://www.w3.org/2001/XMLSchema#string'
) AS TEXT)
WHERE (
    SELECT COUNT(DISTINCT subject_uri) FROM v26_12_19_adapters
    WHERE status_val = 'MISSING'
      AND status_term_kind = 'literal'
      AND status_datatype = 'http://www.w3.org/2001/XMLSchema#string'
) != 2;

-- Exact 7 DISTINCT regulatory sunset timestamps (scalar subquery fails closed even on 0 rows)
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

-- Zero blank nodes allowed (exact SUBSTR avoids SQLite LIKE '_' wildcard false positive)
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE880', 'blank_nodes_forbidden', s
FROM rdf_quads
WHERE SUBSTR(s, 1, 2) = '_:' OR SUBSTR(o, 1, 2) = '_:' OR term_kind = 'bnode';

-- Zero private HTTP/HTTPS IRIs or DCAT namespace across ALL 4 quad columns (s/p/o/g)
INSERT INTO ifr_violations(code, check_name, observed)
SELECT '0xE881', 'private_iri_or_dcat', s || ' ' || p || ' ' || o
FROM rdf_quads
WHERE LOWER(s || ' ' || p || ' ' || o || ' ' || g) LIKE '%aleph.fmam.dev%'
   OR LOWER(s || ' ' || p || ' ' || o || ' ' || g) LIKE '%w3.org/ns/dcat%'
   OR LOWER(s || ' ' || p || ' ' || o || ' ' || g) LIKE '%http://localhost%'
   OR LOWER(s || ' ' || p || ' ' || o || ' ' || g) LIKE '%https://localhost%'
   OR LOWER(s || ' ' || p || ' ' || o || ' ' || g) LIKE '%127.0.0.1%';

-- 5. Projected Integer Assertions View (zero floats)
DROP VIEW IF EXISTS v26_12_19_assertions;
CREATE TEMP VIEW v26_12_19_assertions AS
SELECT
    COALESCE((
        SELECT CAST(val AS INTEGER) FROM oid_vals
        WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.18'
          AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
          AND val NOT GLOB '*[^0-9]*' AND val != ''
    ), -1) AS blackboard_alignment_bytes,
    COALESCE((
        SELECT CAST(val AS INTEGER) FROM v26_12_19_vals
        WHERE key_name = 'flag_arrow_slab'
          AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
          AND val NOT GLOB '*[^0-9]*' AND val != ''
    ), -1) AS flag_arrow_slab,
    COALESCE((
        SELECT CAST(val AS INTEGER) FROM v26_12_19_vals
        WHERE key_name = 'aoq1_v4'
          AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
          AND val NOT GLOB '*[^0-9]*' AND val != ''
    ), -1) AS aoq1_v4,
    COALESCE((
        SELECT CAST(val AS INTEGER) FROM v26_12_19_vals
        WHERE key_name = 'pccf_v2'
          AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
          AND val NOT GLOB '*[^0-9]*' AND val != ''
    ), -1) AS pccf_v2,
    COALESCE((
        SELECT CAST(val AS INTEGER) FROM v26_12_19_vals
        WHERE key_name = 'aod2'
          AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#integer'
          AND val NOT GLOB '*[^0-9]*' AND val != ''
    ), -1) AS aod2,
    (
        SELECT COUNT(DISTINCT subject_uri) FROM v26_12_19_adapters
        WHERE status_val = 'PRESENT'
          AND status_term_kind = 'literal'
          AND status_datatype = 'http://www.w3.org/2001/XMLSchema#string'
    ) AS present_adapters,
    (
        SELECT COUNT(DISTINCT subject_uri) FROM v26_12_19_adapters
        WHERE status_val = 'MISSING'
          AND status_term_kind = 'literal'
          AND status_datatype = 'http://www.w3.org/2001/XMLSchema#string'
    ) AS missing_adapters,
    CASE (
        SELECT val FROM oid_vals
        WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.7'
          AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#boolean'
    )
        WHEN 'false' THEN 0
        WHEN 'true' THEN 1
        ELSE -1
    END AS ga_eligible,
    CASE (
        SELECT val FROM v26_12_19_vals
        WHERE key_name = 'human_review_required'
          AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#boolean'
    )
        WHEN 'false' THEN 0
        WHEN 'true' THEN 1
        ELSE -1
    END AS human_review_required,
    CASE (
        SELECT val FROM oid_vals
        WHERE oid = 'urn:oid:1.3.6.1.4.1.0.20.6.6'
          AND term_kind = 'literal' AND datatype = 'http://www.w3.org/2001/XMLSchema#boolean'
    )
        WHEN 'false' THEN 0
        WHEN 'true' THEN 1
        ELSE -1
    END AS dcat_enabled;

-- 6. Fail-Closed SQLite Assertion Gate (aborts on any violation or coordinate drift)
DROP TABLE IF EXISTS temp.ifr_assertion_gate;
CREATE TEMP TABLE ifr_assertion_gate (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    violation_count INTEGER NOT NULL CHECK (violation_count = 0),
    blackboard_alignment_bytes INTEGER NOT NULL CHECK (blackboard_alignment_bytes = 64),
    flag_arrow_slab INTEGER NOT NULL CHECK (flag_arrow_slab = 1),
    aoq1_v4 INTEGER NOT NULL CHECK (aoq1_v4 = 192),
    pccf_v2 INTEGER NOT NULL CHECK (pccf_v2 = 768),
    aod2 INTEGER NOT NULL CHECK (aod2 = 4800),
    present_adapters INTEGER NOT NULL CHECK (present_adapters = 10),
    missing_adapters INTEGER NOT NULL CHECK (missing_adapters = 2),
    ga_eligible INTEGER NOT NULL CHECK (ga_eligible = 0),
    human_review_required INTEGER NOT NULL CHECK (human_review_required = 1),
    dcat_enabled INTEGER NOT NULL CHECK (dcat_enabled = 0)
);

INSERT INTO temp.ifr_assertion_gate (
    singleton,
    violation_count,
    blackboard_alignment_bytes,
    flag_arrow_slab,
    aoq1_v4,
    pccf_v2,
    aod2,
    present_adapters,
    missing_adapters,
    ga_eligible,
    human_review_required,
    dcat_enabled
)
SELECT
    1,
    (SELECT COUNT(*) FROM ifr_violations),
    blackboard_alignment_bytes,
    flag_arrow_slab,
    aoq1_v4,
    pccf_v2,
    aod2,
    present_adapters,
    missing_adapters,
    ga_eligible,
    human_review_required,
    dcat_enabled
FROM v26_12_19_assertions;

SELECT
    violation_count,
    blackboard_alignment_bytes,
    flag_arrow_slab,
    aoq1_v4,
    pccf_v2,
    aod2,
    present_adapters,
    missing_adapters,
    ga_eligible,
    human_review_required,
    dcat_enabled
FROM temp.ifr_assertion_gate;
