# WYCHEPROOF_PROVENANCE

Standing: ALIVE (files fetched this session; digests below computed with shasum -a 512)

Source: https://github.com/C2SP/wycheproof (branch main), directory testvectors_v1, fetched with
curl on 2026-12-09. Used by tests/court_3_wycheproof_dual_oracle.rs (ECDSA P-256 SHA-256, IEEE P1363
and ASN.1 encodings). Not modified.

02f16dc0e57f5303af65e18ee8d1bb22528a566757209697c4a557c1fe492e3b3cae5534a562930f4a08ef09de87506ada6c12642ae908bc014c3f133414b097  ecdsa_secp256r1_sha256_p1363_test.json
ca3daf96f04be39c0ea181d5a26eb88db143e27d33c0dff915da9de8947ed615ca122a57f87a0a09d0aab2612ab7742b64702a55361452ceca0b926831e7d966  ecdsa_secp256r1_sha256_test.json

Additional files fetched the same way (2026-12-09) from testvectors_v1: hkdf_sha512_test.json,
aes_gcm_test.json, mldsa_87_verify_test.json, mldsa_87_sign_seed_test.json, mlkem_1024_test.json,
mlkem_1024_keygen_seed_test.json, mlkem_1024_encaps_test.json,
mlkem_1024_semi_expanded_decaps_test.json. SHA-512 digests of every vector file (including
fixtures/lms/rfc8554.txt, fetched from https://www.rfc-editor.org/rfc/rfc8554.txt) are in
fixtures/VECTOR_PINS.json.
