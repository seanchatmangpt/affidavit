# CBOM_README

Standing: UNVERIFIED

Files in this directory:

- `affidavit-pqc2-cbom-policy.schema.json`: JSON Schema 2020-12 overlay that requires
  `nistQuantumSecurityLevel == 5` and `classicalSecurityLevel >= 256` for every
  `cryptographic-asset` of type `algorithm` in a CycloneDX 1.6 (ECMA-424) BOM.
- `affidavit_v26.12.8_cbom.target.cdx.json`: the TARGET-STATE CBOM supplied by the operator.

## Status of the target CBOM (read before using it)

The target file declares 13 components. It is a design target, not an emitted artifact:

- Components for FrodoKEM-1344, HQC-256, Classic-McEliece-8192128f and SLH-DSA-SHA2-256s
  describe Layer B primitives that do NOT exist in `affidavit-core` today
  (`docs/PRD_ARD_AFFIDAVIT_V26_12_8.md` section 2A; decisions D10-D12). The `evidence.occurrences`
  locations (file and line) for those components, and several others, point at lines that were
  not verified to exist.
- `serialNumber` and `metadata.timestamp` are fixed placeholders.
- The `affi:alg_id` values for Layer B entries (`0x0203_9256`, `0x0203_9819`) are not in the
  alg registry of `docs/PRD_ARD_AFFIDAVIT_V26_12_8.md`/`CONTRACT_APIS.md`.

Rule: the shipped CBOM must be emitted by `affi sbom cbom` from what is actually linked, and
must list only implemented algorithms; it is then validated against the policy schema. A
CBOM that lists an algorithm the binary does not contain is false. Replace this target file
with the emitted output once `affi sbom cbom` exists and runs.
