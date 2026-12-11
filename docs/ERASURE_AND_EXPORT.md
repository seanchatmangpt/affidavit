# ERASURE_AND_EXPORT

Standing: PARTIAL

Scope: the AFFI-ERASE-v1 erasure record (`affidavit-core/src/erase.rs`) and the open question of
how an erasure record, or any receipt, leaves the system (export).

## Erasure is attestation, not proof

An AFFI-ERASE-v1 record is a signed statement that a named piece of media was sanitized by a
stated method to a stated level. It is not a proof that the data is gone.

- The signature (ML-DSA-87, FIPS 204, context `affidavit/erase/v1`, pk 2592 B, sig 4627 B) binds the
  signer to the claim. It says nothing about whether the claim is true.
- Software zeroization cannot be shown against compiler elision, swap, hibernation images or core
  dumps. The record carries a `pre_erase_commitment` and a `post_erase_witness`; both are values
  the signer supplied, and the verifier checks only that they are the values that were signed.
- The vendor attests the media class. Level `destroy` requires a purge-class method; the record
  format refuses a method and level that disagree.
- HSM and TPM backed erasure is UNSUPPORTED until a provider lands. No code path fabricates one.

What a verifier can conclude from `EraseRecord::verify(pk, record)`: the 5875-byte record is
well formed, its body was signed by the holder of the secret key behind `pk`, and no byte was
changed since. Nothing more.

## Two verifier paths

Receipts and erase records are verified by different code and the bytes of one are refused by
the other.

| path | entry point | input |
| --- | --- | --- |
| receipt | `affidavit::chain::deserialize_receipt` then `affidavit::verifier::verify` | canonical JSON, SHA-512 rolling chain |
| erase record | `affidavit_core::erase::EraseRecord::verify` | fixed-layout record, ML-DSA-87 over the body |

`tests/verifier_mode_split.rs` pins the split with real keys: a valid record verifies under the
erase path, the same bytes do not decode as a receipt, receipt bytes do not verify as an erase
record, the signature is bound to the erase context, and flipping one byte of the post-erase
witness or of the signature fails.

## Export boundary (OPEN)

Export means a receipt or an erasure record crossing out of the trust plane to a party that did
not produce it. The export boundary is not defined by this repository today. Open items:

1. Export format: which bytes leave (raw record, JSON envelope, or both) is not specified.
2. Export channel: no transport, retention or custody rule is specified for exported records.
3. Redaction: whether device identifiers and key identifiers may be stripped on export, and what
   that does to the signature, is not decided. A redacted record no longer verifies.
4. Verifier trust: how an external party obtains and pins the signer public key is not specified.
5. Replay: the record has a caller-supplied `observed_at` and no freshness rule, so an exported
   record is replayable until a freshness rule is defined.

Until these are decided, the standing of export is UNVERIFIED and this document makes no claim
that an exported record is more than a signed attestation.

## See Also

- `affidavit-core/src/erase.rs` (record layout and refusals)
- `tests/verifier_mode_split.rs`
- `docs/CRYPTO_TRUST_PLANE.md`
