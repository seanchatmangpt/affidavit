# How-To: Retire Legacy Duplicate Binaries

Legacy duplicate binaries and scripts are retired from the `affidavit v26.12.18` unification boundary (`0xEB0D`).

## Retired Items

- `ctdd_ledger` -> hard-refused (`0xEB0D`) by `affi-v26-12-18 ledger-compat` (single private boundary)
- `cq` -> hard-refused (`0xEB0D`) by `affi-v26-12-18 cq-compat`
- `approver_wire_reference.py` -> replaced by `crates/affidavit-wire` + `courts/affidavit-courts`
- Private namespace `https://aleph.fmam.dev/ns/` -> blocked by `0xE881`
- `BLAKE3`, `Bulletproofs`, `JCS`/`RFC 8785`, `ml-dsa-65`, `ed25519-dalek` -> blocked by `deny.toml` and `0xE820`

## Gate Check

Run `RW-UNI-01` inside `courts/affidavit-courts`:

```sh
cargo test -p affidavit-courts rw_uni_01
```
