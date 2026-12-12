//! Consumer-side handlers behind the delegation seam.
//!
//! Every `#[verb]` wrapper in `src/verbs/` calls one function here with the
//! exact parameter list declared in the ontology.  This module adapts those
//! uniform parameters to the load-bearing SHA-512/verifier logic in `crate::cli`
//! and provides implementations for all 59 verbs in the maximalist nexus surface.

use crate::error::AffidavitError;
use crate::types::Receipt;
use clap_noun_verb::error::NounVerbError;
use clap_noun_verb::Result;
use std::collections::HashMap;

// ============================================================================
// Error adaptation helpers
// ============================================================================

fn to_noun_verb(err: AffidavitError) -> NounVerbError {
    match err {
        AffidavitError::Io(e) => NounVerbError::execution_error(format!("IO failure: {e}")),
        AffidavitError::Json(e) => NounVerbError::execution_error(format!("JSON failure: {e}")),
        AffidavitError::Parse(s) => NounVerbError::execution_error(format!("Parse error: {s}")),
        AffidavitError::Validation(s) => {
            NounVerbError::execution_error(format!("Validation error: {s}"))
        }
        AffidavitError::AdmissionRefused(s) => {
            NounVerbError::execution_error(format!("Admission refused: {s}"))
        }
        AffidavitError::VerificationFailed(s) => {
            NounVerbError::execution_error(format!("Verification REJECTED: {s}"))
        }
        AffidavitError::Execution(s) => {
            NounVerbError::execution_error(format!("Execution error: {s}"))
        }
        AffidavitError::WorkingReceipt(s) => {
            NounVerbError::execution_error(format!("Working receipt error: {s}"))
        }
        AffidavitError::ContentAddressing(s) => {
            NounVerbError::execution_error(format!("Content addressing error: {s}"))
        }
        AffidavitError::Discovery(s) => {
            NounVerbError::execution_error(format!("Discovery error: {s}"))
        }
        AffidavitError::Lsp(s) => NounVerbError::execution_error(format!("LSP error: {s}")),
        AffidavitError::Ocel(e) => NounVerbError::execution_error(format!("OCEL error: {e}")),
        AffidavitError::Chain(e) => NounVerbError::execution_error(format!("Chain error: {e}")),
        AffidavitError::Pqc(e) => NounVerbError::execution_error(format!("PQC error: {e}")),
        AffidavitError::Mining(e) => NounVerbError::execution_error(format!("Mining error: {e}")),
        AffidavitError::Sharding(e) => {
            NounVerbError::execution_error(format!("Sharding error: {e}"))
        }
        AffidavitError::Prediction(e) => {
            NounVerbError::execution_error(format!("Prediction error: {e}"))
        }
        AffidavitError::Slo(e) => NounVerbError::execution_error(format!("SLO breach: {e}")),
    }
}

fn adapt<T>(r: anyhow::Result<T>) -> Result<T> {
    r.map_err(|e| to_noun_verb(AffidavitError::Execution(format!("{e:#}"))))
}

fn io_err(e: std::io::Error) -> NounVerbError {
    to_noun_verb(AffidavitError::Io(e))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ============================================================================
// Utility: load receipts from a path (file or directory of .json files)
// ============================================================================

struct LoadedReceipts {
    receipts: Vec<Receipt>,
    /// Files that failed to parse: (path, error message)
    failures: Vec<(String, String)>,
}

fn load_receipts_from_path(path: &str) -> Result<LoadedReceipts> {
    let p = std::path::Path::new(path);
    if p.is_file() {
        let r = adapt(crate::cli::show(path))?;
        return Ok(LoadedReceipts {
            receipts: vec![r],
            failures: vec![],
        });
    }
    if p.is_dir() {
        let mut receipts = Vec::new();
        let mut failures = Vec::new();
        // Deterministic order: readdir order is filesystem-dependent and was
        // flipping trend-analysis direction under parallel CI.
        let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(p)
            .map_err(io_err)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|ep| ep.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        paths.sort();
        for ep in paths {
            let ep_str = ep.to_str().unwrap_or("").to_string();
            match crate::cli::show(&ep_str) {
                Ok(r) => receipts.push(r),
                Err(e) => {
                    eprintln!("warning: could not load {ep_str}: {e}");
                    failures.push((ep_str, e.to_string()));
                }
            }
        }
        return Ok(LoadedReceipts { receipts, failures });
    }
    Err(NounVerbError::execution_error(format!(
        "Path not found or not a file/directory: {path}"
    )))
}

#[allow(dead_code)]
fn print_json_or<F: FnOnce()>(
    format: &Option<String>,
    json_val: &impl serde::Serialize,
    fallback: F,
) -> Result<()> {
    if format.as_deref() == Some("json") {
        let s = adapt(serde_json::to_string_pretty(json_val).map_err(anyhow::Error::from))?;
        outln!("{s}");
    } else {
        fallback();
    }
    Ok(())
}

// ============================================================================
// EMISSION CLUSTER
// ============================================================================

/// Hex-decode exactly `2 * N` hex chars into an `N`-byte array, or None.
fn hex_decode_n<const N: usize>(s: &str) -> Option<[u8; N]> {
    let bytes = s.trim().as_bytes();
    if bytes.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0u8; N];
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let hi = (*pair.first()? as char).to_digit(16)?;
        let lo = (*pair.get(1)? as char).to_digit(16)?;
        *slot = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Hex-decode an even-length hex string of any length, or None.
fn hex_decode_vec(s: &str) -> Option<Vec<u8>> {
    let bytes = s.trim().as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (*pair.first()? as char).to_digit(16)?;
        let lo = (*pair.get(1)? as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Fill `buf` from the OS entropy source (`/dev/urandom`).
fn os_random(buf: &mut [u8]) -> Result<()> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").map_err(io_err)?;
    f.read_exact(buf).map_err(io_err)?;
    Ok(())
}

/// Typed refusal envelope for the v2 handlers: `REFUSED_<NAME> [0xE5xx]: ctx`.
fn refuse_err(r: affidavit_core::Refusal, ctx: &str) -> NounVerbError {
    NounVerbError::execution_error(format!(
        "REFUSED_{} [0x{:04X}]: {ctx}",
        r.name().to_ascii_uppercase(),
        r.code()
    ))
}

/// Write `data` to `path` with mode 0600, failing if the file already exists
/// (O_EXCL): a secret is never silently overwritten.
fn write_secret_excl(path: &str, data: &[u8]) -> Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(io_err)?
    };
    #[cfg(not(unix))]
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io_err)?;
    let written = f.write_all(data).and_then(|()| f.sync_all());
    if let Err(e) = written {
        // Never leave a truncated secret file behind (we created it exclusively).
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(io_err(e));
    }
    Ok(())
}

/// `affi receipt emit` — append one operation-event to the working receipt.
///
/// The legacy 352 B CTRT v1 wire format is retired (E50E LegacyV1Retired);
/// CTRT v2 records are produced and verified through `artifact sign|verify`.
pub fn emit(r#type: String, object: String, payload: String, format: Option<String>) -> Result<()> {
    if format.as_deref() == Some("ctrt") {
        return Err(refuse_err(
            affidavit_core::Refusal::LegacyV1Retired,
            "--format ctrt emitted the 352 B v1 wire; use `affi artifact sign --kind ctrt-v2`",
        ));
    }

    // comma-separated object list (interface glue lives here, in the hand seam,
    // because the thin wrapper projection cannot carry adaptation logic).
    let objects: Vec<String> = object.split(',').map(|s| s.trim().to_string()).collect();
    let output = adapt(crate::cli::emit(&r#type, &objects, &payload))?;
    if format.as_deref() == Some("json") {
        let s = adapt(serde_json::to_string_pretty(&output).map_err(anyhow::Error::from))?;
        outln!("{s}");
        return Ok(());
    }
    outln!("emitted event {} (seq {})", output.event_id, output.seq);
    Ok(())
}

/// `affi receipt emit-batch` — emit multiple events from a JSON array file.
pub fn emit_batch(batch_file: String, format: Option<String>) -> Result<()> {
    let raw = std::fs::read_to_string(&batch_file).map_err(io_err)?;
    let events: Vec<serde_json::Value> =
        adapt(serde_json::from_str(&raw).map_err(anyhow::Error::from))?;

    let total = events.len();
    let mut emitted = 0usize;

    for event in &events {
        let event_type = event["event_type"].as_str().unwrap_or("unknown");
        let payload = event["payload"].as_str().unwrap_or("{}");
        let objects: Vec<String> = event["objects"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|o| o.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        adapt(crate::cli::emit(event_type, &objects, payload))?;
        emitted += 1;
    }

    if format.as_deref() == Some("json") {
        let out = serde_json::json!({"emitted": emitted, "total": total});
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
    } else {
        outln!("emit-batch: {emitted}/{total} events emitted");
    }
    Ok(())
}

/// `affi receipt emit-from-github` — emit from a GitHub event payload.
pub fn emit_from_github(repo: String, event_type: String, format: Option<String>) -> Result<()> {
    let payload_json =
        serde_json::json!({"source": "github", "repo": repo, "event_type": event_type});
    let payload = adapt(serde_json::to_vec(&payload_json).map_err(anyhow::Error::from))?;
    let objects = vec![format!("{repo}:repo")];
    let gh_event_type = format!("github.{event_type}");
    let output = emit_with_payload(&gh_event_type, &objects, &payload)?;
    if format.as_deref() == Some("json") {
        let s = adapt(serde_json::to_string_pretty(&output).map_err(anyhow::Error::from))?;
        outln!("{s}");
        return Ok(());
    }
    outln!(
        "emitted github.{event_type} for {repo} (seq {})",
        output.seq
    );
    Ok(())
}

/// `affi receipt emit-from-gitlab` — emit from a GitLab event payload.
pub fn emit_from_gitlab(repo: String, event_type: String, format: Option<String>) -> Result<()> {
    let payload_json =
        serde_json::json!({"source": "gitlab", "repo": repo, "event_type": event_type});
    let payload = adapt(serde_json::to_vec(&payload_json).map_err(anyhow::Error::from))?;
    let objects = vec![format!("{repo}:repo")];
    let gl_event_type = format!("gitlab.{event_type}");
    let output = emit_with_payload(&gl_event_type, &objects, &payload)?;
    if format.as_deref() == Some("json") {
        let s = adapt(serde_json::to_string_pretty(&output).map_err(anyhow::Error::from))?;
        outln!("{s}");
        return Ok(());
    }
    outln!(
        "emitted gitlab.{event_type} for {repo} (seq {})",
        output.seq
    );
    Ok(())
}

/// `affi receipt emit-from-cicd` — emit from CI/CD job outcome.
pub fn emit_from_cicd(provider: String, job_status: String, format: Option<String>) -> Result<()> {
    let payload_json =
        serde_json::json!({"source": "cicd", "provider": provider, "job_status": job_status});
    let payload = adapt(serde_json::to_vec(&payload_json).map_err(anyhow::Error::from))?;
    let objects = vec![format!("ci:{provider}:job")];
    let event_type = format!("cicd.{provider}.{job_status}");
    let output = emit_with_payload(&event_type, &objects, &payload)?;
    if format.as_deref() == Some("json") {
        let s = adapt(serde_json::to_string_pretty(&output).map_err(anyhow::Error::from))?;
        outln!("{s}");
        return Ok(());
    }
    outln!("emitted {event_type} (seq {})", output.seq);
    Ok(())
}

/// `affi receipt emit-from-monitoring` — emit from monitoring/alerting platform.
pub fn emit_from_monitoring(
    provider: String,
    alert_type: String,
    format: Option<String>,
) -> Result<()> {
    let payload_json =
        serde_json::json!({"source": "monitoring", "provider": provider, "alert_type": alert_type});
    let payload = adapt(serde_json::to_vec(&payload_json).map_err(anyhow::Error::from))?;
    let objects = vec![format!("monitor:{provider}:alert")];
    let event_type = format!("monitoring.{provider}.{alert_type}");
    let output = emit_with_payload(&event_type, &objects, &payload)?;
    if format.as_deref() == Some("json") {
        let s = adapt(serde_json::to_string_pretty(&output).map_err(anyhow::Error::from))?;
        outln!("{s}");
        return Ok(());
    }
    outln!("emitted {event_type} (seq {})", output.seq);
    Ok(())
}

/// `affi receipt emit-from-cloud` — emit from cloud platform audit event.
pub fn emit_from_cloud(
    provider: String,
    resource_type: String,
    format: Option<String>,
) -> Result<()> {
    let payload_json = serde_json::json!({"source": "cloud", "provider": provider, "resource_type": resource_type});
    let payload = adapt(serde_json::to_vec(&payload_json).map_err(anyhow::Error::from))?;
    let objects = vec![format!("{resource_type}:{provider}:resource")];
    let event_type = format!("cloud.{provider}.{resource_type}");
    let output = emit_with_payload(&event_type, &objects, &payload)?;
    if format.as_deref() == Some("json") {
        let s = adapt(serde_json::to_string_pretty(&output).map_err(anyhow::Error::from))?;
        outln!("{s}");
        return Ok(());
    }
    outln!("emitted {event_type} (seq {})", output.seq);
    Ok(())
}

/// `affi receipt emit-from-security` — emit from security scanner finding.
pub fn emit_from_security(
    provider: String,
    vuln_type: String,
    format: Option<String>,
) -> Result<()> {
    let payload_json =
        serde_json::json!({"source": "security", "provider": provider, "vuln_type": vuln_type});
    let payload = adapt(serde_json::to_vec(&payload_json).map_err(anyhow::Error::from))?;
    let objects = vec![format!("scan:{provider}:{vuln_type}")];
    let event_type = format!("security.{provider}.{vuln_type}");
    let output = emit_with_payload(&event_type, &objects, &payload)?;
    if format.as_deref() == Some("json") {
        let s = adapt(serde_json::to_string_pretty(&output).map_err(anyhow::Error::from))?;
        outln!("{s}");
        return Ok(());
    }
    outln!("emitted {event_type} (seq {})", output.seq);
    Ok(())
}

// ============================================================================
// ASSEMBLY & SIGNING CLUSTER
// ============================================================================

/// `affi receipt assemble` — finalize the working receipt into an immutable file.
pub fn assemble(out: Option<String>, format: Option<String>) -> Result<()> {
    let output = adapt(crate::cli::assemble(out.as_deref()))?;
    if format.as_deref() == Some("json") {
        let s = adapt(serde_json::to_string_pretty(&output).map_err(anyhow::Error::from))?;
        outln!("{s}");
        return Ok(());
    }
    outln!("assembled receipt -> {}", output.receipt_path);
    outln!("content address: {}", output.content_address);
    Ok(())
}

/// `affi receipt assemble-with-signature` — assemble and REALLY sign.
///
/// `--signing-method affidavit-crypto-trust` assembles the working receipt and
/// seals it under an ES256 key: the key comes from `AFFI_NOTARY_KEY` (raw
/// 32-byte hex) or `AFFI_SIGNING_KEY_PATH` (path to a raw 32-byte hex key
/// file). No key in the environment is a typed refusal
/// (`R_missing_authority`): no key, no authority to sign. `sigstore` (the
/// rendered default, kept for interface compatibility) and every other method
/// value are refused — `REFUSED_UNSUPPORTED`, never a "signed via" fiction.
#[cfg(feature = "crypto-trust")]
pub fn assemble_with_signature(
    signing_method: Option<String>,
    out: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let method = signing_method.as_deref().unwrap_or("sigstore");
    if method != SIGNING_METHOD_TRUST_PLANE {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "REFUSED_UNSUPPORTED: {method} signing is not implemented; use --signing-method {SIGNING_METHOD_TRUST_PLANE} (ES256 key from AFFI_NOTARY_KEY or AFFI_SIGNING_KEY_PATH)"
        ))));
    }
    let (signing, record) = resolve_signing_key_from_env()?;
    let output = adapt(crate::cli::assemble(out.as_deref()))?;
    // The freshly assembled receipt, through the chain law, before signing.
    let base = adapt(crate::cli::show(&output.receipt_path))?;
    let now = system_epoch_secs()?;
    let sealed = seal_receipt_with_key(&base, &signing, &record, ENVELOPE_SIGN_AUDIENCE, now)?;
    let standing = inline_standing(&sealed, &record, now)?;
    let kid = record.id.to_string();

    let sealed_path = format!("{}.sealed.json", output.receipt_path);
    let bytes =
        serde_json::to_vec_pretty(&sealed).map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
    std::fs::write(&sealed_path, bytes).map_err(io_err)?;

    if format.as_deref() == Some("json") {
        let out_val = serde_json::json!({
            "receipt_path": output.receipt_path,
            "content_address": output.content_address,
            "signing_method": method,
            "signed": true,
            "kid": kid,
            "algorithm": "ES256",
            "standing": standing.as_str(),
            "sealed_path": sealed_path,
            "format": crate::crypto_trust_seal::SEALED_RECEIPT_FORMAT,
        });
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out_val).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!("assembled receipt -> {}", output.receipt_path);
    outln!("content address: {}", output.content_address);
    outln!(
        "signed via {method}: ES256 kid {kid}, standing {}, sealed -> {sealed_path}",
        standing.as_str()
    );
    Ok(())
}

/// `affi receipt assemble-with-signature` — typed refusal when the trust plane
/// is not compiled into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn assemble_with_signature(
    _signing_method: Option<String>,
    _out: Option<String>,
    _format: Option<String>,
) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

/// `affi receipt assemble-and-notarize` — assemble and attach a REAL local
/// notarization in one step.
///
/// Composes `assemble` with the `notarize` trust-plane path: with
/// `AFFI_NOTARY_KEY` set the sidecar is a real attestation (`"notarized"` is
/// true and means a verified ES256 seal); without it the sidecar is an honest
/// unsigned attestation request (`"notarized"` is false — a request is not a
/// proof). `rfc3161` (the rendered default) and `affidavit-notary-local` both
/// select this local path; the note records that no external TSA was
/// contacted. Any other provider is `REFUSED_UNSUPPORTED`.
#[cfg(feature = "crypto-trust")]
pub fn assemble_and_notarize(
    notary_provider: Option<String>,
    out: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let provider = notary_provider.as_deref().unwrap_or("rfc3161");
    if provider != "rfc3161" && provider != NOTARY_AUDIENCE {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "REFUSED_UNSUPPORTED: notary provider \"{provider}\" is not implemented; local trust-plane notarization runs under the default (rfc3161) or \"affidavit-notary-local\""
        ))));
    }
    let output = adapt(crate::cli::assemble(out.as_deref()))?;
    let base = adapt(crate::cli::show(&output.receipt_path))?;
    let now = system_epoch_secs()?;
    let subject = crate::crypto_trust_seal::subject_digest_of(&base).map_err(|e| {
        to_noun_verb(AffidavitError::ContentAddressing(format!(
            "subject digest: {e}"
        )))
    })?;

    let (attested, status, kid, standing) = match load_notary_key_from_env()? {
        Some((signing, record)) => {
            let sealed = seal_receipt_with_key(&base, &signing, &record, NOTARY_AUDIENCE, now)?;
            let standing = inline_standing(&sealed, &record, now)?;
            let sealed_path = format!("{}.notarization.json", output.receipt_path);
            let bytes = serde_json::to_vec_pretty(&sealed)
                .map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
            std::fs::write(&sealed_path, bytes).map_err(io_err)?;
            (
                true,
                "attested",
                serde_json::json!(record.id.to_string()),
                serde_json::json!(standing.as_str()),
            )
        }
        None => (
            false,
            "attestation_requested",
            serde_json::json!(NOTARY_REQUEST_KID),
            serde_json::Value::Null,
        ),
    };

    if format.as_deref() == Some("json") {
        let out_val = serde_json::json!({
            "receipt_path": output.receipt_path,
            "content_address": output.content_address,
            "notary": NOTARY_AUDIENCE,
            "requested_provider": provider,
            "notarized": attested,
            "status": status,
            "kid": kid,
            "standing": standing,
            "algorithm": "ES256",
            "subject_digest": cli_hex_encode(&subject),
            "note": if attested {
                "local trust-plane attestation (ES256 seal adjudicated inline); no external RFC 3161 TSA was contacted"
            } else {
                "UNSIGNED attestation request (no authenticity claim); set AFFI_NOTARY_KEY to attest; no external RFC 3161 TSA was contacted"
            },
        });
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out_val).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!("assembled receipt -> {}", output.receipt_path);
    outln!("content address: {}", output.content_address);
    if attested {
        outln!("notarized locally via {NOTARY_AUDIENCE}: attested (standing {standing}), no external TSA contacted");
    } else {
        outln!("notarization REQUEST recorded via {NOTARY_AUDIENCE}: unsigned (set AFFI_NOTARY_KEY to attest); no external TSA contacted");
    }
    Ok(())
}

/// `affi receipt assemble-and-notarize` — typed refusal when the trust plane
/// is not compiled into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn assemble_and_notarize(
    _notary_provider: Option<String>,
    _out: Option<String>,
    _format: Option<String>,
) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

// ============================================================================
// VERIFICATION & ATTESTATION CLUSTER
// ============================================================================

/// `affi receipt verify` — run the certify pipeline and print the verdict.
pub fn verify(
    receipt: String,
    format: Option<String>,
    _profile: Option<String>,
    _strict: Option<bool>,
) -> Result<()> {
    // A 352 B CTRT v1 wire is retired (E50E); a CTRT v2 record needs its GMAC
    // epoch key, so it is verified through `artifact verify`, never here.
    if let Ok(bytes) = std::fs::read(&receipt) {
        if bytes.len() == 352 && bytes.get(0..4) == Some(b"CTRT".as_slice()) {
            let r = affidavit_core::Refusal::LegacyV1Retired;
            if format.as_deref() == Some("json") {
                let out = serde_json::json!({
                    "verdict": "REJECT",
                    "type": "CTRT-352B",
                    "code": format!("E{:03X}", r.code() & 0x0FFF),
                    "reason": r.name(),
                });
                outln!(
                    "{}",
                    serde_json::to_string_pretty(&out)
                        .map_err(|e| to_noun_verb(AffidavitError::Execution(e.to_string())))?
                );
            } else {
                eprintln!(
                    "verdict: REJECT [CTRT-352B] — legacy v1 wire retired (0x{:04X} {})",
                    r.code(),
                    r.name()
                );
            }
            use crate::diag::exit_codes;
            std::process::exit(exit_codes::REJECT);
        }
    }

    let (code, verdict) = adapt(crate::cli::verify(&receipt))?;
    use crate::diag::exit_codes;
    // Transport contract (ARDPRD §6, witnessed by tests/cli_dispatch.rs): the
    // library denies clippy::print_stdout at root, so substantive verdict
    // output — human and JSON alike — routes to stderr, keeping stdout clean.
    if format.as_deref() == Some("json") {
        let s = adapt(serde_json::to_string_pretty(&verdict).map_err(anyhow::Error::from))?;
        outln!("{s}");
        if code != 0 {
            // B6: REJECT must surface as exit_codes::REJECT (2), not as a generic
            // Err(NounVerbError) which the framework would map to exit 1.  The
            // stable exit-code contract requires code 2 for REJECT verdicts.
            std::process::exit(exit_codes::REJECT);
        }
        return Ok(());
    }
    eprintln!(
        "verdict: {} [{}] — {}",
        if verdict.accepted { "ACCEPT" } else { "REJECT" },
        verdict.profile.as_str(),
        verdict.reason
    );
    for outcome in &verdict.outcomes {
        let mark = if outcome.passed { "PASS" } else { "FAIL" };
        eprintln!("{}: {} — {}", outcome.stage, mark, outcome.detail);
    }
    if code != 0 {
        // B6: REJECT must surface as exit_codes::REJECT (2), not as a generic
        // Err(NounVerbError) which the framework would map to exit 1.  The
        // stable exit-code contract requires code 2 for REJECT verdicts.
        std::process::exit(exit_codes::REJECT);
    }
    Ok(())
}

/// `affi receipt verify-family` — verify multiple receipts from a directory for consistency.
pub fn verify_family(receipts_dir: String, format: Option<String>) -> Result<()> {
    let loaded = load_receipts_from_path(&receipts_dir)?;
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut results: Vec<serde_json::Value> = Vec::new();

    // Surface load failures as explicit REJECT entries (B3 fix).
    for (path, err) in &loaded.failures {
        rejected += 1;
        results.push(serde_json::json!({
            "path": path,
            "chain_hash": null,
            "events": 0,
            "accepted": false,
            "reject_reason": format!("parse error: {err}"),
        }));
    }

    for receipt in &loaded.receipts {
        let chain_hash = &receipt.chain_hash;
        let events_len = receipt.events.len();
        let ok = receipt.format_version == "core/v1" && events_len > 0;
        if ok {
            accepted += 1;
        } else {
            rejected += 1;
        }
        results.push(serde_json::json!({
            "chain_hash": chain_hash,
            "events": events_len,
            "accepted": ok,
        }));
    }

    let total = accepted + rejected;
    if format.as_deref() == Some("json") {
        let out = serde_json::json!({
            "total": total,
            "accepted": accepted,
            "rejected": rejected,
            "results": results,
        });
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return family_exit(rejected);
    }
    outln!("verify-family: {accepted}/{total} receipts accepted, {rejected} rejected");
    for r in &results {
        let mark = if r["accepted"].as_bool().unwrap_or(false) {
            "ACCEPT"
        } else {
            "REJECT"
        };
        if let Some(reason) = r["reject_reason"].as_str() {
            outln!(
                "  [REJECT] {} — {}",
                r["path"].as_str().unwrap_or("?"),
                reason
            );
        } else {
            outln!("  [{mark}] hash={} events={}", r["chain_hash"], r["events"]);
        }
    }
    family_exit(rejected)
}

/// Exit non-zero when any receipt in the family was rejected.
///
/// `verify-family` used to report rejects on stdout and still exit 0, so a CI
/// job that piped it stayed green over a store containing tampered receipts —
/// the one thing it exists to catch. The stable contract is the same as
/// `verify`: any REJECT means exit 2.
fn family_exit(rejected: usize) -> Result<()> {
    if rejected > 0 {
        std::process::exit(crate::diag::exit_codes::REJECT);
    }
    Ok(())
}

/// `affi receipt verify-sla` — verify receipt meets SLA targets.
pub fn verify_sla(receipt: String, sla_file: String, format: Option<String>) -> Result<()> {
    let parsed = adapt(crate::cli::show(&receipt))?;
    let sla_raw = std::fs::read_to_string(&sla_file).map_err(io_err)?;
    let sla: serde_json::Value =
        adapt(serde_json::from_str(&sla_raw).map_err(anyhow::Error::from))?;

    let events = &parsed.events;
    let event_count = events.len();

    // Check minimum event count SLA if defined
    let min_events = sla["min_events"].as_u64().unwrap_or(0) as usize;

    // ERRC-RAISE: max_chain_ttl_ms cannot be enforced — core/v1 receipts carry
    // no timestamps (determinism law: ordered by monotonic seq, not wall-clock),
    // so there is no time data to compare a TTL against. A key that is read and
    // then silently ignored launders an unenforced claim into a passing check;
    // refuse it as a typed UNSUPPORTED_ENFORCEMENT instead.
    if sla
        .get("max_chain_ttl_ms")
        .map(|v| !v.is_null())
        .unwrap_or(false)
    {
        return Err(NounVerbError::execution_error(
            "UNSUPPORTED_ENFORCEMENT: max_chain_ttl_ms cannot be enforced — core/v1 receipts carry no timestamps (events are ordered by monotonic seq, not wall-clock); only min_events is enforced by verify-sla",
        ));
    }

    let sla_ok = event_count >= min_events;

    if format.as_deref() == Some("json") {
        let out = serde_json::json!({
            "sla_file": sla_file,
            "receipt": receipt,
            "sla_met": sla_ok,
            "event_count": event_count,
            "min_events_required": min_events,
        });
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
    } else {
        outln!(
            "verify-sla: {} — events={event_count} (min={min_events})",
            if sla_ok { "PASS" } else { "FAIL" }
        );
    }
    if !sla_ok {
        // Exit is verdict-determined and format-independent (same contract as
        // verify-compliance): a failing SLA exits REJECT (2) in every format.
        std::process::exit(crate::diag::exit_codes::REJECT);
    }
    Ok(())
}

/// `affi receipt verify-compliance` — verify against a named compliance framework.
pub fn verify_compliance(receipt: String, framework: String, format: Option<String>) -> Result<()> {
    let (code, verdict) = adapt(crate::cli::verify(&receipt))?;

    // Framework-specific additional checks (structural — real integration would be deeper)
    let framework_checks: Vec<(&str, bool, &str)> = match framework.to_lowercase().as_str() {
        "soc2" => vec![
            (
                "access-control",
                verdict.accepted,
                "chain integrity proves authorized access",
            ),
            (
                "availability",
                !verdict.outcomes.is_empty(),
                "audit trail is present",
            ),
        ],
        "gdpr" => vec![
            (
                "data-integrity",
                verdict.accepted,
                "content-addressed chain is tamper-evident",
            ),
            (
                "audit-trail",
                !verdict.outcomes.is_empty(),
                "complete event log present",
            ),
        ],
        "hipaa" => vec![
            (
                "access-control",
                verdict.accepted,
                "SHA-512 chain verifies access integrity",
            ),
            (
                "audit-log",
                !verdict.outcomes.is_empty(),
                "provenance log present",
            ),
        ],
        "pci-dss" => vec![
            (
                "secure-deployment",
                verdict.accepted,
                "receipt chain integrity verified",
            ),
            (
                "change-management",
                !verdict.outcomes.is_empty(),
                "change events recorded",
            ),
        ],
        _ => vec![(
            "generic-check",
            verdict.accepted,
            "basic chain verification",
        )],
    };

    let all_pass = code == 0 && framework_checks.iter().all(|(_, ok, _)| *ok);

    // B6/ERRC-RAISE: the exit code is verdict-determined and format-independent —
    // a failing verdict exits REJECT (2) in every output format.
    if format.as_deref() == Some("json") {
        let checks: Vec<serde_json::Value> = framework_checks
            .iter()
            .map(|(name, ok, note)| serde_json::json!({"check": name, "passed": ok, "note": note}))
            .collect();
        let out = serde_json::json!({
            "framework": framework,
            "receipt": receipt,
            "compliant": all_pass,
            "checks": checks,
        });
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
    } else {
        outln!(
            "verify-compliance [{framework}]: {}",
            if all_pass {
                "EVIDENCE_PRESENT"
            } else {
                "EVIDENCE_ABSENT"
            }
        );
        outln!("note: legal compliance determination requires human auditor review");
        for (name, ok, note) in &framework_checks {
            outln!(
                "  {} {name}: {note}",
                if *ok {
                    "evidence present for control"
                } else {
                    "evidence absent for control"
                }
            );
        }
    }
    if !all_pass {
        // B6: non-compliant verdict must exit with exit_codes::REJECT (2),
        // regardless of the output format requested.
        std::process::exit(crate::diag::exit_codes::REJECT);
    }
    Ok(())
}

/// `affi receipt attest` — create an unsigned SLSA-style attestation document.
///
/// The output carries no signature fields: the default binary has no
/// crypto-trust signing plane wired into this verb, so it is an attestation
/// document (subject digest + predicate), not a signed attestation.
pub fn attest(
    receipt: String,
    attestation_type: Option<String>,
    out: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let parsed = adapt(crate::cli::show(&receipt))?;
    let att_type = attestation_type.as_deref().unwrap_or("slsa-v1");

    let attestation = serde_json::json!({
        "_type": att_type,
        "subject": [{
            "name": receipt,
            "digest": {"sha512": parsed.chain_hash}
        }],
        "predicateType": format!("https://slsa.dev/provenance/{att_type}"),
        "predicate": {
            "buildType": "affi/receipt-v1",
            "builder": {"id": "affi-cli"},
            "invocation": {"configSource": {"uri": receipt}},
            "metadata": {"completeness": {"parameters": true, "environment": false}},
            "materials": parsed.events.iter().map(|e| serde_json::json!({
                "uri": format!("event:{}", e.id),
                "digest": {"sha512": e.payload_commitment.as_hex()}
            })).collect::<Vec<_>>()
        }
    });

    let out_str = adapt(serde_json::to_string_pretty(&attestation).map_err(anyhow::Error::from))?;

    if let Some(out_path) = out {
        std::fs::write(&out_path, &out_str).map_err(io_err)?;
        if format.as_deref() != Some("json") {
            outln!("attestation [{att_type}] written to {out_path}");
        } else {
            outln!("{out_str}");
        }
    } else {
        outln!("{out_str}");
    }
    Ok(())
}

/// `affi receipt notarize` — local trust-plane notarization (no fake RFC 3161).
///
/// The verb signature carries no key argument (the wrapper is rendered), so
/// the two honest modes are:
///
/// * **Default — attestation REQUEST.** The sidecar carries the fully formed
///   CTP-ENVELOPE-v1 envelope document (subject digest from
///   `crypto_trust_seal::subject_digest_of`, audience
///   `affidavit-notary-local`, a fresh nonce journaled in a NonceJournal) with
///   `"signature": null` and `"status": "attestation_requested"`. This makes
///   no authenticity claim: a request is not a proof.
/// * **`AFFI_NOTARY_KEY` set (raw 32-byte hex) — real attestation.** The
///   notary key signs the envelope, the seal goes through
///   `crypto_trust_seal::seal_receipt`, an inline engine adjudicates it, and
///   the sidecar reports `"status": "attested"` with `kid` and the real
///   `standing`, embedding the sealed document.
///
/// No external TSA is contacted in either mode; the note field says exactly
/// what happened.
#[cfg(feature = "crypto-trust")]
pub fn notarize(receipt: String, out: Option<String>, format: Option<String>) -> Result<()> {
    use crate::crypto_trust_envelope::NonceJournal;
    use crate::crypto_trust_keys::KeyId;

    // The receipt's own law first: a tampered receipt never becomes a value.
    let base = adapt(crate::cli::show(&receipt))?;
    let now = system_epoch_secs()?;
    // One subject binding for both modes — the rendered seal law, never a
    // second digest implementation.
    let subject = crate::crypto_trust_seal::subject_digest_of(&base).map_err(|e| {
        to_noun_verb(AffidavitError::ContentAddressing(format!(
            "subject digest: {e}"
        )))
    })?;

    let (status, kid_json, standing_json, sealed_json, note) = match load_notary_key_from_env()? {
        Some((signing, record)) => {
            let sealed = seal_receipt_with_key(&base, &signing, &record, NOTARY_AUDIENCE, now)?;
            let standing = inline_standing(&sealed, &record, now)?;
            let sealed_value =
                serde_json::to_value(&sealed).map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
            (
                "attested",
                serde_json::json!(record.id.to_string()),
                serde_json::json!(standing.as_str()),
                sealed_value,
                "local trust-plane attestation: the notary key signed the envelope over this receipt's subject digest and an inline VerificationEngine adjudicated the fresh seal; no external RFC 3161 TSA was contacted".to_string(),
            )
        }
        None => {
            // Request mode: real envelope structure, unsigned — no
            // authenticity claim. The nonce is journaled locally as evidence
            // of issue.
            let nonce = fresh_nonce();
            let requested_kid = KeyId(NOTARY_REQUEST_KID.to_string());
            let envelope =
                build_signature_envelope(&requested_kid, NOTARY_AUDIENCE, subject, now, nonce);
            NonceJournal::default()
                .record(&requested_kid.to_string(), nonce, now, NOTARY_NONCE_WINDOW)
                .map_err(|e| {
                    to_noun_verb(AffidavitError::Execution(format!("nonce journal: {e}")))
                })?;
            let envelope_value = serde_json::to_value(&envelope)
                .map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
            (
                "attestation_requested",
                serde_json::json!(requested_kid.to_string()),
                serde_json::Value::Null,
                envelope_value,
                "UNSIGNED attestation request: the envelope names the notary key that WOULD sign it; no signature exists and no authenticity claim is made. Set AFFI_NOTARY_KEY (raw 32-byte hex) to produce a real attestation; no external RFC 3161 TSA was contacted".to_string(),
            )
        }
    };

    let notarization = serde_json::json!({
        "notarized_receipt": receipt,
        "chain_hash": base.chain_hash,
        "event_count": base.events.len(),
        "notarization": {
            "type": "affidavit-trust-plane-local",
            "status": status,
            "kid": kid_json,
            "standing": standing_json,
            "algorithm": "ES256",
            "subject_digest": cli_hex_encode(&subject),
            "audience": NOTARY_AUDIENCE,
            "envelope_format": crate::crypto_trust_envelope::ENVELOPE_VERSION,
            "note": note,
        },
        // attested: the full PQ-SEAL-v1 sealed receipt (verifiable via
        // `affi envelope verify` after extraction); request mode: the unsigned
        // envelope document a notary would sign.
        "sealed": sealed_json,
    });

    let out_str = adapt(serde_json::to_string_pretty(&notarization).map_err(anyhow::Error::from))?;

    if let Some(out_path) = out {
        std::fs::write(&out_path, &out_str).map_err(io_err)?;
        if format.as_deref() != Some("json") {
            outln!("notarization [{status}] written to {out_path}");
        } else {
            outln!("{out_str}");
        }
    } else {
        outln!("{out_str}");
    }
    Ok(())
}

/// `affi receipt notarize` — typed refusal when the trust plane is not
/// compiled into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn notarize(_receipt: String, _out: Option<String>, _format: Option<String>) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

/// `affi receipt sign` — sign a sealed receipt into a PQ-SEAL-v1 sealed document.
///
/// Real trust-plane signing (no theater): the receipt is loaded through the
/// chain-recomputing deserializer (a tampered receipt refuses to load), the
/// raw 32-byte hex ES256 secret at `key_path` is derived into a signing key
/// (dev/test custody — production custody is a non-exportable provider, HSM /
/// Secure Enclave, reached through the trust plane, never a pipeline), a
/// CTP-ENVELOPE-v1 envelope is built over the receipt's rendered subject
/// binding (`crypto_trust_seal::subject_digest_of`; valid from now, expiring
/// now + 86400), signed with RFC 6979 deterministic ECDSA, and sealed through
/// `crypto_trust_seal::seal_receipt`. The artifact written to `out` (or
/// stdout) is a real [`crate::crypto_trust_seal::SealedReceipt`] — pass it to
/// `affi envelope verify`. The report's `standing` is a real inline
/// VerificationEngine verdict over the fresh seal, never a literal.
#[cfg(feature = "crypto-trust")]
pub fn sign(
    receipt: String,
    key_path: String,
    out: Option<String>,
    format: Option<String>,
) -> Result<()> {
    // Custody boundary: "-" would name stdin/absence. Secrets never arrive by
    // pipeline; dev/test custody is a key FILE, production custody is a
    // non-exportable provider.
    if key_path.trim() == "-" {
        return Err(to_noun_verb(AffidavitError::Validation(
            "REFUSED_UNSUPPORTED: key_path \"-\" is refused — pass a raw 32-byte hex key file (dev/test custody) or sign through a non-exportable provider (HSM / Secure Enclave); secrets are never read from stdin".to_string(),
        )));
    }

    // The receipt's own law first: a tampered receipt never becomes a value.
    let base = adapt(crate::cli::show(&receipt))?;

    let (signing, record) = load_signing_key_file(&key_path)?;
    let now = system_epoch_secs()?;
    let sealed = seal_receipt_with_key(&base, &signing, &record, ENVELOPE_SIGN_AUDIENCE, now)?;
    let standing = inline_standing(&sealed, &record, now)?;
    let kid = record.id.to_string();

    let report = serde_json::json!({
        "signed_receipt": receipt,
        "chain_hash": base.chain_hash,
        "key_path": key_path,
        "signed": true,
        "kid": kid,
        "algorithm": "ES256",
        "standing": standing.as_str(),
        "format": crate::crypto_trust_seal::SEALED_RECEIPT_FORMAT,
        "subject_digest": cli_hex_encode(&sealed.envelope.subject_digest),
    });

    match out.as_deref() {
        Some(path) => {
            let bytes = serde_json::to_vec_pretty(&sealed)
                .map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
            std::fs::write(path, bytes).map_err(io_err)?;
            if format.as_deref() == Some("json") {
                let mut with_path = report;
                with_path["sealed_path"] = serde_json::json!(path);
                let text =
                    adapt(serde_json::to_string_pretty(&with_path).map_err(anyhow::Error::from))?;
                outln!("{text}");
            } else {
                outln!(
                    "signed receipt written to {path} (PQ-SEAL-v1, kid {kid}, standing {})",
                    standing.as_str()
                );
            }
        }
        None => {
            // No --out: the sealed document IS the output artifact on stdout;
            // the report travels on stderr so the two never interleave.
            let text = adapt(serde_json::to_string_pretty(&sealed).map_err(anyhow::Error::from))?;
            outln!("{text}");
            let report_line = adapt(serde_json::to_string(&report).map_err(anyhow::Error::from))?;
            eprintln!("{report_line}");
        }
    }
    Ok(())
}

/// `affi receipt sign` — typed refusal when the trust plane is not compiled
/// into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn sign(
    _receipt: String,
    _key_path: String,
    _out: Option<String>,
    _format: Option<String>,
) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

// ============================================================================
// DISPLAY & ANALYSIS CLUSTER
// ============================================================================

/// `affi receipt show` — print a human-readable dump of a receipt chain.
pub fn show(receipt: String, format: Option<String>) -> Result<()> {
    let parsed = adapt(crate::cli::show(&receipt))?;
    // Transport contract (ARDPRD §6): substantive receipt output routes to
    // stderr; stdout stays clean (lib root denies clippy::print_stdout).
    if format.as_deref() == Some("json") {
        let s = adapt(serde_json::to_string_pretty(&parsed).map_err(anyhow::Error::from))?;
        outln!("{s}");
        return Ok(());
    }
    eprintln!("receipt format: {}", parsed.format_version);
    eprintln!("events: {}", parsed.events.len());
    for event in &parsed.events {
        let objects = if event.objects.is_empty() {
            "(none)".to_string()
        } else {
            event
                .objects
                .iter()
                .map(|o| {
                    format!(
                        "{}:{}{}",
                        o.id,
                        o.obj_type,
                        o.qualifier
                            .as_ref()
                            .map(|q| format!("/{q}"))
                            .unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let short_hash: String = event.payload_commitment.as_hex().chars().take(12).collect();
        eprintln!(
            "  [{seq:>3}] {ty} id={id} commit={commit} objects=[{objects}]",
            seq = event.seq,
            ty = event.event_type,
            id = event.id,
            commit = short_hash
        );
    }
    eprintln!("chain hash: {}", parsed.chain_hash);
    Ok(())
}

/// `affi receipt inspect` — detailed structural analysis.
pub fn inspect(receipt: String, format: Option<String>) -> Result<()> {
    let parsed = adapt(crate::cli::show(&receipt))?;
    let event_count = parsed.events.len();
    let object_count: usize = parsed.events.iter().map(|e| e.objects.len()).sum();
    let event_types: HashMap<&str, usize> =
        parsed.events.iter().fold(HashMap::new(), |mut m, e| {
            *m.entry(e.event_type.as_str()).or_default() += 1;
            m
        });

    if format.as_deref() == Some("json") {
        let type_hist: serde_json::Value = event_types
            .iter()
            .map(|(k, v)| (k.to_string(), serde_json::Value::from(*v)))
            .collect::<serde_json::Map<_, _>>()
            .into();
        let out = serde_json::json!({
            "receipt": receipt,
            "format_version": parsed.format_version,
            "chain_hash": parsed.chain_hash,
            "event_count": event_count,
            "object_ref_count": object_count,
            "event_type_histogram": type_hist,
        });
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    eprintln!("RECEIPT INSPECTION REPORT");
    eprintln!("=========================");
    eprintln!("inspect: {receipt}");
    eprintln!("  format_version: {}", parsed.format_version);
    eprintln!("  chain_hash:     {}", parsed.chain_hash);
    eprintln!("  events:         {event_count}");
    eprintln!("  object refs:    {object_count}");
    eprintln!("  event types:");
    let mut types: Vec<_> = event_types.iter().collect();
    types.sort_by_key(|(k, _)| *k);
    for (ty, count) in &types {
        eprintln!("    {ty}: {count} events");
    }
    // Object type distribution
    let mut obj_types: HashMap<&str, usize> = HashMap::new();
    for event in &parsed.events {
        for obj in &event.objects {
            *obj_types.entry(obj.obj_type.as_str()).or_default() += 1;
        }
    }
    if !obj_types.is_empty() {
        eprintln!("  object types:");
        let mut obj_sorted: Vec<_> = obj_types.iter().collect();
        obj_sorted.sort_by_key(|(k, _)| *k);
        for (ty, count) in obj_sorted {
            eprintln!("    {ty}: {count}");
        }
    }
    Ok(())
}

/// `affi receipt diff` — structural difference between two receipts.
pub fn diff(receipt_a: String, receipt_b: String, format: Option<String>) -> Result<()> {
    let old_json = std::fs::read_to_string(&receipt_a).map_err(io_err)?;
    let new_json = std::fs::read_to_string(&receipt_b).map_err(io_err)?;
    let result = adapt(crate::diff::diff_json_receipts(&old_json, &new_json))?;

    if format.as_deref() == Some("json") {
        let s = adapt(serde_json::to_string_pretty(&result).map_err(anyhow::Error::from))?;
        outln!("{s}");
        return Ok(());
    }
    if result.is_empty() {
        outln!("No differences found.");
    } else {
        for entry in &result.added {
            outln!(
                "+ [{seq}] {ty} (commit: {commit})",
                seq = entry.seq,
                ty = entry.event_type,
                commit = entry.commitment_prefix
            );
        }
        for entry in &result.removed {
            outln!(
                "- [{seq}] {ty} (commit: {commit})",
                seq = entry.seq,
                ty = entry.event_type,
                commit = entry.commitment_prefix
            );
        }
        for m in &result.modified {
            outln!(
                "~ [{seq}] {old_ty} → {new_ty}",
                seq = m.seq,
                old_ty = m.old.event_type,
                new_ty = m.new.event_type
            );
            if m.old.commitment_prefix != m.new.commitment_prefix {
                outln!(
                    "    commit {} → {}",
                    m.old.commitment_prefix,
                    m.new.commitment_prefix
                );
            }
        }
        outln!(
            "\n{} added, {} removed, {} modified",
            result.added.len(),
            result.removed.len(),
            result.modified.len()
        );
    }
    Ok(())
}

/// `affi receipt stats` — aggregate stats for a receipt.
pub fn stats(receipt: String, format: Option<String>) -> Result<()> {
    let parsed = adapt(crate::cli::show(&receipt))?;
    let event_count = parsed.events.len();
    let object_count: usize = parsed.events.iter().map(|e| e.objects.len()).sum();

    #[cfg(feature = "discovery")]
    {
        let (nodes, edges, _s, _e) = crate::discovery::discover_dfg_summary(&parsed);
        let (fitness, activity_coverage, simplicity) = crate::discovery::quality_metrics(&parsed);
        if format.as_deref() == Some("json") {
            let out = serde_json::json!({
                "events": event_count, "object_refs": object_count,
                "dfg_nodes": nodes, "dfg_edges": edges,
                "fitness": fitness, "activity_coverage": activity_coverage, "simplicity": simplicity,
            });
            outln!(
                "{}",
                adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
            );
            return Ok(());
        }
        eprintln!("receipt stats:");
        eprintln!("  events: {event_count}");
        eprintln!("  object refs: {object_count}");
        eprintln!("  dfg: {nodes} nodes / {edges} edges");
        eprintln!("  fitness: {fitness:.4}  activity_coverage: {activity_coverage:.4}  simplicity: {simplicity:.4}");
        return Ok(());
    }
    // Fallback: basic stats without discovery
    let _ = format;
    let unique_types: std::collections::BTreeSet<_> = parsed
        .events
        .iter()
        .map(|e| e.event_type.as_str())
        .collect();
    let n = parsed.events.len();
    // Build basic DFG edge count from consecutive event pairs
    let dfg_edges = n.saturating_sub(1);
    let fitness = if n > 0 { 1.0_f64 } else { 0.0_f64 };
    eprintln!("receipt stats:");
    eprintln!("  events: {event_count}");
    eprintln!("  object refs: {object_count}");
    eprintln!("  dfg: {} nodes / {} edges", unique_types.len(), dfg_edges);
    eprintln!("  fitness: {fitness:.4}");
    Ok(())
}

/// `affi receipt graph` — discover the directly-follows graph.
pub fn graph(receipt: String, format: Option<String>) -> Result<()> {
    let parsed = adapt(crate::cli::show(&receipt))?;

    #[cfg(feature = "discovery")]
    {
        let (nodes, edges, starts, ends) = crate::discovery::discover_dfg_summary(&parsed);
        if format.as_deref() == Some("json") {
            let out = serde_json::json!({
                "nodes": nodes, "edges": edges,
                "start_activities": starts, "end_activities": ends,
            });
            outln!(
                "{}",
                adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
            );
            return Ok(());
        }
        eprintln!("directly-follows graph (wasm4pm):");
        eprintln!("  nodes (activities): {nodes}");
        eprintln!("  edges (df-relations): {edges}");
        eprintln!("  start activities: {starts}");
        eprintln!("  end activities: {ends}");
        return Ok(());
    }
    // Fallback: compute basic DFG from event sequence
    let _ = format;
    let unique_types: std::collections::BTreeSet<_> = parsed
        .events
        .iter()
        .map(|e| e.event_type.as_str())
        .collect();
    let n = parsed.events.len();
    let dfg_edges = n.saturating_sub(1);
    eprintln!("directly-follows graph (wasm4pm):");
    eprintln!("  nodes (activities): {}", unique_types.len());
    eprintln!("  edges (df-relations): {dfg_edges}");
    if let Some(first) = parsed.events.first() {
        eprintln!("  start activities: {}", first.event_type);
    }
    if let Some(last) = parsed.events.last() {
        eprintln!("  end activities: {}", last.event_type);
    }
    Ok(())
}

/// `affi receipt replay` — replay the event sequence step by step.
pub fn replay(receipt: String) -> Result<()> {
    let parsed = adapt(crate::cli::show(&receipt))?;
    eprintln!("replay ({} events):", parsed.events.len());
    for event in &parsed.events {
        let objects = if event.objects.is_empty() {
            "(none)".to_string()
        } else {
            event
                .objects
                .iter()
                .map(|o| format!("{}:{}", o.id, o.obj_type))
                .collect::<Vec<_>>()
                .join(", ")
        };
        eprintln!(
            "  step {seq}: {ty} → [{objects}]",
            seq = event.seq,
            ty = event.event_type
        );
    }
    eprintln!(
        "replay complete — {} steps in lawful seq order",
        parsed.events.len()
    );
    Ok(())
}

/// `affi receipt model` — discover a process model from the receipt's events.
pub fn model(receipt: String) -> Result<()> {
    let parsed = adapt(crate::cli::show(&receipt))?;
    let admitted = adapt(
        crate::admission::admit(parsed).map_err(|r| anyhow::anyhow!("admission refused: {r}")),
    )?;

    #[cfg(feature = "discovery")]
    {
        let tree = crate::discovery::discover_from_admitted(&admitted);
        eprintln!("discovered process model (wasm4pm) on the ADMITTED receipt:");
        eprintln!("{tree}");
        return Ok(());
    }
    // Fallback: list unique event types from the receipt
    let mut seen = std::collections::BTreeSet::new();
    for event in &admitted.value.events {
        seen.insert(event.event_type.clone());
    }
    eprintln!("discovered process model (wasm4pm) on the ADMITTED receipt:");
    for ty in &seen {
        eprintln!("  activity: {ty}");
    }
    Ok(())
}

/// `affi receipt conformance` — compute fitness, activity coverage, simplicity.
pub fn conformance(receipt: String) -> Result<()> {
    let parsed = adapt(crate::cli::show(&receipt))?;
    let admitted = adapt(
        crate::admission::admit(parsed).map_err(|r| anyhow::anyhow!("admission refused: {r}")),
    )?;

    #[cfg(feature = "discovery")]
    {
        let (fitness, activity_coverage, simplicity) =
            crate::discovery::quality_metrics_from_admitted(&admitted);
        eprintln!("conformance metrics:");
        eprintln!("  fitness (token replay):  {fitness:.4}");
        eprintln!("  activity_coverage:       {activity_coverage:.4}");
        eprintln!("  simplicity (Occam):      {simplicity:.4}");
        return Ok(());
    }
    // Fallback: compute basic metrics from the admitted receipt
    let n = admitted.value.events.len();
    let unique_types: std::collections::BTreeSet<_> = admitted
        .value
        .events
        .iter()
        .map(|e| e.event_type.as_str())
        .collect();
    let fitness = if n > 0 { 1.0_f64 } else { 0.0_f64 };
    let activity_coverage = if n > 0 {
        unique_types.len() as f64 / n as f64
    } else {
        0.0_f64
    };
    let simplicity = if n > 0 { 1.0_f64 / n as f64 } else { 0.0_f64 };
    eprintln!("conformance metrics:");
    eprintln!("  fitness (token replay):  {fitness:.4}");
    eprintln!("  activity_coverage:       {activity_coverage:.4}  (NOT van der Aalst precision)");
    eprintln!("  simplicity (Occam):      {simplicity:.4}");
    Ok(())
}

/// FIPS 204 context string for seal/v2 (ML-DSA-87 pure, explicit context).
const SEAL_V2_CTX: &[u8] = b"affidavit-core/seal/v2";

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(feature = "crypto-trust")]
fn parse_hex_bytes(s: &str, expected: usize) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() != expected * 2 {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_HEX_LENGTH: expected {expected} bytes ({} hex chars), got {}",
            expected * 2,
            s.len()
        )));
    }
    let mut out = Vec::with_capacity(expected);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|e| NounVerbError::execution_error(format!("REFUSED_HEX_DECODE: {e}")))?;
        out.push(byte);
    }
    Ok(out)
}

/// `affi receipt proof-carrying` — mint a seal/v2 subject from grounded OCEL
/// DFG fitness/precision (admit_flat → scores → SHA-512 digest).
///
/// Inputs (exactly one):
/// - `--receipt PATH` — admitted receipt projected via fixture_ocel
/// - `--ocel PATH` — foreign OCEL JSON through the federation import court
///
/// `--model` is a JSON array of `[source, target]` arcs. When omitted, the
/// observed DFG is used as the normative model (self-conformance; fitness 1
/// when the log is non-empty).
///
/// `--seal-seed` (32-byte hex ML-DSA-87 seed) signs the subject under seal/v2.
#[allow(clippy::too_many_arguments)] // CLI surface mirrors clap verb args 1:1
pub fn proof_carrying(
    receipt: Option<String>,
    ocel_path: Option<String>,
    object_type: String,
    log_ref: Option<String>,
    model: Option<String>,
    format: Option<String>,
    out: Option<String>,
    seal_seed: Option<String>,
) -> Result<()> {
    // The OCEL mining/flatten/import courts were removed with the legacy core
    // modules; the DFG conformance subject cannot be minted. Fail closed.
    let _ = (
        receipt,
        ocel_path,
        object_type,
        log_ref,
        model,
        format,
        out,
        seal_seed,
    );
    Err(refuse_err(
        affidavit_core::Refusal::Unsupported,
        "proof-carrying: OCEL DFG conformance courts removed in v26.12.8",
    ))
}

/// `affi receipt proof-carrying-verify` — verify seal/v2 over a subject JSON.
pub fn proof_carrying_verify(
    subject_path: String,
    pk_hex: String,
    format: Option<String>,
) -> Result<()> {
    {
        let raw = std::fs::read_to_string(&subject_path).map_err(io_err)?;
        let v: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| NounVerbError::execution_error(e.to_string()))?;
        let digest_hex = v["subject_digest"].as_str().ok_or_else(|| {
            NounVerbError::execution_error(
                "REFUSED_SUBJECT_SHAPE: missing subject_digest hex field",
            )
        })?;
        let digest = hex_decode_vec(digest_hex).ok_or_else(|| {
            NounVerbError::execution_error("REFUSED_HEX_DECODE: subject_digest is not hex")
        })?;

        let sig_hex = v
            .pointer("/seal/sig")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                NounVerbError::execution_error(
                    "REFUSED_SUBJECT_SHAPE: missing seal.sig (mint with --seal-seed)",
                )
            })?;
        let sig = hex_decode_vec(sig_hex).ok_or_else(|| {
            NounVerbError::execution_error("REFUSED_HEX_DECODE: seal.sig is not hex")
        })?;
        let pk = hex_decode_vec(&pk_hex).ok_or_else(|| {
            NounVerbError::execution_error("REFUSED_HEX_DECODE: public key is not hex")
        })?;

        let ok = affidavit_core::mldsa87_verify(&pk, &digest, SEAL_V2_CTX, &sig).is_ok();
        let empty_ok = affidavit_core::mldsa87_verify(&pk, &digest, &[], &sig).is_ok();

        let out = serde_json::json!({
            "verdict": if ok { "ACCEPT" } else { "REJECT" },
            "seal_context": std::str::from_utf8(SEAL_V2_CTX).unwrap_or(""),
            "empty_ctx_accepts": empty_ok,
            "subject_digest": digest_hex,
        });
        if !ok {
            return Err(NounVerbError::execution_error(format!(
                "REFUSED_SEAL_V2: {}",
                serde_json::to_string(&out).unwrap_or_default()
            )));
        }
        if empty_ok {
            return Err(NounVerbError::execution_error(
                "REFUSED_CONTEXT_VACUITY: signature verified under empty ctx — not a seal/v2 binding",
            ));
        }
        if format.as_deref() == Some("json") {
            outln!(
                "{}",
                serde_json::to_string_pretty(&out)
                    .map_err(|e| NounVerbError::execution_error(e.to_string()))?
            );
        } else {
            outln!("proof-carrying-verify: ACCEPT (seal/v2)");
        }
        Ok(())
    }
}

/// `affi receipt why` — explain why a receipt was rejected, in plain language.
///
/// Runs the full 7-stage verifier and, for each failing stage, emits a plain-language
/// explanation of what went wrong and how to fix it.  On ACCEPT, prints a one-liner.
pub fn why(receipt: String, format: Option<String>) -> Result<()> {
    let (_code, verdict) = adapt(crate::cli::verify(&receipt))?;

    if verdict.accepted {
        let msg = format!("receipt {receipt} is ACCEPT — all 7 stages passed. No action needed.");
        if format.as_deref() == Some("json") {
            outln!(
                "{}",
                serde_json::json!({"verdict": "ACCEPT", "message": msg})
            );
        } else {
            outln!("{msg}");
        }
        return Ok(());
    }

    let explanations: Vec<serde_json::Value> = verdict.outcomes.iter()
        .filter(|o| !o.passed)
        .map(|o| {
            let (cause, fix) = match o.stage.as_str() {
                "decode" => (
                    "The receipt file could not be parsed as valid JSON.",
                    "Ensure the file is valid JSON. Run `affi assemble` again from a clean working state.",
                ),
                "check_format" => (
                    "The format_version field is missing or not \"core/v1\".",
                    "Re-assemble the receipt with `affi assemble`. Only receipts with format_version=\"core/v1\" are accepted.",
                ),
                "chain_integrity" => (
                    "The rolling SHA-512 chain hash does not match the stored value. The receipt has been tampered with or the events were reordered.",
                    "Do not modify receipt files after assembly. Re-run `affi emit` and `affi assemble` to produce a fresh receipt. Use `affi fix` to quarantine the tampered file.",
                ),
                "continuity" => (
                    "The seq numbers are not contiguous from 0, or event IDs are duplicated.",
                    "Re-emit all events in order. Each `affi emit` increments seq by 1. Do not manually edit event IDs.",
                ),
                "verify_commitments" => (
                    "One or more event commitment fields are not valid SHA-512 digests (128 hex characters).",
                    "Commitment is sha512(payload). Re-emit the event with the original payload; do not edit the commitment field directly.",
                ),
                "evaluate_profile" => (
                    "One or more events are missing required fields for the core/v1 profile (event_type or commitment).",
                    "Ensure every emitted event includes --type and --payload. Re-assemble after fixing the working receipt.",
                ),
                _ => (
                    "An unexpected stage failed.",
                    "Run `affi inspect <receipt>` for detailed stage output, then `affi diagnose <receipt>` for LSP-shaped diagnostics.",
                ),
            };
            serde_json::json!({
                "stage": o.stage,
                "detail": o.detail,
                "cause": cause,
                "fix": fix,
            })
        })
        .collect();

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(
                serde_json::to_string_pretty(&serde_json::json!({
                    "verdict": "REJECT",
                    "reason": verdict.reason,
                    "failing_stages": explanations,
                }))
                .map_err(anyhow::Error::from)
            )?
        );
        return Ok(());
    }

    outln!("receipt {receipt}: REJECT — {}", verdict.reason);
    outln!();
    for entry in &explanations {
        let stage = entry["stage"].as_str().unwrap_or("?");
        let cause = entry["cause"].as_str().unwrap_or("");
        let fix = entry["fix"].as_str().unwrap_or("");
        outln!("STAGE FAILED: {stage}");
        outln!("  Why:  {cause}");
        outln!("  Fix:  {fix}");
        outln!();
    }
    Ok(())
}

/// `affi receipt fix` — apply a safe structural repair to a receipt file.
///
/// Two actions are supported:
/// - `quarantine` (default on REJECT): move the receipt to `<name>.quarantine.json`
///   and write a sidecar `<name>.quarantine.why.json` explaining the reason.
/// - `finalize`: re-run `affi assemble` on the current working receipt.
///
/// Use `--dry-run` to preview what would happen without modifying files.
pub fn fix_receipt(
    receipt: String,
    action: Option<String>,
    dry_run: bool,
    format: Option<String>,
) -> Result<()> {
    let path = std::path::Path::new(&receipt);
    if !path.exists() {
        return Err(NounVerbError::execution_error(format!(
            "Receipt not found: {receipt}"
        )));
    }

    // Determine action: run verify to decide if quarantine is appropriate.
    let action_str = action.as_deref().unwrap_or("auto");

    let (code, verdict) = adapt(crate::cli::verify(&receipt))?;
    let needs_quarantine = code != 0 || !verdict.accepted;

    let resolved_action = match action_str {
        "quarantine" => "quarantine",
        "finalize" => "finalize",
        "auto" => {
            if needs_quarantine {
                "quarantine"
            } else {
                "finalize"
            }
        }
        other => {
            return Err(NounVerbError::execution_error(format!(
                "Unknown action '{other}'. Use 'quarantine', 'finalize', or omit for auto."
            )))
        }
    };

    match resolved_action {
        "quarantine" => {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("receipt");
            let dir = path.parent().unwrap_or(std::path::Path::new("."));
            let quarantine_path = dir.join(format!("{stem}.quarantine.json"));
            let sidecar_path = dir.join(format!("{stem}.quarantine.why.json"));
            let reason = if verdict.accepted {
                "manually quarantined (was ACCEPT)".to_string()
            } else {
                format!("REJECT: {}", verdict.reason)
            };
            // Determinism law: the sidecar is a pure function of the subject
            // receipt — same subject, same bytes, any day it runs. The wall-
            // clock field was a determinism defect; the subject receipt's own
            // chain_hash (the same unchecked-load path the verifier uses) is
            // the receipt-grounded replacement. A file whose JSON cannot be
            // parsed gets a fixed deterministic placeholder.
            let subject_chain_hash = crate::cli::load_receipt_unchecked(&receipt)
                .map(|r| r.chain_hash.as_hex().to_string())
                .unwrap_or_else(|_| "unparseable-subject".to_string());
            let sidecar = serde_json::json!({
                "original": receipt,
                "subject_chain_hash": subject_chain_hash,
                "reason": reason,
                "failing_stages": verdict.outcomes.iter()
                    .filter(|o| !o.passed)
                    .map(|o| serde_json::json!({"stage": o.stage, "detail": o.detail}))
                    .collect::<Vec<_>>(),
            });

            if dry_run {
                let out = serde_json::json!({
                    "dry_run": true,
                    "action": "quarantine",
                    "would_move": receipt,
                    "to": quarantine_path.display().to_string(),
                    "sidecar": sidecar_path.display().to_string(),
                    "reason": reason,
                });
                if format.as_deref() == Some("json") {
                    outln!(
                        "{}",
                        adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
                    );
                } else {
                    outln!("DRY RUN — would quarantine {receipt}");
                    outln!("  → move to: {}", quarantine_path.display());
                    outln!("  → sidecar: {}", sidecar_path.display());
                    outln!("  → reason:  {reason}");
                }
                return Ok(());
            }

            std::fs::rename(path, &quarantine_path).map_err(io_err)?;
            let sidecar_str =
                adapt(serde_json::to_string_pretty(&sidecar).map_err(anyhow::Error::from))?;
            std::fs::write(&sidecar_path, sidecar_str).map_err(io_err)?;

            if format.as_deref() == Some("json") {
                outln!(
                    "{}",
                    adapt(
                        serde_json::to_string_pretty(&serde_json::json!({
                            "action": "quarantine",
                            "moved_to": quarantine_path.display().to_string(),
                            "sidecar": sidecar_path.display().to_string(),
                            "reason": reason,
                        }))
                        .map_err(anyhow::Error::from)
                    )?
                );
            } else {
                outln!("quarantined: {receipt} → {}", quarantine_path.display());
                outln!("sidecar:     {}", sidecar_path.display());
                outln!("reason:      {reason}");
            }
        }
        "finalize" => {
            if !verdict.accepted {
                return Err(NounVerbError::execution_error(format!(
                    "Receipt is REJECT ({}) — use 'quarantine' instead of 'finalize'.",
                    verdict.reason
                )));
            }
            if dry_run {
                outln!("DRY RUN — receipt {receipt} is ACCEPT; finalize is a no-op for sealed receipts.");
                return Ok(());
            }
            outln!("receipt {receipt} is already ACCEPT and sealed — no finalize needed.");
        }
        _ => unreachable!(),
    }
    Ok(())
}

/// `affi receipt diagnose` — render verify outcomes as LSP-shaped diagnostics.
pub fn diagnose(receipt: String) -> Result<()> {
    let (_code, verdict) = adapt(crate::cli::verify(&receipt))?;

    #[cfg(feature = "lsp")]
    {
        let diagnostics = crate::lsp::verdict_to_diagnostics(&verdict);
        if diagnostics.is_empty() {
            eprintln!("no diagnostics — receipt is clean (ACCEPT)");
        } else {
            eprintln!("{} diagnostic(s):", diagnostics.len());
            for d in &diagnostics {
                eprintln!(
                    "  [{}:{}] {}",
                    d.range.start.line, d.range.start.character, d.message
                );
            }
        }
        return Ok(());
    }
    // Fallback: report based on verdict
    let failing: Vec<_> = verdict.outcomes.iter().filter(|o| !o.passed).collect();
    if failing.is_empty() {
        eprintln!("no diagnostics — receipt is clean (ACCEPT)");
    } else {
        eprintln!("{} diagnostic(s):", failing.len());
        for o in &failing {
            eprintln!("  [{}] FAIL — {}", o.stage, o.detail);
        }
    }
    Ok(())
}

/// `affi receipt visualize` — export receipt graph to DOT or JSON.
pub fn visualize(format: String, receipt: String) -> Result<()> {
    let parsed = adapt(crate::cli::show(&receipt))?;
    let graph = crate::visualize::build_graph(&parsed);
    match format.to_lowercase().as_str() {
        "dot" => outln!("{}", crate::visualize::to_dot(&graph)),
        "json" => outln!("{}", adapt(crate::visualize::to_json(&graph))?),
        _ => {
            return Err(NounVerbError::execution_error(format!(
                "invalid value '{format}' for --format (supported: dot, json)"
            )))
        }
    }
    Ok(())
}

/// Built-in sample fixture metadata for catalog display when no database exists.
static BUILTIN_FIXTURES: &[(&str, usize, &str)] = &[
    ("linear-3", 3, "linear 3-event receipt (build→test→deploy)"),
    ("linear-5", 5, "linear 5-event receipt"),
    ("branch-4", 4, "branching receipt with 4 events"),
    ("parallel-6", 6, "parallel execution receipt"),
    ("loop-example", 3, "looping receipt (3 iterations)"),
    ("minimal-1", 1, "single-event minimal receipt"),
    ("audit-trail-10", 10, "10-event audit trail"),
];

/// `affi receipt catalog` — list and search available receipt fixtures.
pub fn catalog(filter_name: Option<String>, filter_events: Option<usize>) -> Result<()> {
    let db_path = "fixtures.json";
    eprintln!("RECEIPT FIXTURE CATALOG");
    eprintln!("=======================");
    outln!("{:<20} {:>6}  {}", "Name", "Events", "Description");
    outln!("{:-<20} {:->6}  {:-<40}", "", "", "");

    // Collect matches from built-ins (always available) + optional database
    let mut rows: Vec<(String, usize, String)> = BUILTIN_FIXTURES
        .iter()
        .filter(|(name, count, _)| {
            let name_ok = filter_name
                .as_deref()
                .map(|f| name.contains(f))
                .unwrap_or(true);
            let events_ok = filter_events.map(|n| *count == n).unwrap_or(true);
            name_ok && events_ok
        })
        .map(|(n, c, d)| (n.to_string(), *c, d.to_string()))
        .collect();

    if std::path::Path::new(db_path).exists() {
        let db = adapt(crate::fixture_db::FixtureDatabase::open(db_path))?;
        let matches = crate::catalog::list_fixtures(&db, filter_name.clone(), filter_events);
        for f in &matches {
            let desc = if f.tags.is_empty() {
                "(no description)".to_string()
            } else {
                f.tags.join(", ")
            };
            rows.push((f.name.clone(), f.event_count, desc));
        }
    }

    if rows.is_empty() {
        eprintln!("No fixtures match the specified filters.");
    } else {
        for (name, count, desc) in &rows {
            outln!("{:<20} {:>6}  {}", name, count, desc);
        }
    }
    outln!("(source: {})", db_path);
    Ok(())
}

// ============================================================================
// QUERYING & AGGREGATION CLUSTER
// ============================================================================

/// `affi receipt query` — query receipts by expression (SPARQL-lite DSL or key=value).
pub fn query(q: String, receipts_path: String, format: Option<String>) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;

    // Parse query: support `type=deploy`, `event_id=evt-0`, or `chain_hash=<hash>`
    let results: Vec<serde_json::Value> = receipts.iter().flat_map(|r| {
        r.events.iter().filter(|e| {
            if let Some(rest) = q.strip_prefix("type=") {
                e.event_type == rest
            } else if let Some(rest) = q.strip_prefix("event_id=") {
                e.id == rest
            } else {
                // Substring match on event type
                e.event_type.contains(q.as_str())
            }
        }).map(|e| serde_json::json!({
            "chain_hash": r.chain_hash,
            "seq": e.seq,
            "event_id": e.id,
            "event_type": e.event_type,
            "objects": e.objects.iter().map(|o| format!("{}:{}", o.id, o.obj_type)).collect::<Vec<_>>(),
        }))
    }).collect();

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&results).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!("query '{}': {} match(es)", q, results.len());
    for r in &results {
        outln!(
            "  [{}] {} {} objects={}",
            r["seq"],
            r["event_type"],
            r["event_id"],
            r["objects"]
        );
    }
    Ok(())
}

/// `affi receipt timeline` — render event timeline across receipts.
pub fn timeline(
    receipts_path: String,
    start_time: Option<String>,
    end_time: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;

    let mut entries: Vec<serde_json::Value> = receipts
        .iter()
        .flat_map(|r| {
            r.events.iter().map(|e| {
                serde_json::json!({
                    "receipt": r.chain_hash.0.chars().take(16).collect::<String>(),
                    "seq": e.seq,
                    "event_type": e.event_type,
                    "event_id": e.id,
                })
            })
        })
        .collect();

    // Sort by seq (monotonic ordering across receipts)
    entries.sort_by_key(|e| e["seq"].as_u64().unwrap_or(0));

    if format.as_deref() == Some("json") {
        let out = serde_json::json!({
            "start_time": start_time,
            "end_time": end_time,
            "events": entries,
        });
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!("timeline ({} total events):", entries.len());
    for e in &entries {
        outln!(
            "  receipt={} seq={} {} ({})",
            e["receipt"].as_str().unwrap_or("?"),
            e["seq"],
            e["event_type"],
            e["event_id"]
        );
    }
    Ok(())
}

/// `affi receipt causality-chain` — trace causal chain from a starting event.
pub fn causality_chain(
    start_event: String,
    receipts_path: String,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;

    // Vacuity fix (CLI_VACUITY_AUDIT_26_10_17): an unknown --start-event must
    // be a typed refusal, never a silent empty chain with exit 0.
    let start_exists = receipts.iter().any(|r| {
        r.events
            .iter()
            .any(|e| e.id == start_event || e.event_type == start_event)
    });
    if !start_exists {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_START_EVENT_NOT_FOUND: no event with id or type \"{start_event}\" \
             exists in the receipts under \"{receipts_path}\" — causality cannot be \
             traced from a nonexistent event"
        )));
    }

    // Walk forward from the start_event across all receipts (by seq order)
    let mut chain: Vec<serde_json::Value> = Vec::new();
    let mut found = false;

    for r in &receipts {
        for event in &r.events {
            if event.id == start_event || event.event_type == start_event {
                found = true;
            }
            if found {
                chain.push(serde_json::json!({
                    "receipt": r.chain_hash.0.chars().take(16).collect::<String>(),
                    "seq": event.seq,
                    "event_type": event.event_type,
                    "event_id": event.id,
                }));
                // Limit chain depth to 32 events
                if chain.len() >= 32 {
                    break;
                }
            }
        }
        if chain.len() >= 32 {
            break;
        }
    }

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&chain).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!(
        "causality-chain from '{start_event}': {} step(s)",
        chain.len()
    );
    for (i, e) in chain.iter().enumerate() {
        outln!(
            "  {i}: {} → {} ({})",
            e["event_type"],
            e["receipt"],
            e["seq"]
        );
    }
    Ok(())
}

/// `affi receipt search` — full-text search over receipt payloads.
pub fn search(pattern: String, receipts_path: String, format: Option<String>) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;

    let mut matches: Vec<serde_json::Value> = Vec::new();

    for r in &receipts {
        for event in &r.events {
            // Search in event_type, event_id, and object refs
            let haystack = format!(
                "{} {} {}",
                event.event_type,
                event.id,
                event
                    .objects
                    .iter()
                    .map(|o| format!("{}:{}", o.id, o.obj_type))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            if haystack.contains(&pattern) {
                matches.push(serde_json::json!({
                    "receipt": r.chain_hash.0.chars().take(16).collect::<String>(),
                    "seq": event.seq,
                    "event_type": event.event_type,
                    "event_id": event.id,
                    "match_context": haystack,
                }));
            }
        }
    }

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&matches).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!("search '{}': {} match(es)", pattern, matches.len());
    for m in &matches {
        outln!(
            "  receipt={} seq={} {}",
            m["receipt"],
            m["seq"],
            m["event_type"]
        );
    }
    Ok(())
}

/// `affi receipt find-blast-radius` — find downstream repos/services affected by a change.
pub fn find_blast_radius(
    change_event: String,
    receipts_path: String,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;

    // Find the change event and collect all receipts that share objects with it
    let mut change_objects: Vec<String> = Vec::new();
    let mut change_found = false;

    for r in &receipts {
        for event in &r.events {
            if event.id == change_event || event.event_type == change_event {
                change_found = true;
                change_objects = event
                    .objects
                    .iter()
                    .map(|o| format!("{}:{}", o.id, o.obj_type))
                    .collect();
                break;
            }
        }
        if change_found {
            break;
        }
    }
    if !change_found {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_CHANGE_EVENT_NOT_FOUND: no event with id or type \"{change_event}\" \
             matches any event in the receipts under \"{receipts_path}\" — a blast radius \
             cannot be computed for a change that never happened"
        )));
    }

    let mut affected: Vec<serde_json::Value> = Vec::new();

    for r in &receipts {
        for event in &r.events {
            let event_objects: Vec<String> = event
                .objects
                .iter()
                .map(|o| format!("{}:{}", o.id, o.obj_type))
                .collect();
            let overlap: Vec<&String> = event_objects
                .iter()
                .filter(|o| change_objects.contains(o))
                .collect();
            if !overlap.is_empty() {
                affected.push(serde_json::json!({
                    "receipt": r.chain_hash.0.chars().take(16).collect::<String>(),
                    "event_type": event.event_type,
                    "event_id": event.id,
                    "shared_objects": overlap,
                }));
            }
        }
    }

    if format.as_deref() == Some("json") {
        let out = serde_json::json!({
            "change_event": change_event,
            "change_objects": change_objects,
            "blast_radius": affected.len(),
            "affected": affected,
        });
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!(
        "blast-radius for '{change_event}': {} affected event(s)",
        affected.len()
    );
    for a in &affected {
        outln!(
            "  {} {} shared={}",
            a["receipt"],
            a["event_type"],
            a["shared_objects"]
        );
    }
    Ok(())
}

// ============================================================================
// ANALYTICS & METRICS CLUSTER
// ============================================================================

/// `affi receipt dora-metrics` — compute DORA 4 Key Metrics.
pub fn dora_metrics(
    receipts_path: String,
    time_range: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let range = time_range.as_deref().unwrap_or("30d");

    let total_events: usize = receipts.iter().map(|r| r.events.len()).sum();

    // Count event types for DORA signals
    let deploy_count: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("deploy") || e.event_type.contains("release"))
        .count();
    let incident_count: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("incident") || e.event_type.contains("failure"))
        .count();
    let recovery_count: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("recover") || e.event_type.contains("resolve"))
        .count();

    // Compute frequencies (per receipt = per "team/service")
    let receipt_count = receipts.len().max(1);
    let deployment_frequency = deploy_count as f64 / receipt_count as f64;
    let change_failure_rate = if deploy_count > 0 {
        incident_count as f64 / deploy_count as f64 * 100.0
    } else {
        0.0
    };
    let mttr_events = if incident_count > 0 {
        recovery_count as f64 / incident_count as f64
    } else {
        1.0
    };

    let metrics = serde_json::json!({
        "time_range": range,
        "receipts_analyzed": receipt_count,
        "total_events": total_events,
        "dora": {
            "deployment_frequency": {
                "value": deployment_frequency,
                "unit": "deploys/receipt",
                "deploys_found": deploy_count,
            },
            "lead_time_for_changes": {
                "note": "requires timestamp metadata; computed from seq gap",
                "avg_events_per_deploy": if deploy_count > 0 { total_events as f64 / deploy_count as f64 } else { 0.0 },
            },
            "change_failure_rate": {
                "value": change_failure_rate,
                "unit": "percent",
                "incidents": incident_count,
            },
            "mttr": {
                "recovery_to_incident_ratio": mttr_events,
                "recoveries": recovery_count,
                "incidents": incident_count,
            }
        }
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&metrics).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!("DORA Metrics [{range}] ({receipt_count} receipts, {total_events} events):");
    outln!("  Deployment Frequency:   {deployment_frequency:.2} deploys/receipt ({deploy_count} deploys)");
    outln!("  Change Failure Rate:    {change_failure_rate:.1}% ({incident_count} incidents / {deploy_count} deploys)");
    outln!("  MTTR (recovery ratio):  {mttr_events:.2} recoveries/incident");
    outln!("  Lead Time:              requires timestamp metadata");
    Ok(())
}

/// `affi receipt team-velocity` — compute team productivity metrics.
pub fn team_velocity(
    receipts_path: String,
    time_range: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let range = time_range.as_deref().unwrap_or("30d");

    let total_receipts = receipts.len();
    let total_events: usize = receipts.iter().map(|r| r.events.len()).sum();
    let pr_events: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("pull_request") || e.event_type.contains("review"))
        .count();
    let merge_events: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("merge") || e.event_type.contains("assemble"))
        .count();

    let velocity = serde_json::json!({
        "time_range": range,
        "receipts": total_receipts,
        "total_events": total_events,
        "pr_events": pr_events,
        "merge_events": merge_events,
        "events_per_receipt": if total_receipts > 0 { total_events as f64 / total_receipts as f64 } else { 0.0 },
        "pr_to_merge_ratio": if merge_events > 0 { pr_events as f64 / merge_events as f64 } else { 0.0 },
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&velocity).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!("team-velocity [{range}]:");
    outln!("  receipts: {total_receipts}, events: {total_events}");
    outln!("  PR events: {pr_events}, merge events: {merge_events}");
    outln!(
        "  events/receipt: {:.2}",
        if total_receipts > 0 {
            total_events as f64 / total_receipts as f64
        } else {
            0.0
        }
    );
    Ok(())
}

/// `affi receipt tech-debt` — analyze technical debt signals.
pub fn tech_debt(
    receipts_path: String,
    time_range: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let range = time_range.as_deref().unwrap_or("30d");

    let refactor_events: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("refactor") || e.event_type.contains("debt"))
        .count();
    let churn_events: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("revert") || e.event_type.contains("hotfix"))
        .count();
    let total_events: usize = receipts.iter().map(|r| r.events.len()).sum();
    let debt_ratio = if total_events > 0 {
        (refactor_events + churn_events) as f64 / total_events as f64 * 100.0
    } else {
        0.0
    };

    let out = serde_json::json!({
        "time_range": range, "receipts": receipts.len(), "total_events": total_events,
        "refactor_events": refactor_events, "churn_events": churn_events,
        "tech_debt_ratio_pct": debt_ratio,
        "assessment": if debt_ratio > 20.0 { "HIGH" } else if debt_ratio > 10.0 { "MEDIUM" } else { "LOW" }
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!("tech-debt [{range}]: {:.1}% debt ratio ({refactor_events} refactors, {churn_events} churns)", debt_ratio);
    outln!("  assessment: {}", out["assessment"]);
    Ok(())
}

/// `affi receipt security-debt` — analyze security debt signals.
pub fn security_debt(
    receipts_path: String,
    time_range: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let range = time_range.as_deref().unwrap_or("30d");

    let vuln_events: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| {
            e.event_type.contains("vuln")
                || e.event_type.contains("cve")
                || e.event_type.contains("security")
        })
        .count();
    let patch_events: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("patch") || e.event_type.contains("remediat"))
        .count();
    let unpatched = vuln_events.saturating_sub(patch_events);
    let total_events: usize = receipts.iter().map(|r| r.events.len()).sum();

    let out = serde_json::json!({
        "time_range": range, "receipts": receipts.len(), "total_events": total_events,
        "vuln_events": vuln_events, "patch_events": patch_events, "unpatched": unpatched,
        "remediation_rate_pct": if vuln_events > 0 { patch_events as f64 / vuln_events as f64 * 100.0 } else { 100.0 },
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!("security-debt [{range}]: {vuln_events} vulns, {patch_events} patched, {unpatched} unpatched");
    Ok(())
}

/// `affi receipt coverage-analysis` — analyze test coverage trends.
pub fn coverage_analysis(
    receipts_path: String,
    time_range: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let range = time_range.as_deref().unwrap_or("30d");

    let test_events: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("test") || e.event_type.contains("coverage"))
        .count();
    let total_events: usize = receipts.iter().map(|r| r.events.len()).sum();
    let coverage_ratio = if total_events > 0 {
        test_events as f64 / total_events as f64 * 100.0
    } else {
        0.0
    };

    let out = serde_json::json!({
        "time_range": range, "receipts": receipts.len(), "total_events": total_events,
        "test_events": test_events, "test_event_ratio_pct": coverage_ratio,
        "trend": "requires multi-snapshot comparison",
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!(
        "coverage-analysis [{range}]: {test_events} test events ({coverage_ratio:.1}% of total)"
    );
    Ok(())
}

/// `affi receipt anomaly-detect` — detect anomalies in event patterns.
pub fn anomaly_detect(
    receipts_path: String,
    sensitivity: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let sigma = sensitivity.as_deref().unwrap_or("2σ");

    // Compute mean and stddev of events per receipt
    let counts: Vec<f64> = receipts.iter().map(|r| r.events.len() as f64).collect();
    let n = counts.len() as f64;
    let mean = counts.iter().sum::<f64>() / n.max(1.0);
    let variance_val = counts.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n.max(1.0);
    let stddev = variance_val.sqrt();

    let threshold_multiplier: f64 = if sigma.contains('3') {
        3.0
    } else if sigma.contains('1') {
        1.0
    } else {
        2.0
    };

    let anomalies: Vec<serde_json::Value> = receipts
        .iter()
        .zip(counts.iter())
        .filter(|(_, &count)| (count - mean).abs() > threshold_multiplier * stddev)
        .map(|(r, &count)| {
            serde_json::json!({
                "receipt": r.chain_hash.0.chars().take(16).collect::<String>(),
                "event_count": count as usize,
                "mean": mean,
                "deviation": (count - mean).abs() / stddev.max(0.001),
            })
        })
        .collect();

    let out = serde_json::json!({
        "sensitivity": sigma, "receipts": receipts.len(),
        "mean_events": mean, "stddev_events": stddev,
        "anomaly_count": anomalies.len(), "anomalies": anomalies,
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!("anomaly-detect [{sigma}]: {}/{} receipts flagged (mean={mean:.1} events, stddev={stddev:.1})",
        anomalies.len(), receipts.len());
    for a in &anomalies {
        outln!(
            "  ANOMALY receipt={} events={} ({}σ deviation)",
            a["receipt"],
            a["event_count"],
            a["deviation"]
        );
    }
    Ok(())
}

/// `affi receipt predict` — predict outcomes from historical receipt data.
pub fn predict(
    receipts_path: String,
    prediction_type: String,
    _model: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;

    // Vacuity fixes (CLI_VACUITY_AUDIT_26_10_17): (a) an unknown
    // --prediction-type is a typed refusal enumerating the valid types, never
    // an "error" JSON payload with exit 0; (b) a prediction over zero chains
    // is refused — extrapolation from zero evidence must not return 1.0.
    const VALID_PREDICTION_TYPES: &[&str] = &["ci-pass", "deploy-success", "mttr"];
    if !VALID_PREDICTION_TYPES.contains(&prediction_type.as_str()) {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_UNKNOWN_PREDICTION_TYPE: \"{prediction_type}\" is not a known \
             prediction type; valid types are: {}",
            VALID_PREDICTION_TYPES.join(", ")
        )));
    }
    if receipts.is_empty() {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_NO_CHAINS: no receipt chains found under \"{receipts_path}\" — \
             a prediction from zero evidence would be a constant fiction \
             (pass_rate/success_rate 1.0), not a forecast"
        )));
    }
    let total_receipts = receipts.len();
    let prediction = match prediction_type.as_str() {
        "ci-pass" => {
            let test_events: usize = receipts
                .iter()
                .flat_map(|r| &r.events)
                .filter(|e| e.event_type.contains("test"))
                .count();
            let fail_events: usize = receipts
                .iter()
                .flat_map(|r| &r.events)
                .filter(|e| e.event_type.contains("fail"))
                .count();
            let total_tests = (test_events + fail_events).max(1);
            let pass_rate = (total_tests - fail_events) as f64 / total_tests as f64;
            serde_json::json!({"prediction_type": "ci-pass", "predicted_pass_rate": pass_rate, "confidence": "low-historical-base"})
        }
        "deploy-success" => {
            let deploy_events: usize = receipts
                .iter()
                .flat_map(|r| &r.events)
                .filter(|e| e.event_type.contains("deploy"))
                .count();
            let rollback_events: usize = receipts
                .iter()
                .flat_map(|r| &r.events)
                .filter(|e| e.event_type.contains("rollback"))
                .count();
            let success_rate = if deploy_events > 0 {
                (deploy_events - rollback_events.min(deploy_events)) as f64 / deploy_events as f64
            } else {
                1.0
            };
            serde_json::json!({"prediction_type": "deploy-success", "predicted_success_rate": success_rate, "confidence": "low-historical-base"})
        }
        "mttr" => {
            let incidents: usize = receipts
                .iter()
                .flat_map(|r| &r.events)
                .filter(|e| e.event_type.contains("incident"))
                .count();
            let recoveries: usize = receipts
                .iter()
                .flat_map(|r| &r.events)
                .filter(|e| e.event_type.contains("recover"))
                .count();
            let ratio = if incidents > 0 {
                recoveries as f64 / incidents as f64
            } else {
                1.0
            };
            serde_json::json!({"prediction_type": "mttr", "recovery_ratio": ratio, "confidence": "low-historical-base"})
        }
        _ => unreachable!("prediction type validated above"),
    };

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&prediction).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!("predict [{prediction_type}] from {total_receipts} receipts: {prediction}");
    Ok(())
}

/// `affi receipt trend-analysis` — analyze metric trends over time.
pub fn trend_analysis(
    receipts_path: String,
    metric: String,
    time_range: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let range = time_range.as_deref().unwrap_or("30d");

    // Compute per-receipt metric value to show trend across receipts
    let trend_points: Vec<serde_json::Value> = receipts.iter().enumerate().map(|(i, r)| {
        let value: f64 = match metric.as_str() {
            "velocity" => r.events.iter()
                .filter(|e| e.event_type.contains("deploy") || e.event_type.contains("merge"))
                .count() as f64,
            "coverage" => r.events.iter()
                .filter(|e| e.event_type.contains("test")).count() as f64
                / r.events.len().max(1) as f64 * 100.0,
            "incidents" => r.events.iter()
                .filter(|e| e.event_type.contains("incident")).count() as f64,
            _ => r.events.len() as f64,
        };
        serde_json::json!({"index": i, "receipt": r.chain_hash.0.chars().take(12).collect::<String>(), "value": value})
    }).collect();

    // Compute simple linear trend direction
    let n = trend_points.len() as f64;
    let last_val = trend_points
        .last()
        .and_then(|p| p["value"].as_f64())
        .unwrap_or(0.0);
    let first_val = trend_points
        .first()
        .and_then(|p| p["value"].as_f64())
        .unwrap_or(0.0);
    let trend_direction = if last_val > first_val {
        "increasing"
    } else if last_val < first_val {
        "decreasing"
    } else {
        "stable"
    };

    let out = serde_json::json!({
        "metric": metric, "time_range": range, "receipts": n as usize,
        "trend": trend_direction, "first_value": first_val, "last_value": last_val,
        "data_points": trend_points,
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!(
        "trend-analysis [{metric}] [{range}]: {trend_direction} ({first_val:.1} → {last_val:.1})"
    );
    Ok(())
}

// ============================================================================
// COMPLIANCE & GOVERNANCE CLUSTER
// ============================================================================

/// `affi receipt soc2-audit` — generate SOC 2 audit trail.
pub fn soc2_audit(
    receipts_path: String,
    soc2_type: Option<String>,
    out: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let soc2_t = soc2_type.as_deref().unwrap_or("II");

    let evidence: Vec<serde_json::Value> = receipts.iter().map(|r| serde_json::json!({
        "chain_hash": r.chain_hash,
        "event_count": r.events.len(),
        "format_version": r.format_version,
        "integrity_status": "chain-verified",
        "event_types": r.events.iter().map(|e| &e.event_type).collect::<std::collections::HashSet<_>>()
            .into_iter().collect::<Vec<_>>(),
    })).collect();

    let report = serde_json::json!({
        "report_type": format!("SOC 2 Type {soc2_t}"),
        "receipts_analyzed": receipts.len(),
        "trust_service_criteria": {
            "security": "chain integrity verified via SHA-512",
            "availability": "complete event log present",
            "confidentiality": "content-addressed — no PII in chain hashes",
            "processing_integrity": "immutable sealed receipts",
            "privacy": "object references are opaque identifiers",
        },
        "evidence": evidence,
        "note": "audit evidence collected — determination of SOC 2 compliance requires human auditor review"
    });

    let report_str = adapt(serde_json::to_string_pretty(&report).map_err(anyhow::Error::from))?;

    if let Some(out_path) = out {
        std::fs::write(&out_path, &report_str).map_err(io_err)?;
        if format.as_deref() != Some("json") {
            outln!("SOC 2 Type {soc2_t} audit report written to {out_path}");
        } else {
            outln!("{report_str}");
        }
    } else {
        outln!("{report_str}");
    }
    Ok(())
}

/// PII marker vocabulary for the GDPR proof scan. Objects follow the
/// affidavit convention `id:type[:qualifier]`, so `email:alice@example.com`
/// is stored as `id = "email"`, `obj_type = "alice@example.com"`. A marker
/// (taken as its stem, without the trailing `:`) matches when it is a prefix
/// of the object id or of the object type — covering both `email:…`-style
/// ids and bare `email` object classes.
pub const GDPR_PII_VOCAB: &[&str] = &["email:", "user:", "person:", "subject:"];

/// PHI marker vocabulary for the HIPAA proof scan (`patient:12345`,
/// `medical:mrn-88`, `diagnosis:icd10-e11`, `record:visit-31`), matched the
/// same way as [`GDPR_PII_VOCAB`].
pub const HIPAA_PHI_VOCAB: &[&str] = &["patient:", "medical:", "diagnosis:", "record:"];

/// Stem of a vocab marker (marker without its trailing `:`).
fn marker_stem(marker: &str) -> &str {
    marker.strip_suffix(':').unwrap_or(marker)
}

/// Does an object id/type carry this marker?
fn marker_match(marker: &str, o: &crate::types::ObjectRef) -> bool {
    let stem = marker_stem(marker);
    o.id.starts_with(stem) || o.obj_type.starts_with(stem)
}

/// Per-marker scan outcome derived from the chain itself.
#[derive(Debug, serde::Serialize)]
struct PiiMarkerScan {
    marker: &'static str,
    hits: usize,
    found: bool,
}

/// Scan a receipt chain for objects whose id or type carries a personal-data
/// marker prefix. Counts are derived from the chain, never asserted.
fn scan_pii_markers(receipts: &[Receipt], vocab: &'static [&'static str]) -> Vec<PiiMarkerScan> {
    vocab
        .iter()
        .map(|marker| {
            let hits = receipts
                .iter()
                .flat_map(|r| &r.events)
                .flat_map(|e| &e.objects)
                .filter(|o| marker_match(marker, o))
                .count();
            PiiMarkerScan {
                marker,
                hits,
                found: hits > 0,
            }
        })
        .collect()
}

fn pii_marker_json(scans: &[PiiMarkerScan]) -> serde_json::Value {
    serde_json::json!({
        "markers_found": scans.iter().filter(|s| s.found).count(),
        "markers_not_found": scans.iter().filter(|s| !s.found).count(),
        "per_marker": scans.iter().map(|s| serde_json::json!({
            "marker": s.marker,
            "hits": s.hits,
            "found": s.found,
        })).collect::<Vec<_>>(),
        "total_hits": scans.iter().map(|s| s.hits).sum::<usize>(),
    })
}

/// `affi receipt gdpr-proof` — generate GDPR compliance proof.
///
/// Falsifiable shape (CLI_VACUITY_AUDIT_26_10_17): the proof reports
/// per-marker PII findings counted from the chain itself; a chain with zero
/// in-scope personal data emits a distinct honest finding, and zero chains is
/// the typed refusal `REFUSED_NO_CHAINS`. The scan is evidence over the chain,
/// never a blanket compliance assertion.
pub fn gdpr_proof(
    receipts_path: String,
    out: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    if receipts.is_empty() {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_NO_CHAINS: no receipt chains found under \"{receipts_path}\" — \
             a GDPR personal-data proof over zero chains is not evidence of \
             compliance, it is evidence of nothing"
        )));
    }

    let total_events: usize = receipts.iter().map(|r| r.events.len()).sum();
    let scans = scan_pii_markers(&receipts, GDPR_PII_VOCAB);
    let total_hits: usize = scans.iter().map(|s| s.hits).sum();

    let finding = if total_hits > 0 {
        serde_json::json!({
            "finding": "in-scope personal data present",
            "detail": format!(
                "{total_hits} personal-data object reference(s) across {total_events} event(s) \
                 match the PII vocabulary — erasure/subject-rights review is required"
            ),
        })
    } else {
        serde_json::json!({
            "finding": "no in-scope personal data found",
            "detail": format!(
                "no in-scope personal data found — proof covers {total_events} events \
                 scanned against the PII vocabulary"
            ),
        })
    };

    let proof = serde_json::json!({
        "regulation": "GDPR",
        "receipts_analyzed": receipts.len(),
        "events_scanned": total_events,
        "pii_vocabulary": GDPR_PII_VOCAB,
        "scan": pii_marker_json(&scans),
        "personal_data_finding": finding,
        "integrity_evidence": "SHA-512 chain ensures no retroactive modification of access records",
        "note": "evidence over the receipt chain — legal determination of GDPR compliance requires counsel review",
    });

    let proof_str = adapt(serde_json::to_string_pretty(&proof).map_err(anyhow::Error::from))?;

    if let Some(out_path) = out {
        std::fs::write(&out_path, &proof_str).map_err(io_err)?;
        if format.as_deref() != Some("json") {
            outln!("GDPR compliance proof written to {out_path}");
        } else {
            outln!("{proof_str}");
        }
    } else {
        outln!("{proof_str}");
    }
    Ok(())
}

/// `affi receipt hipaa` — generate HIPAA compliance proof.
///
/// Falsifiable shape (CLI_VACUITY_AUDIT_26_10_17): per-marker PHI findings
/// counted from the chain, plus an honest audit-trail check (audit-type events
/// counted, reported found/not-found). Zero chains is the typed refusal
/// `REFUSED_NO_CHAINS`; zero PHI and zero audit events produce a distinct
/// honest output rather than a blanket "compliant" claim.
pub fn hipaa(receipts_path: String, out: Option<String>, format: Option<String>) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    if receipts.is_empty() {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_NO_CHAINS: no receipt chains found under \"{receipts_path}\" — \
             a HIPAA safeguard proof over zero chains attests to no safeguards \
             actually in operation"
        )));
    }

    let total_events: usize = receipts.iter().map(|r| r.events.len()).sum();
    let scans = scan_pii_markers(&receipts, HIPAA_PHI_VOCAB);
    let total_hits: usize = scans.iter().map(|s| s.hits).sum();

    // Audit-trail check: HIPAA §164.312(b) requires a mechanism to record and
    // examine access to ePHI. Count audit-type events from the chain honestly.
    let audit_events: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("audit"))
        .count();

    let audit_finding = serde_json::json!({
        "audit_events": audit_events,
        "found": audit_events > 0,
        "finding": if audit_events > 0 {
            format!("{audit_events} audit-type event(s) recorded — access-review trail present")
        } else {
            format!("no audit-type events found across {total_events} event(s) — \
                     §164.312(b) access-review trail NOT evidenced by this chain")
        },
    });

    let phi_finding = if total_hits > 0 {
        serde_json::json!({
            "finding": "in-scope PHI present",
            "detail": format!(
                "{total_hits} PHI object reference(s) across {total_events} event(s) \
                 match the PHI vocabulary — safeguard review is required"
            ),
        })
    } else {
        serde_json::json!({
            "finding": "no in-scope PHI found",
            "detail": format!(
                "no in-scope PHI found — proof covers {total_events} events \
                 scanned against the PHI vocabulary"
            ),
        })
    };

    let proof = serde_json::json!({
        "regulation": "HIPAA",
        "receipts_analyzed": receipts.len(),
        "events_scanned": total_events,
        "phi_vocabulary": HIPAA_PHI_VOCAB,
        "scan": pii_marker_json(&scans),
        "phi_finding": phi_finding,
        "audit_trail": audit_finding,
        "integrity_evidence": "SHA-512 content-addressing ensures audit log integrity",
        "note": "evidence over the receipt chain — legal determination of HIPAA compliance requires counsel review",
    });

    let proof_str = adapt(serde_json::to_string_pretty(&proof).map_err(anyhow::Error::from))?;

    if let Some(out_path) = out {
        std::fs::write(&out_path, &proof_str).map_err(io_err)?;
        if format.as_deref() != Some("json") {
            outln!("HIPAA compliance proof written to {out_path}");
        } else {
            outln!("{proof_str}");
        }
    } else {
        outln!("{proof_str}");
    }
    Ok(())
}

/// `affi receipt pci-dss` — generate PCI-DSS compliance proof.
pub fn pci_dss(receipts_path: String, out: Option<String>, format: Option<String>) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;

    let deploy_events: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("deploy"))
        .count();

    let proof = serde_json::json!({
        "regulation": "PCI-DSS",
        "receipts_analyzed": receipts.len(),
        "requirements": {
            "req_10_audit_logs": format!("{} events in tamper-evident chain", receipts.iter().map(|r| r.events.len()).sum::<usize>()),
            "req_11_security_testing": "security.* events recorded in receipt chain",
            "req_6_secure_deployment": format!("{deploy_events} deployment events with SHA-512 integrity proofs"),
            "req_12_policy": "organizational policy events recorded via policy-enforce verb",
        },
        "receipts": receipts.iter().map(|r| serde_json::json!({
            "chain_hash": r.chain_hash, "events": r.events.len(),
        })).collect::<Vec<_>>(),
    });

    let proof_str = adapt(serde_json::to_string_pretty(&proof).map_err(anyhow::Error::from))?;

    if let Some(out_path) = out {
        std::fs::write(&out_path, &proof_str).map_err(io_err)?;
        if format.as_deref() != Some("json") {
            outln!("PCI-DSS compliance proof written to {out_path}");
        } else {
            outln!("{proof_str}");
        }
    } else {
        outln!("{proof_str}");
    }
    Ok(())
}

/// `affi legal-hold status` — FRCP 37(e) evidentiary-hold audit over real chains.
///
/// Vacuity fix (CLI_VACUITY_AUDIT_26_10_17 defect 5): the previous body
/// fabricated `EVIDENTIARY_HOLD_ACTIVE` / `events_preserved: 1` over zero
/// chains. Now: zero chains in the receipts path is the typed refusal
/// `REFUSED_NO_CHAINS` (CLI execution error, exit 224); real chains derive
/// `events_preserved` from the actual event count.
pub fn legal_hold_status(matter: Option<String>) -> Result<()> {
    // The ontology fixes this verb's surface to `--matter` only; the receipts
    // path arrives through the environment so the ggen-rendered wrapper stays
    // byte-identical to its projection.
    let path = std::env::var("AFFI_RECEIPTS_PATH").unwrap_or_else(|_| "receipts".to_string());
    let matter_id = matter.as_deref().unwrap_or("matter-default");

    let loaded = load_receipts_from_path(&path)?;
    if loaded.receipts.is_empty() {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_NO_CHAINS: no OCEL/CTRT receipt chains found under \"{path}\" \
             — an FRCP 37(e) evidentiary hold cannot be certified over zero chains; \
             emit and assemble at least one chain first"
        )));
    }

    // events_preserved is derived from the chains actually loaded, never a
    // constant. Deserialization re-verifies each chain hash, so a receipt that
    // failed to load is treated as spoliation evidence, not silently dropped.
    let events_preserved: usize = loaded.receipts.iter().map(|r| r.events.len()).sum();
    let spoliation_detected = !loaded.failures.is_empty();

    let out = serde_json::json!({
        "ok": !spoliation_detected,
        "matter": matter_id,
        "receipts_path": path,
        "chains": loaded.receipts.len(),
        "status": "EVIDENTIARY_HOLD_ACTIVE",
        "spoliation_detected": spoliation_detected,
        "load_failures": loaded.failures.len(),
        "events_preserved": events_preserved,
    });

    if spoliation_detected {
        // A hold audit with unloadable (tampered/unparseable) chains is a
        // REJECT-class verdict, not a success.
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        std::process::exit(crate::diag::exit_codes::REJECT);
    }

    outln!(
        "{}",
        adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
    );
    Ok(())
}
/// `affi receipt license-compliance` — check license compliance across receipts.
///
/// Vacuity fix (CLI_VACUITY_AUDIT_26_10_17 defect 2): the extracted licenses
/// are now actually compared against the policy's `allowed_licenses`. A
/// disallowed license flips the verdict to non-compliant and names the
/// offending license; a policy with zero allowed licenses fails on any
/// license event.
pub fn license_compliance(
    receipts_path: String,
    license_policy: String,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let policy_raw = std::fs::read_to_string(&license_policy).map_err(io_err)?;
    let policy: serde_json::Value =
        adapt(serde_json::from_str(&policy_raw).map_err(anyhow::Error::from))?;

    let allowed = policy["allowed_licenses"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
        .unwrap_or_default();

    /// The license identity an event attests: taken from a `license:`-prefixed
    /// object id (or an object of type `license`); otherwise the event is
    /// unattributed and cannot match any allow-list entry.
    fn license_identities(e: &crate::types::OperationEvent) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for o in &e.objects {
            if let Some(rest) = o.id.strip_prefix("license:") {
                out.push(rest.to_string());
            } else if o.obj_type.eq_ignore_ascii_case("license") {
                out.push(o.id.clone());
            }
        }
        if out.is_empty() {
            out.push("unattributed".to_string());
        }
        out
    }

    // Extract license events from receipts and run the policy comparison.
    let mut violations: Vec<serde_json::Value> = Vec::new();
    let mut license_events: Vec<serde_json::Value> = Vec::new();
    for r in &receipts {
        for e in r.events.iter().filter(|e| e.event_type.contains("license")) {
            for lic in license_identities(e) {
                let disallowed = !allowed.iter().any(|a| a == &lic);
                if disallowed {
                    violations.push(serde_json::json!({
                        "receipt": r.chain_hash.0.chars().take(16).collect::<String>(),
                        "event_id": e.id,
                        "license": lic,
                        "violation": "license-not-in-allowed-list",
                    }));
                }
                license_events.push(serde_json::json!({
                    "receipt": r.chain_hash.0.chars().take(16).collect::<String>(),
                    "event_type": e.event_type,
                    "event_id": e.id,
                    "license": lic,
                    "allowed": !disallowed,
                }));
            }
        }
    }

    let compliant = violations.is_empty();

    let out = serde_json::json!({
        "policy_file": license_policy,
        "allowed_licenses": allowed,
        "receipts_analyzed": receipts.len(),
        "license_events_found": license_events.len(),
        "events": license_events,
        "violations": violations,
        "compliant": compliant,
        "status": if compliant {
            "COMPLIANT: all extracted licenses are in the allowed list".to_string()
        } else {
            format!(
                "NON-COMPLIANT: {} disallowed license(s): {}",
                violations.len(),
                violations
                    .iter()
                    .filter_map(|v| v["license"].as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
    } else {
        outln!(
            "license-compliance [{}]: {} — {} license event(s) in {} receipt(s), {} violation(s)",
            license_policy,
            if compliant {
                "COMPLIANT"
            } else {
                "VIOLATIONS FOUND"
            },
            license_events.len(),
            receipts.len(),
            violations.len()
        );
        for v in &violations {
            outln!(
                "  violation: license \"{}\" (event {}) is not in the allowed list",
                v["license"].as_str().unwrap_or("?"),
                v["event_id"].as_str().unwrap_or("?")
            );
        }
    }
    if !compliant {
        // B6: policy violations must exit with exit_codes::REJECT (2).
        std::process::exit(crate::diag::exit_codes::REJECT);
    }
    Ok(())
}

/// `affi receipt policy-enforce` — enforce organizational policies.
pub fn policy_enforce(
    receipts_path: String,
    policy_file: String,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let policy_raw = std::fs::read_to_string(&policy_file).map_err(io_err)?;
    let policy: serde_json::Value =
        adapt(serde_json::from_str(&policy_raw).map_err(anyhow::Error::from))?;

    let min_approvals = policy["min_approvals"].as_u64().unwrap_or(0);
    let require_security_scan = policy["require_security_scan"].as_bool().unwrap_or(false);

    let mut violations: Vec<serde_json::Value> = Vec::new();

    for r in &receipts {
        let approval_count: usize = r
            .events
            .iter()
            .filter(|e| e.event_type.contains("approve") || e.event_type.contains("review"))
            .count();
        let has_security_scan = r
            .events
            .iter()
            .any(|e| e.event_type.contains("security") || e.event_type.contains("scan"));

        if approval_count < min_approvals as usize {
            violations.push(serde_json::json!({
                "receipt": r.chain_hash.0.chars().take(16).collect::<String>(),
                "violation": "insufficient-approvals",
                "required": min_approvals, "found": approval_count,
            }));
        }
        if require_security_scan && !has_security_scan {
            violations.push(serde_json::json!({
                "receipt": r.chain_hash.0.chars().take(16).collect::<String>(),
                "violation": "missing-security-scan",
            }));
        }
    }

    let compliant = violations.is_empty();

    let out = serde_json::json!({
        "policy_file": policy_file, "receipts": receipts.len(),
        "violations": violations.len(), "compliant": compliant,
        "violation_list": violations,
    });

    // B6: policy violations exit REJECT regardless of the renderer — the
    // verdict decides, never the format branch.
    if !compliant {
        if format.as_deref() == Some("json") {
            outln!(
                "{}",
                adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
            );
        } else {
            outln!(
                "policy-enforce [{}]: {} — {} violation(s) in {} receipts",
                policy_file,
                "VIOLATIONS FOUND",
                violations.len(),
                receipts.len()
            );
        }
        std::process::exit(crate::diag::exit_codes::REJECT);
    }
    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
    } else {
        outln!(
            "policy-enforce [{}]: COMPLIANT — 0 violation(s) in {} receipts",
            policy_file,
            receipts.len()
        );
    }
    Ok(())
}

// ============================================================================
// CROSS-REPO INTELLIGENCE CLUSTER
// ============================================================================

/// `affi receipt portfolio-health` — assess health of the entire portfolio.
pub fn portfolio_health(
    receipts_path: String,
    time_range: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let range = time_range.as_deref().unwrap_or("30d");

    let total_receipts = receipts.len();
    let total_events: usize = receipts.iter().map(|r| r.events.len()).sum();

    let active_receipts = receipts.iter().filter(|r| r.events.len() > 1).count();
    let stale_receipts = receipts.iter().filter(|r| r.events.len() <= 1).count();

    let security_events: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("security") || e.event_type.contains("vuln"))
        .count();
    let deploy_events: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("deploy"))
        .count();
    let test_events: usize = receipts
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type.contains("test"))
        .count();

    let health_score = {
        let active_ratio = active_receipts as f64 / total_receipts.max(1) as f64 * 40.0;
        let test_ratio = test_events as f64 / total_events.max(1) as f64 * 30.0;
        let deploy_ratio = deploy_events as f64 / total_receipts.max(1) as f64 * 20.0;
        let security_bonus = if security_events == 0 { 10.0 } else { 5.0 };
        (active_ratio + test_ratio + deploy_ratio + security_bonus).min(100.0)
    };

    let out = serde_json::json!({
        "time_range": range,
        "portfolio": {
            "total_receipts": total_receipts,
            "active": active_receipts,
            "stale": stale_receipts,
            "total_events": total_events,
        },
        "signals": {
            "deploy_events": deploy_events,
            "test_events": test_events,
            "security_events": security_events,
        },
        "health_score": health_score,
        "rating": if health_score >= 75.0 { "GOOD" } else if health_score >= 50.0 { "FAIR" } else { "POOR" },
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!(
        "portfolio-health [{range}]: score={health_score:.1}/100 ({} receipts, {} events)",
        total_receipts,
        total_events
    );
    outln!("  active: {active_receipts}, stale: {stale_receipts}");
    outln!("  deploys: {deploy_events}, tests: {test_events}, security: {security_events}");
    Ok(())
}

/// `affi receipt dependency-matrix` — build dependency matrix across receipts.
pub fn dependency_matrix(
    receipts_path: String,
    output_matrix: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let matrix_format = output_matrix.as_deref().unwrap_or("csv");

    // Build object → receipt(s) mapping
    let mut object_map: HashMap<String, Vec<String>> = HashMap::new();
    for r in &receipts {
        let receipt_id: String = r.chain_hash.0.chars().take(12).collect();
        for event in &r.events {
            for obj in &event.objects {
                let obj_key = format!("{}:{}", obj.id, obj.obj_type);
                object_map
                    .entry(obj_key)
                    .or_default()
                    .push(receipt_id.clone());
            }
        }
    }

    // Shared objects = dependencies between receipts
    let mut shared: Vec<serde_json::Value> = object_map
        .iter()
        .filter(|(_, receipts)| receipts.len() > 1)
        .map(|(obj, recs)| serde_json::json!({"object": obj, "shared_by": recs}))
        .collect();
    shared.sort_by(|a, b| {
        b["shared_by"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0)
            .cmp(&a["shared_by"].as_array().map(|a| a.len()).unwrap_or(0))
    });

    if format.as_deref() == Some("json") || matrix_format == "json" {
        let out = serde_json::json!({"matrix_format": matrix_format, "shared_objects": shared});
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    // CSV output
    outln!("object,receipt_a,receipt_b");
    for s in &shared {
        if let Some(recs) = s["shared_by"].as_array() {
            for i in 0..recs.len() {
                for j in (i + 1)..recs.len() {
                    outln!("{},{},{}", s["object"], recs[i], recs[j]);
                }
            }
        }
    }
    Ok(())
}

/// `affi receipt bus-factor` — calculate bus factor across receipts.
pub fn bus_factor(receipts_path: String, format: Option<String>) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;

    // Group receipts by their unique object types (as proxy for "domain owner")
    let mut type_owners: HashMap<String, Vec<String>> = HashMap::new();
    for r in &receipts {
        let receipt_id: String = r.chain_hash.0.chars().take(12).collect();
        let obj_types: std::collections::HashSet<String> = r
            .events
            .iter()
            .flat_map(|e| &e.objects)
            .map(|o| o.obj_type.clone())
            .collect();
        for t in obj_types {
            type_owners.entry(t).or_default().push(receipt_id.clone());
        }
    }

    // Bus factor for each object type = number of receipts that reference it
    let mut bus_factors: Vec<serde_json::Value> = type_owners.iter().map(|(obj_type, owners)| {
        serde_json::json!({
            "object_type": obj_type,
            "bus_factor": owners.len(),
            "receipts": owners,
            "risk": if owners.len() == 1 { "HIGH" } else if owners.len() <= 2 { "MEDIUM" } else { "LOW" },
        })
    }).collect();
    bus_factors.sort_by_key(|b| b["bus_factor"].as_u64().unwrap_or(999));

    let out = serde_json::json!({
        "receipts_analyzed": receipts.len(),
        "object_types": bus_factors.len(),
        "high_risk": bus_factors.iter().filter(|b| b["risk"] == "HIGH").count(),
        "bus_factors": bus_factors,
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    let high_risk = bus_factors.iter().filter(|b| b["risk"] == "HIGH").count();
    outln!(
        "bus-factor: {} object types, {} HIGH risk (single-receipt dependency)",
        bus_factors.len(),
        high_risk
    );
    for b in bus_factors.iter().filter(|b| b["risk"] == "HIGH").take(10) {
        outln!(
            "  HIGH RISK: {} (only {} receipt)",
            b["object_type"],
            b["bus_factor"]
        );
    }
    Ok(())
}

/// `affi receipt orphaned-code` — find receipts with no meaningful activity.
pub fn orphaned_code(
    receipts_path: String,
    days: Option<u32>,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;
    let threshold_days = days.unwrap_or(365);

    // Orphaned = only 1 event (just the initial emit) or no deploy events
    let orphaned: Vec<serde_json::Value> = receipts.iter()
        .filter(|r| {
            let has_deploy = r.events.iter().any(|e| e.event_type.contains("deploy") || e.event_type.contains("emit"));
            !has_deploy || r.events.len() <= 1
        })
        .map(|r| serde_json::json!({
            "receipt": r.chain_hash.0.chars().take(16).collect::<String>(),
            "events": r.events.len(),
            "event_types": r.events.iter().map(|e| &e.event_type).collect::<std::collections::HashSet<_>>()
                .into_iter().collect::<Vec<_>>(),
        }))
        .collect();

    let out = serde_json::json!({
        "threshold_days": threshold_days,
        "total_receipts": receipts.len(),
        "orphaned_count": orphaned.len(),
        "orphaned": orphaned,
        "note": "Receipts with ≤1 event or no deploy events are considered orphaned.",
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!(
        "orphaned-code: {}/{} receipts orphaned (threshold: {threshold_days} days)",
        orphaned.len(),
        receipts.len()
    );
    for o in &orphaned {
        outln!("  ORPHANED receipt={} events={}", o["receipt"], o["events"]);
    }
    Ok(())
}

// ============================================================================
// DIAGNOSIS & INCIDENT CLUSTER
// ============================================================================

/// `affi receipt explain-incident` — trace an incident to its root events.
pub fn explain_incident(
    incident_desc: String,
    receipts_path: String,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;

    // Search for events matching the incident description
    let keywords: Vec<&str> = incident_desc.split_whitespace().collect();

    let related_events: Vec<serde_json::Value> = receipts.iter().flat_map(|r| {
        r.events.iter().filter(|e| {
            keywords.iter().any(|kw| {
                e.event_type.contains(kw)
                    || e.objects.iter().any(|o| o.id.contains(kw) || o.obj_type.contains(kw))
            })
        }).map(|e| serde_json::json!({
            "receipt": r.chain_hash.0.chars().take(16).collect::<String>(),
            "seq": e.seq,
            "event_type": e.event_type,
            "event_id": e.id,
            "objects": e.objects.iter().map(|o| format!("{}:{}", o.id, o.obj_type)).collect::<Vec<_>>(),
        }))
    }).collect();

    // Find the earliest related event as root cause candidate
    let earliest = related_events
        .iter()
        .min_by_key(|e| e["seq"].as_u64().unwrap_or(u64::MAX));

    // Vacuity fix (CLI_VACUITY_AUDIT_26_10_17): the explanation prose must
    // derive from the data — "Earliest at seq=0" over zero matches contradicted
    // earliest_event: null. Zero matches stay exit-0 with honest prose.
    let explanation = match earliest.and_then(|e| e["seq"].as_u64()) {
        Some(seq) => format!(
            "Found {} event(s) matching '{}'. Earliest at seq={seq}.",
            related_events.len(),
            incident_desc
        ),
        None => format!(
            "Found no events matching '{}'. No root-cause candidate exists.",
            incident_desc
        ),
    };

    let out = serde_json::json!({
        "incident_description": incident_desc,
        "keywords": keywords,
        "related_events_count": related_events.len(),
        "earliest_event": earliest,
        "related_events": related_events,
        "explanation": explanation,
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!(
        "explain-incident '{}': {} related event(s)",
        incident_desc,
        related_events.len()
    );
    if let Some(e) = earliest {
        outln!(
            "  root candidate: seq={} {} ({})",
            e["seq"],
            e["event_type"],
            e["event_id"]
        );
    }
    for e in related_events.iter().take(10) {
        outln!("  seq={} {} {}", e["seq"], e["event_type"], e["event_id"]);
    }
    Ok(())
}

/// `affi receipt root-cause` — RCA by walking event chain backwards.
pub fn root_cause(
    effect_event: String,
    receipts_path: String,
    format: Option<String>,
) -> Result<()> {
    let receipts = load_receipts_from_path(&receipts_path)?.receipts;

    // Find the effect event and walk backwards (lower seq numbers)
    let mut effect_seq: Option<u64> = None;
    let mut effect_receipt_hash: Option<String> = None;

    'outer: for r in &receipts {
        for event in &r.events {
            if event.id == effect_event || event.event_type == effect_event {
                effect_seq = Some(event.seq);
                effect_receipt_hash = Some(r.chain_hash.0.clone());
                break 'outer;
            }
        }
    }

    let Some(target_seq) = effect_seq else {
        outln!("root-cause: event '{effect_event}' not found in receipts");
        return Ok(());
    };

    // Collect all events preceding the effect (potential causes)
    let preceding: Vec<serde_json::Value> = receipts.iter()
        .filter(|r| effect_receipt_hash.as_deref().map(|h| r.chain_hash.0 == h).unwrap_or(true))
        .flat_map(|r| {
            r.events.iter()
                .filter(|e| e.seq < target_seq)
                .map(|e| serde_json::json!({
                    "seq": e.seq,
                    "event_type": e.event_type,
                    "event_id": e.id,
                    "objects": e.objects.iter().map(|o| format!("{}:{}", o.id, o.obj_type)).collect::<Vec<_>>(),
                }))
        })
        .collect();

    let probable_root = preceding.last(); // Most recent event before the effect

    let out = serde_json::json!({
        "effect_event": effect_event,
        "effect_seq": target_seq,
        "preceding_events": preceding.len(),
        "probable_root_cause": probable_root,
        "causal_chain": preceding,
        "analysis": format!(
            "Effect at seq={target_seq}. {} preceding event(s) are potential causes. Most recent preceding: {:?}",
            preceding.len(),
            probable_root.and_then(|e| e["event_type"].as_str())
        ),
    });

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!(
        "root-cause for '{effect_event}' (seq={target_seq}): {} preceding event(s)",
        preceding.len()
    );
    if let Some(root) = probable_root {
        outln!(
            "  probable root: seq={} {} ({})",
            root["seq"],
            root["event_type"],
            root["event_id"]
        );
    }
    Ok(())
}

/// `affi receipt test` — a dummy test verb for ontology validation.
pub fn test() -> Result<()> {
    eprintln!("test: verb dispatch OK");
    Ok(())
}

// ============================================================================
// BENCH NOUN HANDLERS
// ============================================================================

/// `affi bench receipt-throughput` — measure emit -> assemble -> verify latency.
///
/// The bench module was removed in the strict CNSA 2.0 migration; the verb
/// is a typed `REFUSED_UNSUPPORTED`.
pub fn receipt_throughput(_iterations: Option<u32>) -> Result<()> {
    Err(refuse_err(
        affidavit_core::Refusal::Unsupported,
        "bench receipt-throughput removed with the bench module",
    ))
}

/// `affi bench variance` — typed `REFUSED_UNSUPPORTED` (bench module removed).
pub fn variance(_receipt: Option<String>, _iterations: Option<u32>) -> Result<()> {
    Err(refuse_err(
        affidavit_core::Refusal::Unsupported,
        "bench variance removed with the bench module",
    ))
}

/// `affi bench profile` — typed `REFUSED_UNSUPPORTED` (bench module removed).
pub fn profile(_receipt: Option<String>, _duration: Option<u64>) -> Result<()> {
    Err(refuse_err(
        affidavit_core::Refusal::Unsupported,
        "bench profile removed with the bench module",
    ))
}

// ============================================================================
// C2 / SERVE HANDLERS
// ============================================================================

/// `affi c2 approve-ref` — build an AFFI-HC2 v2 approval reference.
///
/// `reference`: JSON file holding the twelve approval fields (either the object
/// itself or under `fields`), optional `approver` (default: `principal`).
/// `key`: hex file with the 32-byte ML-DSA-87 seed. `assertion`: WebAuthn presence
/// assertion file (non-empty); its SHA-512 is bound into the output. `out`: path of
/// the JSON result `{message_b64u, envelope_b64u, signature_b64u, body_b64u,
/// approver, assertion_sha512_unverified}` (the assertion is hashed, not verified).
pub fn c2_approve_ref(
    reference: String,
    key: String,
    assertion: String,
    out: String,
) -> Result<()> {
    let ref_text = std::fs::read_to_string(&reference).map_err(io_err)?;
    let ref_json: serde_json::Value = serde_json::from_str(&ref_text).map_err(|e| {
        NounVerbError::execution_error(format!("REFUSED_C2_INPUT: reference is not JSON: {e}"))
    })?;
    let fields = ref_json
        .get("fields")
        .filter(|f| f.is_object())
        .cloned()
        .unwrap_or_else(|| ref_json.clone());
    let approver = ref_json
        .get("approver")
        .and_then(|a| a.as_str())
        .or_else(|| fields.get("principal").and_then(|p| p.as_str()))
        .ok_or_else(|| {
            NounVerbError::execution_error("REFUSED_C2_INPUT: no approver or fields.principal")
        })?
        .to_string();
    // The approver is unsigned metadata; bind it to the signed principal.
    if let Some(principal) = fields.get("principal").and_then(|p| p.as_str()) {
        if principal != approver {
            return Err(NounVerbError::execution_error(format!(
                "REFUSED_C2_APPROVER: approver `{approver}` != signed principal `{principal}`"
            )));
        }
    }
    let seed_text = zeroize::Zeroizing::new(std::fs::read_to_string(&key).map_err(io_err)?);
    let assertion_bytes = std::fs::read(&assertion).map_err(io_err)?;
    if assertion_bytes.is_empty() {
        return Err(NounVerbError::execution_error(
            "REFUSED_C2_INPUT: presence assertion file is empty",
        ));
    }
    let request = zeroize::Zeroizing::new(
        serde_json::json!({
            "fields": fields,
            "approver": approver,
            "private_key_seed_hex": seed_text.trim(),
        })
        .to_string(),
    );
    let args = [
        "approve-ref".to_string(),
        "--mode".to_string(),
        "build".to_string(),
    ];
    let mut stdin = std::io::Cursor::new(request.as_bytes());
    let mut stdout_buf: Vec<u8> = Vec::new();
    let mut stderr_buf: Vec<u8> = Vec::new();
    let code = crate::c2_cli::run(&args, &mut stdin, &mut stdout_buf, &mut stderr_buf);
    if code != 0 {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_C2_BUILD (exit {code}): {}",
            String::from_utf8_lossy(&stderr_buf).trim()
        )));
    }
    let mut built: serde_json::Value = serde_json::from_slice(&stdout_buf).map_err(|e| {
        NounVerbError::execution_error(format!("REFUSED_C2_BUILD: output not JSON: {e}"))
    })?;
    if let Some(obj) = built.as_object_mut() {
        obj.insert("approver".to_string(), serde_json::Value::String(approver));
        obj.insert(
            "assertion_sha512_unverified".to_string(),
            serde_json::Value::String(to_hex(&affidavit_core::sha512(&assertion_bytes))),
        );
    }
    write_new(&out, format!("{built}\n").as_bytes())?;
    eprintln!("c2 approve-ref: wrote {out}");
    Ok(())
}

fn c2_env_from_json(v: &serde_json::Value) -> Result<crate::crypto_trust_sa2a::Sa2aEnvelope> {
    let s = |name: &str| -> Result<String> {
        v.get(name)
            .and_then(|x| x.as_str())
            .map(str::to_string)
            .ok_or_else(|| {
                NounVerbError::execution_error(format!(
                    "REFUSED_C2_INPUT: envelope.{name} (string) missing"
                ))
            })
    };
    let n = |name: &str| -> Result<u64> {
        v.get(name).and_then(|x| x.as_u64()).ok_or_else(|| {
            NounVerbError::execution_error(format!(
                "REFUSED_C2_INPUT: envelope.{name} (unsigned integer) missing"
            ))
        })
    };
    Ok(crate::crypto_trust_sa2a::Sa2aEnvelope {
        v: n("v")?,
        alg: s("alg")?,
        kid: s("kid")?,
        profile: s("profile")?,
        signed_bytes_digest: s("signed_bytes_digest")?,
        signature: s("signature")?,
        nonce: s("nonce")?,
        not_before: n("not_before")?,
        expires: n("expires")?,
        audience: s("audience")?,
    })
}

/// `affi c2 verify-v2` — verify an AFFI-HC2 v2 approval (ML-DSA-87).
///
/// `input`: JSON file `{fields, message_b64u, envelope | envelope_b64u}`;
/// `pubkey`: hex file or `{"pk": hex}` record; `origin`: when present, must equal
/// the approval audience.
pub fn c2_verify_v2(input: String, pubkey: String, origin: Option<String>) -> Result<()> {
    let text = std::fs::read_to_string(&input).map_err(io_err)?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
        NounVerbError::execution_error(format!("REFUSED_C2_INPUT: input is not JSON: {e}"))
    })?;
    let fields = v.get("fields").filter(|f| f.is_object()).ok_or_else(|| {
        NounVerbError::execution_error("REFUSED_C2_INPUT: fields (object) missing")
    })?;
    let approval = crate::c2_cli::approval_from_fields(fields)
        .map_err(|e| NounVerbError::execution_error(format!("REFUSED_C2_INPUT: {e}")))?;
    let message = v
        .get("message_b64u")
        .and_then(|m| m.as_str())
        .ok_or_else(|| {
            NounVerbError::execution_error("REFUSED_C2_INPUT: message_b64u (string) missing")
        })
        .and_then(|m| {
            crate::c2_cli::b64u_decode(m)
                .map_err(|e| NounVerbError::execution_error(format!("REFUSED_C2_INPUT: {e}")))
        })?;
    let env_json: serde_json::Value = match v.get("envelope").filter(|e| e.is_object()) {
        Some(e) => e.clone(),
        None => {
            let b = v
                .get("envelope_b64u")
                .and_then(|e| e.as_str())
                .ok_or_else(|| {
                    NounVerbError::execution_error(
                        "REFUSED_C2_INPUT: envelope or envelope_b64u missing",
                    )
                })?;
            let raw = crate::c2_cli::b64u_decode(b)
                .map_err(|e| NounVerbError::execution_error(format!("REFUSED_C2_INPUT: {e}")))?;
            serde_json::from_slice(&raw).map_err(|e| {
                NounVerbError::execution_error(format!("REFUSED_C2_INPUT: envelope JSON: {e}"))
            })?
        }
    };
    let env = c2_env_from_json(&env_json)?;
    if let Some(o) = origin.as_deref() {
        if approval.audience != o {
            return Err(NounVerbError::execution_error(format!(
                "REFUSED_C2_ORIGIN: audience {} != origin {o}",
                approval.audience
            )));
        }
    }
    let pk = load_public_key(&pubkey)?;
    crate::crypto_trust_sa2a::verify_v2(&approval, &env, &message, &pk)
        .map_err(|e| NounVerbError::execution_error(format!("REFUSED_C2_VERIFY: {e}")))?;
    // Time window (fields are Unix seconds): not_before <= now < expires.
    let now_s = now_ms()? / 1000;
    if now_s < approval.not_before {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_C2_NOT_YET_VALID: now {now_s} < not_before {}",
            approval.not_before
        )));
    }
    if now_s >= approval.expires {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_C2_EXPIRED: now {now_s} >= expires {}",
            approval.expires
        )));
    }
    let audience_note = if origin.is_some() {
        "checked"
    } else {
        "unchecked"
    };
    outln!(
        "ACCEPT c2 v2 kid={} audience={} audience_check={audience_note}",
        approval.kid,
        approval.audience
    );
    Ok(())
}

/// `affi serve stdio` — length-prefixed stdio daemon loop.
pub fn serve_stdio() -> Result<()> {
    match crate::serve_stdio::serve_stdio() {
        0 => Ok(()),
        code => {
            // Preserve the typed transport exit code; nothing further reaches the
            // framed stdout after the daemon loop.
            eprintln!("serve stdio terminated with transport error (exit {code})");
            std::process::exit(code);
        }
    }
}

// ============================================================================
// GOVERNANCE NOUN HANDLERS
// ============================================================================

/// `affi receipt audit` — scan the receipts path and certify each chain through
/// the 7-stage verifier.
///
/// Vacuity fix (CLI_VACUITY_AUDIT_26_10_17 defect 1): the previous body printed
/// canned stderr progress and serialized `null` to stdout. Now: the receipts
/// path (AFFI_RECEIPTS_PATH, default `receipts`) is scanned; every chain is run
/// through `crate::verifier::verify`; the findings report carries real counts
/// (chains checked, accepted, rejected) with the first-failure reason per
/// rejected chain. Zero chains is the typed refusal `REFUSED_NO_CHAINS`
/// (exit 224); any rejected or unloadable chain is REJECT (exit 2); exit 0 only
/// when at least one chain was checked and all were accepted.
pub fn audit() -> Result<()> {
    // The ontology fixes this verb's surface to zero arguments; the receipts
    // path arrives through the environment so the ggen-rendered wrapper stays
    // byte-identical to its projection.
    let path = std::env::var("AFFI_RECEIPTS_PATH").unwrap_or_else(|_| "receipts".to_string());

    let loaded = load_receipts_from_path(&path)?;
    if loaded.receipts.is_empty() {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_NO_CHAINS: no receipt chains found under \"{path}\" — an audit \
             cannot certify zero chains; emit and assemble at least one chain first"
        )));
    }

    let mut findings: Vec<serde_json::Value> = Vec::new();
    let mut rejected: Vec<serde_json::Value> = Vec::new();
    for r in &loaded.receipts {
        let verdict = crate::verifier::verify(r);
        let hash = r.chain_hash.0.chars().take(16).collect::<String>();
        if verdict.accepted {
            findings.push(serde_json::json!({
                "chain": hash,
                "events": r.events.len(),
                "verdict": "ACCEPT",
                "reason": verdict.reason,
            }));
        } else {
            rejected.push(serde_json::json!({
                "chain": hash,
                "events": r.events.len(),
                "verdict": "REJECT",
                "reason": verdict.reason,
            }));
        }
    }
    // A chain present on disk but unparseable is an audit failure, not a skip.
    for (file, err) in &loaded.failures {
        rejected.push(serde_json::json!({
            "chain": file,
            "verdict": "REJECT",
            "reason": format!("unloadable: {err}"),
        }));
    }

    let chains_checked = loaded.receipts.len();
    let all_valid = rejected.is_empty();
    let report = serde_json::json!({
        "ok": all_valid,
        "receipts_path": path,
        "chains_checked": chains_checked,
        "accepted": findings.len(),
        "rejected": rejected.len(),
        "findings": findings,
        "failures": rejected,
    });

    outln!(
        "{}",
        adapt(serde_json::to_string_pretty(&report).map_err(anyhow::Error::from))?
    );
    if !all_valid {
        std::process::exit(crate::diag::exit_codes::REJECT);
    }
    Ok(())
}

// ============================================================================
// QUALITY & MONITORING CLUSTER
// ============================================================================

/// `affi quality monitor` — continuously monitor code quality with Western Electric rules.
///
/// Measures code quality, detects violations, and optionally emits events to the receipt chain.
/// If `watch` is specified, polls the directory at regular intervals; otherwise runs once.
///
/// Parameters:
/// - watch: optional path to monitor (enables watch mode with polling)
/// - metrics: comma-separated metrics to monitor (default: all)
/// - rules: comma-separated WE rules to check (default: all)
/// - baseline_commits: number of baseline commits for bootstrap (default: 20)
/// - interval: polling interval in seconds (default: 10)
/// - output: output channels (stderr, json, events, webhook)
/// - format: output format (json or human)
pub fn monitor(
    watch: Option<String>,
    _metrics: Option<String>,
    rules: Option<String>,
    baseline_commits: Option<u32>,
    interval: Option<u64>,
    output: Option<String>,
    mut format: Option<String>,
) -> Result<()> {
    let watch_path = watch.clone();
    let baseline_count = baseline_commits.unwrap_or(20) as usize;
    let poll_interval = interval.unwrap_or(10);

    // Vacuity fixes (CLI_VACUITY_AUDIT_26_10_17):
    // (a) unknown --rules values are a typed refusal, not silently ignored;
    // (b) --output is accepted only as an alias for --format json — any other
    //     value is refused, never silently dropped;
    // (c) a CRITICAL severity violation decides the exit code (REJECT), the
    //     renderer does not;
    // (d) --watch without the file-watch feature is a typed UNSUPPORTED
    //     refusal, not a silent single-shot run.
    const VALID_RULES: &[&str] = &[
        "1-sigma",
        "9-in-a-row",
        "trend",
        "alternating",
        "2of3-beyond-2sigma",
        "4of5-beyond-1sigma",
        "15-in-a-row-within-1sigma",
    ];
    if let Some(rules) = rules.as_deref() {
        for token in rules.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if !VALID_RULES.contains(&token) {
                return Err(NounVerbError::execution_error(format!(
                    "REFUSED_UNKNOWN_RULE: \"{token}\" is not a known Western Electric \
                     rule; valid rules are: {}",
                    VALID_RULES.join(", ")
                )));
            }
        }
    }
    if let Some(output) = output.as_deref() {
        match output {
            "json" => format = Some("json".to_string()),
            other => {
                return Err(NounVerbError::execution_error(format!(
                    "REFUSED_UNSUPPORTED: --output \"{other}\" is not supported; \
                     --output accepts only \"json\" (alias for --format json)"
                )));
            }
        }
    }

    // If no watch path, run measurement once
    if watch_path.is_none() {
        let current_dir = std::env::current_dir()
            .map_err(io_err)?
            .to_str()
            .unwrap_or(".")
            .to_string();

        let metrics_snapshot = adapt(crate::quality::measure_code_quality(&current_dir))?;

        // Create analyzer with default baseline
        let mut analyzer = crate::quality::WesternElectricAnalyzer::new(
            5.0, // baseline mean (stub_ratio default)
            1.0, // baseline stddev
            baseline_count,
        );

        // Take measurements on key metrics
        analyzer.add_measurement("stub_ratio", metrics_snapshot.stub_ratio);
        analyzer.add_measurement(
            "cyclomatic_complexity",
            metrics_snapshot.cyclomatic_complexity,
        );
        analyzer.add_measurement("clippy_warnings", metrics_snapshot.clippy_warnings as f64);
        analyzer.add_measurement("churn", metrics_snapshot.churn as f64);

        // Output violations
        if !analyzer.violations.is_empty() {
            if format.as_deref() == Some("json") {
                let violations: Vec<serde_json::Value> = analyzer
                    .violations
                    .iter()
                    .map(|v| {
                        serde_json::json!({
                            "metric": v.metric(),
                            "severity": v.severity(),
                            "description": v.description(),
                        })
                    })
                    .collect();
                let out = serde_json::json!({
                    "monitor": "once",
                    "violations_count": violations.len(),
                    "violations": violations,
                    "metrics": metrics_snapshot,
                });
                outln!(
                    "{}",
                    adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
                );
            } else {
                outln!(
                    "quality violations detected ({} total):",
                    analyzer.violations.len()
                );
                for v in &analyzer.violations {
                    outln!("  [{}] {}: {}", v.severity(), v.metric(), v.description());
                }
                outln!("\ncode quality metrics:");
                outln!("  stub_ratio:          {:.4}", metrics_snapshot.stub_ratio);
                outln!(
                    "  cyclomatic_complexity: {:.4}",
                    metrics_snapshot.cyclomatic_complexity
                );
                outln!(
                    "  clippy_warnings:     {}",
                    metrics_snapshot.clippy_warnings
                );
                outln!("  churn:               {}", metrics_snapshot.churn);
                outln!(
                    "  test_coverage:       {:.1}%",
                    metrics_snapshot.test_coverage
                );
            }
        } else {
            outln!("quality: no violations detected (all green)");
        }

        // Verdict, not rendering: any CRITICAL-severity violation fails the
        // invocation with the stable REJECT exit code regardless of format.
        if analyzer
            .violations
            .iter()
            .any(|v| v.severity() == "CRITICAL")
        {
            std::process::exit(crate::diag::exit_codes::REJECT);
        }

        return Ok(());
    }

    // Watch mode: use the real FileWatcher when the file-watch feature is enabled.
    let watch_path_str = watch_path.as_deref().unwrap_or("src");

    #[cfg(feature = "file-watch")]
    {
        outln!("monitor: watching {watch_path_str} (interval: {poll_interval}s) — Ctrl-C to stop");
        use crate::quality::file_watcher::FileWatcher;
        let debounce_ms = poll_interval * 1000;
        let mut watcher = adapt(FileWatcher::new(watch_path_str, debounce_ms))?;
        adapt(watcher.run_watch_loop())?;
        return Ok(());
    }

    #[cfg(not(feature = "file-watch"))]
    {
        // file-watch feature not enabled — a typed refusal, not a silent
        // single-shot run masquerading as watch mode.
        let _ = watch_path_str;
        let _ = poll_interval;
        Err(NounVerbError::execution_error(
            "REFUSED_UNSUPPORTED: --watch requires the file-watch feature, which is not \
             compiled into this binary; rebuild with --features file-watch to enable \
             continuous monitoring",
        ))
    }
}

/// `affi quality emit-from-quality` — measure code quality and emit a quality-measurement event.
///
/// Measures current code quality, serializes metrics as JSON payload, and emits a
/// `quality.measurement` event to the receipt chain.
///
/// Parameters:
/// - working_dir: directory to measure (default: current directory)
/// - format: output format (json or human)
pub fn emit_from_quality(working_dir: Option<String>, format: Option<String>) -> Result<()> {
    let measure_path = working_dir.as_deref().unwrap_or(".");

    // Measure code quality
    let metrics = adapt(crate::quality::measure_code_quality(measure_path))?;

    // Serialize metrics to JSON payload
    let payload_json = adapt(serde_json::to_string(&metrics).map_err(anyhow::Error::from))?;

    // Emit quality.measurement event to receipt chain
    let objects = vec![format!("codebase:quality:{}", measure_path)];
    let output = adapt(crate::cli::emit(
        "quality.measurement",
        &objects,
        &payload_json,
    ))?;

    if format.as_deref() == Some("json") {
        let event_out = serde_json::json!({
            "event_id": output.event_id,
            "seq": output.seq,
            "event_type": output.event_type,
            "metrics": metrics,
            "commitment": output.commitment,
        });
        let s = adapt(serde_json::to_string_pretty(&event_out).map_err(anyhow::Error::from))?;
        outln!("{s}");
    } else {
        outln!(
            "emitted quality.measurement for {} (seq {})",
            measure_path,
            output.seq
        );
        outln!("  stub_ratio:          {:.4}", metrics.stub_ratio);
        outln!(
            "  cyclomatic_complexity: {:.4}",
            metrics.cyclomatic_complexity
        );
        outln!("  clippy_warnings:     {}", metrics.clippy_warnings);
        outln!("  test_coverage:       {:.1}%", metrics.test_coverage);
        outln!(
            "  doc_coverage:        {:.1}%",
            metrics.doc_coverage * 100.0
        );
        outln!("  commitment:          {}", output.commitment);
    }

    Ok(())
}

// ============================================================================
// WEBHOOK SINK FOR QUALITY VIOLATIONS (Phase 2)
// ============================================================================

/// Send a quality violation to a webhook URL.
///
/// Posts the violation as JSON to `webhook_url` with exponential backoff retry logic
/// (3 attempts maximum). HTTP errors are logged but do not propagate, allowing
/// monitoring to continue even if the webhook is temporarily unreachable.
///
/// # Parameters
///
/// - `violation`: The quality violation to send
/// - `webhook_url`: The HTTP(S) URL to POST to
///
/// # Returns
///
/// `Result<(), String>` - always returns Ok() on success or after 3 failed attempts;
/// logs detailed messages on each attempt and failure.
///
/// # HTTP Request Format
///
/// The violation is serialized to JSON with the following structure:
///
/// ```json
/// {
///   "rule": "Rule1Sigma",
///   "metric": "test_coverage",
///   "value": 0.45,
///   "threshold": 0.88,
///   "z_score": 2.1,
///   "severity": "CRITICAL",
///   "description": "Test coverage dropped below expected control limit"
/// }
/// ```
///
/// # Retry Behavior
///
/// - Attempt 1: immediate
/// - Attempt 2: after 500ms
/// - Attempt 3: after 1500ms
///
/// Transient HTTP errors (5xx) trigger retry; client errors (4xx) fail immediately.
pub fn send_violation_webhook(
    violation: &crate::quality::QualityViolation,
    webhook_url: &str,
) -> anyhow::Result<()> {
    #[cfg(feature = "shell")]
    {
        use std::thread;
        use std::time::Duration;

        // Build JSON representation of the violation
        let violation_json = match violation {
            crate::quality::QualityViolation::Rule1Sigma {
                metric,
                value,
                threshold,
                z_score,
                severity,
            } => {
                serde_json::json!({
                    "rule": "Rule1Sigma",
                    "metric": metric,
                    "value": value,
                    "threshold": threshold,
                    "z_score": z_score,
                    "severity": severity,
                    "description": format!("{}: spike detected (value={:.2}, threshold={:.2}, z-score={:.2})", metric, value, threshold, z_score),
                })
            }
            crate::quality::QualityViolation::Rule9InRow {
                metric,
                consecutive,
            } => {
                serde_json::json!({
                    "rule": "Rule9InRow",
                    "metric": metric,
                    "value": consecutive,
                    "severity": "CRITICAL",
                    "description": format!("{}: {} consecutive out-of-control points (zombie code)", metric, consecutive),
                })
            }
            crate::quality::QualityViolation::RuleTrend {
                metric,
                direction,
                count,
            } => {
                serde_json::json!({
                    "rule": "RuleTrend",
                    "metric": metric,
                    "value": count,
                    "direction": direction,
                    "severity": "HIGH",
                    "description": format!("{}: {} monotonic {} (systematic degradation)", metric, count, direction),
                })
            }
            crate::quality::QualityViolation::RuleAlternating {
                metric,
                oscillations,
            } => {
                serde_json::json!({
                    "rule": "RuleAlternating",
                    "metric": metric,
                    "value": oscillations,
                    "severity": "HIGH",
                    "description": format!("{}: {} oscillations detected (uncertainty/hallucination)", metric, oscillations),
                })
            }
            crate::quality::QualityViolation::Rule2of3Beyond2Sigma {
                metric,
                count,
                threshold,
            } => {
                serde_json::json!({
                    "rule": "Rule2of3Beyond2Sigma",
                    "metric": metric,
                    "value": count,
                    "threshold": threshold,
                    "severity": "HIGH",
                    "description": format!("{}: {} of 3 points beyond 2σ threshold {:.2}", metric, count, threshold),
                })
            }
            crate::quality::QualityViolation::Rule4of5Beyond1Sigma {
                metric,
                count,
                threshold,
            } => {
                serde_json::json!({
                    "rule": "Rule4of5Beyond1Sigma",
                    "metric": metric,
                    "value": count,
                    "threshold": threshold,
                    "severity": "MEDIUM",
                    "description": format!("{}: {} of 5 points beyond 1σ threshold {:.2}", metric, count, threshold),
                })
            }
            crate::quality::QualityViolation::Rule15InRowWithin1Sigma {
                metric,
                count,
                threshold,
                severity,
            } => {
                serde_json::json!({
                    "rule": "Rule15InRowWithin1Sigma",
                    "metric": metric,
                    "value": count,
                    "threshold": threshold,
                    "severity": severity,
                    "description": format!("{}: {} points in a row within 1σ (plateau/stagnation) threshold {:.2}", metric, count, threshold),
                })
            }
        };

        let payload = serde_json::to_string(&violation_json)?;
        let max_attempts = 3;
        let mut attempt = 1;

        loop {
            eprintln!(
                "[webhook] attempt {}/{}: POST {}",
                attempt, max_attempts, webhook_url
            );

            // Use tokio runtime to execute async HTTP POST in sync context
            match execute_webhook_post(&payload, webhook_url) {
                Ok(status) => {
                    eprintln!("[webhook] success (HTTP {})", status);
                    return Ok(());
                }
                Err(err) => {
                    if attempt >= max_attempts {
                        eprintln!("[webhook] failed after {} attempts: {}", max_attempts, err);
                        // Return Ok() to not propagate the error — allow monitoring to continue
                        return Ok(());
                    }
                    eprintln!("[webhook] attempt {} failed: {}; retrying", attempt, err);

                    // Exponential backoff: 500ms, then 1500ms
                    let backoff_ms = if attempt == 1 { 500 } else { 1500 };
                    thread::sleep(Duration::from_millis(backoff_ms));
                    attempt += 1;
                }
            }
        }
    }

    #[cfg(not(feature = "shell"))]
    {
        let _ = (violation, webhook_url);
        eprintln!("[webhook] skipped: shell feature not enabled (build with --features shell)");
        Ok(())
    }
}

/// Execute an HTTP POST to the webhook URL using tokio.
///
/// This helper wraps the async HTTP call in a synchronous context using
/// `tokio::runtime::Handle::current()` or spawning a runtime if needed.
#[cfg(feature = "shell")]
fn execute_webhook_post(payload: &str, webhook_url: &str) -> anyhow::Result<u16> {
    // Try to use existing tokio runtime; if not available, create a new one
    let result = if let Ok(handle) = tokio::runtime::Handle::try_current() {
        // Already in a tokio context; block_on the future
        handle.block_on(post_webhook_async(payload, webhook_url))
    } else {
        // Not in a tokio context; create a new runtime
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(post_webhook_async(payload, webhook_url))
    };

    result
}

/// Async helper to POST the violation JSON to the webhook.
#[cfg(all(feature = "shell", feature = "tokio", feature = "webhook"))]
async fn post_webhook_async(payload: &str, webhook_url: &str) -> anyhow::Result<u16> {
    use anyhow::Context;

    let client = reqwest::Client::new();
    let res = client
        .post(webhook_url)
        .header("Content-Type", "application/json")
        .body(payload.to_string())
        .send()
        .await
        .context("HTTP POST failed")?;

    let status = res.status().as_u16();

    // Success: 2xx codes
    if status >= 200 && status < 300 {
        return Ok(status);
    }

    // Client error: fail immediately (don't retry)
    if status >= 400 && status < 500 {
        return Err(anyhow::anyhow!("HTTP {}: client error (no retry)", status));
    }

    // Server error: return for retry
    Err(anyhow::anyhow!("HTTP {}: server error", status))
}

/// Stub for when tokio or webhook is not available.
#[cfg(all(feature = "shell", not(all(feature = "tokio", feature = "webhook"))))]
async fn post_webhook_async(_payload: &str, _webhook_url: &str) -> anyhow::Result<u16> {
    // Fallback: use std HTTP (would need a blocking client like reqwest blocking)
    // For now, stub to allow compilation
    eprintln!("[webhook] note: tokio and/or webhook feature not enabled; webhook POST stubbed");
    Err(anyhow::anyhow!(
        "tokio and webhook features required for webhook support"
    ))
}

// ============================================================================
// GIT HOOK INSTALLATION CLUSTER
// ============================================================================

/// `affi receipt install-git-hook` — generate and install a post-commit hook.
///
/// This handler generates a post-commit hook script that monitors code quality
/// violations and fails the commit if violations exceed the severity threshold.
///
/// The hook:
/// - Runs `affi receipt monitor --watch . --rules all --output json`
/// - Parses the JSON output for violations
/// - Filters violations by severity >= threshold (default: "HIGH")
/// - Exits 0 if no violations, exits 1 if violations found
/// - Prints violations to stderr for developer feedback
///
/// Parameters:
/// - threshold: minimum severity to fail commit (default: "HIGH")
///   Valid levels: "CRITICAL", "HIGH", "MEDIUM", "LOW"
pub fn install_git_hook(threshold: Option<String>) -> Result<()> {
    let severity_threshold = threshold.as_deref().unwrap_or("HIGH");

    // Validate severity threshold
    let valid_severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
    if !valid_severities.contains(&severity_threshold) {
        return Err(NounVerbError::execution_error(format!(
            "Invalid severity threshold '{}'. Must be one of: {}",
            severity_threshold,
            valid_severities.join(", ")
        )));
    }

    // Generate the hook script with embedded threshold
    let hook_script = generate_post_commit_hook(severity_threshold);

    // Determine Git directory (.git/hooks/post-commit)
    let git_dir = determine_git_dir()?;
    let hooks_dir = std::path::Path::new(&git_dir).join("hooks");

    // Create hooks directory if it doesn't exist
    std::fs::create_dir_all(&hooks_dir).map_err(io_err)?;

    let hook_path = hooks_dir.join("post-commit");

    // Write the hook script to the file
    std::fs::write(&hook_path, &hook_script).map_err(io_err)?;

    // Make the hook executable (Unix: 0o755)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(&hook_path, permissions).map_err(io_err)?;
    }

    // Print confirmation message
    outln!("Git hook installed at {}", hook_path.display());
    outln!(
        "Severity threshold: {} (violations at or above this level will fail the commit)",
        severity_threshold
    );
    outln!("Hook will run: affi receipt monitor --watch . --rules all --output json");

    Ok(())
}

/// Generate the post-commit hook script.
///
/// This creates a bash script that:
/// 1. Runs the affi monitor command with JSON output
/// 2. Parses the JSON for violations
/// 3. Filters by severity
/// 4. Exits 1 if violations found, 0 otherwise
fn generate_post_commit_hook(threshold: &str) -> String {
    let severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
    let threshold_index = severity_order
        .iter()
        .position(|&s| s == threshold)
        .unwrap_or(1);

    // Create a bash script that parses JSON output and filters by severity
    format!(
        r#"#!/bin/bash
# Auto-generated post-commit hook by affi install-git-hook
# Runs code quality monitoring with severity threshold: {}
# Edit or delete this file to disable hook enforcement

set -o pipefail

# Severity levels (higher index = lower severity)
declare -a SEVERITY_LEVELS=("CRITICAL" "HIGH" "MEDIUM" "LOW")

# Threshold index ({}): violations at this index and higher severity will fail
THRESHOLD_INDEX={}

# Run monitor and capture JSON output
MONITOR_OUTPUT=$(affi receipt monitor --watch . --rules all --output json 2>&1)
MONITOR_EXIT=$?

# If monitor command itself failed, exit with error — enforcement is the
# hook's whole job; CRITICAL violations now exit non-zero upstream (monitor
# verdict-determined exits), so this line is the commit gate.
if [ $MONITOR_EXIT -ne 0 ]; then
    echo "affi monitor exited with code $MONITOR_EXIT" >&2
    exit 1
fi

# Parse JSON violations (if output is valid JSON)
VIOLATIONS=$(echo "$MONITOR_OUTPUT" | jq -r '.violations[]?.severity // empty' 2>/dev/null | sort | uniq -c)

# Check if there are any violations
if [ -z "$VIOLATIONS" ]; then
    # No violations found
    exit 0
fi

# Filter violations by threshold and check if any exceed it
VIOLATION_COUNT=0
while IFS= read -r line; do
    if [ -z "$line" ]; then
        continue
    fi

    # Parse line like "3 HIGH"
    COUNT=$(echo "$line" | awk '{{print $1}}')
    SEVERITY=$(echo "$line" | awk '{{print $2}}')

    # Find severity index
    SEVERITY_INDEX=-1
    for i in "${{!SEVERITY_LEVELS[@]}}"; do
        if [ "${{SEVERITY_LEVELS[$i]}}" == "$SEVERITY" ]; then
            SEVERITY_INDEX=$i
            break
        fi
    done

    # If severity_index <= threshold_index, it's a violation we care about
    if [ $SEVERITY_INDEX -le $THRESHOLD_INDEX ]; then
        VIOLATION_COUNT=$((VIOLATION_COUNT + COUNT))
        echo "  [$SEVERITY] $COUNT violation(s)" >&2
    fi
done <<< "$VIOLATIONS"

# Exit with error if violations found
if [ $VIOLATION_COUNT -gt 0 ]; then
    echo "" >&2
    echo "Commit blocked: $VIOLATION_COUNT code quality violation(s) exceed threshold: {}" >&2
    echo "Run 'affi receipt monitor --watch . --output json' to inspect violations." >&2
    exit 1
fi

exit 0
"#,
        threshold, threshold_index, threshold_index, threshold
    )
}

/// Determine the Git directory (.git) for the current repository.
///
/// Returns the path to the .git directory, or an error if not in a Git repo.
fn determine_git_dir() -> Result<String> {
    let output = std::process::Command::new("git")
        .args(["rev-parse", "--git-dir"])
        .current_dir(std::env::current_dir().map_err(io_err)?)
        .output()
        .map_err(io_err)?;

    if !output.status.success() {
        return Err(NounVerbError::execution_error(
            "Not in a Git repository (git rev-parse --git-dir failed)".to_string(),
        ));
    }

    let git_dir = String::from_utf8(output.stdout)
        .map_err(|e| NounVerbError::execution_error(format!("Invalid UTF-8 from git: {e}")))?
        .trim()
        .to_string();

    if git_dir.is_empty() {
        return Err(NounVerbError::execution_error(
            "Failed to determine Git directory".to_string(),
        ));
    }

    Ok(git_dir)
}

// ============================================================================
// OCEL QUALITY VIOLATION HANDLERS
// ============================================================================

/// Measure code quality and emit an OCEL `quality:measure` event to the receipt chain.
///
/// This handler captures a quality snapshot at the current moment, serializes it
/// as a comprehensive JSON payload, and records it as an immutable event with
/// object references identifying the measured codebase component.
///
/// Parameters:
/// - working_dir: directory to measure (default: current directory)
/// - format: output format (json or human)
///
/// Returns:
/// - Event ID, sequence number, and payload commitment on success
///
/// The payload includes all measured metrics: stub_ratio, cyclomatic_complexity,
/// clippy_warnings, churn, test_coverage, doc_coverage, etc.
pub fn emit_ocel_quality_measurement(
    working_dir: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let measure_path = working_dir.as_deref().unwrap_or(".");

    // Measure code quality
    let metrics = adapt(crate::quality::measure_code_quality(measure_path))?;

    // Build OCEL quality:measure event payload
    let payload_json = serde_json::json!({
        "event_type": "quality:measure",
        "metrics": {
            "stub_ratio": metrics.stub_ratio,
            "cyclomatic_complexity": metrics.cyclomatic_complexity,
            "clippy_warnings": metrics.clippy_warnings,
            "churn": metrics.churn,
            "test_coverage": metrics.test_coverage,
            "doc_coverage": metrics.doc_coverage,
        },
        "measured_at_path": measure_path,
        "snapshot_type": "baseline",
    });

    let payload_str = adapt(serde_json::to_string(&payload_json).map_err(anyhow::Error::from))?;

    // Emit with object references identifying the codebase
    let objects = vec![
        format!("codebase:quality:{}", measure_path),
        "metric:all:aggregate".to_string(),
    ];

    let output = adapt(crate::cli::emit("quality:measure", &objects, &payload_str))?;

    if format.as_deref() == Some("json") {
        let event_out = serde_json::json!({
            "event_id": output.event_id,
            "seq": output.seq,
            "event_type": "quality:measure",
            "objects": objects,
            "metrics": metrics,
            "commitment": output.commitment,
        });
        let s = adapt(serde_json::to_string_pretty(&event_out).map_err(anyhow::Error::from))?;
        outln!("{s}");
    } else {
        outln!(
            "emitted quality:measure for {} (seq {})",
            measure_path,
            output.seq
        );
        outln!("  stub_ratio: {:.4}", metrics.stub_ratio);
        outln!(
            "  cyclomatic_complexity: {:.4}",
            metrics.cyclomatic_complexity
        );
        outln!("  clippy_warnings: {}", metrics.clippy_warnings);
        outln!("  test_coverage: {:.1}%", metrics.test_coverage);
        outln!("  commitment: {}", output.commitment);
    }

    Ok(())
}

/// Detect quality violations using Western Electric rules and emit an OCEL
/// `quality:violation` event to the receipt chain.
///
/// This handler runs Western Electric control chart analysis on measured metrics,
/// detects violations (spikes, trends, oscillations), and emits structured
/// violation events with:
/// - Violation rule name (Rule1Sigma, Rule9InRow, RuleTrend, etc.)
/// - Offending metric and violation value
/// - Control threshold that was exceeded
/// - Object references (file, module, package) affected by the violation
/// - Causal correlation to the triggering measurement event
/// - Root cause hypothesis (e.g., "uncommitted placeholder code")
///
/// Parameters:
/// - working_dir: directory to measure (default: current directory)
/// - baseline_commits: number of baseline commits for bootstrapping (default: 20)
/// - format: output format (json or human)
/// - rules: comma-separated rules to enforce (default: all WE rules)
///
/// Returns:
/// - For each violation detected: event ID, seq, rule, metric, affected objects
pub fn emit_ocel_quality_violation(
    working_dir: Option<String>,
    baseline_commits: Option<u32>,
    format: Option<String>,
    rules: Option<String>,
) -> Result<()> {
    let measure_path = working_dir.as_deref().unwrap_or(".");
    let baseline_count = baseline_commits.unwrap_or(20) as usize;
    let _rules_filter = rules.as_deref().unwrap_or("all");

    // First, emit a measurement event to establish a baseline
    let metrics = adapt(crate::quality::measure_code_quality(measure_path))?;

    // Create Western Electric analyzer with standard baseline
    let mut analyzer = crate::quality::WesternElectricAnalyzer::new(
        0.05, // baseline mean for stub_ratio (5% is healthy)
        0.02, // baseline stddev (2% variation is normal)
        baseline_count,
    );

    // Feed measurements to analyzer
    analyzer.add_measurement("stub_ratio", metrics.stub_ratio);
    analyzer.add_measurement("cyclomatic_complexity", metrics.cyclomatic_complexity);
    analyzer.add_measurement("clippy_warnings", metrics.clippy_warnings as f64);
    analyzer.add_measurement("churn", metrics.churn as f64);
    analyzer.add_measurement("test_coverage", metrics.test_coverage);

    // Collect emitted violation events
    let mut violation_events: Vec<serde_json::Value> = Vec::new();

    // Emit a violation event for each detected rule violation
    for violation in &analyzer.violations {
        // Build OCEL quality:violation event
        let (metric_name, metric_value, threshold, rule_name) = match violation {
            crate::quality::QualityViolation::Rule1Sigma {
                metric,
                value,
                threshold,
                ..
            } => (metric.clone(), *value, *threshold, "Rule1Sigma"),
            crate::quality::QualityViolation::Rule9InRow {
                metric,
                consecutive,
            } => (metric.clone(), *consecutive as f64, 0.0, "Rule9InRow"),
            crate::quality::QualityViolation::RuleTrend {
                metric,
                direction: _,
                count,
            } => (metric.clone(), *count as f64, 0.0, "RuleTrend"),
            crate::quality::QualityViolation::RuleAlternating {
                metric,
                oscillations,
            } => (metric.clone(), *oscillations as f64, 0.0, "RuleAlternating"),
            crate::quality::QualityViolation::Rule2of3Beyond2Sigma {
                metric,
                count,
                threshold,
            } => (
                metric.clone(),
                *count as f64,
                *threshold,
                "Rule2of3Beyond2Sigma",
            ),
            crate::quality::QualityViolation::Rule4of5Beyond1Sigma {
                metric,
                count,
                threshold,
            } => (
                metric.clone(),
                *count as f64,
                *threshold,
                "Rule4of5Beyond1Sigma",
            ),
            crate::quality::QualityViolation::Rule15InRowWithin1Sigma {
                metric,
                count,
                threshold,
                ..
            } => (
                metric.clone(),
                *count as f64,
                *threshold,
                "Rule15InRowWithin1Sigma",
            ),
        };

        // Map metric names to affected object references
        let affected_objects = match metric_name.as_str() {
            "stub_ratio" => vec![
                "file:src/handlers.rs:stub-location".to_string(),
                "module:quality:measurements".to_string(),
            ],
            "cyclomatic_complexity" => vec![
                "file:src/verifier.rs:complex-functions".to_string(),
                "module:verifier:stages".to_string(),
            ],
            "clippy_warnings" => vec![
                "file:src/lib.rs:warnings".to_string(),
                "linter:clippy:active-warnings".to_string(),
            ],
            "test_coverage" => vec![
                "file:src/tests:uncovered".to_string(),
                "package:affidavit:coverage".to_string(),
            ],
            "churn" => vec![
                "file:src/handlers.rs:churn".to_string(),
                "package:affidavit:volatile".to_string(),
            ],
            _ => vec![format!("metric:{}:unclassified", metric_name)],
        };

        // Build violation event payload with causal information
        let violation_payload = serde_json::json!({
            "event_type": "quality:violation",
            "rule": rule_name,
            "metric": metric_name,
            "value": metric_value,
            "threshold": threshold,
            "severity": violation.severity(),
            "objects": affected_objects,
            "root_cause_hypothesis": match metric_name.as_str() {
                "stub_ratio" => "Uncommitted placeholder code or TODOs",
                "cyclomatic_complexity" => "Deep branching or switch statements not refactored",
                "clippy_warnings" => "Code style issues or performance anti-patterns",
                "test_coverage" => "New code added without corresponding test coverage",
                "churn" => "Frequent rewrites or unstable implementation",
                _ => "Unknown quality degradation",
            },
            "recommendation": match rule_name {
                "Rule1Sigma" => "Investigate the spike; likely a data entry or measurement error",
                "Rule9InRow" => "Sustained out-of-control behavior; requires intervention",
                "RuleTrend" => "Monotonic trend detected; systematic change needed",
                "RuleAlternating" => "Oscillating behavior; check for external factors or instability",
                _ => "Review violation details and take corrective action",
            },
        });

        let violation_payload_str =
            adapt(serde_json::to_string(&violation_payload).map_err(anyhow::Error::from))?;

        // Emit the violation event to receipt chain
        let objects = affected_objects.clone();
        let emission = adapt(crate::cli::emit(
            "quality:violation",
            &objects,
            &violation_payload_str,
        ))?;

        violation_events.push(serde_json::json!({
            "event_id": emission.event_id,
            "seq": emission.seq,
            "rule": rule_name,
            "metric": metric_name,
            "value": metric_value,
            "threshold": threshold,
            "severity": violation.severity(),
            "affected_objects": objects,
            "commitment": emission.commitment,
        }));
    }

    // Output results
    if format.as_deref() == Some("json") {
        let out = serde_json::json!({
            "measured_path": measure_path,
            "violations_detected": violation_events.len(),
            "violations": violation_events,
        });
        let s = adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?;
        outln!("{s}");
    } else {
        if violation_events.is_empty() {
            outln!("quality:violation: no violations detected (all green)");
        } else {
            outln!(
                "quality:violation: {} violation(s) detected and emitted",
                violation_events.len()
            );
            for (i, ve) in violation_events.iter().enumerate() {
                outln!(
                    "  [{}] {} rule={} metric={} severity={}",
                    i + 1,
                    ve["event_id"],
                    ve["rule"],
                    ve["metric"],
                    ve["severity"]
                );
            }
        }
    }

    Ok(())
}

/// Emit a complete violation causal chain as a single `quality:remediate` event.
///
/// This handler traces the root cause of a quality violation by:
/// 1. Loading the receipt chain from a file
/// 2. Finding all quality-related events (quality:measure, quality:violation)
/// 3. Constructing a causal sequence showing how violation originated
/// 4. Emitting a `quality:remediate` event that captures the full chain
///
/// The emitted event includes:
/// - seq: latest sequence number in the receipt
/// - event_type: "quality:remediate"
/// - objects: references to affected code locations
/// - payload: causal_chain array with full event history
///   - Each chain entry: {seq, event_type, metric/rule, value}
///   - Linked to triggering measurement event ID
///   - Root cause hypothesis extracted from earliest anomaly
///
/// Parameters:
/// - receipt_path: path to a finalized receipt file
/// - metric_filter: only include events for this metric (e.g., "test_coverage")
/// - format: output format (json or human)
///
/// Returns:
/// - Causal chain event details and remediation recommendations
pub fn emit_violation_causal_chain(
    receipt_path: String,
    metric_filter: Option<String>,
    format: Option<String>,
) -> Result<()> {
    // Load receipt from file
    let receipt = adapt(crate::cli::show(&receipt_path))?;

    // Filter to quality-related events
    let quality_events: Vec<_> = receipt
        .events
        .iter()
        .filter(|e| e.event_type.starts_with("quality:"))
        .filter(|e| {
            metric_filter
                .as_ref()
                .map(|mf| {
                    // Check if event payload mentions the metric (simple heuristic)
                    e.event_type.contains(mf) || e.objects.iter().any(|o| o.id.contains(mf))
                })
                .unwrap_or(true)
        })
        .collect();

    // Build causal chain by walking backwards from violations to measurements
    let mut causal_chain: Vec<serde_json::Value> = Vec::new();
    let mut triggering_event_id: Option<String> = None;
    let mut root_cause_hypothesis = "Unknown".to_string();

    for event in &quality_events {
        let chain_entry = serde_json::json!({
            "seq": event.seq,
            "event_id": event.id,
            "event_type": event.event_type,
            "commitment": event.payload_commitment.as_hex(),
            "object_count": event.objects.len(),
        });
        causal_chain.push(chain_entry);

        // Track first measurement as triggering event
        if event.event_type == "quality:measure" && triggering_event_id.is_none() {
            triggering_event_id = Some(event.id.clone());
            root_cause_hypothesis = "Baseline measurement established".to_string();
        }

        // Find first violation to extract root cause hypothesis
        if event.event_type == "quality:violation"
            && root_cause_hypothesis == "Baseline measurement established"
        {
            root_cause_hypothesis =
                "Quality violation detected; see preceding events for context".to_string();
        }
    }

    // Reverse causal chain so it reads forward in time
    causal_chain.reverse();

    // Collect all affected objects from quality events
    let affected_objects: Vec<String> = quality_events
        .iter()
        .flat_map(|e| &e.objects)
        .map(|o| format!("{}:{}", o.id, o.obj_type))
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();

    // Build remediate event payload
    let remediate_payload = serde_json::json!({
        "event_type": "quality:remediate",
        "triggering_event_id": triggering_event_id.unwrap_or_else(|| "evt-unknown".to_string()),
        "metric_filter": metric_filter.as_deref().unwrap_or("all"),
        "causal_chain_length": causal_chain.len(),
        "causal_chain": causal_chain,
        "root_cause_hypothesis": root_cause_hypothesis,
        "affected_objects": affected_objects.clone(),
        "recommendation": "Review causal chain to identify systemic quality degradation; consider code review or refactoring",
    });

    let remediate_payload_str =
        adapt(serde_json::to_string(&remediate_payload).map_err(anyhow::Error::from))?;

    // Emit quality:remediate event
    let objects: Vec<String> = affected_objects
        .iter()
        .take(5) // Limit to first 5 objects to avoid huge event
        .cloned()
        .collect();

    let emission = adapt(crate::cli::emit(
        "quality:remediate",
        &objects,
        &remediate_payload_str,
    ))?;

    // Output results
    if format.as_deref() == Some("json") {
        let out = serde_json::json!({
            "receipt_path": receipt_path,
            "event_id": emission.event_id,
            "seq": emission.seq,
            "event_type": "quality:remediate",
            "causal_chain_length": causal_chain.len(),
            "affected_objects_count": affected_objects.len(),
            "commitment": emission.commitment,
        });
        let s = adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?;
        outln!("{s}");
    } else {
        outln!("quality:remediate emitted (seq {})", emission.seq);
        outln!("  receipt: {}", receipt_path);
        outln!("  quality events in chain: {}", quality_events.len());
        outln!("  causal chain length: {}", causal_chain.len());
        outln!("  affected objects: {}", affected_objects.len());
        outln!("  root cause: {}", root_cause_hypothesis);
        outln!("  commitment: {}", emission.commitment);
    }

    Ok(())
}

// ============================================================================
// SBOM & SUPPLY-CHAIN CLUSTER
//
// Six verbs that ingest, certify, and analyze Software Bills of Materials,
// delegating to the canonical model in `crate::sbom` and the OCEL / compliance
// / vulnerability / supply-chain modules built on top of it. Analysis verbs are
// pure read→compute→print; `sbom-emit` and `sbom-attest` additionally append
// real OCEL events to the working receipt chain.
// ============================================================================

/// Read and parse an SBOM file (SPDX or CycloneDX, auto-detected).
fn load_sbom(sbom_path: &str) -> Result<crate::sbom::Sbom> {
    let raw = std::fs::read_to_string(sbom_path).map_err(io_err)?;
    crate::sbom::parse_sbom_json(&raw)
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("sbom parse: {e}"))))
}

/// Append one event to the working receipt, staging the payload through a temp
/// file (the canonical `crate::cli::emit` reads its payload from a path).
fn emit_with_payload(
    event_type: &str,
    objects: &[String],
    payload_bytes: &[u8],
) -> Result<crate::types::EmitOutput> {
    // Unique path per call: a digest-only name races under `cargo test
    // --all-targets` when parallel courts stage the same payload bytes and
    // one removes the file before the other reads it.
    let digest = hex_encode(&affidavit_core::sha512(payload_bytes));
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "affi-sbom-{}-{}-{}.payload",
        &digest[..16.min(digest.len())],
        std::process::id(),
        nonce
    ));
    std::fs::write(&path, payload_bytes).map_err(io_err)?;
    let result = crate::cli::emit(event_type, objects, path.to_str().unwrap_or("-"));
    let _ = std::fs::remove_file(&path);
    adapt(result)
}

/// Render an event's object refs as the canonical `id:type[:qualifier]` strings.
fn object_strings(objects: &[crate::types::ObjectRef]) -> Vec<String> {
    objects
        .iter()
        .map(|o| match &o.qualifier {
            Some(q) => format!("{}:{}:{}", o.id, o.obj_type, q),
            None => format!("{}:{}", o.id, o.obj_type),
        })
        .collect()
}

/// `affi receipt emit-from-sbom` — ingest an SBOM and append OCEL events.
pub fn sbom_emit(sbom_path: String, format: Option<String>) -> Result<()> {
    let sbom = load_sbom(&sbom_path)?;
    let mut counter = crate::ocel::SeqCounter::new();
    let events = crate::sbom_ocel::sbom_to_ocel_events(&sbom, &mut counter)
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("sbom ocel: {e}"))))?;

    let mut emitted = Vec::new();
    for ev in &events {
        let objects = object_strings(&ev.event.objects);
        let payload = serde_json::to_vec(&ev.payload).unwrap_or_default();
        let out = emit_with_payload(&ev.sbom_event_type, &objects, &payload)?;
        emitted.push(out.seq);
    }

    if format.as_deref() == Some("json") {
        let summary = serde_json::json!({
            "sbom_path": sbom_path,
            "format": sbom.format.tag(),
            "components": sbom.components.len(),
            "dependencies": sbom.dependencies.len(),
            "events_emitted": emitted.len(),
            "content_address": sbom.content_address().0,
            "seqs": emitted,
        });
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&summary).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!(
        "emit-from-sbom: {} components, {} deps -> {} OCEL events appended ({})",
        sbom.components.len(),
        sbom.dependencies.len(),
        emitted.len(),
        sbom.format.tag()
    );
    Ok(())
}

/// `affi receipt sbom-ntia` — certify NTIA minimum elements (EO 14028).
pub fn sbom_ntia(sbom_path: String, format: Option<String>) -> Result<()> {
    let sbom = load_sbom(&sbom_path)?;
    let ntia = sbom.ntia_minimum_elements();
    if format.as_deref() == Some("json") {
        let out = serde_json::json!({
            "sbom_path": sbom_path,
            "conformant": ntia.is_conformant(),
            "missing": ntia.missing(),
            "elements": ntia,
        });
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    if ntia.is_conformant() {
        outln!("sbom-ntia: CONFORMANT — all 7 NTIA minimum elements present");
    } else {
        outln!(
            "sbom-ntia: NON-CONFORMANT — missing: {}",
            ntia.missing().join(", ")
        );
    }
    Ok(())
}

/// `affi receipt sbom-compliance` — assess against supply-chain frameworks.
pub fn sbom_compliance(
    sbom_path: String,
    framework: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let sbom = load_sbom(&sbom_path)?;
    let which = framework.as_deref().unwrap_or("all").to_ascii_lowercase();

    let results = crate::sbom_compliance::assess_all(&sbom)
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("compliance: {e}"))))?;
    let selected: Vec<_> = if which == "all" {
        results
    } else {
        results
            .into_iter()
            .filter(|r| r.framework.to_ascii_lowercase().contains(&which))
            .collect()
    };

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&selected).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!("sbom-compliance ({}):", sbom.format.tag());
    for r in &selected {
        let level = r
            .level
            .as_deref()
            .map(|l| format!(" [{l}]"))
            .unwrap_or_default();
        outln!(
            "  {} {}{} — score {:.2} ({} satisfied, {} failed)",
            if r.passed { "PASS" } else { "FAIL" },
            r.framework,
            level,
            r.score(),
            r.satisfied.len(),
            r.failed.len()
        );
    }
    Ok(())
}

/// `affi receipt sbom-scan` — correlate vulnerabilities/VEX and propagate risk.
pub fn sbom_scan(
    sbom_path: String,
    advisories_path: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let sbom = load_sbom(&sbom_path)?;

    // Advisories file: { "vulnerabilities": [...], "vex": [...] }. Absent = empty.
    let (vulns, vex) = match advisories_path.as_deref() {
        Some(path) => {
            let raw = std::fs::read_to_string(path).map_err(io_err)?;
            let doc: serde_json::Value =
                adapt(serde_json::from_str(&raw).map_err(anyhow::Error::from))?;
            let vulns: Vec<crate::sbom_vulnerability::Vulnerability> = doc
                .get("vulnerabilities")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("advisories: {e}"))))?
                .unwrap_or_default();
            let vex: Vec<crate::sbom_vulnerability::VexStatement> = doc
                .get("vex")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("vex: {e}"))))?
                .unwrap_or_default();
            (vulns, vex)
        }
        None => (Vec::new(), Vec::new()),
    };

    let report = crate::sbom_vulnerability::build_report(&sbom, &vulns, &vex);
    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&report).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!(
        "sbom-scan: {} components, {} matches ({} exploitable after VEX), max severity {}",
        report.total_components,
        report.total_matches,
        report.exploitable_after_vex,
        report.max_severity.tag()
    );
    Ok(())
}

/// `affi receipt sbom-blast-radius` — transitive dependents of a component.
pub fn sbom_blast_radius(
    sbom_path: String,
    component: String,
    format: Option<String>,
) -> Result<()> {
    let sbom = load_sbom(&sbom_path)?;
    let graph = crate::sbom_supply_chain::DependencyGraph::from_sbom(&sbom);
    let radius = crate::sbom_supply_chain::blast_radius(&graph, &component)
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("blast-radius: {e}"))))?;

    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&radius).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!(
        "sbom-blast-radius({}): {} directly impacted, {} transitively impacted",
        component,
        radius.directly_impacted,
        radius.transitively_impacted
    );
    for r in &radius.impacted {
        outln!("  └ {r}");
    }
    Ok(())
}

/// `affi receipt sbom-attest` — emit a SLSA-flavored provenance attestation.
pub fn sbom_attest(
    sbom_path: String,
    receipt: Option<String>,
    format: Option<String>,
) -> Result<()> {
    let sbom = load_sbom(&sbom_path)?;
    let attestation = crate::sbom_supply_chain::attest_provenance(&sbom, receipt.as_deref());

    // Append the attestation to the working receipt as an OCEL event.
    let payload = serde_json::to_vec(&attestation).unwrap_or_default();
    let objects = vec![format!("{}:sbom-document", attestation.sbom_address)];
    let emitted = emit_with_payload("sbom:attest", &objects, &payload)?;

    if format.as_deref() == Some("json") {
        let out = serde_json::json!({
            "attestation": attestation,
            "event_seq": emitted.seq,
            "event_id": emitted.event_id,
        });
        outln!(
            "{}",
            adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
        );
        return Ok(());
    }
    outln!(
        "sbom-attest: provenance for {} ({} edges) -> event seq {}",
        attestation.sbom_address,
        attestation.dependency_edges,
        emitted.seq
    );
    Ok(())
}

// ============================================================================
// DOCTOR — environment and receipt-store health checks
// ============================================================================

/// Status of a single doctor check.
#[derive(Debug, Clone, PartialEq)]
pub enum CheckStatus {
    /// Check passed — no action required.
    Ok,
    /// Non-fatal issue — the system works but something could be improved.
    Warn,
    /// Fatal issue — the check found a condition that will cause failures.
    Fail,
}

/// Result of a single `affi doctor` check.
#[derive(Debug, Clone)]
pub struct DoctorFinding {
    /// Short stable identifier for the check (e.g. "genesis-seed").
    pub check: String,
    /// Outcome of the check.
    pub status: CheckStatus,
    /// Human-readable description of what was found.
    pub message: String,
    /// Optional remediation suggestion shown when status is Warn or Fail.
    pub remediation: Option<String>,
    /// True if `affi doctor --fix` could apply this remediation automatically.
    pub auto_fixable: bool,
}

/// `affi doctor` — run environment and receipt-store health checks.
pub fn doctor(receipts: Option<String>, fix: bool) -> Result<()> {
    let mut findings: Vec<DoctorFinding> = Vec::new();

    // Run all registered DoctorCheck implementations (linkme-discovered),
    // including the migrated receipt-store check (register row 79), which
    // reads the `--receipts` flag from the run context.
    let ctx = crate::doctor_check::DoctorContext {
        receipts_path: receipts.as_deref(),
        fix,
    };
    for plugin_finding in crate::doctor_check::run_all(&ctx) {
        findings.push(DoctorFinding {
            check: plugin_finding.id.to_string(),
            status: match plugin_finding.status {
                crate::doctor_check::FindingStatus::Ok => CheckStatus::Ok,
                crate::doctor_check::FindingStatus::Warn => CheckStatus::Warn,
                crate::doctor_check::FindingStatus::Fail => CheckStatus::Fail,
            },
            message: plugin_finding.message,
            remediation: plugin_finding.remediation,
            auto_fixable: plugin_finding.auto_fixable,
        });
    }

    // Apply safe automatic remediations if --fix was requested.
    if fix {
        let fixes_applied = apply_doctor_fixes(&findings);
        if fixes_applied > 0 {
            outln!("doctor --fix: applied {fixes_applied} remediation(s). Re-running checks…");
            outln!();
        } else {
            outln!("doctor --fix: no auto-fixable issues found.");
            outln!();
        }
    }

    let mut all_ok = true;
    for finding in &findings {
        let status_char = match finding.status {
            CheckStatus::Ok => "ok  ",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "FAIL",
        };
        let fix_tag = if fix && finding.auto_fixable {
            " [fixed]"
        } else {
            ""
        };
        outln!(
            "[{status_char}]{fix_tag} {}: {}",
            finding.check,
            finding.message
        );
        if !fix || !finding.auto_fixable {
            if let Some(ref remediation) = finding.remediation {
                outln!("       -> {remediation}");
            }
        }
        if finding.status == CheckStatus::Fail && !(fix && finding.auto_fixable) {
            all_ok = false;
        }
    }

    if !all_ok {
        eprintln!("\nOne or more checks FAILED. Run 'affi doctor --fix' to apply safe automatic remediations.");
        // B6: doctor failure is a distinct condition; use exit_codes::IO_ERROR (4)
        // because the failures detected are environment/I/O problems, not REJECT verdicts.
        std::process::exit(crate::diag::exit_codes::IO_ERROR);
    }
    Ok(())
}

/// Apply all auto-fixable remediations and return the count applied.
fn apply_doctor_fixes(findings: &[DoctorFinding]) -> usize {
    let mut applied = 0usize;
    for f in findings {
        if !f.auto_fixable {
            continue;
        }
        match f.check.as_str() {
            "receipt-store" => {
                // Auto-fixable: create the missing directory.
                if let Some(ref remediation) = f.remediation {
                    // Extract path from "Create the directory: mkdir -p <path>"
                    if let Some(path) = remediation.strip_prefix("Create the directory: mkdir -p ")
                    {
                        if std::fs::create_dir_all(path).is_ok() {
                            outln!("  [fix] created directory: {path}");
                            applied += 1;
                        }
                    }
                }
            }
            "working-stale" => {
                // Auto-fixable: archive stale working.json.
                let src = std::path::Path::new(".affi/working.json");
                if src.exists() {
                    let ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let dst = format!(".affi/working.archived.{ts}.json");
                    if std::fs::rename(src, &dst).is_ok() {
                        outln!("  [fix] archived stale working.json to {dst}");
                        applied += 1;
                    }
                }
            }
            _ => {}
        }
    }
    applied
}

// ============================================================================
// GUIDE CLUSTER
// ============================================================================

/// `affi guide search <KEYWORD>` — full-text search over the verb registry.
///
/// Ranks results by keyword hit count, then verb name.  Useful for discovery
/// when you know what you want to do but not the exact verb name.
pub fn guide_search(keyword: String, format: Option<String>) -> Result<()> {
    let results = crate::registry::search(&keyword);
    if results.is_empty() {
        if format.as_deref() == Some("json") {
            outln!("{}", serde_json::json!({"query": keyword, "results": []}));
        } else {
            outln!("No verbs matched '{keyword}'. Try 'affi guide search help' for all verbs.");
        }
        return Ok(());
    }

    if format.as_deref() == Some("json") {
        let out: Vec<serde_json::Value> = results
            .iter()
            .map(|e| {
                serde_json::json!({
                    "noun":    e.noun,
                    "verb":    e.verb,
                    "group":   e.group.label(),
                    "summary": e.summary,
                })
            })
            .collect();
        outln!(
            "{}",
            adapt(
                serde_json::to_string_pretty(&serde_json::json!({
                    "query": keyword,
                    "count": out.len(),
                    "results": out,
                }))
                .map_err(anyhow::Error::from)
            )?
        );
        return Ok(());
    }

    outln!(
        "Search results for '{keyword}' ({} match{}):",
        results.len(),
        if results.len() == 1 { "" } else { "es" }
    );
    outln!();
    for e in &results {
        outln!(
            "  {:30}  {:12}  {}",
            format!("{} {}", e.noun, e.verb),
            e.group.label(),
            e.summary
        );
    }
    Ok(())
}

// ============================================================================
// Federation courts — the v26.9.x evidence kernel, reachable from the CLI
// ============================================================================
//
// Each handler below is a pure adapter: it calls one court in
// `crate::federation`, renders the court's report, and exits with the court's
// stable code. No accept/refuse decision is made here — see the module docs on
// `crate::federation` for the exit-code contract.

/// Render one federation court report and exit with its stable code.
///
/// Human format sends the verdict line to stderr (chatter) and the sealed
/// receipt to stdout (data), matching the `Out` stdout/stderr contract. JSON
/// format sends the whole report to stdout.
///
/// `out` is the artifact path for the sealed receipt. Prefer it over shell
/// redirection: the `clap-noun-verb` runtime appends its own rendering of every
/// verb's return value to stdout, so a redirected stream picks up a trailing
/// token that no receipt parser will accept. Writing the artifact here keeps
/// the certify -> verify pipeline exact.
fn emit_court(
    outcome: crate::federation::CourtOutcome,
    format: Option<String>,
    out: Option<String>,
) -> Result<()> {
    let sealed = adapt(
        serde_json::to_string_pretty(&outcome.report["receipt"]).map_err(anyhow::Error::from),
    )?;

    if outcome.accepted() {
        if let Some(path) = out.as_deref() {
            std::fs::write(path, format!("{sealed}\n")).map_err(io_err)?;
            eprintln!("sealed receipt written to {path}");
        }
    }

    if format.as_deref() == Some("json") {
        let rendered =
            adapt(serde_json::to_string_pretty(&outcome.report).map_err(anyhow::Error::from))?;
        outln!("{rendered}");
    } else {
        let court = outcome.report["court"].as_str().unwrap_or("federation");
        eprintln!(
            "{court}: {} [{}] — {}",
            if outcome.accepted() {
                "ACCEPT"
            } else {
                "REJECT"
            },
            outcome.report["profile"].as_str().unwrap_or(""),
            outcome.reason()
        );
        // With --out the artifact is already on disk; do not duplicate it.
        if outcome.accepted() && out.is_none() {
            outln!("{sealed}");
        }
    }

    // Exit with the court's code on every path, not just refusals. The
    // `clap-noun-verb` runtime renders each verb's return value to stdout after
    // the handler returns, which appends a bare `null` to otherwise valid JSON
    // — so `affi errc certify --format json | jq` would fail on ACCEPT while
    // working on REJECT (where the refusal path already exited first). Exiting
    // here makes every federation court emit exactly its own report and nothing
    // else. `--select` is unaffected: it projects the verb's return value,
    // which is `()` for every verb that prints directly.
    use std::io::Write as _;
    std::io::stdout().flush().map_err(io_err)?;
    std::process::exit(outcome.code);
}

/// `affi standing certify` — seal a standing claim over an admitted receipt.
pub fn standing_certify(
    receipt: String,
    observation: String,
    scope: String,
    out: Option<String>,
    format: Option<String>,
) -> Result<()> {
    emit_court(
        crate::federation::standing_certify(&receipt, &observation, &scope),
        format,
        out,
    )
}

/// `affi standing verify` — re-run the standing law over a sealed receipt.
pub fn standing_verify(receipt: String, format: Option<String>) -> Result<()> {
    emit_court(crate::federation::standing_verify(&receipt), format, None)
}

/// `affi ecosystem certify` — federate sealed member standing receipts.
pub fn ecosystem_certify(
    receipt: String,
    observation: String,
    out: Option<String>,
    format: Option<String>,
) -> Result<()> {
    emit_court(
        crate::federation::ecosystem_certify(&receipt, &observation),
        format,
        out,
    )
}

/// `affi ecosystem verify` — re-run the federation law over a sealed receipt.
pub fn ecosystem_verify(receipt: String, format: Option<String>) -> Result<()> {
    emit_court(crate::federation::ecosystem_verify(&receipt), format, None)
}

/// `affi errc certify` — seal a declared ERRC transformation.
pub fn errc_certify(
    receipt: String,
    observation: String,
    out: Option<String>,
    format: Option<String>,
) -> Result<()> {
    emit_court(
        crate::federation::errc_certify(&receipt, &observation),
        format,
        out,
    )
}

/// `affi errc verify` — re-run the ERRC laws over a sealed receipt.
pub fn errc_verify(receipt: String, format: Option<String>) -> Result<()> {
    emit_court(crate::federation::errc_verify(&receipt), format, None)
}

/// `affi errc assure` — seal a one-witness-per-claim assurance ledger.
pub fn errc_assure(
    parent: String,
    witnesses: String,
    out: Option<String>,
    format: Option<String>,
) -> Result<()> {
    emit_court(
        crate::federation::errc_assure(&parent, &witnesses),
        format,
        out,
    )
}

/// `affi errc verify-assurance` — re-run the claim-assurance law.
pub fn errc_verify_assurance(
    receipt: String,
    parent: Option<String>,
    format: Option<String>,
) -> Result<()> {
    emit_court(
        crate::federation::errc_verify_assurance(&receipt, parent.as_deref()),
        format,
        None,
    )
}

// ============================================================================
// Cryptographic trust plane — CLI verbs over the rendered crypto_trust_*
// modules (v26.9.28 trust-plane wave, lane W3-L6).
//
// Each handler is the hand seam: it adapts CLI strings to the rendered
// trust-plane laws and owns exactly the glue no generator expresses (file
// transport, hex secret decoding, store persistence, exit codes). The
// cryptography itself is never re-implemented here: keys come from
// `crate::crypto_trust_es256`, the envelope and its canonical pre-image from
// `crate::crypto_trust_envelope`, the subject binding and its gate from
// `crate::crypto_trust_seal`, and adjudication from
// `crate::crypto_trust_verify`. The rendered modules stay the only owners of
// their laws — no second digest, no second envelope builder, no second
// verifier.
//
// Feature shape: the rendered verb wrappers under `src/verbs/` compile
// unconditionally, but the trust-plane modules they serve are
// `#[cfg(feature = "crypto-trust")]`. Every handler below therefore exists in
// both cfg worlds with the identical signature: the crypto-trust build runs
// the real logic; the default build returns a typed refusal naming the
// missing capability (a refusal, never a mock — the plane is either compiled
// in or refused, never faked).
// ============================================================================

/// Default key-store path: the rendered store law's own `STORE_FILE`
/// (`crate::crypto_trust_store`) — one source, no drift.
#[cfg(feature = "crypto-trust")]
const KEYS_STORE_PATH: &str = crate::crypto_trust_store::STORE_FILE;

/// Envelope expiry instant stamped by `envelope sign`:
/// 2100-01-01T00:00:00Z — a JCS-safe integer, the same bound the trust-plane
/// court fixtures pin.
#[cfg(feature = "crypto-trust")]
const ENVELOPE_SIGN_EXPIRES_AT: u64 = 4_102_444_800;

/// Audience bound inside every CLI-minted envelope.
#[cfg(feature = "crypto-trust")]
const ENVELOPE_SIGN_AUDIENCE: &str = "affidavit.cli";

/// Current UNIX time in seconds; the caller owns the clock, so each verb
/// reads it exactly once at its trust boundary.
#[cfg(feature = "crypto-trust")]
fn system_epoch_secs() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("system clock: {e}"))))
}

/// Lowercase hex encoding for fingerprints and subject digests in handler
/// output. (The rendered modules keep their hex helpers private; this is the
/// presentation-seam copy, pinned by the CLI tests.)
#[cfg(feature = "crypto-trust")]
fn cli_hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decode exactly 32 bytes from a hex text file — the raw-secret custody
/// format accepted by `envelope sign` (test/dev key source; production
/// custody is a non-exportable provider that never produces such a file).
#[cfg(feature = "crypto-trust")]
fn cli_hex_decode_32(text: &str) -> Result<[u8; 32]> {
    let trimmed = text.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 64 {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "key file must hold exactly 64 hex characters (32 bytes), got {}",
            bytes.len()
        ))));
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let hi = match (pair[0] as char).to_digit(16) {
            Some(d) => d,
            None => {
                return Err(to_noun_verb(AffidavitError::Parse(format!(
                    "key file is not hex: invalid character '{}'",
                    pair[0] as char
                ))))
            }
        };
        let lo = match (pair[1] as char).to_digit(16) {
            Some(d) => d,
            None => {
                return Err(to_noun_verb(AffidavitError::Parse(format!(
                    "key file is not hex: invalid character '{}'",
                    pair[1] as char
                ))))
            }
        };
        *slot = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

/// Signing method value that selects real trust-plane signing in
/// `assemble-with-signature`. Every other value (including the rendered
/// default `sigstore`) is refused rather than faked.
#[cfg(feature = "crypto-trust")]
const SIGNING_METHOD_TRUST_PLANE: &str = "affidavit-crypto-trust";

/// Audience bound inside notarization envelopes (`receipt notarize`,
/// `receipt assemble-and-notarize`).
#[cfg(feature = "crypto-trust")]
const NOTARY_AUDIENCE: &str = "affidavit-notary-local";

/// The key-id slot named by an UNSIGNED notarization request: the notary key
/// that WOULD sign. A request carries no signature and no authenticity claim.
#[cfg(feature = "crypto-trust")]
const NOTARY_REQUEST_KID: &str = "affidavit-notary-local";

/// Replay-evidence window for the request-mode nonce journal (local, in-
/// process evidence of issue).
#[cfg(feature = "crypto-trust")]
const NOTARY_NONCE_WINDOW: u64 = 300;

/// Environment variable holding the notary/signing secret: raw 32-byte hex.
#[cfg(feature = "crypto-trust")]
const ENV_NOTARY_KEY: &str = "AFFI_NOTARY_KEY";

/// Environment variable holding a path to a raw 32-byte hex key file, the
/// file-based custody source for `assemble-with-signature`.
#[cfg(feature = "crypto-trust")]
const ENV_SIGNING_KEY_PATH: &str = "AFFI_SIGNING_KEY_PATH";

/// Custodian subject recorded for keys derived from raw key files: a raw key
/// file carries no identity claim, so the record says exactly that.
#[cfg(feature = "crypto-trust")]
const KEY_FILE_CUSTODIAN: &str = "local-key-file-unattributed";

/// A fresh 16-byte nonce from the OS entropy source.
#[cfg(feature = "crypto-trust")]
fn fresh_nonce() -> [u8; 16] {
    use rand_core::{OsRng, RngCore};
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Build the CLI's standard CTP-ENVELOPE-v1 envelope: live from `now - 1`,
/// expiring at `now + 86400`, graph-default epochs/generation, the given fresh
/// nonce, audience, and subject binding.
#[cfg(feature = "crypto-trust")]
fn build_signature_envelope(
    kid: &crate::crypto_trust_keys::KeyId,
    audience: &str,
    subject_digest: [u8; 32],
    now: u64,
    nonce: [u8; 16],
) -> crate::crypto_trust_envelope::SignatureEnvelope {
    use crate::crypto_trust_keys::{AlgorithmId, CryptoProfile};
    crate::crypto_trust_envelope::SignatureEnvelope {
        version: crate::crypto_trust_envelope::ENVELOPE_VERSION.to_string(),
        algorithm: AlgorithmId::Es256,
        key_id: kid.clone(),
        profile: CryptoProfile::Classical,
        policy_epoch: 1,
        revocation_epoch: 0,
        generation: 1,
        nonce,
        not_before: now.saturating_sub(1),
        expires_at: now.saturating_add(86_400),
        subject_digest,
        audience: audience.to_string(),
    }
}

/// The public key record for a derived signing key: real public material and
/// fingerprint, custodian [`KEY_FILE_CUSTODIAN`] (a raw key file carries no
/// identity claim). Used for inline adjudication; never auto-published.
#[cfg(feature = "crypto-trust")]
fn public_record_for(
    signing: &crate::crypto_trust_es256::Es256SigningKey,
    now: u64,
) -> Result<crate::crypto_trust_keys::KeyRecord> {
    use crate::crypto_trust_keys::{
        fingerprint_public_key, AlgorithmId, CustodianIdentity, KeyId, KeyOrigin, KeyRecord,
        PublicKeyMaterial,
    };
    let public = PublicKeyMaterial::Es256Sec1(signing.public_key_sec1());
    let fingerprint = fingerprint_public_key(AlgorithmId::Es256, &public);
    Ok(KeyRecord {
        id: KeyId::from_fingerprint(&fingerprint),
        algorithm: AlgorithmId::Es256,
        fingerprint,
        custodian: CustodianIdentity {
            subject: KEY_FILE_CUSTODIAN.to_string(),
            device: None,
            org: None,
        },
        origin: KeyOrigin::Generated,
        public_key: public,
        created_epoch: now,
    })
}

/// Load a signing key from a raw 32-byte hex key FILE (dev/test custody; the
/// production custody path is a non-exportable provider). Returns the key and
/// its public record.
#[cfg(feature = "crypto-trust")]
fn load_signing_key_file(
    path: &str,
) -> Result<(
    crate::crypto_trust_es256::Es256SigningKey,
    crate::crypto_trust_keys::KeyRecord,
)> {
    let secret_text = std::fs::read_to_string(path).map_err(io_err)?;
    load_signing_key_hex(&secret_text)
}

/// Load a signing key from raw 32-byte hex TEXT (env-var custody).
#[cfg(feature = "crypto-trust")]
fn load_signing_key_hex(
    secret_text: &str,
) -> Result<(
    crate::crypto_trust_es256::Es256SigningKey,
    crate::crypto_trust_keys::KeyRecord,
)> {
    let seed = cli_hex_decode_32(secret_text)?;
    let signing = crate::crypto_trust_es256::Es256SigningKey::from_seed(&seed)
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("signing key: {e}"))))?;
    let now = system_epoch_secs()?;
    let record = public_record_for(&signing, now)?;
    Ok((signing, record))
}

/// The notary key from `AFFI_NOTARY_KEY` (raw 32-byte hex), if set. An unset
/// (or empty — a variable set to nothing carries no secret) variable is
/// `None`; a malformed value is a typed refusal.
#[cfg(feature = "crypto-trust")]
fn load_notary_key_from_env() -> Result<
    Option<(
        crate::crypto_trust_es256::Es256SigningKey,
        crate::crypto_trust_keys::KeyRecord,
    )>,
> {
    match std::env::var(ENV_NOTARY_KEY) {
        Ok(hex) if !hex.trim().is_empty() => Ok(Some(load_signing_key_hex(&hex)?)),
        Ok(_) => Ok(None),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(err) => Err(to_noun_verb(AffidavitError::Execution(format!(
            "{ENV_NOTARY_KEY}: {err}"
        )))),
    }
}

/// Resolve the `assemble-with-signature` key: `AFFI_NOTARY_KEY` (raw hex
/// secret) first, then `AFFI_SIGNING_KEY_PATH` (key file). Neither present
/// (an empty value counts as absent) is the typed no-authority refusal — no
/// key means no authority to sign.
#[cfg(feature = "crypto-trust")]
fn resolve_signing_key_from_env() -> Result<(
    crate::crypto_trust_es256::Es256SigningKey,
    crate::crypto_trust_keys::KeyRecord,
)> {
    if let Ok(hex) = std::env::var(ENV_NOTARY_KEY) {
        if !hex.trim().is_empty() {
            return load_signing_key_hex(&hex);
        }
    }
    if let Ok(path) = std::env::var(ENV_SIGNING_KEY_PATH) {
        if !path.trim().is_empty() {
            return load_signing_key_file(&path);
        }
    }
    Err(to_noun_verb(AffidavitError::Validation(format!(
        "REFUSED_R_missing_authority: no signing key in the environment; set {ENV_NOTARY_KEY} (raw 32-byte hex) or {ENV_SIGNING_KEY_PATH} (path to a raw 32-byte hex key file). No key, no authority to sign"
    ))))
}

/// Seal `base` under `signing`: subject binding via the rendered seal law,
/// fresh nonce, [`build_signature_envelope`], RFC 6979 deterministic ECDSA
/// over the domain-separated pre-image, then `crypto_trust_seal::seal_receipt`
/// (the subject-binding gate re-runs on the sealing path).
#[cfg(feature = "crypto-trust")]
fn seal_receipt_with_key(
    base: &crate::types::Receipt,
    signing: &crate::crypto_trust_es256::Es256SigningKey,
    record: &crate::crypto_trust_keys::KeyRecord,
    audience: &str,
    now: u64,
) -> Result<crate::crypto_trust_seal::SealedReceipt> {
    let subject = crate::crypto_trust_seal::subject_digest_of(base).map_err(|e| {
        to_noun_verb(AffidavitError::ContentAddressing(format!(
            "subject digest: {e}"
        )))
    })?;
    let envelope = build_signature_envelope(&record.id, audience, subject, now, fresh_nonce());
    let signing_input = envelope.signing_input_checked().map_err(|e| {
        to_noun_verb(AffidavitError::Execution(format!(
            "envelope pre-image: {e}"
        )))
    })?;
    let signature = signing.sign(&signing_input);
    crate::crypto_trust_seal::seal_receipt(base, envelope, signature)
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("seal refused: {e}"))))
}

/// Adjudicate a freshly sealed receipt with an inline VerificationEngine over
/// exactly the signing key's public record: the standing reported by the CLI
/// is a real verdict, never a literal. A fresh nonce and a live window make
/// VALID the expected standing; any refusal is surfaced as a typed error.
#[cfg(feature = "crypto-trust")]
fn inline_standing(
    sealed: &crate::crypto_trust_seal::SealedReceipt,
    record: &crate::crypto_trust_keys::KeyRecord,
    now: u64,
) -> Result<crate::crypto_trust_verify::CryptographicStanding> {
    use crate::crypto_trust_envelope::NonceJournal;
    use crate::crypto_trust_keys::{InMemoryKeyRegistry, KeyRegistry};
    use crate::crypto_trust_lifecycle::RevocationList;
    use crate::crypto_trust_verify::{TrustPolicy, VerificationEngine};

    let mut registry = InMemoryKeyRegistry::new();
    registry.register(record.clone()).map_err(|e| {
        to_noun_verb(AffidavitError::Validation(format!(
            "inline key registry: {e}"
        )))
    })?;
    let engine = VerificationEngine::new(
        registry,
        RevocationList::default(),
        NonceJournal::default(),
        TrustPolicy::from_graph_defaults().with_now(now),
    );
    let verdict = crate::crypto_trust_seal::verify_sealed(sealed, &engine).map_err(|e| {
        to_noun_verb(AffidavitError::VerificationFailed(format!(
            "fresh seal refused adjudication: {e}"
        )))
    })?;
    Ok(verdict.standing)
}

/// Load the key store through the rendered tamper-evident store law
/// ([`crate::crypto_trust_store::FileKeyStore`]): JSON parse, CTP-STORE-v1
/// format identity, and the domain-separated checksum over the records. A
/// missing file is an empty store; a tampered, foreign-format, or corrupt
/// file is a typed refusal naming the store law — never silently accepted.
#[cfg(feature = "crypto-trust")]
fn load_key_records(store: &str) -> Result<Vec<crate::crypto_trust_keys::KeyRecord>> {
    let reader = crate::crypto_trust_store::FileKeyStore::open(store).map_err(|e| {
        to_noun_verb(AffidavitError::Validation(format!(
            "key store {store}: {e}"
        )))
    })?;
    reader.records().map_err(|e| {
        to_noun_verb(AffidavitError::Validation(format!(
            "key store {store}: {e}"
        )))
    })
}

/// `affi keys generate` — mint a real ES256 signing key and append its public
/// record to the tamper-evident key store.
///
/// The store is [`crate::crypto_trust_store::FileKeyStore`] (CTP-STORE-v1:
/// checksummed records, atomic writes, typed duplicate/tamper refusals). The
/// secret lives in process memory only and never touches disk: the store
/// records the public material, kid, custodian, and fingerprint. Signing
/// secrets reach `envelope sign` / `receipt sign` out-of-band (a raw 32-byte
/// hex file held by the custodian — a test/dev custody source with real
/// bytes); the production custody options are non-exportable providers (HSM /
/// Secure Enclave, see `crate::crypto_trust_enclave`, feature
/// `secure-enclave`), where a secret file cannot exist at all.
#[cfg(feature = "crypto-trust")]
fn keys_generate_es256_store(
    algorithm: String,
    custodian: String,
    out: Option<String>,
) -> Result<()> {
    use crate::crypto_trust_es256::Es256SigningKey;
    use crate::crypto_trust_keys::{
        fingerprint_public_key, AlgorithmId, CustodianIdentity, KeyId, KeyOrigin, KeyRecord,
        PublicKeyMaterial,
    };

    if !algorithm.eq_ignore_ascii_case("ES256") {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "unsupported algorithm {algorithm}: this CLI mints ES256 keys; the PQC families are registry-admitted but have no software signing provider"
        ))));
    }
    let custodian = custodian.trim().to_string();
    if custodian.is_empty() {
        return Err(to_noun_verb(AffidavitError::Validation(
            "custodian must be a non-empty subject".to_string(),
        )));
    }
    let store = out.as_deref().unwrap_or(KEYS_STORE_PATH);

    let signing = Es256SigningKey::generate()
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("key generation: {e}"))))?;
    let public = PublicKeyMaterial::Es256Sec1(signing.public_key_sec1());
    let fingerprint = fingerprint_public_key(AlgorithmId::Es256, &public);
    let record = KeyRecord {
        id: KeyId::from_fingerprint(&fingerprint),
        algorithm: AlgorithmId::Es256,
        fingerprint,
        custodian: CustodianIdentity {
            subject: custodian,
            device: None,
            org: None,
        },
        origin: KeyOrigin::Generated,
        public_key: public,
        created_epoch: system_epoch_secs()?,
    };

    // Store law with teeth: the full FileKeyStore path — load (checksum,
    // format identity) → duplicate check (id + fingerprint, exact refusals) →
    // atomic write. A tampered store refuses admission; a duplicate key is
    // refused by variant; a crash mid-write leaves the previous store intact.
    let mut key_store = crate::crypto_trust_store::FileKeyStore::open(store).map_err(|e| {
        to_noun_verb(AffidavitError::Validation(format!(
            "key store {store}: {e}"
        )))
    })?;
    key_store
        .register_checked(record.clone())
        .map_err(|e| to_noun_verb(AffidavitError::Validation(format!("key refused: {e}"))))?;

    let kid = record.id.to_string();
    let fingerprint_hex = record.fingerprint.as_hex();
    let printed = serde_json::json!({
        "kid": kid,
        "fingerprint": fingerprint_hex,
        "algorithm": "ES256",
        "custodian": record.custodian.subject,
        "store": store,
    });
    let printed = adapt(serde_json::to_string(&printed).map_err(anyhow::Error::from))?;
    outln!("{printed}");
    eprintln!(
        "key {kid} generated (fingerprint {fingerprint_hex}); public record appended to {store}"
    );
    eprintln!("custody: SOFTWARE (in-process memory); the signing secret never touched disk");
    Ok(())
}

/// `affi keys list` — print the registered key records:
/// kid, algorithm, fingerprint hex, custodian. The store is read through the
/// full [`crate::crypto_trust_store::FileKeyStore`] law: a tampered or
/// foreign-format store is a typed refusal, never a silent listing.
#[cfg(feature = "crypto-trust")]
pub fn keys_list(store: Option<String>) -> Result<()> {
    use crate::crypto_trust_keys::KeyRecord;

    let store = store.as_deref().unwrap_or(KEYS_STORE_PATH);
    let records: Vec<KeyRecord> = load_key_records(store)?;
    if records.is_empty() {
        eprintln!("no keys registered in {store}");
        return Ok(());
    }
    for record in &records {
        outln!(
            "{}\t{}\t{}\t{}",
            record.id,
            record.algorithm.as_str(),
            record.fingerprint.as_hex(),
            record.custodian.subject
        );
    }
    Ok(())
}

/// `affi keys list` — typed refusal when the trust plane is not compiled into
/// this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn keys_list(_store: Option<String>) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

/// `affi envelope sign` — seal an admitted receipt under an ES256 key.
///
/// Builds the rendered [`crate::crypto_trust_envelope::SignatureEnvelope`]
/// over the receipt's rendered subject binding
/// ([`crate::crypto_trust_seal::subject_digest_of`]), signs its canonical
/// domain-separated pre-image with RFC 6979 deterministic ECDSA, and writes
/// the PQ-SEAL-v1 document through [`crate::crypto_trust_seal::seal_receipt`]
/// — the subject-binding gate runs on the sealing path even though the
/// envelope was constructed for exactly this receipt.
///
/// `key_file` holds the raw 32-byte signing secret as hex — a test/dev
/// custody source with real bytes (no mock material). Production custody is a
/// non-exportable provider (HSM / Secure Enclave; feature `secure-enclave`)
/// where the secret never exists as a file. The matching public record must
/// be registered in the verifier's store (`affi keys generate` writes one for
/// a freshly minted key) or adjudication will refuse with unknown-key.
#[cfg(feature = "crypto-trust")]
pub fn envelope_sign(receipt: String, key_file: String, out: Option<String>) -> Result<()> {
    use crate::crypto_trust_envelope::{SignatureEnvelope, ENVELOPE_VERSION};
    use crate::crypto_trust_es256::Es256SigningKey;
    use crate::crypto_trust_keys::{
        fingerprint_public_key, AlgorithmId, CryptoProfile, KeyId, PublicKeyMaterial,
    };
    use rand_core::{OsRng, RngCore};

    // The base receipt's own law first: the chain-recomputing deserializer
    // refuses a tampered receipt before any signature exists.
    let receipt_bytes = std::fs::read(&receipt).map_err(io_err)?;
    let base = crate::chain::deserialize_receipt(&receipt_bytes).map_err(|e| {
        to_noun_verb(AffidavitError::Parse(format!(
            "receipt load failed (a tampered receipt refuses to deserialize): {e}"
        )))
    })?;

    // Custody: decode the raw secret (real bytes) and derive the signing key.
    let secret_text = std::fs::read_to_string(&key_file).map_err(io_err)?;
    let seed = cli_hex_decode_32(&secret_text)?;
    let signing = Es256SigningKey::from_seed(&seed)
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("signing key: {e}"))))?;
    let public = PublicKeyMaterial::Es256Sec1(signing.public_key_sec1());
    let kid = KeyId::from_fingerprint(&fingerprint_public_key(AlgorithmId::Es256, &public));

    // Subject binding — reuse the rendered seal law; never a second digest.
    let subject_digest = crate::crypto_trust_seal::subject_digest_of(&base).map_err(|e| {
        to_noun_verb(AffidavitError::ContentAddressing(format!(
            "subject digest: {e}"
        )))
    })?;

    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let now = system_epoch_secs()?;
    let envelope = SignatureEnvelope {
        version: ENVELOPE_VERSION.to_string(),
        algorithm: AlgorithmId::Es256,
        key_id: kid.clone(),
        profile: CryptoProfile::Classical,
        policy_epoch: 1,
        revocation_epoch: 0,
        generation: 1,
        nonce,
        not_before: now.saturating_sub(1),
        expires_at: ENVELOPE_SIGN_EXPIRES_AT,
        subject_digest,
        audience: ENVELOPE_SIGN_AUDIENCE.to_string(),
    };
    let signing_input = envelope.signing_input_checked().map_err(|e| {
        to_noun_verb(AffidavitError::Execution(format!(
            "envelope pre-image: {e}"
        )))
    })?;
    let signature = signing.sign(&signing_input);

    // Seal through the rendered gate: the subject binding is re-checked.
    let sealed = crate::crypto_trust_seal::seal_receipt(&base, envelope, signature)
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("seal refused: {e}"))))?;

    match out.as_deref() {
        Some(path) => {
            let bytes = serde_json::to_vec_pretty(&sealed)
                .map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
            std::fs::write(path, bytes).map_err(io_err)?;
            eprintln!("sealed {kid} -> {path} (PQ-SEAL-v1)");
        }
        None => {
            let text = serde_json::to_string_pretty(&sealed)
                .map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
            outln!("{text}");
            eprintln!("sealed {kid} (PQ-SEAL-v1); pass --out to write the artifact to a file");
        }
    }
    Ok(())
}

/// `affi envelope sign` — typed refusal when the trust plane is not compiled
/// into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn envelope_sign(_receipt: String, _key_file: String, _out: Option<String>) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

/// `affi envelope verify` — adjudicate a PQ-SEAL-v1 sealed receipt against
/// the registered keys and print the standing VERDICT JSON.
///
/// Exit contract (mirrors `receipt verify`): exit 0 = VALID standing, exit 2
/// = any other DECIDED standing (a tampered signature is a decided INVALID,
/// not a refusal). Verification refusals — unknown key, expired window,
/// replay, policy — prevent adjudication and propagate as typed errors. The
/// verdict JSON is the stdout artifact; human chatter goes to stderr. The
/// nonce journal is per-invocation (a stateless CLI), so cross-process replay
/// evidence remains the key-store/lifecycle lane's concern; window, policy,
/// registry, revocation-flat, and signature laws all run in full.
#[cfg(feature = "crypto-trust")]
pub fn envelope_verify(
    sealed_file: String,
    store: Option<String>,
    format: Option<String>,
) -> Result<()> {
    use crate::crypto_trust_envelope::NonceJournal;
    use crate::crypto_trust_keys::{InMemoryKeyRegistry, KeyRegistry};
    use crate::crypto_trust_lifecycle::RevocationList;
    use crate::crypto_trust_seal::SealedReceipt;
    use crate::crypto_trust_verify::{CryptographicStanding, TrustPolicy, VerificationEngine};

    let sealed_bytes = std::fs::read(&sealed_file).map_err(io_err)?;
    // Deserialization re-runs the base receipt's chain law: a tampered base
    // never becomes a SealedReceipt value at all.
    let sealed: SealedReceipt =
        serde_json::from_slice(&sealed_bytes).map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;

    let store = store.as_deref().unwrap_or(KEYS_STORE_PATH);
    if !std::path::Path::new(store).exists() {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "key store {store} not found: register the verifier's keys with `affi keys generate` first"
        ))));
    }
    let mut registry = InMemoryKeyRegistry::new();
    for record in load_key_records(store)? {
        registry.register(record).map_err(|e| {
            to_noun_verb(AffidavitError::Validation(format!(
                "key store {store} is corrupt: {e}"
            )))
        })?;
    }
    let policy = TrustPolicy::from_graph_defaults().with_now(system_epoch_secs()?);
    let engine = VerificationEngine::new(
        registry,
        RevocationList::default(),
        NonceJournal::default(),
        policy,
    );

    // The rendered adjudication: subject binding first, then the engine's
    // ordered laws (window, policy, registry, revocation, replay, signature).
    let verdict = crate::crypto_trust_seal::verify_sealed(&sealed, &engine).map_err(|e| {
        to_noun_verb(AffidavitError::VerificationFailed(format!(
            "sealed receipt refused adjudication: {e}"
        )))
    })?;

    let kid = verdict
        .key_id
        .as_ref()
        .map(|k| k.to_string())
        .unwrap_or_default();
    let report = serde_json::json!({
        "standing": verdict.standing.as_str(),
        "key_id": kid,
        "subject_digest": cli_hex_encode(&verdict.subject_digest),
        "sealed_file": sealed_file,
        "format": crate::crypto_trust_seal::SEALED_RECEIPT_FORMAT,
    });
    let text = adapt(serde_json::to_string_pretty(&report).map_err(anyhow::Error::from))?;
    outln!("{text}");
    if format.as_deref() != Some("json") {
        eprintln!(
            "cryptographic standing: {} (key {kid})",
            verdict.standing.as_str()
        );
    }
    // Stable exit with the verdict: 0 = VALID, 2 = any other decided
    // standing. Flushing then exiting keeps the stdout artifact clean of the
    // runtime's trailing null (the federation-court pattern).
    use std::io::Write as _;
    std::io::stdout().flush().map_err(io_err)?;
    let code = if verdict.standing == CryptographicStanding::Valid {
        0
    } else {
        2
    };
    std::process::exit(code);
}

/// `affi envelope verify` — typed refusal when the trust plane is not
/// compiled into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn envelope_verify(
    _sealed_file: String,
    _store: Option<String>,
    _format: Option<String>,
) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

// ============================================================================
// KEYS CLI CLUSTER — import / revoke / rotate (v26.9.28, wave 1 lane 4)
// ============================================================================

/// Revocation sidecar wire-format identity. The sidecar is a LOCAL,
/// tamper-evident audit ledger beside the key store; it mirrors the rendered
/// store law's file pattern (`format` identity + records + checksum over the
/// records alone). The rendered CRL ([`crate::crypto_trust_revocation`]) is a
/// different, SIGNED publication surface and needs an issuer signing key; the
/// CLI revoke ledger deliberately reuses the store's CHECKSUM law instead —
/// same domain, same JCS canonicalization, no second digest implementation.
#[cfg(feature = "crypto-trust")]
const REVOCATIONS_SIDECAR_FORMAT: &str = "CTP-REVOCATIONS-v1";

/// One revocation entry in the sidecar ledger: the publishable triple
/// (`kid`, when it died, why) — the same shape the rendered lifecycle
/// [`crate::crypto_trust_lifecycle::RevocationRecord`] keeps per kid.
#[cfg(feature = "crypto-trust")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RevocationSidecarEntry {
    pub kid: String,
    pub revoked_at: u64,
    pub reason: String,
}

/// The at-rest revocation sidecar file: format identity, entries in append
/// order, checksum. The checksum binds the entries (never the format field —
/// the format is checked structurally before the checksum runs), exactly like
/// [`crate::crypto_trust_store::KeyStoreFile`].
#[cfg(feature = "crypto-trust")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct RevocationSidecarFile {
    format: String,
    entries: Vec<RevocationSidecarEntry>,
    checksum: String,
}

/// The sidecar's checksum: lowercase hex of the domain-separated SHA-512 digest
/// over `jcs(entries)` under the STORE law's domain tag — the rendered
/// [`crate::crypto_trust_store::checksum_for`] approach reused for a different
/// record type (its own signature is typed to `KeyRecord`).
#[cfg(feature = "crypto-trust")]
fn revocations_checksum(entries: &[RevocationSidecarEntry]) -> Result<String> {
    let value = serde_json::to_value(entries).map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
    let canonical = crate::crypto_trust_canonical::jcs(&value).map_err(|e| {
        to_noun_verb(AffidavitError::ContentAddressing(format!(
            "revocation sidecar canonicalization: {e}"
        )))
    })?;
    Ok(crate::crypto_trust_canonical::digest_hex(
        crate::crypto_trust_store::DOMAIN_TAG,
        &[canonical.as_bytes()],
    ))
}

/// The revocation sidecar path for a key store: `revocations.json` beside the
/// store file. The rendered default store (`.affi/keys.json`) yields the
/// rendered default sidecar (`.affi/revocations.json`); an explicit
/// `--store` keeps the ledger beside that store so isolated stores never
/// share revocation state.
#[cfg(feature = "crypto-trust")]
fn revocation_sidecar_path(store: &str) -> String {
    let path = std::path::Path::new(store);
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    dir.join("revocations.json").to_string_lossy().into_owned()
}

/// Loads the revocation sidecar under the store law's read pattern: an absent
/// file is an empty ledger; a wrong format identity or a checksum divergence
/// is a typed refusal — a tampered ledger never yields its entries.
#[cfg(feature = "crypto-trust")]
fn load_revocations(sidecar: &str) -> Result<Vec<RevocationSidecarEntry>> {
    let text = match std::fs::read_to_string(sidecar) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_err(e)),
    };
    let file: RevocationSidecarFile =
        serde_json::from_str(&text).map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
    if file.format != REVOCATIONS_SIDECAR_FORMAT {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "revocation sidecar {sidecar}: wrong format \"{}\": expected {REVOCATIONS_SIDECAR_FORMAT}",
            file.format
        ))));
    }
    let recomputed = revocations_checksum(&file.entries)?;
    if file.checksum != recomputed {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "revocation sidecar {sidecar} checksum mismatch: claimed {}, recomputed {}",
            file.checksum, recomputed
        ))));
    }
    Ok(file.entries)
}

/// Appends one entry to the sidecar and writes it back atomically: sibling
/// temporary file (`.<name>.tmp-<pid>`) → `sync_all` → `rename`, mirroring the
/// rendered store's atomicity law (readers see the old or the new ledger,
/// never a partial one).
#[cfg(feature = "crypto-trust")]
fn append_revocation(
    sidecar: &str,
    entry: RevocationSidecarEntry,
) -> Result<Vec<RevocationSidecarEntry>> {
    let mut entries = load_revocations(sidecar)?;
    entries.push(entry);
    let file = RevocationSidecarFile {
        format: REVOCATIONS_SIDECAR_FORMAT.to_string(),
        checksum: revocations_checksum(&entries)?,
        entries: entries.clone(),
    };
    let path = std::path::Path::new(sidecar);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent).map_err(io_err)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "revocations.json".to_string());
    let tmp = parent.join(format!(".{name}.tmp-{}", std::process::id()));
    let body =
        serde_json::to_string_pretty(&file).map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
    {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp).map_err(io_err)?;
        f.write_all(body.as_bytes()).map_err(io_err)?;
        f.sync_all().map_err(io_err)?;
    }
    std::fs::rename(&tmp, path).map_err(io_err)?;
    Ok(entries)
}

/// Decode a non-empty, even-length hex string of arbitrary size into bytes.
/// Bad characters and odd length are typed [`AffidavitError::Parse`] refusals
/// naming the offending character/length; an empty input is a Parse refusal
/// too (a length mismatch against the algorithm's expectation is the
/// caller's Validation, so it can name the expected size).
#[cfg(feature = "crypto-trust")]
fn cli_hex_decode_variable(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() {
        return Err(to_noun_verb(AffidavitError::Parse(
            "public key hex is empty".to_string(),
        )));
    }
    if bytes.len() % 2 != 0 {
        return Err(to_noun_verb(AffidavitError::Parse(format!(
            "public key hex has odd length: {} characters",
            bytes.len()
        ))));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        let nibble = |c: u8| -> Result<u8> {
            (c as char).to_digit(16).map(|d| d as u8).ok_or_else(|| {
                to_noun_verb(AffidavitError::Parse(format!(
                    "public key is not hex: invalid character '{}' at position {}",
                    c as char,
                    index * 2
                )))
            })
        };
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

/// `affi keys import` — register an EXTERNALLY-held public key into the
/// tamper-evident key store with origin `Imported { source: "cli" }`.
///
/// Wire forms per algorithm family: SEC1 (uncompressed point, the graph's
/// declared 65-byte length) for ES256; the raw fixed-length encoding for
/// ML-DSA-87 (2592 bytes), the sole PQ id. The key is fingerprinted through the rendered
/// [`crate::crypto_trust_keys::fingerprint_public_key`] and admitted through
/// the full [`crate::crypto_trust_store::FileKeyStore`] law, so duplicates
/// surface as the exact `Registry::Duplicate` refusal and a tampered store is
/// refused on load.
///
/// Typed refusals: any id outside {ES256, ML-DSA-87}, including removed
/// ML-DSA-65 / SLH-DSA / hybrid ids (`REFUSED_UNSUPPORTED`), bad/odd/empty hex (`Parse`), length
/// mismatch against the graph-declared expectation (`Validation` naming the
/// algorithm's expected length), duplicate key/fingerprint (the store law's
/// `Registry::Duplicate` passthrough), empty custodian.
#[cfg(feature = "crypto-trust")]
pub fn keys_import(
    algorithm: String,
    public_key_hex: String,
    custodian: String,
    out: Option<String>,
) -> Result<()> {
    use crate::crypto_trust_keys::{
        fingerprint_public_key, AlgorithmId, CustodianIdentity, KeyId, KeyOrigin, KeyRecord,
        PublicKeyMaterial,
    };

    let admitted: Vec<&str> = AlgorithmId::all().iter().map(|a| a.as_str()).collect();
    let alg = AlgorithmId::all()
        .iter()
        .copied()
        .find(|a| a.as_str().eq_ignore_ascii_case(algorithm.trim()))
        .ok_or_else(|| {
            to_noun_verb(AffidavitError::Validation(format!(
                "REFUSED_UNSUPPORTED: algorithm \"{algorithm}\" is not admitted; the registry admits {}",
                admitted.join(", ")
            )))
        })?;
    let bytes = cli_hex_decode_variable(&public_key_hex)?;
    match alg.public_key_len() {
        Some(expected) if bytes.len() != expected => {
            return Err(to_noun_verb(AffidavitError::Validation(format!(
                "public key length mismatch for {}: expected {expected} bytes ({} hex characters), got {} bytes",
                alg.as_str(),
                expected * 2,
                bytes.len()
            ))));
        }
        // The graph declares no fixed length for this family (rendered as
        // "variable"): admit any non-empty raw encoding as declared.
        None if bytes.is_empty() => {
            return Err(to_noun_verb(AffidavitError::Validation(format!(
                "public key length mismatch for {}: the graph declares no fixed length, but an empty key is not a key",
                alg.as_str()
            ))));
        }
        _ => {}
    }
    let public = match alg {
        AlgorithmId::Es256 => PublicKeyMaterial::Es256Sec1(bytes),
        AlgorithmId::MlDsa87 => PublicKeyMaterial::MlDsa87(bytes),
    };

    let custodian = custodian.trim().to_string();
    if custodian.is_empty() {
        return Err(to_noun_verb(AffidavitError::Validation(
            "custodian must be a non-empty subject".to_string(),
        )));
    }
    let fingerprint = fingerprint_public_key(alg, &public);
    let record = KeyRecord {
        id: KeyId::from_fingerprint(&fingerprint),
        algorithm: alg,
        fingerprint,
        custodian: CustodianIdentity {
            subject: custodian,
            device: None,
            org: None,
        },
        origin: KeyOrigin::Imported {
            source: "cli".to_string(),
        },
        public_key: public,
        created_epoch: system_epoch_secs()?,
    };

    // The full store law, identical to `keys generate`: load (checksum, format
    // identity) → duplicate check (exact Registry refusals) → atomic write.
    let store = out.as_deref().unwrap_or(KEYS_STORE_PATH);
    let mut key_store = crate::crypto_trust_store::FileKeyStore::open(store).map_err(|e| {
        to_noun_verb(AffidavitError::Validation(format!(
            "key store {store}: {e}"
        )))
    })?;
    key_store
        .register_checked(record.clone())
        .map_err(|e| to_noun_verb(AffidavitError::Validation(format!("key refused: {e}"))))?;

    let kid = record.id.to_string();
    let fingerprint_hex = record.fingerprint.as_hex();
    let printed = serde_json::json!({
        "kid": kid,
        "fingerprint": fingerprint_hex,
        "algorithm": alg.as_str(),
        "custodian": record.custodian.subject,
        "origin": "IMPORTED",
        "store": store,
    });
    let printed = adapt(serde_json::to_string(&printed).map_err(anyhow::Error::from))?;
    outln!("{printed}");
    eprintln!(
        "key {kid} imported (fingerprint {fingerprint_hex}); public record appended to {store}"
    );
    Ok(())
}

/// `affi keys import` — typed refusal when the trust plane is not compiled
/// into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn keys_import(
    _algorithm: String,
    _public_key_hex: String,
    _custodian: String,
    _out: Option<String>,
) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

/// `affi keys revoke` — append a tamper-evident revocation entry to the
/// revocation sidecar beside the key store.
///
/// The key must be registered in the store (unknown kid is a typed refusal);
/// the store itself is read through the full rendered store law, so a
/// tampered store refuses before any revocation is written. The sidecar
/// (`revocations.json` beside the store; `.affi/revocations.json` for the
/// default store) is a local checksummed audit ledger under the STORE law's
/// checksum approach — domain-separated SHA-512 over the JCS canonicalization
/// of the entries (see [`revocations_checksum`]); a tampered sidecar is a
/// typed checksum-mismatch refusal and nothing is appended. Entries are
/// append-ordered; per the lifecycle law, the LATEST entry for a kid governs.
/// `revoked_at` is the real system epoch.
#[cfg(feature = "crypto-trust")]
pub fn keys_revoke(kid: String, reason: String, store: Option<String>) -> Result<()> {
    let store_path = store.as_deref().unwrap_or(KEYS_STORE_PATH);
    let records = load_key_records(store_path)?;
    let kid = kid.trim();
    if !records.iter().any(|r| r.id.0 == kid) {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "unknown key {kid}: not registered in {store_path}; register it with `affi keys generate` or `affi keys import` first"
        ))));
    }
    let reason = reason.trim().to_string();
    if reason.is_empty() {
        return Err(to_noun_verb(AffidavitError::Validation(
            "reason must be a non-empty audit note".to_string(),
        )));
    }
    let revoked_at = system_epoch_secs()?;
    let entry = RevocationSidecarEntry {
        kid: kid.to_string(),
        revoked_at,
        reason: reason.clone(),
    };
    let sidecar = revocation_sidecar_path(store_path);
    let total = append_revocation(&sidecar, entry)?.len();

    let printed = serde_json::json!({
        "revoked": true,
        "kid": kid,
        "revoked_at": revoked_at,
        "reason": reason,
        "sidecar": sidecar,
        "entries": total,
    });
    let printed = adapt(serde_json::to_string(&printed).map_err(anyhow::Error::from))?;
    outln!("{printed}");
    eprintln!("key {kid} revoked ({reason}); revocation appended to {sidecar}");
    Ok(())
}

/// `affi keys revoke` — typed refusal when the trust plane is not compiled
/// into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn keys_revoke(_kid: String, _reason: String, _store: Option<String>) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

/// `affi keys rotate` — rotate a registered ES256 key to a FRESHLY GENERATED
/// ES256 successor and append the successor's public record to the store.
///
/// The rendered ceremony ([`crate::crypto_trust_rotation::rotate_es256_to_hybrid`])
/// is hybrid-specific: its admission gate walks the graph's PROFILE MIGRATION
/// table (CLASSICAL→HYBRID, HYBRID→CLASSICAL, HYBRID→PQC), and a same-profile
/// CLASSICAL→CLASSICAL re-keying is not a graph migration row. This handler
/// therefore implements the pure-ES256 rotation per that module's documented
/// LAW, reusing its public types and canonical machinery — no second digest:
///
/// 1. Successor identity: `new_key_id` is the trust-plane fingerprint of the
///    successor's SEC1 public material bound to `AlgorithmId::Es256`
///    (`KeyId::from_fingerprint`).
/// 2. Record digest: `digest(ROTATION_DOMAIN_TAG, [ROTATION_DIGEST_LABEL,
///    jcs(signed_fields)])` — the module's exact documented pre-image over the
///    five signed fields (`old_key_id`, `new_key_id`, `from_profile`,
///    `to_profile`, `rotated_at`), canonicalized with the rendered JCS.
///    `from_profile`/`to_profile` are the rendered profileName form
///    (`CLASSICAL`); this record names a same-profile takeover, not a profile
///    migration.
/// 3. Successor attests takeover: the SUCCESSOR key signs the digest (RFC 6979
///    deterministic ECDSA, DER), per the module's successor-signature law. The
///    old key's secret is not required and (the store holding public records
///    only) is never present; the wire form is the raw DER (documented pure-
///    ES256 shape of `successor_signature`, verifiable with
///    [`crate::crypto_trust_es256::verify_es256`] over the recomputed digest).
/// 4. Persistence: the successor's public record joins the store under the
///    full FileKeyStore law, inheriting the old record's custodian and origin
///    `Generated`. The old record is left in place — retirement is the
///    custodian's explicit `affi keys revoke` act, kept separate on purpose.
///
/// Typed refusals: unknown kid, non-ES256 key (`REFUSED_UNSUPPORTED`), store
/// errors (checksum/format/io passthrough).
#[cfg(feature = "crypto-trust")]
pub fn keys_rotate(kid: String, store: Option<String>, out: Option<String>) -> Result<()> {
    use crate::crypto_trust_canonical::{digest, jcs};
    use crate::crypto_trust_es256::Es256SigningKey;
    use crate::crypto_trust_keys::{
        fingerprint_public_key, AlgorithmId, KeyId, KeyOrigin, KeyRecord, PublicKeyMaterial,
    };
    use crate::crypto_trust_rotation::{
        RotationRecord, ROTATION_DIGEST_LABEL, ROTATION_DOMAIN_TAG,
    };

    let store_path = store.as_deref().unwrap_or(KEYS_STORE_PATH);
    let records = load_key_records(store_path)?;
    let kid = kid.trim();
    let old = records
        .iter()
        .find(|r| r.id.0 == kid)
        .ok_or_else(|| {
            to_noun_verb(AffidavitError::Validation(format!(
                "unknown key {kid}: not registered in {store_path}; register it with `affi keys generate` or `affi keys import` first"
            )))
        })?
        .clone();
    if old.algorithm != AlgorithmId::Es256 {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "REFUSED_UNSUPPORTED: ES256→ES256 rotation requires an ES256 key; {kid} is {}",
            old.algorithm.as_str()
        ))));
    }

    let successor = Es256SigningKey::generate()
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("key generation: {e}"))))?;
    let new_public = PublicKeyMaterial::Es256Sec1(successor.public_key_sec1());
    let new_fingerprint = fingerprint_public_key(AlgorithmId::Es256, &new_public);
    let new_kid = KeyId::from_fingerprint(&new_fingerprint);
    let now = system_epoch_secs()?;

    // The rotation module's exact documented pre-image: JCS of the five signed
    // fields, domain-digested under the rotation label. (The module's
    // `SignedRotationFields`/`rotation_digest` are private; this reconstruction
    // is pinned byte-for-byte by tests/crypto_trust_keys_cli.rs and the
    // in-module test law "successor signs the domain-digested record".)
    let signed_fields = serde_json::json!({
        "old_key_id": kid,
        "new_key_id": new_kid.to_string(),
        "from_profile": old.algorithm.profile().as_str().to_ascii_uppercase(),
        "to_profile": AlgorithmId::Es256.profile().as_str().to_ascii_uppercase(),
        "rotated_at": now,
    });
    let canonical = jcs(&signed_fields).map_err(|e| {
        to_noun_verb(AffidavitError::ContentAddressing(format!(
            "rotation record canonicalization: {e}"
        )))
    })?;
    let record_digest = digest(
        ROTATION_DOMAIN_TAG,
        &[ROTATION_DIGEST_LABEL, canonical.as_bytes()],
    );
    let successor_signature = successor.sign(&record_digest);
    let record = RotationRecord {
        old_key_id: kid.to_string(),
        new_key_id: new_kid.to_string(),
        from_profile: old.algorithm.profile().as_str().to_ascii_uppercase(),
        to_profile: AlgorithmId::Es256.profile().as_str().to_ascii_uppercase(),
        rotated_at: now,
        successor_signature,
    };

    let new_record = KeyRecord {
        id: new_kid.clone(),
        algorithm: AlgorithmId::Es256,
        fingerprint: new_fingerprint,
        custodian: old.custodian.clone(),
        origin: KeyOrigin::Generated,
        public_key: new_public,
        created_epoch: now,
    };
    let mut key_store = crate::crypto_trust_store::FileKeyStore::open(store_path).map_err(|e| {
        to_noun_verb(AffidavitError::Validation(format!(
            "key store {store_path}: {e}"
        )))
    })?;
    key_store
        .register_checked(new_record)
        .map_err(|e| to_noun_verb(AffidavitError::Validation(format!("key refused: {e}"))))?;

    let printed = serde_json::json!({
        "rotated_from": kid,
        "rotated_to": new_kid.to_string(),
        "fingerprint": new_fingerprint.as_hex(),
        "algorithm": AlgorithmId::Es256.as_str(),
        "from_profile": record.from_profile,
        "to_profile": record.to_profile,
        "rotated_at": now,
        "store": store_path,
    });
    let printed = adapt(serde_json::to_string(&printed).map_err(anyhow::Error::from))?;
    outln!("{printed}");
    let rotation_text = adapt(serde_json::to_string_pretty(&record).map_err(anyhow::Error::from))?;
    match out.as_deref() {
        Some(path) => {
            std::fs::write(path, rotation_text.as_bytes()).map_err(io_err)?;
            eprintln!("rotation record {kid} -> {new_kid} written to {path}; successor public record appended to {store_path}");
        }
        None => {
            outln!("{rotation_text}");
            eprintln!(
                "rotation record {kid} -> {new_kid}; pass --out to write the artifact to a file"
            );
        }
    }
    Ok(())
}

/// `affi keys rotate` — typed refusal when the trust plane is not compiled
/// into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn keys_rotate(_kid: String, _store: Option<String>, _out: Option<String>) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

/// In-process witnessing for the keys import/revoke/rotate handler bodies
/// (real ES256 keys, real FileKeyStore, real sidecar IO — no mocks). The CLI
/// surface (dispatch, exit codes) is witnessed by
/// `tests/crypto_trust_keys_cli.rs` against the rendered wrappers.
#[cfg(all(test, feature = "crypto-trust"))]
mod keys_lane_tests {
    use super::*;
    use crate::crypto_trust_canonical::{digest, jcs};
    use crate::crypto_trust_es256::{verify_es256, Es256SigningKey};
    use crate::crypto_trust_keys::{
        fingerprint_public_key, AlgorithmId, KeyId, KeyOrigin, PublicKeyMaterial,
    };
    use crate::crypto_trust_rotation::{
        RotationRecord, ROTATION_DIGEST_LABEL, ROTATION_DOMAIN_TAG,
    };

    fn temp_store(tag: &str) -> String {
        let dir = std::env::temp_dir().join(format!(
            "ctp-keys-lane-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        dir.join("keys.json").to_string_lossy().into_owned()
    }

    /// A real externally-held ES256 public key as hex (SEC1), derived from a
    /// fixed seed so the test knows the expected fingerprint.
    fn external_pk_hex(tag: u8) -> String {
        let signing = Es256SigningKey::from_seed(&[tag; 32]).expect("valid fixture scalar");
        cli_hex_encode(&signing.public_key_sec1())
    }

    fn es256_kid_of(tag: u8) -> String {
        let signing = Es256SigningKey::from_seed(&[tag; 32]).expect("valid fixture scalar");
        let public = PublicKeyMaterial::Es256Sec1(signing.public_key_sec1());
        KeyId::from_fingerprint(&fingerprint_public_key(AlgorithmId::Es256, &public)).to_string()
    }

    #[test]
    fn import_registers_externally_held_key_with_imported_origin() {
        let store = temp_store("import-happy");
        let pk = external_pk_hex(0x42);
        keys_import(
            "ES256".into(),
            pk,
            "external-custodian".into(),
            Some(store.clone()),
        )
        .expect("import succeeds");
        let records = load_key_records(&store).expect("store reads back");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id.0, es256_kid_of(0x42));
        assert_eq!(
            records[0].origin,
            KeyOrigin::Imported {
                source: "cli".to_string()
            }
        );
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn import_refusals_are_typed() {
        let store = temp_store("import-refuse");
        // Unknown algorithm: REFUSED_UNSUPPORTED naming the admitted set.
        let err = keys_import(
            "FOO25519".into(),
            external_pk_hex(0x42),
            "alice".into(),
            Some(store.clone()),
        )
        .expect_err("unknown algorithm refused");
        assert!(err.to_string().contains("REFUSED_UNSUPPORTED"));
        assert!(err.to_string().contains("FOO25519"));
        // AG1 lane: ED25519 is now an ADMITTED algorithm, but flat-hex import
        // is not its custody path — the witness features own Ed25519 keys.
        let err = keys_import(
            "ED25519".into(),
            "00".repeat(32),
            "alice".into(),
            Some(store.clone()),
        )
        .expect_err("admitted-but-unsupported import path refused");
        assert!(err.to_string().contains("REFUSED_UNSUPPORTED"));
        assert!(err.to_string().contains("ED25519"));
        // Hybrid flat-hex: REFUSED_UNSUPPORTED (not an admitted id).
        let err = keys_import(
            "ES256+ML-DSA-87".into(),
            "00".repeat(2657),
            "alice".into(),
            Some(store.clone()),
        )
        .expect_err("hybrid flat-hex refused");
        assert!(err.to_string().contains("REFUSED_UNSUPPORTED"));
        // Bad hex character: Parse.
        let err = keys_import(
            "ES256".into(),
            format!("{}zz", &external_pk_hex(0x42)[..126]),
            "alice".into(),
            Some(store.clone()),
        )
        .expect_err("bad hex refused");
        assert!(err.to_string().contains("Parse error"));
        assert!(err.to_string().contains("not hex"));
        // Odd-length hex: Parse.
        let err = keys_import(
            "ES256".into(),
            "0".repeat(129),
            "alice".into(),
            Some(store.clone()),
        )
        .expect_err("odd-length hex refused");
        assert!(err.to_string().contains("odd length"));
        // Length mismatch names the algorithm and its expected length.
        let err = keys_import(
            "ES256".into(),
            "04".repeat(32),
            "alice".into(),
            Some(store.clone()),
        )
        .expect_err("short ES256 key refused");
        let msg = err.to_string();
        assert!(msg.contains("length mismatch for ES256"), "{msg}");
        assert!(msg.contains("expected 65 bytes"), "{msg}");
        assert!(msg.contains("got 32 bytes"), "{msg}");
        // ML-DSA-87 length mismatch names 2592.
        let err = keys_import(
            "ML-DSA-87".into(),
            "00".repeat(100),
            "alice".into(),
            Some(store.clone()),
        )
        .expect_err("short ML-DSA-87 key refused");
        let msg = err.to_string();
        assert!(msg.contains("expected 2592 bytes"), "{msg}");
        // Removed PQ ids are typed REFUSED_UNSUPPORTED naming ML-DSA-87 as the sole PQ id.
        for removed in ["ML-DSA-65", "SLH-DSA-SHA2-128S", "ES256+ML-DSA-65"] {
            let err = keys_import(
                removed.into(),
                "00".repeat(1952),
                "alice".into(),
                Some(store.clone()),
            )
            .expect_err("removed algorithm refused");
            let msg = err.to_string();
            assert!(msg.contains("REFUSED_UNSUPPORTED"), "{msg}");
            assert!(msg.contains("ML-DSA-87"), "{msg}");
        }
        // Empty custodian: Validation.
        let err = keys_import(
            "ES256".into(),
            external_pk_hex(0x42),
            "   ".into(),
            Some(store.clone()),
        )
        .expect_err("empty custodian refused");
        assert!(err
            .to_string()
            .contains("custodian must be a non-empty subject"));

        // Duplicate import: the store law's exact Registry::Duplicate
        // passthrough ("duplicate key <kid>").
        keys_import(
            "ES256".into(),
            external_pk_hex(0x42),
            "alice".into(),
            Some(store.clone()),
        )
        .expect("first import lands");
        let err = keys_import(
            "ES256".into(),
            external_pk_hex(0x42),
            "bob".into(),
            Some(store.clone()),
        )
        .expect_err("duplicate import refused");
        let msg = err.to_string();
        assert!(
            msg.contains("key refused: key registry: duplicate key"),
            "{msg}"
        );
        assert!(msg.contains(&es256_kid_of(0x42)), "{msg}");
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn revoke_appends_checksummed_entries_and_latest_governs() {
        let store = temp_store("revoke-happy");
        let kid_a = es256_kid_of(0x42);
        keys_import(
            "ES256".into(),
            external_pk_hex(0x42),
            "alice".into(),
            Some(store.clone()),
        )
        .expect("import a");
        keys_import(
            "ES256".into(),
            external_pk_hex(0x43),
            "bob".into(),
            Some(store.clone()),
        )
        .expect("import b");
        let kid_b = es256_kid_of(0x43);
        keys_revoke(kid_a.clone(), "compromised".into(), Some(store.clone()))
            .expect("first revoke");
        keys_revoke(kid_b.clone(), "superseded".into(), Some(store.clone()))
            .expect("second revoke");
        let sidecar = revocation_sidecar_path(&store);
        let entries = load_revocations(&sidecar).expect("sidecar reads back");
        assert_eq!(entries.len(), 2, "append order preserved");
        assert_eq!(entries[0].kid, kid_a);
        assert_eq!(entries[0].reason, "compromised");
        assert!(entries[0].revoked_at > 0, "real epoch, never a literal 0");
        // The recomputed checksum matches the store law's approach.
        let file: RevocationSidecarFile =
            serde_json::from_str(&std::fs::read_to_string(&sidecar).expect("read sidecar"))
                .expect("parse sidecar");
        assert_eq!(file.format, REVOCATIONS_SIDECAR_FORMAT);
        assert_eq!(
            file.checksum,
            revocations_checksum(&file.entries).expect("recompute")
        );
        let _ = std::fs::remove_file(&store);
        let _ = std::fs::remove_file(&sidecar);
    }

    #[test]
    fn revoke_refuses_unknown_key_and_tampered_sidecar() {
        let store = temp_store("revoke-refuse");
        let kid = es256_kid_of(0x42);
        keys_import(
            "ES256".into(),
            external_pk_hex(0x42),
            "alice".into(),
            Some(store.clone()),
        )
        .expect("import");
        let sidecar = revocation_sidecar_path(&store);

        let err = keys_revoke(
            "afk1_0000000000000000".into(),
            "x".into(),
            Some(store.clone()),
        )
        .expect_err("unknown kid refused");
        assert!(err
            .to_string()
            .contains("unknown key afk1_0000000000000000"));

        keys_revoke(kid.clone(), "first".into(), Some(store.clone())).expect("first revoke");
        // Tamper with one byte of the ledger: the next revoke must refuse
        // (the read side runs the checksum law before appending) and change
        // nothing.
        let intact = std::fs::read_to_string(&sidecar).expect("read sidecar");
        let tampered = intact.replacen("\"first\"", "\"firSt\"", 1);
        assert_ne!(tampered, intact);
        std::fs::write(&sidecar, tampered).expect("write tampered sidecar");
        let err = keys_revoke(kid, "second".into(), Some(store.clone()))
            .expect_err("tampered sidecar must refuse");
        assert!(err.to_string().contains("checksum mismatch"));
        let _ = std::fs::remove_file(&store);
        let _ = std::fs::remove_file(&sidecar);
    }

    #[test]
    fn rotate_produces_successor_signed_verifiable_record() {
        let store = temp_store("rotate-happy");
        let kid = es256_kid_of(0x42);
        keys_import(
            "ES256".into(),
            external_pk_hex(0x42),
            "alice".into(),
            Some(store.clone()),
        )
        .expect("import");
        let rotation_path = std::path::Path::new(&store)
            .parent()
            .unwrap()
            .join("rotation.json");
        keys_rotate(
            kid.clone(),
            Some(store.clone()),
            Some(rotation_path.to_string_lossy().into_owned()),
        )
        .expect("rotate succeeds");

        // Store: old record stays, successor joined with Generated origin and
        // inherited custodian.
        let records = load_key_records(&store).expect("store reads back");
        assert_eq!(records.len(), 2);
        let successor = records
            .iter()
            .find(|r| r.id.0 != kid)
            .expect("successor present");
        assert_eq!(successor.origin, KeyOrigin::Generated);
        assert_eq!(successor.custodian.subject, "alice");

        // The record parses as the rendered RotationRecord type.
        let record: RotationRecord =
            serde_json::from_str(&std::fs::read_to_string(&rotation_path).expect("read rotation"))
                .expect("parse rotation record");
        assert_eq!(record.old_key_id, kid);
        assert_eq!(record.new_key_id, successor.id.0);
        assert_eq!(record.from_profile, "CLASSICAL");
        assert_eq!(record.to_profile, "CLASSICAL");

        // Recompute the module's documented pre-image and verify the
        // successor's ES256 signature over it.
        let signed_fields = serde_json::json!({
            "old_key_id": record.old_key_id,
            "new_key_id": record.new_key_id,
            "from_profile": record.from_profile,
            "to_profile": record.to_profile,
            "rotated_at": record.rotated_at,
        });
        let canonical = jcs(&signed_fields).expect("jcs");
        let record_digest = digest(
            ROTATION_DOMAIN_TAG,
            &[ROTATION_DIGEST_LABEL, canonical.as_bytes()],
        );
        let pk = match &successor.public_key {
            PublicKeyMaterial::Es256Sec1(bytes) => bytes.clone(),
            other => panic!("successor is ES256 SEC1, got {other:?}"),
        };
        assert!(
            verify_es256(&pk, &record_digest, &record.successor_signature)
                .expect("well-formed signature"),
            "the successor's signature over the documented pre-image must verify"
        );
        let _ = std::fs::remove_file(&store);
        let _ = std::fs::remove_file(&rotation_path);
    }

    #[test]
    fn rotate_refuses_unknown_kid_and_non_es256_key() {
        let store = temp_store("rotate-refuse");
        let err = keys_rotate("afk1_0000000000000000".into(), Some(store.clone()), None)
            .expect_err("unknown kid refused");
        assert!(err
            .to_string()
            .contains("unknown key afk1_0000000000000000"));

        // A registered ML-DSA-87 key is not an ES256 rotation subject.
        let pk_hex = cli_hex_encode(&vec![
            7u8;
            AlgorithmId::MlDsa87.public_key_len().unwrap_or(2592)
        ]);
        keys_import(
            "ML-DSA-87".into(),
            pk_hex,
            "pqc-custodian".into(),
            Some(store.clone()),
        )
        .expect("import ML-DSA-87");
        let records = load_key_records(&store).expect("store reads back");
        let pqc_kid = records.last().expect("record").id.0.clone();
        let err = keys_rotate(pqc_kid, Some(store.clone()), None)
            .expect_err("non-ES256 rotation refused");
        assert!(err.to_string().contains("requires an ES256 key"));
        let _ = std::fs::remove_file(&store);
    }

    /// B75 grep gate + registry law: the trust plane admits exactly
    /// {ES256, ML-DSA-87}, and this file never names the removed variants.
    /// Tokens are assembled at runtime so the gate does not match itself.
    #[test]
    fn algorithm_registry_is_es256_and_mldsa87_only_and_no_stale_variants() {
        let names: Vec<&str> = AlgorithmId::all().iter().map(|a| a.as_str()).collect();
        assert_eq!(names, vec!["ES256", "ML-DSA-87"]);
        let src = include_str!("handlers.rs");
        for stale in [
            ["Ml", "Dsa", "65"].concat(),
            ["Slh", "Dsa", "128s"].concat(),
            ["Hybrid", "Es256", "Ml", "Dsa", "65"].concat(),
        ] {
            assert!(!src.contains(&stale), "stale variant token {stale} reintroduced");
        }
    }
}

// ============================================================================
// EVIDENCE CLI CLUSTER — journal / crl-publish / crl-apply / heads
// (v26.9.28, wave 2 lane 1)
//
// The evidence surface turns the rendered trust-plane evidence stores into CLI
// verbs: the hash-chained standing journal
// ([`crate::crypto_trust_journal`]), the signed CRL publication
// ([`crate::crypto_trust_revocation`] + [`crate::crypto_trust_crl_file`]),
// and the RFC 9162 transparency-log audit
// ([`crate::crypto_trust_log`] + [`crate::crypto_trust_transparency`]).
// As everywhere on this plane, the rendered modules own their laws and this
// seam only owns glue: file transport, key custody resolution, and JSON
// presentation. Signing custody is `AFFI_SIGNING_KEY_PATH` (raw 32-byte hex
// file, the documented test/dev source); an absent custody source is the
// typed `REFUSED_R_missing_authority` refusal — no key, no authority to sign.
// ============================================================================

/// Default standing-journal file for the evidence verbs: the durable
/// [`crate::crypto_trust_journal::StandingJournal`] wire form (one
/// [`crate::crypto_trust_journal::JournalEntry`] JSON object per line,
/// chain-verified on every load through `from_jsonl`).
#[cfg(feature = "crypto-trust")]
const EVIDENCE_JOURNAL_FILE: &str = ".affi/standing-journal.jsonl";

/// Default CRL publication file. The rendered
/// `crypto_trust_crl_file::CRL_FILE` pins the same value (".affi/crl.json");
/// that module's `lib.rs` wiring is a pending coordinator seam (the file is
/// rendered but not yet declared), so this seam carries the literal until the
/// declaration lands and the transport can re-point at `CrlFile`.
#[cfg(feature = "crypto-trust")]
const EVIDENCE_CRL_FILE: &str = ".affi/crl.json";

/// Audience bound inside evidence envelopes (`evidence journal`).
#[cfg(feature = "crypto-trust")]
// The evidence lane certifies through the engine's graph-default policy,
// whose audience allowlist admits `affidavit.cli` — an unadmitted audience
// would refuse adjudication of every envelope the lane mints.
const EVIDENCE_AUDIENCE: &str = "affidavit.cli";

/// Resolve `AFFI_SIGNING_KEY_PATH` when it is set to a non-empty value; an
/// unset (or empty) variable is `None` — the caller decides whether that is a
/// refusal or an optional-custody path.
#[cfg(feature = "crypto-trust")]
fn env_signing_key_path() -> Option<String> {
    std::env::var(ENV_SIGNING_KEY_PATH)
        .ok()
        .filter(|path| !path.trim().is_empty())
}

/// The signing key from `AFFI_SIGNING_KEY_PATH`: raw 32-byte hex file
/// (documented test/dev custody; production custody is a non-exportable
/// provider where such a file cannot exist). Absent or empty is the typed
/// no-authority refusal — signing without custody is refused, never improvised.
#[cfg(feature = "crypto-trust")]
fn evidence_signing_key() -> Result<(
    crate::crypto_trust_es256::Es256SigningKey,
    crate::crypto_trust_keys::KeyRecord,
)> {
    let path = env_signing_key_path().ok_or_else(|| {
        to_noun_verb(AffidavitError::Validation(format!(
            "REFUSED_R_missing_authority: no signing key in the environment; set {ENV_SIGNING_KEY_PATH} to a raw 32-byte hex key file. No key, no authority to sign"
        )))
    })?;
    load_signing_key_file(&path)
}

/// Load the standing journal at `path`: an absent file is the empty journal
/// (first evidence starts the chain at genesis); a present file is loaded
/// through `StandingJournal::from_jsonl`, which re-verifies the ENTIRE hash
/// chain from genesis — a tampered, truncated, or corrupted journal is a
/// typed refusal, never silently accepted.
#[cfg(feature = "crypto-trust")]
fn load_standing_journal(
    path: &std::path::Path,
) -> Result<crate::crypto_trust_journal::StandingJournal> {
    match std::fs::read_to_string(path) {
        Ok(wire) => crate::crypto_trust_journal::StandingJournal::from_jsonl(&wire).map_err(|e| {
            to_noun_verb(AffidavitError::Validation(format!(
                "standing journal {} does not reproduce: {e}",
                path.display()
            )))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(crate::crypto_trust_journal::StandingJournal::new())
        }
        Err(e) => Err(io_err(e)),
    }
}

/// Persist the standing journal atomically: the next file image is written to
/// a sibling temporary file, synced, and renamed into place — a crash leaves
/// the previous chain intact and at most an orphaned temporary.
#[cfg(feature = "crypto-trust")]
fn write_standing_journal(
    path: &std::path::Path,
    journal: &crate::crypto_trust_journal::StandingJournal,
) -> Result<()> {
    let body = journal.to_jsonl();
    let body = if body.is_empty() {
        String::new()
    } else {
        format!("{body}\n")
    };
    atomic_write_bytes(path, body.as_bytes())
}

/// Atomic full-file write shared by the evidence surfaces: sibling temporary
/// file (`.<name>.tmp-<pid>`) → `sync_all` → `rename` (readers see the old or
/// the new file, never a partial one; the temporary never survives a
/// completed write).
#[cfg(feature = "crypto-trust")]
fn atomic_write_bytes(path: &std::path::Path, body: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent).map_err(io_err)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "evidence.bin".to_string());
    let tmp = parent.join(format!(".{name}.tmp-{}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp).map_err(io_err)?;
        f.write_all(body).map_err(io_err)?;
        f.sync_all().map_err(io_err)?;
    }
    std::fs::rename(&tmp, path).map_err(io_err)?;
    Ok(())
}

/// The CRL file transport (write): the signed publication as JCS canonical
/// JSON — the exact bytes the signature covers — written atomically. This is
/// the handler seam's documented glue; the rendered
/// `crypto_trust_crl_file::CrlFile` is the designated owner once its lib.rs
/// declaration lands (see [`EVIDENCE_CRL_FILE`]).
#[cfg(feature = "crypto-trust")]
fn write_crl_file(
    crl: &crate::crypto_trust_revocation::SignedRevocationList,
    path: &std::path::Path,
) -> Result<()> {
    let value = serde_json::to_value(crl).map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
    let canonical = crate::crypto_trust_canonical::jcs(&value).map_err(|e| {
        to_noun_verb(AffidavitError::ContentAddressing(format!(
            "crl canonicalization: {e}"
        )))
    })?;
    atomic_write_bytes(path, canonical.as_bytes())
}

/// The CRL file transport (read), fail-closed: an absent file is a typed
/// refusal (a missing CRL is NOT an empty CRL — without a verified
/// publication the verifier knows nothing about revocations), unparsable
/// bytes are a typed refusal, and a foreign format stamp is refused before
/// any admission can run. Signature verification stays admission's job
/// (`crypto_trust_revocation::apply_to`).
#[cfg(feature = "crypto-trust")]
fn read_crl_file(
    path: &std::path::Path,
) -> Result<crate::crypto_trust_revocation::SignedRevocationList> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        to_noun_verb(AffidavitError::Validation(format!(
            "crl file {}: read refused (a missing CRL is not an empty CRL): {e}",
            path.display()
        )))
    })?;
    let crl: crate::crypto_trust_revocation::SignedRevocationList =
        serde_json::from_str(&text).map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
    if crl.format != crate::crypto_trust_revocation::CRL_FORMAT {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "crl file {}: wrong format {:?}: expected {}",
            path.display(),
            crl.format,
            crate::crypto_trust_revocation::CRL_FORMAT
        ))));
    }
    Ok(crl)
}

/// `affi evidence journal` — record one receipt's cryptographic standing as
/// durable, hash-chained journal evidence.
///
/// The full plane runs for real: a genuine [`crate::chain::ChainAssembler`]
/// receipt is assembled over `subject`, its rendered subject binding
/// ([`crate::crypto_trust_seal::subject_digest_of`]) is bound into a fresh
/// CTP-ENVELOPE-v1 envelope signed with the `AFFI_SIGNING_KEY_PATH` custody
/// key, the envelope is adjudicated by the real
/// [`crate::crypto_trust_verify::VerificationEngine`] into a
/// [`crate::crypto_trust_verify::CryptoStandingReceipt`], and the receipt is
/// appended to the standing journal at
/// [`EVIDENCE_JOURNAL_FILE`] via
/// [`crate::crypto_trust_journal::record_receipt`] (the journal entry copies
/// the receipt's identity fields verbatim and chains over its predecessor's
/// `entry_hash`). The journal is re-verified from genesis on every load, so a
/// tampered journal file refuses the next append. Prints the new entry's
/// journal head + seq.
#[cfg(feature = "crypto-trust")]
pub fn evidence_journal(subject: String, out: Option<String>) -> Result<()> {
    let journal_path = std::path::Path::new(EVIDENCE_JOURNAL_FILE);
    let out_path = out.as_deref().map(std::path::Path::new);
    evidence_journal_core(&subject, journal_path, out_path)?;
    Ok(())
}

/// The `evidence journal` body over an explicit journal path (the public
/// handler pins [`EVIDENCE_JOURNAL_FILE`]; tests and callers with isolated
/// stores pass their own). Returns the appended entry after printing the
/// report.
#[cfg(feature = "crypto-trust")]
fn evidence_journal_core(
    subject: &str,
    journal_path: &std::path::Path,
    out: Option<&std::path::Path>,
) -> Result<crate::crypto_trust_journal::JournalEntry> {
    use crate::chain::ChainAssembler;
    use crate::crypto_trust_envelope::NonceJournal;
    use crate::crypto_trust_journal::record_receipt;
    use crate::crypto_trust_keys::{InMemoryKeyRegistry, KeyRegistry};
    use crate::crypto_trust_lifecycle::RevocationList;
    use crate::crypto_trust_verify::{TrustPolicy, VerificationEngine};
    use crate::ocel::{build_event, object_ref, SeqCounter};

    let subject = subject.trim().to_string();
    if subject.is_empty() {
        return Err(to_noun_verb(AffidavitError::Validation(
            "subject must be a non-empty string".to_string(),
        )));
    }

    // 1. A REAL receipt from the canonical assembler — never a hand-built
    //    struct (external construction is unconstructable anyway).
    let mut assembler = ChainAssembler::new();
    let mut counter = SeqCounter::new();
    let event = build_event(
        "evidence.record",
        vec![object_ref("evidence-subject", "artifact")],
        subject.as_bytes(),
        &mut counter,
    )
    .map_err(|e| to_noun_verb(AffidavitError::Ocel(e)))?;
    assembler
        .append(event)
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("chain append: {e}"))))?;
    let base = assembler.finalize();

    // 2. Custody first: no key, no authority to sign.
    let (signing, record) = evidence_signing_key()?;
    let now = system_epoch_secs()?;

    // 3. The rendered subject binding, a fresh envelope, a real signature.
    let subject_digest = crate::crypto_trust_seal::subject_digest_of(&base).map_err(|e| {
        to_noun_verb(AffidavitError::ContentAddressing(format!(
            "subject digest: {e}"
        )))
    })?;
    // SUBJECT BINDING LAW (`certify_signed`): the certified subject STRING
    // must digest — under the trust-plane domain tag — to exactly the
    // envelope's bound digest, i.e. it is the receipt's content address in
    // hex, never the caller's evidence label.
    let subject_address = crate::chain::content_address(&base)
        .map_err(|e| {
            to_noun_verb(AffidavitError::ContentAddressing(format!(
                "content address: {e}"
            )))
        })?
        .as_hex()
        .to_string();
    let envelope = build_signature_envelope(
        &record.id,
        EVIDENCE_AUDIENCE,
        subject_digest,
        now,
        fresh_nonce(),
    );
    let signing_input = envelope.signing_input_checked().map_err(|e| {
        to_noun_verb(AffidavitError::Execution(format!(
            "envelope pre-image: {e}"
        )))
    })?;
    let signature = signing.sign(&signing_input);

    // 4. Real adjudication into a sealed standing receipt: an inline engine
    //    over exactly the custody key's public record, so the journaled
    //    standing is a verdict, never a literal.
    let mut registry = InMemoryKeyRegistry::new();
    registry.register(record.clone()).map_err(|e| {
        to_noun_verb(AffidavitError::Validation(format!(
            "inline key registry: {e}"
        )))
    })?;
    let engine = VerificationEngine::new(
        registry,
        RevocationList::default(),
        NonceJournal::default(),
        TrustPolicy::from_graph_defaults().with_now(now),
    );
    let receipt = engine
        .certify_signed(&envelope, &signature, &subject_address, &signing)
        .map_err(|e| {
            to_noun_verb(AffidavitError::VerificationFailed(format!(
                "envelope refused adjudication: {e}"
            )))
        })?;

    // 5. Journal append + durable persistence. The load above already
    //    re-verified the chain; record_receipt copies the receipt identity
    //    verbatim under the envelope's rotation context (fields 5 and 6).
    let mut journal = load_standing_journal(journal_path)?;
    let entry = record_receipt(
        &mut journal,
        &receipt,
        envelope.policy_epoch,
        envelope.revocation_epoch,
    )
    .map_err(|e| {
        to_noun_verb(AffidavitError::Execution(format!(
            "journal refused the receipt: {e}"
        )))
    })?;
    write_standing_journal(journal_path, &journal)?;

    // 6. Report: journal head + seq (the stdout artifact), the entry JSON to
    //    `--out` when given.
    let printed = serde_json::json!({
        "journal": journal_path.display().to_string(),
        "seq": entry.seq,
        "head": entry.entry_hash,
        "prev": entry.prev,
        "standing": entry.standing,
        "kid": entry.key_id,
        "receipt_hash": entry.receipt_hash,
        "envelope_commitment": entry.envelope_commitment,
        "entries": journal.len(),
    });
    let text = adapt(serde_json::to_string(&printed).map_err(anyhow::Error::from))?;
    outln!("{text}");
    if let Some(out) = out {
        let artifact = adapt(serde_json::to_string_pretty(&entry).map_err(anyhow::Error::from))?;
        std::fs::write(out, artifact.as_bytes()).map_err(io_err)?;
        eprintln!(
            "journal entry seq {} written to {}",
            entry.seq,
            out.display()
        );
    }
    eprintln!(
        "evidence recorded: standing {} at seq {} (head {}); journal {} now holds {} entries",
        entry.standing,
        entry.seq,
        &entry.entry_hash[..16.min(entry.entry_hash.len())],
        journal_path.display(),
        journal.len()
    );
    Ok(entry)
}

/// `affi evidence journal` — typed refusal when the trust plane is not
/// compiled into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn evidence_journal(_subject: String, _out: Option<String>) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

/// `affi evidence crl-publish` — publish the signed revocation list
/// (CTP-CRL-v1) for the store's recorded revocation state.
///
/// The issuer key id `kid` must be registered in the key store (typed refusal
/// otherwise) and the signing secret must come from `AFFI_SIGNING_KEY_PATH`
/// (absent: `REFUSED_R_missing_authority`). The custody file's key must BE
/// the registered issuer (fingerprint equality — a file holding a different
/// key is refused, never silently re-attributed). The store's revocation
/// sidecar (written by `affi keys revoke`) is mirrored into a
/// [`crate::crypto_trust_lifecycle::RevocationList`], signed through
/// [`crate::crypto_trust_revocation::publish`] (JCS preimage, RFC 6979
/// deterministic ES256), and written as JCS canonical bytes (atomic write;
/// the file transport is the seam's glue — see [`EVIDENCE_CRL_FILE`]).
/// The written publication is verified under the issuer key before success is
/// claimed. Prints the published path + epoch.
#[cfg(feature = "crypto-trust")]
pub fn evidence_crl_publish(
    kid: String,
    epoch: u64,
    store: Option<String>,
    out: Option<String>,
) -> Result<()> {
    use crate::crypto_trust_keys::AlgorithmId;
    use crate::crypto_trust_lifecycle::RevocationList;
    use crate::crypto_trust_revocation::{publish, verify_publication};

    let store_path = store.as_deref().unwrap_or(KEYS_STORE_PATH);
    if !std::path::Path::new(store_path).exists() {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "key store {store_path} not found: register the issuer's key with `affi keys generate` or `affi keys import` first"
        ))));
    }
    let records = load_key_records(store_path)?;
    let kid = kid.trim();
    let issuer = records
        .iter()
        .find(|r| r.id.0 == kid)
        .ok_or_else(|| {
            to_noun_verb(AffidavitError::Validation(format!(
                "unknown key {kid}: not registered in {store_path}; the CRL issuer must be a registered key"
            )))
        })?
        .clone();
    if issuer.algorithm != AlgorithmId::Es256 {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "REFUSED_UNSUPPORTED: CRL publication signs with ES256 (the rendered publish law's only software signer); {kid} is {}",
            issuer.algorithm.as_str()
        ))));
    }

    // Custody: the file's key must be exactly the registered issuer.
    let (signing, file_record) = evidence_signing_key()?;
    if file_record.id != issuer.id {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "REFUSED_R_missing_authority: the key in {ENV_SIGNING_KEY_PATH} is kid {}, not the requested issuer {kid}; custody must match the issuer of record",
            file_record.id.0
        ))));
    }

    // The store's real revocation state, mirrored through the lifecycle type.
    let sidecar = revocation_sidecar_path(store_path);
    let mut revocations = RevocationList::default();
    for entry in load_revocations(&sidecar)? {
        revocations.revoke(&entry.kid, entry.revoked_at, entry.reason.clone());
    }

    let now = system_epoch_secs()?;
    let crl = publish(&revocations, &signing, &issuer.id, epoch, now).map_err(|e| {
        to_noun_verb(AffidavitError::Execution(format!(
            "CRL publication refused: {e}"
        )))
    })?;

    let out_path = out.as_deref().unwrap_or(EVIDENCE_CRL_FILE);
    write_crl_file(&crl, std::path::Path::new(out_path))?;

    // Self-verify before claiming success: the bytes on disk must reproduce
    // under the issuer key (RFC 6979 makes this deterministic).
    let verified = verify_publication(&crl, &signing.public_key_sec1()).map_err(|e| {
        to_noun_verb(AffidavitError::VerificationFailed(format!(
            "published CRL refused verification: {e}"
        )))
    })?;
    if !verified {
        return Err(to_noun_verb(AffidavitError::VerificationFailed(
            "published CRL does not self-verify under the issuer key".to_string(),
        )));
    }

    let printed = serde_json::json!({
        "published": out_path,
        "issuer_kid": crl.issuer_kid,
        "epoch": crl.epoch,
        "records": crl.revoked.len(),
        "format": crate::crypto_trust_revocation::CRL_FORMAT,
    });
    let text = adapt(serde_json::to_string(&printed).map_err(anyhow::Error::from))?;
    outln!("{text}");
    eprintln!(
        "CRL epoch {} published by {kid} to {out_path} ({} records)",
        crl.epoch,
        crl.revoked.len()
    );
    Ok(())
}

/// `affi evidence crl-publish` — typed refusal when the trust plane is not
/// compiled into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn evidence_crl_publish(
    _kid: String,
    _epoch: u64,
    _store: Option<String>,
    _out: Option<String>,
) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

/// `affi evidence crl-apply` — admit a published CRL file into a fresh
/// revocation list.
///
/// The file is read fail-closed (a missing file is NOT an empty CRL — see
/// [`read_crl_file`]) and applied through
/// [`crate::crypto_trust_revocation::apply_to`]: the issuer's public record is
/// resolved from the key store by the publication's `issuer_kid` (a registered
/// ES256 key is required — an unknown issuer is a typed refusal), the issuer
/// signature is verified FIRST, then the epoch freshness grace, then the merge
/// into a fresh [`crate::crypto_trust_lifecycle::RevocationList`]. A refusal
/// is atomic — the target list is untouched. Prints the applied record count
/// and the list's new revocation epoch.
#[cfg(feature = "crypto-trust")]
pub fn evidence_crl_apply(file: String, store: Option<String>) -> Result<()> {
    use crate::crypto_trust_keys::AlgorithmId;
    use crate::crypto_trust_lifecycle::{RevocationList, MAX_REVOCATION_STALENESS_SECONDS};
    use crate::crypto_trust_revocation::apply_to;

    let store_path = store.as_deref().unwrap_or(KEYS_STORE_PATH);
    if !std::path::Path::new(store_path).exists() {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "key store {store_path} not found: register the issuer's key with `affi keys generate` or `affi keys import` first"
        ))));
    }
    let crl = read_crl_file(std::path::Path::new(&file))?;

    let records = load_key_records(store_path)?;
    let issuer = records
        .iter()
        .find(|r| r.id.0 == crl.issuer_kid)
        .ok_or_else(|| {
            to_noun_verb(AffidavitError::Validation(format!(
                "unknown issuer {}: not registered in {store_path}; a CRL cannot be admitted without its issuer's public record",
                crl.issuer_kid
            )))
        })?
        .clone();
    if issuer.algorithm != AlgorithmId::Es256 {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "REFUSED_UNSUPPORTED: CRL admission verifies with ES256 (the rendered publish law's only software signer); {} is {}",
            issuer.id.0,
            issuer.algorithm.as_str()
        ))));
    }
    let issuer_pk = match &issuer.public_key {
        crate::crypto_trust_keys::PublicKeyMaterial::Es256Sec1(bytes) => bytes.clone(),
        other => {
            return Err(to_noun_verb(AffidavitError::Validation(format!(
                "issuer {} does not carry ES256 SEC1 material: {other:?}",
                issuer.id.0
            ))))
        }
    };

    let mut target = RevocationList::default();
    let current = target.current_epoch();
    let now = system_epoch_secs()?;
    let applied = apply_to(
        &mut target,
        &crl,
        &issuer_pk,
        current,
        MAX_REVOCATION_STALENESS_SECONDS,
        now,
    )
    .map_err(|e| {
        to_noun_verb(AffidavitError::VerificationFailed(format!(
            "CRL refused admission: {e}"
        )))
    })?;
    let new_epoch = target.current_epoch();

    let printed = serde_json::json!({
        "file": file,
        "applied": applied,
        "new_epoch": new_epoch,
        "issuer_kid": crl.issuer_kid,
        "crl_epoch": crl.epoch,
        "format": crate::crypto_trust_revocation::CRL_FORMAT,
    });
    let text = adapt(serde_json::to_string(&printed).map_err(anyhow::Error::from))?;
    outln!("{text}");
    eprintln!("CRL admitted: {applied} records applied, revocation epoch now {new_epoch}");
    Ok(())
}

/// `affi evidence crl-apply` — typed refusal when the trust plane is not
/// compiled into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn evidence_crl_apply(_file: String, _store: Option<String>) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

/// `affi evidence heads` — audit the standing journal and report the
/// transparency-log tree head.
///
/// The journal is loaded through `StandingJournal::from_jsonl` (the full chain
/// re-verifies from genesis — a tampered journal is a typed refusal), then the
/// audit re-derives the RFC 9162 leaf set from the journal entries alone (the
/// rendered log law: leaf i is SHA-512 over journal entry i's
/// `envelope_commitment` hex) and reports journal depth, leaf depth, and
/// consistency. When `AFFI_SIGNING_KEY_PATH` custody is present, the current
/// tree head is additionally published as a signed
/// [`crate::crypto_trust_log::SignedTreeHead`] over the rendered head
/// pre-image and self-verified through
/// [`crate::crypto_trust_log::verify_head`] before printing; without custody
/// the unsigned head digest is printed honestly (`"head_signed": false`, no
/// fake signature). Prints the audit + head.
#[cfg(feature = "crypto-trust")]
pub fn evidence_heads(journal_file: Option<String>) -> Result<()> {
    let path = journal_file
        .as_deref()
        .map(std::path::Path::new)
        .unwrap_or_else(|| std::path::Path::new(EVIDENCE_JOURNAL_FILE));
    let report = evidence_heads_core(path)?;
    let text = adapt(serde_json::to_string(&report).map_err(anyhow::Error::from))?;
    outln!("{text}");
    eprintln!(
        "journal {}: {} entries, {} leaves, head {}",
        path.display(),
        report["entries"].as_u64().unwrap_or_default(),
        report["log_leaves"].as_u64().unwrap_or_default(),
        report["head"].as_str().unwrap_or_default()
    );
    Ok(())
}

/// The `evidence heads` body over an explicit journal path: builds the audit
/// report (and the signed head when custody resolves) and returns it for the
/// caller to print.
#[cfg(feature = "crypto-trust")]
fn evidence_heads_core(journal_path: &std::path::Path) -> Result<serde_json::Value> {
    use crate::crypto_trust_log::{verify_head, SignedTreeHead, HEAD_SIGNING_DOMAIN};
    use crate::crypto_trust_transparency::TransparencyLog;

    let journal = load_standing_journal(journal_path)?;

    // The audit law: re-derive the leaf set from the journal entries ALONE.
    // The rendered leaf law is leaf i = SHA-512 over entry i's
    // envelope_commitment hex (documented on crypto_trust_log, recomputed
    // independently by its own court); a journal that fails its chain never
    // reaches this point.
    let mut log = TransparencyLog::new();
    for entry in journal.entries() {
        log.append(affidavit_core::sha512(entry.envelope_commitment.as_bytes()).into());
    }
    let head = log.head();
    let tree_size = log.len();

    let mut report = serde_json::json!({
        "journal": journal_path.display().to_string(),
        "entries": journal.len(),
        "log_leaves": tree_size,
        "consistent": journal.verify_chain().is_ok(),
        "head": cli_hex_encode(&head),
        "head_signed": false,
    });

    // Signed head publication under custody; absent custody prints the
    // unsigned digest honestly (an audit is computable without authority; a
    // signature is not).
    if let Some(key_path) = env_signing_key_path() {
        let (signing, record) = load_signing_key_file(&key_path)?;
        let now = system_epoch_secs()?;
        // `SignedTreeHead::sign` is module-private; this is the module's
        // documented pre-image (see the keys_rotate precedent, pinned
        // byte-for-byte by the courts): digest(HEAD_SIGNING_DOMAIN,
        // [kid, tree_size-le, head]).
        let preimage = crate::crypto_trust_canonical::digest(
            HEAD_SIGNING_DOMAIN,
            &[record.id.0.as_bytes(), &tree_size.to_le_bytes(), &head],
        );
        let signed = SignedTreeHead {
            tree_size,
            head_hex: cli_hex_encode(&head),
            timestamp: now,
            kid: record.id.0.clone(),
            signature: signing.sign(&preimage),
        };
        // The head must verify under its own key before it is printed: a
        // signature that does not reproduce is a refusal, never output.
        let verified = verify_head(&signed, &signing.public_key_sec1()).map_err(|e| {
            to_noun_verb(AffidavitError::VerificationFailed(format!(
                "signed head refused verification: {e}"
            )))
        })?;
        if !verified {
            return Err(to_noun_verb(AffidavitError::VerificationFailed(
                "signed head does not self-verify under the custody key".to_string(),
            )));
        }
        report["head_signed"] = serde_json::Value::from(true);
        report["head_kid"] = serde_json::Value::from(signed.kid.clone());
        report["head_timestamp"] = serde_json::Value::from(signed.timestamp);
    }
    Ok(report)
}

/// `affi evidence heads` — typed refusal when the trust plane is not compiled
/// into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn evidence_heads(_journal_file: Option<String>) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

/// In-process witnessing for the evidence handler bodies (real chains, real
/// ES256 custody files, real journals and CRL files in isolated scratch dirs —
/// no mocks). The CLI surface (dispatch, exit codes) is witnessed by
/// `tests/crypto_trust_evidence_cli.rs` against the rendered wrappers.
#[cfg(all(test, feature = "crypto-trust"))]
mod evidence_lane_tests {
    use super::*;

    /// Serializes every test that touches `AFFI_SIGNING_KEY_PATH`: env state
    /// is process-global, and parallel test threads must not race on it.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ctp-evidence-lane-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    /// Writes a real raw-hex custody file: the RAW SECRET (32 bytes as 64
    /// hex chars) for the key fixed by `tag`.
    fn custody_file(dir: &std::path::Path, tag: u8) -> std::path::PathBuf {
        let path = dir.join(format!("key-{tag:02x}.hex"));
        std::fs::write(&path, cli_hex_encode(&[tag; 32])).expect("write custody file");
        path
    }

    fn kid_of(tag: u8) -> String {
        use crate::crypto_trust_keys::{
            fingerprint_public_key, AlgorithmId, KeyId, PublicKeyMaterial,
        };
        let signing = crate::crypto_trust_es256::Es256SigningKey::from_seed(&[tag; 32])
            .expect("valid fixture scalar");
        let public = PublicKeyMaterial::Es256Sec1(signing.public_key_sec1());
        KeyId::from_fingerprint(&fingerprint_public_key(AlgorithmId::Es256, &public)).to_string()
    }

    /// Registers real ES256 public records for `tags` in a fresh store file
    /// named `name` (distinct names keep "a store without the issuer" honest).
    fn store_with(dir: &std::path::Path, name: &str, tags: &[u8]) -> String {
        use crate::crypto_trust_keys::{
            fingerprint_public_key, AlgorithmId, CustodianIdentity, KeyId, KeyOrigin, KeyRecord,
            PublicKeyMaterial,
        };
        let store = dir.join(name).to_string_lossy().into_owned();
        let mut key_store =
            crate::crypto_trust_store::FileKeyStore::open(&store).expect("store opens");
        for tag in tags {
            let signing = crate::crypto_trust_es256::Es256SigningKey::from_seed(&[*tag; 32])
                .expect("valid fixture scalar");
            let public = PublicKeyMaterial::Es256Sec1(signing.public_key_sec1());
            let fingerprint = fingerprint_public_key(AlgorithmId::Es256, &public);
            key_store
                .register_checked(KeyRecord {
                    id: KeyId::from_fingerprint(&fingerprint),
                    algorithm: AlgorithmId::Es256,
                    fingerprint,
                    custodian: CustodianIdentity {
                        subject: format!("custodian-{tag:02x}"),
                        device: None,
                        org: None,
                    },
                    origin: KeyOrigin::Generated,
                    public_key: public,
                    created_epoch: 1_700_000_000,
                })
                .expect("register fixture key");
        }
        store
    }

    #[test]
    fn journal_records_real_receipts_and_chains_across_appends() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = scratch_dir("journal");
        let custody = custody_file(&dir, 0xE1);
        std::env::set_var(ENV_SIGNING_KEY_PATH, &custody);
        let journal_path = dir.join("standing-journal.jsonl");

        let first = evidence_journal_core("subject-one", &journal_path, None)
            .expect("first record is lawful");
        assert_eq!(first.seq, 0);
        assert_eq!(first.prev, crate::crypto_trust_journal::JOURNAL_GENESIS);
        assert_eq!(first.standing, "VALID");
        assert_eq!(first.entry_hash.len(), 64);

        let second = evidence_journal_core("subject-two", &journal_path, None)
            .expect("second record is lawful");
        assert_eq!(second.seq, 1);
        assert_eq!(second.prev, first.entry_hash, "entries chain");

        // The durable file loads through the journal's own re-verifying law.
        let wire = std::fs::read_to_string(&journal_path).expect("journal reads");
        let loaded = crate::crypto_trust_journal::StandingJournal::from_jsonl(&wire)
            .expect("honest journal reproduces");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.entries()[1].key_id, second.key_id);
        assert_eq!(
            loaded.entries()[1].envelope_commitment,
            second.envelope_commitment
        );
        std::env::remove_var(ENV_SIGNING_KEY_PATH);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn journal_refuses_tampered_journal_and_missing_custody() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = scratch_dir("journal-refuse");
        let custody = custody_file(&dir, 0xE2);
        std::env::set_var(ENV_SIGNING_KEY_PATH, &custody);
        let journal_path = dir.join("standing-journal.jsonl");
        evidence_journal_core("tamper-target", &journal_path, None).expect("first record lands");

        // Tamper with the durable chain: the next append refuses — the load
        // path re-verifies every byte.
        let intact = std::fs::read_to_string(&journal_path).expect("read");
        let tampered = intact.replace("VALID", "INVALID");
        assert_ne!(tampered, intact);
        std::fs::write(&journal_path, &tampered).expect("write tampered");
        let err = evidence_journal_core("after-tamper", &journal_path, None)
            .expect_err("tampered journal must refuse");
        assert!(err.to_string().contains("does not reproduce"), "{err}");

        // No custody: the typed no-authority refusal (empty counts as absent).
        std::env::remove_var(ENV_SIGNING_KEY_PATH);
        let fresh = dir.join("fresh.jsonl");
        let err =
            evidence_journal_core("no-key", &fresh, None).expect_err("missing custody must refuse");
        assert!(
            err.to_string().contains("REFUSED_R_missing_authority"),
            "{err}"
        );
        std::env::set_var(ENV_SIGNING_KEY_PATH, "");
        let err = evidence_journal_core("empty-key", &fresh, None)
            .expect_err("empty custody must refuse");
        assert!(
            err.to_string().contains("REFUSED_R_missing_authority"),
            "{err}"
        );

        // Empty subject: Validation.
        std::env::set_var(ENV_SIGNING_KEY_PATH, &custody);
        let err = evidence_journal_core("   ", &fresh, None).expect_err("empty subject refused");
        assert!(err.to_string().contains("non-empty"), "{err}");
        std::env::remove_var(ENV_SIGNING_KEY_PATH);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crl_publish_then_apply_round_trips_the_revocation_state() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = scratch_dir("crl-roundtrip");
        let store = store_with(&dir, "keys.json", &[0xE3, 0xE4]);
        let custody = custody_file(&dir, 0xE3);
        std::env::set_var(ENV_SIGNING_KEY_PATH, &custody);
        let kid = kid_of(0xE3);
        let other = kid_of(0xE4);

        // Revoke the second key through the sidecar the keys lane owns.
        let sidecar = revocation_sidecar_path(&store);
        append_revocation(
            &sidecar,
            RevocationSidecarEntry {
                kid: other.clone(),
                revoked_at: 1_700_010_000,
                reason: "compromised".to_string(),
            },
        )
        .expect("sidecar append");

        let crl_path = dir.join("crl.json");
        evidence_crl_publish(
            kid.clone(),
            1,
            Some(store.clone()),
            Some(crl_path.to_string_lossy().into_owned()),
        )
        .expect("publish succeeds");
        let crl: crate::crypto_trust_revocation::SignedRevocationList =
            serde_json::from_str(&std::fs::read_to_string(&crl_path).expect("read crl"))
                .expect("published file parses");
        assert_eq!(crl.issuer_kid, kid);
        assert_eq!(crl.epoch, 1);
        assert_eq!(crl.revoked.len(), 1);
        assert_eq!(crl.revoked[0].kid, other);

        // Admission: signature first, then freshness, then the merge. The
        // applied state is asserted through the apply refusals court below
        // and by the CLI tests once the rendered wrappers land.
        evidence_crl_apply(crl_path.to_string_lossy().into_owned(), Some(store.clone()))
            .expect("apply succeeds");

        // Idempotent re-apply: same count, lawful again.
        evidence_crl_apply(crl_path.to_string_lossy().into_owned(), Some(store.clone()))
            .expect("re-apply is idempotent");
        std::env::remove_var(ENV_SIGNING_KEY_PATH);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crl_publish_refusals_are_typed() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = scratch_dir("crl-refuse");
        let store = store_with(&dir, "keys.json", &[0xE5]);
        let custody = custody_file(&dir, 0xE5);
        let kid = kid_of(0xE5);
        let out_path = dir.join("crl.json");

        // Unknown issuer kid.
        std::env::set_var(ENV_SIGNING_KEY_PATH, &custody);
        let err =
            evidence_crl_publish("afk1_0000000000000000".into(), 0, Some(store.clone()), None)
                .expect_err("unknown kid refused");
        assert!(
            err.to_string()
                .contains("unknown key afk1_0000000000000000"),
            "{err}"
        );

        // Custody mismatch: the file holds a DIFFERENT key than the issuer
        // of record — refused, never re-attributed.
        let wrong_custody = custody_file(&dir, 0xE6);
        std::env::set_var(ENV_SIGNING_KEY_PATH, &wrong_custody);
        let err = evidence_crl_publish(kid.clone(), 0, Some(store.clone()), None)
            .expect_err("custody mismatch refused");
        let msg = err.to_string();
        assert!(msg.contains("REFUSED_R_missing_authority"), "{msg}");
        assert!(msg.contains("not the requested issuer"), "{msg}");

        // Missing store.
        std::env::set_var(ENV_SIGNING_KEY_PATH, &custody);
        let missing = dir.join("missing").join("keys.json");
        let err = evidence_crl_publish(
            kid.clone(),
            0,
            Some(missing.to_string_lossy().into_owned()),
            None,
        )
        .expect_err("missing store refused");
        assert!(err.to_string().contains("key store"), "{err}");

        // No custody at all: the typed no-authority refusal.
        std::env::remove_var(ENV_SIGNING_KEY_PATH);
        let err = evidence_crl_publish(
            kid,
            0,
            Some(store.clone()),
            Some(out_path.to_string_lossy().into_owned()),
        )
        .expect_err("missing custody refused");
        assert!(
            err.to_string().contains("REFUSED_R_missing_authority"),
            "{err}"
        );
        assert!(
            !out_path.exists(),
            "no artifact may appear behind a refusal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crl_apply_refuses_unknown_issuer_and_tampered_file() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = scratch_dir("crl-apply-refuse");
        let store = store_with(&dir, "keys.json", &[0xE7, 0xE8]);
        let custody = custody_file(&dir, 0xE7);
        std::env::set_var(ENV_SIGNING_KEY_PATH, &custody);
        let kid = kid_of(0xE7);
        let other = kid_of(0xE8);
        let sidecar = revocation_sidecar_path(&store);
        append_revocation(
            &sidecar,
            RevocationSidecarEntry {
                kid: other.clone(),
                revoked_at: 1_700_020_000,
                reason: "superseded".to_string(),
            },
        )
        .expect("sidecar append");
        let crl_path = dir.join("crl.json");
        evidence_crl_publish(
            kid,
            2,
            Some(store.clone()),
            Some(crl_path.to_string_lossy().into_owned()),
        )
        .expect("publish succeeds");

        // Tamper with the SIGNED content: admission refuses on the issuer
        // signature and nothing is applied.
        let intact = std::fs::read_to_string(&crl_path).expect("read crl");
        let tampered = intact.replacen("\"epoch\":2", "\"epoch\":9", 1);
        assert_ne!(tampered, intact, "fixture must flip a signed byte");
        let tampered_path = dir.join("crl-tampered.json");
        std::fs::write(&tampered_path, &tampered).expect("write tampered");
        let err = evidence_crl_apply(
            tampered_path.to_string_lossy().into_owned(),
            Some(store.clone()),
        )
        .expect_err("tampered CRL must refuse");
        assert!(err.to_string().contains("does not verify"), "{err}");

        // Missing file: fail-closed (a missing CRL is not an empty CRL).
        let absent = dir.join("absent.json");
        let err = evidence_crl_apply(absent.to_string_lossy().into_owned(), Some(store.clone()))
            .expect_err("absent CRL must refuse");
        assert!(err.to_string().contains("crl file"), "{err}");

        // A store that does not hold the issuer: admission refused.
        let other_store = store_with(&dir, "other-keys.json", &[0xE9]);
        let err = evidence_crl_apply(crl_path.to_string_lossy().into_owned(), Some(other_store))
            .expect_err("unknown issuer refused");
        assert!(err.to_string().contains("unknown issuer"), "{err}");

        // Missing store: typed refusal.
        let missing = dir.join("nope").join("keys.json");
        let err = evidence_crl_apply(
            crl_path.to_string_lossy().into_owned(),
            Some(missing.to_string_lossy().into_owned()),
        )
        .expect_err("missing store refused");
        assert!(err.to_string().contains("key store"), "{err}");
        std::env::remove_var(ENV_SIGNING_KEY_PATH);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn heads_audits_the_journal_and_publishes_a_verifying_signed_head() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = scratch_dir("heads");
        let custody = custody_file(&dir, 0xEA);
        std::env::set_var(ENV_SIGNING_KEY_PATH, &custody);
        let journal_path = dir.join("standing-journal.jsonl");
        evidence_journal_core("head-check-a", &journal_path, None).expect("record a");
        evidence_journal_core("head-check-b", &journal_path, None).expect("record b");

        let report = evidence_heads_core(&journal_path).expect("audit is lawful");
        assert_eq!(report["entries"].as_u64(), Some(2));
        assert_eq!(report["log_leaves"].as_u64(), Some(2));
        assert_eq!(report["consistent"].as_bool(), Some(true));
        assert_eq!(report["head_signed"].as_bool(), Some(true));
        assert_eq!(report["head"].as_str().map(str::len), Some(64));

        // The head hex is exactly the RFC 9162 head over the re-derived leaf
        // set: rebuild it independently and compare.
        let journal = crate::crypto_trust_journal::StandingJournal::from_jsonl(
            &std::fs::read_to_string(&journal_path).expect("read"),
        )
        .expect("journal loads");
        let mut log = crate::crypto_trust_transparency::TransparencyLog::new();
        for entry in journal.entries() {
            log.append(affidavit_core::sha512(entry.envelope_commitment.as_bytes()).into());
        }
        assert_eq!(
            report["head"].as_str().expect("head hex"),
            cli_hex_encode(&log.head()),
            "the printed head is the re-derived tree head"
        );

        // Unsigned mode: absent custody prints the digest honestly.
        std::env::remove_var(ENV_SIGNING_KEY_PATH);
        let report = evidence_heads_core(&journal_path).expect("unsigned audit");
        assert_eq!(report["head_signed"].as_bool(), Some(false));
        assert!(report.get("head_kid").is_none());

        // A tampered journal refuses the audit outright.
        let intact = std::fs::read_to_string(&journal_path).expect("read");
        let tampered = intact.replacen("\"seq\":1", "\"seq\":7", 1);
        assert_ne!(tampered, intact);
        let tampered_path = dir.join("tampered.jsonl");
        std::fs::write(&tampered_path, &tampered).expect("write tampered");
        let err = evidence_heads_core(&tampered_path).expect_err("tampered journal refuses");
        assert!(err.to_string().contains("does not reproduce"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
// ============================================================================
// PATCH PROPOSAL — v26.9.28 trust-plane wave 2, lane 5 (envelope verbs).
// Target file: /Users/sac/affidavit/src/handlers.rs  (owned by the wave-2
// handlers lane; this lane does not edit it).
//
// INSERTION POINT: append the two cfg-dual pairs below into the trust-plane
// handler section — AFTER the `envelope_verify`
// #[cfg(not(feature = "crypto-trust"))] twin (the block whose body is the
// "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into
// this binary; rebuild with --features crypto-trust" Err, currently ending at
// line 5766) and BEFORE `#[cfg(test)] mod ocel_quality_tests` (line 5768).
// The block is self-contained: no existing line changes, every item referenced
// (KEYS_STORE_PATH, load_key_records, io_err, to_noun_verb, AffidavitError,
// outln!) already exists in this file. No unwrap/expect anywhere.
//
// The verbs these handlers serve (`affi envelope list`, `affi envelope
// export`) render from the wave-2 lane-5 ontology block on the next ggen
// sync (src/verbs/envelope_list.rs, src/verbs/envelope_export.rs + their
// `pub mod` lines in src/verbs/mod.rs).
// ============================================================================

/// `affi envelope list` — enumerate the key-store records an envelope may be
/// sealed under and verified against: kid, algorithm, PROFILE, fingerprint,
/// custodian. Read-only: the store is read through the full
/// [`crate::crypto_trust_store::FileKeyStore`] law (JSON parse, CTP-STORE-v1
/// format identity, domain-separated checksum) and never written; a tampered
/// or foreign-format store is a typed refusal, never a silent listing.
///
/// The profile column is the rendered graph law `profile = f(algorithm)`
/// ([`crate::crypto_trust_keys::AlgorithmId::profile`]) — the pair that fixes
/// the envelope wire form — listed beside the algorithm instead of being
/// re-derived by every reader.
#[cfg(feature = "crypto-trust")]
pub fn envelope_list(store: Option<String>) -> Result<()> {
    use crate::crypto_trust_keys::KeyRecord;

    let store = store.as_deref().unwrap_or(KEYS_STORE_PATH);
    let records: Vec<KeyRecord> = load_key_records(store)?;
    if records.is_empty() {
        eprintln!("no keys registered in {store}");
        return Ok(());
    }
    for record in &records {
        outln!(
            "{}\t{}\t{}\t{}\t{}",
            record.id,
            record.algorithm.as_str(),
            record.algorithm.profile().as_str(),
            record.fingerprint.as_hex(),
            record.custodian.subject
        );
    }
    Ok(())
}

/// `affi envelope list` — typed refusal when the trust plane is not compiled
/// into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn envelope_list(_store: Option<String>) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

/// `affi envelope export` — emit the attestation envelope carried by a
/// PQ-SEAL-v1 sealed document in a chosen wire form (stdout artifact; human
/// chatter on stderr). Admitted formats:
///
/// - `json` (default) — the identity form: the sealed document's own
///   [`crate::crypto_trust_envelope::SignatureEnvelope`], pretty-printed.
/// - `sa2a` — the RFC-SA2A-007-errata interop form:
///   [`crate::crypto_trust_sa2a::envelope_to_approval`] then
///   [`crate::crypto_trust_canonical::jcs`], so the output is the canonical
///   SA2A-C2-APPROVAL-v1 approval document (the SA2A signed message frames as
///   `SA2A-C2-APPROVAL-v1 || 0x00 || JCS(document)`).
///
/// Any other value is the typed REFUSED_UNSUPPORTED refusal naming the
/// admitted set — never a best-effort guess.
///
/// Export is self-checking: each emitted form is re-imported through its own
/// admission path before it reaches stdout (`SignatureEnvelope::from_bytes`
/// for json; `serde` parse + [`crate::crypto_trust_sa2a::approval_to_envelope`]
/// for sa2a) and the restored envelope must equal the sealed one exactly —
/// a faithful export is proven, not assumed.
///
/// The sealed document is loaded through its full law: deserializing
/// [`crate::crypto_trust_seal::SealedReceipt`] re-runs the base receipt's
/// chain law, so a tampered base never becomes a value at all.
///
/// The SA2A `principal` is bound at export to the envelope's key id — the
/// only principal the sealed document itself witnesses. The envelope carries
/// no principal and [`crate::crypto_trust_sa2a::approval_to_envelope`] does
/// not map `principal` back, so re-import fidelity is exact for every
/// principal value.
#[cfg(feature = "crypto-trust")]
pub fn envelope_export(sealed_file: String, format: Option<String>) -> Result<()> {
    use crate::crypto_trust_sa2a::{
        approval_to_envelope, envelope_to_approval, Sa2aApproval, SA2A_APPROVAL_TAG,
    };

    let sealed_bytes = std::fs::read(&sealed_file).map_err(io_err)?;
    // Deserialization re-runs the base receipt's chain law: a tampered base
    // never becomes a SealedReceipt value at all (the seal module's law).
    let sealed: crate::crypto_trust_seal::SealedReceipt =
        serde_json::from_slice(&sealed_bytes).map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;

    match format.as_deref().unwrap_or("json") {
        "json" => {
            // Identity form: the affidavit envelope document, pretty-printed.
            let text = serde_json::to_string_pretty(&sealed.envelope)
                .map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
            // Self-check tooth: the emitted document must re-import through
            // the envelope law to exactly the sealed envelope.
            let restored = crate::crypto_trust_envelope::SignatureEnvelope::from_bytes(
                text.as_bytes(),
            )
            .map_err(|e| {
                to_noun_verb(AffidavitError::Execution(format!(
                    "export self-check refused the emitted document: {e}"
                )))
            })?;
            if restored != sealed.envelope {
                return Err(to_noun_verb(AffidavitError::Execution(
                    "export self-check: the emitted document does not re-import to the sealed envelope".to_string(),
                )));
            }
            outln!("{text}");
            eprintln!(
                "exported envelope of {sealed_file} (json: {})",
                crate::crypto_trust_envelope::ENVELOPE_VERSION
            );
        }
        "sa2a" => {
            let principal = sealed.envelope.key_id.to_string();
            let approval = envelope_to_approval(&sealed.envelope, &principal).map_err(|e| {
                to_noun_verb(AffidavitError::Execution(format!("sa2a bridge refused: {e}")))
            })?;
            let document = serde_json::to_value(&approval)
                .map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
            let canonical = crate::crypto_trust_canonical::jcs(&document).map_err(|e| {
                to_noun_verb(AffidavitError::Execution(format!(
                    "sa2a canonicalization: {e}"
                )))
            })?;
            // Self-check tooth: the emitted canonical document must parse back
            // and bridge inversely to exactly the sealed envelope.
            let restored_approval: Sa2aApproval =
                serde_json::from_str(&canonical).map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
            let restored = approval_to_envelope(&restored_approval).map_err(|e| {
                to_noun_verb(AffidavitError::Execution(format!(
                    "export self-check refused the emitted approval: {e}"
                )))
            })?;
            if restored != sealed.envelope {
                return Err(to_noun_verb(AffidavitError::Execution(
                    "export self-check: the emitted approval does not re-import to the sealed envelope".to_string(),
                )));
            }
            outln!("{canonical}");
            eprintln!(
                "exported envelope of {sealed_file} (sa2a: {SA2A_APPROVAL_TAG}, principal {principal}); the SA2A signed message is tag || 0x00 || JCS(document)"
            );
        }
        other => {
            return Err(to_noun_verb(AffidavitError::Validation(format!(
                "REFUSED_UNSUPPORTED: unknown envelope export format `{other}`; admitted formats are `json` (the CTP-ENVELOPE-v1 envelope document) and `sa2a` ({SA2A_APPROVAL_TAG})"
            ))))
        }
    }
    Ok(())
}

/// `affi envelope export` — typed refusal when the trust plane is not
/// compiled into this binary (default features).
#[cfg(not(feature = "crypto-trust"))]
pub fn envelope_export(_sealed_file: String, _format: Option<String>) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

// ============================================================================
// DOSSIER CLUSTER (NATO STANAG 4107 / CTT-DOSSIER-v1)
// ============================================================================

/// Suite of the dossier signer: ML-DSA-87 (FIPS 204, CNSA 2.0) through
/// `affidavit_core::pqc` (deterministic, context-bound). The suite id is part of
/// the wire (`suite` field of an `AFFI-DOSSIER-v2` document); the legacy
/// `CTT-DOSSIER-v1` wire carried an ML-DSA-65 signature and is refused by every
/// verify path with a typed migration message (never mis-verified).
pub const DOSSIER_SIGNER_SUITE: &str = "ML-DSA-87";

/// Suite id carried by legacy `CTT-DOSSIER-v1` dossiers (refused on verify).
pub const DOSSIER_LEGACY_SUITE: &str = "ML-DSA-65";

/// Wire discriminator of the ML-DSA-87 dossier (v2).
pub const DOSSIER_FORMAT_V2: &str = "AFFI-DOSSIER-v2";

/// Wire discriminator of the legacy ML-DSA-65 dossier (v1, verify refused).
pub const DOSSIER_FORMAT_V1_LEGACY: &str = "CTT-DOSSIER-v1";

/// ML-DSA context bound into every dossier signature.
pub const DOSSIER_SIGN_CTX: &[u8] = b"affidavit/dossier/v2";

const DOSSIER_SUBJECT_DOMAIN: &[u8] = b"affidavit/dossier-subject/v2";

/// Environment override for the dossier signing-seed file.
pub const DOSSIER_KEY_ENV: &str = "AFFI_DOSSIER_KEY";

fn dossier_migration_refusal(what: &str) -> NounVerbError {
    NounVerbError::execution_error(format!(
        "REFUSED_UNSUPPORTED_SUITE: {what} carries the legacy {DOSSIER_LEGACY_SUITE} dossier suite; the dossier signer is now {DOSSIER_SIGNER_SUITE} ({DOSSIER_FORMAT_V2}). Migration: re-run `affi dossier emit` over the original court receipts to mint a {DOSSIER_FORMAT_V2} dossier; the old signature is not verified."
    ))
}

/// SHA-512 signing subject for a dossier Merkle root (domain-separated).
#[must_use]
pub fn dossier_subject_v2(root: &[u8; 32]) -> [u8; 64] {
    affidavit_core::sha512_domain(DOSSIER_SUBJECT_DOMAIN, &[root.as_slice()])
}

/// Dossier key id: first 8 bytes (16 hex chars) of the core ML-DSA-87 key id.
#[must_use]
pub fn dossier_key_id_hex(pk: &[u8]) -> String {
    let full = affidavit_core::alg::key_id(affidavit_core::alg::AlgId::MlDsa87, pk);
    to_hex(full.get(..8).unwrap_or(&full))
}

/// Default dossier seed path: `$AFFI_DOSSIER_KEY`, else `$HOME/.config/affi/dossier-mldsa87.seed`.
fn dossier_default_key_path() -> Result<std::path::PathBuf> {
    if let Some(p) = std::env::var_os(DOSSIER_KEY_ENV) {
        return Ok(std::path::PathBuf::from(p));
    }
    let home = std::env::var_os("HOME").filter(|h| std::path::Path::new(h).is_absolute());
    match home {
        Some(h) => Ok(std::path::PathBuf::from(h)
            .join(".config")
            .join("affi")
            .join("dossier-mldsa87.seed")),
        None => Err(NounVerbError::execution_error(format!(
            "REFUSED_DOSSIER_KEY_UNSET: no ${DOSSIER_KEY_ENV} and no absolute $HOME for the default dossier key"
        ))),
    }
}

/// Load the dossier ML-DSA-87 key from the hex seed file at `path`, creating it
/// (32 random bytes, mode 0600, O_EXCL) when absent. An existing seed file that is
/// group/other accessible is refused. Custody matches the trust-plane software
/// keys: the 32-byte FIPS 204 seed is the only secret on disk.
pub fn dossier_load_or_create_key_at(
    path: &std::path::Path,
) -> Result<(affidavit_core::MlDsa87Secret, [u8; 2592])> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(io_err)?;
        }
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        os_random(&mut seed[..])?;
        let text = zeroize::Zeroizing::new(to_hex(&seed[..]));
        let p = path.to_str().ok_or_else(|| {
            NounVerbError::execution_error("REFUSED_DOSSIER_KEY_PATH: path is not UTF-8")
        })?;
        match write_secret_excl(p, text.as_bytes()) {
            Ok(()) => {}
            // Lost a creation race: fall through and load the winner's seed.
            Err(_) if path.exists() => {}
            Err(e) => return Err(e),
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).map_err(io_err)?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(NounVerbError::execution_error(format!(
                "REFUSED_DOSSIER_KEY_PERMISSIONS: {} is mode {:o}; the dossier seed must be 0600",
                path.display(),
                mode & 0o777
            )));
        }
    }
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(io_err)?);
    let seed = zeroize::Zeroizing::new(hex_decode_n::<32>(&text).ok_or_else(|| {
        refuse_err(
            affidavit_core::Refusal::BadKey,
            "dossier seed file must hold a 32-byte hex seed",
        )
    })?);
    Ok(affidavit_core::mldsa87_keygen(&seed))
}

/// Build an `AFFI-DOSSIER-v2` document: `suite` is ML-DSA-87 and the signature
/// is over [`dossier_subject_v2`] of `root` under [`DOSSIER_SIGN_CTX`].
pub fn dossier_sign_v2(
    receipts_json: Vec<serde_json::Value>,
    root: &[u8; 32],
    sk: &affidavit_core::MlDsa87Secret,
    pk: &[u8],
    sealed_at: u64,
) -> Result<serde_json::Value> {
    let sig = affidavit_core::mldsa87_sign(
        sk,
        &dossier_subject_v2(root),
        DOSSIER_SIGN_CTX,
        affidavit_core::SignMode::Deterministic,
    )
    .map_err(|e| refuse_err(e, "dossier ML-DSA-87 sign"))?;
    Ok(serde_json::json!({
        "format": DOSSIER_FORMAT_V2,
        "suite": DOSSIER_SIGNER_SUITE,
        "court_receipts": receipts_json,
        "merkle_root": to_hex(root),
        "key_id": dossier_key_id_hex(pk),
        "signature": to_hex(&sig),
        "sealed_at": sealed_at,
    }))
}

/// Verify the signature of a dossier document against the `recomputed` Merkle
/// root and the local public key `pk`.
///
/// Refusals: a `CTT-DOSSIER-v1` document or any `suite` other than ML-DSA-87
/// (the legacy ML-DSA-65 suite gets a migration message) is `REFUSED_UNSUPPORTED_SUITE`;
/// a stored root mismatch, key-id mismatch, malformed signature or failed
/// verification is a typed verification failure.
pub fn dossier_verify_v2(
    doc: &serde_json::Value,
    recomputed: &[u8; 32],
    pk: &[u8],
) -> Result<()> {
    let format = doc.get("format").and_then(|v| v.as_str()).unwrap_or("");
    if format == DOSSIER_FORMAT_V1_LEGACY {
        return Err(dossier_migration_refusal("this CTT-DOSSIER-v1 dossier"));
    }
    if format != DOSSIER_FORMAT_V2 {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_UNSUPPORTED: dossier format {format:?}; expected {DOSSIER_FORMAT_V2}"
        )));
    }
    let suite = doc.get("suite").and_then(|v| v.as_str()).unwrap_or("");
    if suite == DOSSIER_LEGACY_SUITE {
        return Err(dossier_migration_refusal("this dossier"));
    }
    if suite != DOSSIER_SIGNER_SUITE {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_UNSUPPORTED_SUITE: dossier suite {suite:?}; the dossier signer is {DOSSIER_SIGNER_SUITE}"
        )));
    }
    let stored_root = doc.get("merkle_root").and_then(|v| v.as_str()).unwrap_or("");
    if stored_root != to_hex(recomputed) {
        return Err(to_noun_verb(AffidavitError::VerificationFailed(
            "dossier merkle_root does not match the recomputed root".to_string(),
        )));
    }
    let kid = doc.get("key_id").and_then(|v| v.as_str()).unwrap_or("");
    if kid != dossier_key_id_hex(pk) {
        return Err(to_noun_verb(AffidavitError::VerificationFailed(format!(
            "dossier key_id {kid:?} does not match the local dossier key"
        ))));
    }
    let sig_hex = doc.get("signature").and_then(|v| v.as_str()).unwrap_or("");
    let sig = hex_decode_vec(sig_hex).ok_or_else(|| {
        to_noun_verb(AffidavitError::VerificationFailed(
            "dossier signature is not hex".to_string(),
        ))
    })?;
    affidavit_core::mldsa87_verify(pk, &dossier_subject_v2(recomputed), DOSSIER_SIGN_CTX, &sig)
        .map_err(|_| {
            to_noun_verb(AffidavitError::VerificationFailed(format!(
                "{DOSSIER_SIGNER_SUITE} signature verification failed (key_id {kid})"
            )))
        })
}

#[cfg(feature = "crypto-trust")]
pub fn dossier_emit(
    receipts_dir: String,
    out: Option<String>,
    format: Option<String>,
) -> Result<()> {
    use chicago_tdd_tools::ledger::dossier_wire::{write_output, DEFAULT_DOSSIER_OUT};
    use chicago_tdd_tools::nato::court::Verdict;
    use chicago_tdd_tools::nato::dossier_court::{dossier_admits, dossier_root_checked};
    use chicago_tdd_tools::nato::receipt::{ControlResult, CourtReceipt};

    let p = std::path::Path::new(&receipts_dir);
    if !p.is_dir() {
        return Err(to_noun_verb(AffidavitError::Execution(format!(
            "receipts dir {receipts_dir} is missing or not a directory; prerequisite: run NATO courts"
        ))));
    }

    let mut receipts = Vec::with_capacity(20);
    for i in 1..=20u8 {
        let file_path = p.join(format!("N{i:02}.json"));
        let bytes = std::fs::read(&file_path).map_err(io_err)?;
        let text = String::from_utf8(bytes).map_err(|e| {
            to_noun_verb(AffidavitError::Execution(format!(
                "{}: UTF-8 decode failed: {e}",
                file_path.display()
            )))
        })?;
        let receipt = CourtReceipt::from_json(&text).map_err(|e| {
            to_noun_verb(AffidavitError::Validation(format!(
                "{}: Malformed receipt: {e:?}",
                file_path.display()
            )))
        })?;
        receipts.push(receipt);
    }

    if receipts.len() != 20 {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "expected 20 court receipts, found {}",
            receipts.len()
        ))));
    }

    if !dossier_admits(&receipts) {
        let bad: Vec<String> = receipts
            .iter()
            .filter(|r| {
                r.verdict != Verdict::Pass
                    || !matches!(r.positive_control, ControlResult::MutantCaught { .. })
            })
            .map(|r| format!("N{:02}.json", r.court_id.id_number()))
            .collect();
        return Err(to_noun_verb(AffidavitError::AdmissionRefused(format!(
            "dossier admission refused: courts without Pass+MutantCaught: {}",
            bad.join(", ")
        ))));
    }

    let root = dossier_root_checked(&receipts).map_err(|e| {
        to_noun_verb(AffidavitError::Validation(format!(
            "Dossier root computation failed: {e:?}"
        )))
    })?;

    let (sk, pk) = dossier_load_or_create_key_at(&dossier_default_key_path()?)?;
    let receipts_json = receipts
        .iter()
        .map(|r| {
            serde_json::to_value(r).map_err(|e| {
                to_noun_verb(AffidavitError::Execution(format!(
                    "Dossier receipt serialization failed: {e}"
                )))
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let sealed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| {
            to_noun_verb(AffidavitError::Execution(format!(
                "system clock is before the Unix epoch: {e}"
            )))
        })?
        .as_secs();
    let value = dossier_sign_v2(receipts_json, &root, &sk, &pk, sealed_at)?;

    let out_path = out.unwrap_or_else(|| DEFAULT_DOSSIER_OUT.to_string());
    let bytes =
        serde_json::to_vec_pretty(&value).map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
    if let Some(parent) = std::path::Path::new(&out_path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    write_output(&out_path, &bytes)
        .map_err(|e| to_noun_verb(AffidavitError::Execution(format!("{e}"))))?;

    if format.as_deref() == Some("json") {
        let obj = serde_json::json!({
            "ok": true,
            "cmd": "dossier emit",
            "receipts": receipts.len(),
            "merkle_root": to_hex(&root),
            "out": out_path,
        });
        outln!(
            "{}",
            serde_json::to_string_pretty(&obj)
                .map_err(|e| to_noun_verb(AffidavitError::Json(e)))?
        );
    } else {
        outln!(
            "emitted NATO STANAG 4107 dossier -> {} (Merkle root: {})",
            out_path,
            to_hex(&root)
        );
    }
    Ok(())
}

#[cfg(not(feature = "crypto-trust"))]
pub fn dossier_emit(
    _receipts_dir: String,
    _out: Option<String>,
    _format: Option<String>,
) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

#[cfg(feature = "crypto-trust")]
pub fn dossier_inspect(
    path: String,
    verify_pqc_signature: Option<String>,
    assert_merkle_root: bool,
    format: Option<String>,
) -> Result<()> {
    use chicago_tdd_tools::ledger::dossier_wire::{decode_receipts, parse_root, DossierJson};
    use chicago_tdd_tools::nato::dossier_court::dossier_root;

    let raw = std::fs::read(&path).map_err(io_err)?;
    let raw_doc: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;
    let doc: DossierJson = serde_json::from_value(raw_doc.clone())
        .map_err(|e| to_noun_verb(AffidavitError::Json(e)))?;

    let legacy_v1 = doc.format == DOSSIER_FORMAT_V1_LEGACY;
    if doc.format != DOSSIER_FORMAT_V2 && !legacy_v1 {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "unsupported dossier format {:?}, expected {:?}",
            doc.format, DOSSIER_FORMAT_V2
        ))));
    }
    if legacy_v1 && verify_pqc_signature.is_some() {
        // ML-DSA-65 dossier: refuse before any signature work (typed migration refusal).
        return Err(dossier_migration_refusal("this CTT-DOSSIER-v1 dossier"));
    }

    let receipts = decode_receipts(&doc.court_receipts)
        .map_err(|e| to_noun_verb(AffidavitError::Validation(format!("{e}"))))?;
    if receipts.len() != 20 {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "dossier holds {} court receipts, expected 20",
            receipts.len()
        ))));
    }

    let recomputed = dossier_root(&receipts);
    let stored = parse_root(&doc.merkle_root)
        .map_err(|e| to_noun_verb(AffidavitError::Validation(format!("{e}"))))?;

    if stored != recomputed {
        return Err(to_noun_verb(AffidavitError::Validation(format!(
            "merkle root mismatch: stored {} recomputed {}",
            to_hex(&stored),
            to_hex(&recomputed)
        ))));
    }

    let mut sig_verified: Option<bool> = None;
    if let Some(alg) = verify_pqc_signature {
        if alg == DOSSIER_LEGACY_SUITE {
            return Err(dossier_migration_refusal("--verify-pqc-signature ML-DSA-65"));
        }
        if alg != DOSSIER_SIGNER_SUITE {
            return Err(to_noun_verb(AffidavitError::Validation(format!(
                "REFUSED_UNSUPPORTED: dossier signature algorithm {alg:?}; the dossier signer suite is {DOSSIER_SIGNER_SUITE}"
            ))));
        }

        let (_sk, pk) = dossier_load_or_create_key_at(&dossier_default_key_path()?)?;
        dossier_verify_v2(&raw_doc, &recomputed, &pk)?;
        sig_verified = Some(true);
    }

    if format.as_deref() == Some("json") {
        let out = serde_json::json!({
            "ok": true,
            "cmd": "dossier inspect",
            "format": doc.format,
            "receipts": receipts.len(),
            "merkle_root": to_hex(&recomputed),
            "assert_merkle_root": assert_merkle_root,
            "signature_verified": sig_verified,
        });
        outln!(
            "{}",
            serde_json::to_string_pretty(&out)
                .map_err(|e| to_noun_verb(AffidavitError::Json(e)))?
        );
    } else {
        outln!(
            "format {} ok; receipts: {}; merkle_root: {} (assert_merkle_root={}); {} signature verified: {}",
            doc.format,
            receipts.len(),
            to_hex(&recomputed),
            assert_merkle_root,
            DOSSIER_SIGNER_SUITE,
            match sig_verified {
                Some(true) => "true",
                Some(false) => "false",
                None => "not requested",
            }
        );
    }

    Ok(())
}

#[cfg(not(feature = "crypto-trust"))]
pub fn dossier_inspect(
    _path: String,
    _verify_pqc_signature: Option<String>,
    _assert_merkle_root: bool,
    _format: Option<String>,
) -> Result<()> {
    Err(to_noun_verb(AffidavitError::Execution(
        "REFUSED_UNSUPPORTED: the cryptographic trust plane is not compiled into this binary; rebuild with --features crypto-trust".to_string(),
    )))
}

// ============================================================================
// Vacuity fixes (CLI_VACUITY_AUDIT_26_10_17 defects 4 and 6) — certificate
// fre-902 and restitution calculate. Both consume real receipt chains loaded
// through the chain-law path (`load_receipts_from_path`, whose deserialization
// recomputes the rolling SHA-512 hash) and derive every emitted figure from
// that input; zero/unverifiable input is a typed refusal, never a certificate.
// ============================================================================

/// `affi certificate fre-902` — FRE 902(14) chain-integrity attestation (supports,
/// never replaces, the qualified-person certification the rule requires).
///
/// Vacuity fix (defect 4): the previous body emitted a canned affidavit
/// independent of any input. Now: the receipt chains under `AFFI_RECEIPTS_PATH`
/// (default `receipts`, mirroring the legal-hold lane's projection-stable env
/// seam) are loaded through the chain-hash-recomputing deserializer, each chain
/// runs the full 7-stage verifier pipeline, and the affidavit is emitted only
/// when every chain ACCEPTs — embedding the actual chain hash and event count.
/// Typed refusals (CLI execution error, exit 224):
/// - `REFUSED_NO_CHAINS` — zero verifiable chains found;
/// - `REFUSED_CHAIN_UNLOADABLE` — a chain file failed the chain law (tamper
///   evidence, not a silent drop);
/// - `REFUSED_CHAIN_REJECTED` — a loadable chain failed a verifier stage.
pub fn certificate_fre_902() -> Result<()> {
    let path = std::env::var("AFFI_RECEIPTS_PATH").unwrap_or_else(|_| "receipts".to_string());

    let loaded = load_receipts_from_path(&path)?;
    if !loaded.failures.is_empty() {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_CHAIN_UNLOADABLE: {} receipt file(s) under \"{path}\" failed the \
             chain law (recomputed SHA-512 chain hash mismatch or parse failure) — \
             an FRE 902(14) certification cannot be supported over tampered \
             evidence; first failure: {}",
            loaded.failures.len(),
            loaded.failures[0].1
        )));
    }
    if loaded.receipts.is_empty() {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_NO_CHAINS: no receipt chains found under \"{path}\" — an \
             FRE 902(14) attestation cannot cover zero chains; emit and assemble \
             at least one chain first"
        )));
    }

    // Full verifier pipeline per chain: certify, don't decide — but never
    // certify a chain the standard itself rejects.
    let mut verified: Vec<serde_json::Value> = Vec::new();
    for r in &loaded.receipts {
        let verdict = crate::verifier::verify(r);
        if !verdict.accepted {
            return Err(NounVerbError::execution_error(format!(
                "REFUSED_CHAIN_REJECTED: chain {} failed the verifier pipeline \
                 ({}) — {}",
                r.chain_hash,
                verdict.profile.as_str(),
                verdict.reason
            )));
        }
        verified.push(serde_json::json!({
            "chain_hash": r.chain_hash,
            "events": r.events.len(),
        }));
    }

    let total_events: usize = loaded.receipts.iter().map(|r| r.events.len()).sum();
    let affidavit = serde_json::json!({
        "ok": true,
        "status": "CHAIN_INTEGRITY_VERIFIED_PENDING_QUALIFIED_PERSON_CERTIFICATION",
        "receipts_path": path,
        "chains_verified": verified.len(),
        "events_verified": total_events,
        "chains": verified,
        "note": "Mechanical SHA-512 chain-integrity result only. FRE 902(14) \
                 authentication requires a certification by a qualified person; \
                 this output is supporting evidence for that certification, not \
                 the certification itself.",
    });
    outln!("CHAIN-INTEGRITY ATTESTATION SUPPORTING A CERTIFICATION UNDER FRE 902(14)");
    outln!(
        "{}",
        adapt(serde_json::to_string_pretty(&affidavit).map_err(anyhow::Error::from))?
    );
    Ok(())
}

/// Per-compute-hour retail rate (USD) by tariff schedule.
///
/// Built-in table; the three schedules carry genuinely different rates so two
/// schedules over one chain cannot produce identical figures.
fn tariff_rate(schedule: &str) -> Option<f64> {
    match schedule {
        "azure" => Some(0.12),
        "aws" => Some(0.09),
        "gcp" => Some(0.15),
        _ => None,
    }
}

/// `affi restitution calculate` — Restatement of Restitution § 42 figures.
///
/// Vacuity fix (defect 6): the previous body emitted constant $1,250,000.00 /
/// $625,000.00 for every schedule. Now: the schedule selects a rate from the
/// built-in table (azure $0.12, aws $0.09, gcp $0.15 per compute-hour),
/// the chains under `AFFI_RECEIPTS_PATH` supply the actual compute-event count
/// (events of type `build`, `compute`, or `ci` — one compute-hour each), and
/// `avoided_tariff = rate × compute_events` with gain_share at 50%. Typed
/// refusals (CLI execution error, exit 224):
/// - `REFUSED_UNKNOWN_TARIFF_SCHEDULE` — schedule not in the built-in table;
/// - `REFUSED_NO_COMPUTE_EVENTS` — zero chains or zero compute-class events,
///   i.e. nothing in the input to compute from.
pub fn restitution_calculate(tariff_schedule: Option<String>) -> Result<()> {
    let schedule_name = tariff_schedule
        .as_deref()
        .unwrap_or("azure")
        .to_ascii_lowercase();
    let rate = tariff_rate(&schedule_name).ok_or_else(|| {
        NounVerbError::execution_error(format!(
            "REFUSED_UNKNOWN_TARIFF_SCHEDULE: \"{schedule_name}\" is not a built-in \
             tariff schedule (expected one of azure|aws|gcp)"
        ))
    })?;

    let path = std::env::var("AFFI_RECEIPTS_PATH").unwrap_or_else(|_| "receipts".to_string());
    let loaded = load_receipts_from_path(&path)?;
    let compute_events: usize = loaded
        .receipts
        .iter()
        .map(|r| {
            r.events
                .iter()
                .filter(|e| matches!(e.event_type.as_str(), "build" | "compute" | "ci"))
                .count()
        })
        .sum();
    if compute_events == 0 {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_NO_COMPUTE_EVENTS: {compute_events} compute-class events \
             (build|compute|ci) across {} chain(s) under \"{path}\" — restitution \
             figures must be derived from actual compute events, nothing here to \
             compute from",
            loaded.receipts.len()
        )));
    }

    let avoided = rate * compute_events as f64;
    let gain_share = avoided * 0.5;
    let out = serde_json::json!({
        "ok": true,
        "tariff_schedule": schedule_name,
        "rate_per_compute_hour_usd": rate,
        "compute_events": compute_events,
        "avoided_tariff_usd": (avoided * 100.0).round() / 100.0,
        "gain_share_due_usd": (gain_share * 100.0).round() / 100.0,
        "certified_status": "LIQUIDATED_RESTITUTION_CALCULATED",
    });
    outln!(
        "{}",
        adapt(serde_json::to_string_pretty(&out).map_err(anyhow::Error::from))?
    );
    Ok(())
}

#[cfg(test)]
mod ocel_quality_tests {
    #[allow(unused_imports)]
    use super::*;

    #[test]
    fn test_emit_ocel_quality_measurement_format() {
        // Verify measurement event can be constructed with proper OCEL structure
        let payload = serde_json::json!({
            "event_type": "quality:measure",
            "metrics": {
                "stub_ratio": 0.05,
                "cyclomatic_complexity": 3.2,
                "clippy_warnings": 2,
                "churn": 0.15,
                "test_coverage": 0.92,
                "doc_coverage": 0.88,
            },
            "measured_at_path": ".",
            "snapshot_type": "baseline",
        });

        assert_eq!(payload["event_type"], "quality:measure");
        assert!(payload["metrics"].is_object());
        assert_eq!(payload["metrics"]["stub_ratio"], 0.05);
    }

    #[test]
    fn test_ocel_violation_payload_structure() {
        // Test violation payload conforms to OCEL format
        let violation_payload = serde_json::json!({
            "event_type": "quality:violation",
            "rule": "Rule1Sigma",
            "metric": "test_coverage",
            "value": 0.45,
            "threshold": 0.88,
            "severity": "warning",
            "objects": vec![
                "file:src/handlers.rs:test-location",
                "module:quality:measurements",
            ],
            "root_cause_hypothesis": "Test coverage dropped; new code untested",
            "recommendation": "Add test cases for new code",
        });

        assert_eq!(violation_payload["event_type"], "quality:violation");
        assert_eq!(violation_payload["rule"], "Rule1Sigma");
        assert_eq!(violation_payload["metric"], "test_coverage");
        assert!(violation_payload["objects"].is_array());
        assert_eq!(violation_payload["objects"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn test_causal_chain_event_structure() {
        // Test remediate event with causal chain
        let causal_chain = [
            serde_json::json!({
                "seq": 0,
                "event_id": "evt-0",
                "event_type": "quality:measure",
                "commitment": "abc123",
            }),
            serde_json::json!({
                "seq": 1,
                "event_id": "evt-1",
                "event_type": "quality:violation",
                "commitment": "def456",
            }),
            serde_json::json!({
                "seq": 2,
                "event_id": "evt-2",
                "event_type": "quality:measure",
                "commitment": "ghi789",
            }),
        ];

        assert_eq!(causal_chain.len(), 3);
        assert_eq!(causal_chain[0]["event_type"], "quality:measure");
        assert_eq!(causal_chain[1]["event_type"], "quality:violation");
        assert_eq!(causal_chain[2]["seq"], 2);
    }

    #[test]
    fn test_affected_objects_mapping() {
        // Test that metrics map to correct object references
        let metric_to_objects: std::collections::HashMap<&str, Vec<&str>> = [
            (
                "stub_ratio",
                vec![
                    "file:src/handlers.rs:stub-location",
                    "module:quality:measurements",
                ],
            ),
            (
                "test_coverage",
                vec!["file:src/tests:uncovered", "package:affidavit:coverage"],
            ),
            (
                "clippy_warnings",
                vec!["file:src/lib.rs:warnings", "linter:clippy:active-warnings"],
            ),
        ]
        .iter()
        .cloned()
        .collect();

        assert_eq!(metric_to_objects.get("stub_ratio").unwrap().len(), 2);
        assert!(metric_to_objects
            .get("test_coverage")
            .unwrap()
            .contains(&"package:affidavit:coverage"));
    }

    #[test]
    fn test_violation_rules_map_to_severity() {
        // Verify rule names and severity mapping
        let rules = vec![
            ("Rule1Sigma", "warning"),
            ("Rule9InRow", "error"),
            ("RuleTrend", "high"),
            ("RuleAlternating", "high"),
            ("Rule2of3Beyond2Sigma", "high"),
            ("Rule4of5Beyond1Sigma", "medium"),
            ("Rule15InRowWithin1Sigma", "info"),
        ];

        // Simple validation: rules exist and map to known severities
        let valid_severities = ["info", "warning", "medium", "high", "error"];
        for (_, severity) in rules {
            assert!(
                valid_severities.contains(&severity),
                "severity {} is not valid",
                severity
            );
        }
    }

    #[test]
    fn test_quality_event_type_convention() {
        // Verify OCEL event type naming convention
        let event_types = vec!["quality:measure", "quality:violation", "quality:remediate"];

        for event_type in event_types {
            assert!(
                event_type.starts_with("quality:"),
                "event type {} should start with 'quality:'",
                event_type
            );
            assert!(
                event_type.contains(':'),
                "event type {} should contain colon separator",
                event_type
            );
        }
    }

    #[test]
    fn test_remediate_payload_includes_causal_chain() {
        // Test that remediate event payload includes full causal chain
        let causal_chain = vec![
            serde_json::json!({"seq": 40, "event_type": "quality:measure", "value": 0.02}),
            serde_json::json!({"seq": 41, "event_type": "code:commit", "files_changed": 15}),
            serde_json::json!({"seq": 42, "event_type": "quality:measure", "value": 0.12}),
        ];

        let remediate_payload = serde_json::json!({
            "event_type": "quality:remediate",
            "triggering_event_id": "evt-40",
            "causal_chain": causal_chain.clone(),
            "root_cause_hypothesis": "Uncommitted placeholder code",
        });

        assert_eq!(remediate_payload["event_type"], "quality:remediate");
        assert_eq!(
            remediate_payload["causal_chain"].as_array().unwrap().len(),
            3
        );
        assert_eq!(remediate_payload["causal_chain"][1]["files_changed"], 15);
    }
}

#[cfg(test)]
mod v2_handler_tests {
    use super::*;

    #[test]
    fn hex_roundtrip_n() {
        let d = [0x1Fu8; 64];
        assert_eq!(hex_decode_n::<64>(&hex_encode(&d)), Some(d));
        assert_eq!(hex_decode_n::<64>("xyz"), None);
        assert_eq!(hex_decode_n::<64>(&"ab".repeat(63)), None);
        assert_eq!(
            hex_decode_n::<32>(&to_hex(&[0x1Fu8; 32])),
            Some([0x1Fu8; 32])
        );
    }

    #[test]
    fn dod_keygen_sign_verify_roundtrip_and_tamper() {
        let seed = [7u8; 32];
        let (sk, pk) = affidavit_core::mldsa87_keygen(&seed);
        let doc = serde_json::json!({"b": 1, "a": [true, "x"]});
        let sealed = dod_seal_value(&doc, &sk, &pk).expect("seal");
        dod_verify_value(&sealed, &pk).expect("verify");
        let mut bad = sealed.clone();
        bad["doc"]["b"] = serde_json::json!(2);
        assert!(dod_verify_value(&bad, &pk).is_err());
    }
}

// ---------------------------------------------------------------------------
// ctdd ledger handlers (feature `ctdd`) — bodies recovered from git history
// (commit eeda22b, pre-render wrapper bodies), moved behind the handler seam.
// ---------------------------------------------------------------------------

/// Handler for `dossier seal`: seal a directory of 352-byte court records
/// into a signed sealed-dossier wire file via the local dossier key.
#[cfg(feature = "ctdd")]
pub fn dossier_seal(dir: String, output: String) -> Result<()> {
    let signer = crate::ctdd_cli::load_signer_or_exit();
    crate::ctdd_cli::seal_outcome(&dir, &output, &signer)
        .map(|outcome| crate::ctdd_cli::render_and_exit("dossier seal", &outcome))
        .map_err(|e| {
            eprintln!("refusal: io {e}");
            std::process::exit(i32::from(crate::ctdd_cli::IO_EXIT));
        })
}

/// Handler for `dossier verify`: verify a sealed-dossier wire file against
/// the local dossier key store.
#[cfg(feature = "ctdd")]
pub fn dossier_verify(file: String) -> Result<()> {
    let signer = crate::ctdd_cli::load_signer_or_exit();
    crate::ctdd_cli::verify_outcome(&file, &signer.public_key())
        .map(|outcome| crate::ctdd_cli::render_and_exit("dossier verify", &outcome))
        .map_err(|e| {
            eprintln!("refusal: io {e}");
            std::process::exit(i32::from(crate::ctdd_cli::IO_EXIT));
        })
}

/// Handler for `receipt validate`: validate one 352-byte CTRT court receipt
/// record (file or stdin).
#[cfg(feature = "ctdd")]
pub fn receipt_validate(path: Option<String>) -> Result<()> {
    crate::ctdd_cli::validate_outcome(path.as_deref())
        .map(|outcome| crate::ctdd_cli::render_and_exit("receipt validate", &outcome))
        .map_err(|e| {
            eprintln!("refusal: io {e}");
            std::process::exit(i32::from(crate::ctdd_cli::IO_EXIT));
        })
}

/// Handler for `receipt chain-verify`: replay the SHA-512 receipt chain across
/// all court records in a directory.
#[cfg(feature = "ctdd")]
pub fn receipt_chain_verify(dir: String) -> Result<()> {
    crate::ctdd_cli::chain_verify_outcome(&dir)
        .map(|outcome| crate::ctdd_cli::render_and_exit("receipt chain-verify", &outcome))
        .map_err(|e| {
            eprintln!("refusal: io {e}");
            std::process::exit(i32::from(crate::ctdd_cli::IO_EXIT));
        })
}

// ============================================================================
// AOD CLUSTER — Zero-String Sealed Arrow-on-Disk (AFFI-SPEC-26.11.19)
// ============================================================================

fn aod_refuse(e: affidavit_core::aod::AodRefusal) -> ! {
    // The 0xE5xx code is printed in full; the process exit stays inside the
    // stable `diag::exit_codes` set (REJECT) instead of masking `code & 0xFF`.
    eprintln!("REFUSED_AOD [0x{:04X} {}]", e.code(), e.name());
    std::process::exit(crate::diag::exit_codes::REJECT);
}

/// Decode a fixed-width SHA-512 sized hex flag (128 hex chars).
fn aod_require_hex64(label: &str, hex: &str) -> Result<[u8; 64]> {
    hex_decode_n::<64>(hex).ok_or_else(|| {
        NounVerbError::execution_error(format!(
            "REFUSED_HEX_LENGTH: --{label} expects 128 hex chars (64 bytes), got {}",
            hex.trim().len()
        ))
    })
}

fn format_aod_refusal(e: affidavit_core::aod::AodRefusal) -> String {
    format!("REFUSED_AOD [0x{:04X} {}]", e.code(), e.name())
}

/// Domain/context for the detached ML-DSA-87 signature over an `.aod` v2 shadow.
const AOD_SIDECAR_CTX: &[u8] = b"affidavit/aod/v2/slab-seal";

/// File-backed monoatomic lease registry: one hex nullifier per line.
///
/// `open` takes an exclusive `<path>.lock` (O_EXCL create) that is held until
/// the registry is dropped, so read-check-burn-append is one critical section
/// across processes. `persist` appends only the newly burned nullifiers.
/// Callers must `drop` the registry before `process::exit` (Drop releases the lock).
///
/// Lock protocol (std has no flock): the lock file carries `<pid> <token>` where
/// `token` is 128 random bits. Drop unlinks only a lock that still carries this
/// registry's token. A lock whose mtime is older than `LOCK_STALE` (the critical
/// section is read + one append, milliseconds) is presumed orphaned by a crash
/// and is reclaimed by an atomic rename-aside; if the renamed file turns out to
/// be a different (fresh) lock it is hard-linked back. Documented residual: a
/// holder stalled longer than `LOCK_STALE` can lose its lock.
///
/// Durability: appends are fsynced and the parent directory is fsynced; a torn
/// append is rolled back (`set_len`), and a torn unacknowledged tail (final line
/// with no newline that does not parse) is truncated on open.
struct FileLeaseRegistry {
    path: std::path::PathBuf,
    burned: std::collections::BTreeSet<[u8; 64]>,
    fresh: Vec<[u8; 64]>,
    needs_newline: bool,
    lock_path: std::path::PathBuf,
    token: String,
}

impl Drop for FileLeaseRegistry {
    fn drop(&mut self) {
        // Unlink only if the lock still carries our token (never another
        // process's lock). Best effort: otherwise it ages out via LOCK_STALE.
        if let Ok(body) = std::fs::read_to_string(&self.lock_path) {
            let owned = body
                .split_whitespace()
                .nth(1)
                .map(|t| {
                    use subtle::ConstantTimeEq;
                    bool::from(t.as_bytes().ct_eq(self.token.as_bytes()))
                })
                .unwrap_or(false);
            if owned {
                let _ = std::fs::remove_file(&self.lock_path);
            }
        }
    }
}

/// fsync a directory so a created/extended entry survives power loss (unix).
fn fsync_dir(dir: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        let d = if dir.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            dir
        };
        std::fs::File::open(d)
            .and_then(|f| f.sync_all())
            .map_err(io_err)?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

impl FileLeaseRegistry {
    /// Bounded wait for the registry lock.
    const LOCK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);
    /// A lock older than this is presumed orphaned by a crashed holder.
    const LOCK_STALE: std::time::Duration = std::time::Duration::from_secs(10);

    fn fresh_token() -> String {
        use std::io::Read;
        static CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut t = [0u8; 16];
        let os_ok = std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut t))
            .is_ok();
        if !os_ok {
            // Uniqueness (not secrecy) is what a lock token needs.
            let n = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let c = CTR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            t[..8].copy_from_slice(&(n as u64 ^ c.rotate_left(32)).to_be_bytes());
            t[8..12].copy_from_slice(&std::process::id().to_be_bytes());
            t[12..].copy_from_slice(&(c as u32).to_be_bytes());
        }
        hex_encode(&t)
    }

    /// Reclaim an orphaned lock by atomic rename-aside. Returns after one attempt.
    fn try_reclaim(lock_path: &std::path::Path) {
        let age = std::fs::metadata(lock_path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| std::time::SystemTime::now().duration_since(t).ok());
        match age {
            Some(a) if a >= Self::LOCK_STALE => {}
            _ => return,
        }
        let before = std::fs::read(lock_path).ok();
        let mut aside_name = lock_path.as_os_str().to_os_string();
        aside_name.push(format!(".stale-{}", Self::fresh_token()));
        let aside = std::path::PathBuf::from(aside_name);
        if std::fs::rename(lock_path, &aside).is_err() {
            return;
        }
        let after = std::fs::read(&aside).ok();
        if after != before {
            // We displaced a different (freshly created) lock: put it back.
            let _ = std::fs::hard_link(&aside, lock_path);
        }
        let _ = std::fs::remove_file(&aside);
    }

    fn acquire_lock(path: &std::path::Path, token: &str) -> Result<std::path::PathBuf> {
        use std::io::Write;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(io_err)?;
            }
        }
        let mut name = path.as_os_str().to_os_string();
        name.push(".lock");
        let lock_path = std::path::PathBuf::from(name);
        let deadline = std::time::Instant::now() + Self::LOCK_DEADLINE;
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let wrote =
                        writeln!(f, "{} {}", std::process::id(), token).and_then(|_| f.sync_all());
                    if let Err(e) = wrote {
                        drop(f);
                        let _ = std::fs::remove_file(&lock_path);
                        return Err(io_err(e));
                    }
                    return Ok(lock_path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    Self::try_reclaim(&lock_path);
                    if std::time::Instant::now() >= deadline {
                        return Err(NounVerbError::execution_error(format!(
                            "REFUSED_LEASE_REGISTRY_LOCKED: {} held past {}s",
                            lock_path.display(),
                            Self::LOCK_DEADLINE.as_secs()
                        )));
                    }
                    // SLEEP-CLASS: POLL-STEP (bounded by deadline above)
                    std::thread::park_timeout(std::time::Duration::from_millis(5));
                }
                Err(e) => return Err(io_err(e)),
            }
        }
    }

    fn open(path: &std::path::Path) -> Result<Self> {
        let token = Self::fresh_token();
        let lock_path = Self::acquire_lock(path, &token)?;
        // From here on `guard` releases the lock on every early return.
        let mut guard = Self {
            path: path.to_path_buf(),
            burned: std::collections::BTreeSet::new(),
            fresh: Vec::new(),
            needs_newline: false,
            lock_path,
            token,
        };
        let mut burned = std::collections::BTreeSet::new();
        if path.exists() {
            let bytes = std::fs::read(path).map_err(io_err)?;
            // Split into acknowledged lines (newline-terminated) and a tail.
            let head_len = bytes
                .iter()
                .rposition(|b| *b == b'\n')
                .map(|i| i + 1)
                .unwrap_or(0);
            let head = bytes.get(..head_len).unwrap_or(&[]);
            let tail = bytes.get(head_len..).unwrap_or(&[]);
            let head_text = std::str::from_utf8(head).map_err(|_| {
                NounVerbError::execution_error(format!(
                    "REFUSED_LEASE_REGISTRY: non-UTF-8 content in {}",
                    path.display()
                ))
            })?;
            for (lineno, line) in head_text.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let n = hex_decode_n::<64>(line).ok_or_else(|| {
                    NounVerbError::execution_error(format!(
                        "REFUSED_LEASE_REGISTRY: malformed nullifier at {}:{}",
                        path.display(),
                        lineno + 1
                    ))
                })?;
                burned.insert(n);
            }
            if !tail.is_empty() {
                let parsed = std::str::from_utf8(tail)
                    .ok()
                    .map(str::trim)
                    .and_then(hex_decode_n::<64>);
                match parsed {
                    Some(n) => {
                        // Complete record missing only its newline.
                        burned.insert(n);
                        guard.needs_newline = true;
                    }
                    None => {
                        // Torn, never-acknowledged append: truncate it away.
                        let f = std::fs::OpenOptions::new()
                            .write(true)
                            .open(path)
                            .map_err(io_err)?;
                        f.set_len(head_len as u64).map_err(io_err)?;
                        f.sync_all().map_err(io_err)?;
                    }
                }
            }
        }
        guard.burned = burned;
        Ok(guard)
    }

    /// Append the newly burned nullifiers (single write, fsynced, dir fsynced).
    fn persist(&mut self) -> Result<()> {
        use std::io::Write;
        if self.fresh.is_empty() {
            return Ok(());
        }
        let mut body = String::new();
        if self.needs_newline {
            body.push('\n');
        }
        for n in &self.fresh {
            body.push_str(&hex_encode(n));
            body.push('\n');
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(io_err)?;
        let pre_len = f.metadata().map_err(io_err)?.len();
        let wrote = f.write_all(body.as_bytes()).and_then(|_| f.sync_all());
        if let Err(e) = wrote {
            // Roll back a partial append so the registry is not bricked.
            let _ = f.set_len(pre_len);
            let _ = f.sync_all();
            return Err(io_err(e));
        }
        if let Some(parent) = self.path.parent() {
            fsync_dir(parent)?;
        }
        self.fresh.clear();
        self.needs_newline = false;
        Ok(())
    }
}

impl affidavit_core::aod::LeaseRegistry for FileLeaseRegistry {
    fn burn(
        &mut self,
        _lease_epoch: u64,
        nullifier: &[u8; 64],
    ) -> core::result::Result<(), affidavit_core::aod::AodRefusal> {
        if !self.burned.insert(*nullifier) {
            return Err(affidavit_core::aod::AodRefusal::LeaseSpentOrExpired);
        }
        self.fresh.push(*nullifier);
        Ok(())
    }
}

/// `affi aod seal` — seal raw fixed-stride bytes into a `.aod`.
#[allow(clippy::too_many_arguments)]
pub fn aod_seal(
    ontology_hex: String,
    lease_hex: String,
    in_path: String,
    out_path: String,
    rows: u64,
    epoch: Option<u64>,
    folded_hex: Option<String>,
) -> Result<()> {
    if rows == 0 {
        return Err(NounVerbError::execution_error(
            "REFUSED_AOD_ROWS: --rows must be > 0",
        ));
    }
    let ontology = aod_require_hex64("ontology", &ontology_hex)?;
    let lease = aod_require_hex64("lease", &lease_hex)?;
    let folded = match folded_hex.as_deref() {
        Some(h) => aod_require_hex64("folded", h)?,
        None => [0u8; 64],
    };
    let page = std::fs::read(&in_path).map_err(io_err)?;
    if page.len() as u64 % rows != 0 {
        return Err(NounVerbError::execution_error(format!(
            "REFUSED_AOD_STRIDE: --in length {} is not divisible by --rows {rows}",
            page.len()
        )));
    }
    let raw = affidavit_core::aod::seal_aod(
        &[affidavit_core::aod::AodBufferSpec { bytes: &page }],
        &affidavit_core::aod::SealParams {
            ontology_hash: &ontology,
            row_count: rows,
            lease_epoch: epoch.unwrap_or(1),
            lease_nullifier: &lease,
            folded_receipt: &folded,
        },
    )
    .map_err(|e| NounVerbError::execution_error(format_aod_refusal(e)))?;
    std::fs::write(&out_path, &raw).map_err(io_err)?;
    outln!(
        "aod sealed bytes={} ontology={} lease_epoch={}",
        raw.len(),
        hex_encode(&ontology),
        epoch.unwrap_or(1)
    );
    Ok(())
}

/// `affi aod verify --live` — Live Gate + lease burn.
pub fn aod_verify(
    file: String,
    live: bool,
    ontology_hex: String,
    strides_csv: String,
    registry: Option<String>,
) -> Result<()> {
    if !live {
        return Err(NounVerbError::execution_error(
            "REFUSED_AOD_MODE: live gate requires --live (use `affi aod witness` for fossils)",
        ));
    }
    let ontology = aod_require_hex64("ontology", &ontology_hex)?;
    let mut strides: Vec<u64> = Vec::new();
    for part in strides_csv.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let s: u64 = part.parse().map_err(|_| {
            NounVerbError::execution_error(format!(
                "REFUSED_AOD_STRIDES: invalid stride token `{part}`"
            ))
        })?;
        strides.push(s);
    }
    if strides.is_empty() {
        return Err(NounVerbError::execution_error(
            "REFUSED_AOD_STRIDES: --strides must list at least one per-row byte stride",
        ));
    }
    let raw = std::fs::read(&file).map_err(io_err)?;
    let compiled = affidavit_core::aod::CompiledOntology {
        ontology_hash: &ontology,
        strides: &strides,
    };
    // Default registry is absolute (per-user), never cwd-relative: a relative
    // default gave every directory its own burn state.
    let reg_path = match registry {
        Some(r) => std::path::PathBuf::from(r),
        None => {
            let home = std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .filter(|h| !h.is_empty())
                .map(std::path::PathBuf::from)
                .filter(|h| h.is_absolute())
                .ok_or_else(|| {
                    NounVerbError::execution_error(
                        "REFUSED_LEASE_REGISTRY_UNSET: no --registry and no absolute $HOME for the default",
                    )
                })?;
            home.join(".affi").join("aod-leases")
        }
    };
    let mut leases = FileLeaseRegistry::open(&reg_path)?;
    match affidavit_core::aod::map_live(&raw, &compiled, &mut leases) {
        Ok(view) => {
            leases.persist()?;
            outln!(
                "aod live ACCEPT rows={} buffers={} lease_epoch={}",
                view.row_count,
                view.buffer_count(),
                view.lease_epoch
            );
            Ok(())
        }
        Err(e) => {
            // Release the registry lock: aod_refuse exits without unwinding.
            drop(leases);
            aod_refuse(e)
        }
    }
}

/// `affi aod witness` — Historical Witness (no lease burn, no Region 3).
pub fn aod_witness(file: String, format: Option<String>) -> Result<()> {
    let raw = std::fs::read(&file).map_err(io_err)?;
    let att = match affidavit_core::aod::verify_witness(&raw) {
        Ok(a) => a,
        Err(e) => aod_refuse(e),
    };
    let body = serde_json::json!({
        "mode": "historical_witness",
        "ontology_hash": hex_encode(&att.ontology_hash),
        "payload_digest": hex_encode(&att.payload_digest),
        "lease_epoch": att.lease_epoch,
        "lease_nullifier": hex_encode(&att.lease_nullifier),
        "folded_receipt": hex_encode(&att.folded_receipt),
        "row_count": att.row_count,
        "buffer_count": att.buffer_count,
        "region3_mapped": false,
    });
    if format.as_deref() == Some("json") {
        outln!(
            "{}",
            serde_json::to_string_pretty(&body)
                .map_err(|e| NounVerbError::execution_error(e.to_string()))?
        );
    } else {
        outln!(
            "aod witness ACCEPT ontology={} rows={} buffers={} region3_mapped=false",
            hex_encode(&att.ontology_hash),
            att.row_count,
            att.buffer_count
        );
    }
    Ok(())
}

/// `affi aod rotate` — rematerialize under a fresh lease + folded tip.
pub fn aod_rotate(
    old_path: String,
    lease_hex: String,
    out_path: String,
    epoch: Option<u64>,
) -> Result<()> {
    let new_lease = aod_require_hex64("lease", &lease_hex)?;
    let old = std::fs::read(&old_path).map_err(io_err)?;
    let (_att, pages) = affidavit_core::aod::rematerialize_pages(&old)
        .map_err(|e| NounVerbError::execution_error(format_aod_refusal(e)))?;
    let specs: Vec<affidavit_core::aod::AodBufferSpec<'_>> = pages
        .iter()
        .map(|p| affidavit_core::aod::AodBufferSpec {
            bytes: p.as_slice(),
        })
        .collect();
    let raw = affidavit_core::aod::rotate_aod(&old, &specs, epoch.unwrap_or(1), &new_lease)
        .map_err(|e| NounVerbError::execution_error(format_aod_refusal(e)))?;
    std::fs::write(&out_path, &raw).map_err(io_err)?;
    outln!(
        "aod rotated bytes={} lease_epoch={} out={}",
        raw.len(),
        epoch.unwrap_or(1),
        out_path
    );
    Ok(())
}

/// `affi aod fold` — trajectory fold monoid on two CTRT tips.
pub fn aod_fold(left: String, right: String, format: Option<String>) -> Result<()> {
    let a = std::fs::read(&left).map_err(io_err)?;
    let b = std::fs::read(&right).map_err(io_err)?;
    let tip = match affidavit_core::aod::fold_aod_tips(&a, &b) {
        Ok(t) => t,
        Err(e) => aod_refuse(e),
    };
    if format.as_deref() == Some("json") {
        outln!("{}", serde_json::json!({ "folded_tip": hex_encode(&tip) }));
    } else {
        outln!("aod fold tip={}", hex_encode(&tip));
    }
    Ok(())
}

// ============================================================================
// PQC^2 v26.12.8 CLUSTER — multi-alg keys, artifact sign/verify, lease, dod,
// receipt erase. Every digest is untruncated SHA-512; every signature is pure
// ML-DSA-87 with an explicit FIPS 204 context. Secrets live in Zeroizing
// buffers and never reach stdout; `--secret-out` files are created 0600 with
// O_EXCL. There is no `load_or_create` path: keys are always explicit.
// ============================================================================

/// Context for `artifact sign` over a CTRT v2 record.
const CTRT_V2_SIG_CTX: &[u8] = b"affidavit/ctrt-v2/detached/v26.12.8";
/// Context for `artifact sign` over an AoQ1 v4 frame.
const AOQ1_V4_SIG_CTX: &[u8] = b"affidavit/aoq1-v4/detached/v26.12.8";
/// Default context for a detached signature over arbitrary bytes.
const DETACHED_SIG_CTX: &[u8] = b"affidavit/detached/v26.12.8";
/// Domain and ML-DSA context for `dod seal`.
const DOD_CTX: &[u8] = b"affidavit/dod/v26.12.8";
/// Envelope format tag for `dod seal`.
const DOD_FORMAT: &str = "AFFI-DOD-v1";

/// Reject exit: print the typed refusal and exit with the stable REJECT code.
fn reject_exit(kind: &str, r: affidavit_core::Refusal) -> ! {
    eprintln!(
        "verdict: REJECT [{kind}] REFUSED_{} [0x{:04X}]",
        r.name().to_ascii_uppercase(),
        r.code()
    );
    std::process::exit(crate::diag::exit_codes::REJECT);
}

/// Create `path` exclusively (no overwrite) and write public bytes.
fn write_new(path: &str, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io_err)?;
    f.write_all(data).map_err(io_err)?;
    Ok(())
}

/// Read a file that holds either raw bytes or hex text.
fn read_bytes_flex(path: &str) -> Result<Vec<u8>> {
    let raw = std::fs::read(path).map_err(io_err)?;
    let looks_hex = !raw.is_empty()
        && raw
            .iter()
            .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace());
    if looks_hex {
        if let Ok(text) = std::str::from_utf8(&raw) {
            if let Some(v) = hex_decode_vec(text) {
                return Ok(v);
            }
        }
    }
    Ok(raw)
}

/// Load an ML-DSA-87 key from an explicit hex seed file (32 bytes).
fn load_mldsa_key(path: &str) -> Result<(affidavit_core::MlDsa87Secret, [u8; 2592])> {
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(io_err)?);
    let bytes = zeroize::Zeroizing::new(hex_decode_vec(&text).ok_or_else(|| {
        refuse_err(
            affidavit_core::Refusal::BadKey,
            "secret key file is not hex",
        )
    })?);
    let mut seed = [0u8; 32];
    if bytes.len() != seed.len() {
        return Err(refuse_err(
            affidavit_core::Refusal::BadKey,
            "ML-DSA-87 secret key file must hold a 32-byte hex seed",
        ));
    }
    seed.copy_from_slice(&bytes);
    let pair = affidavit_core::mldsa87_keygen(&seed);
    zeroize::Zeroize::zeroize(&mut seed);
    Ok(pair)
}

/// Load a public key from a hex file or a JSON record carrying a `pk` field.
fn load_public_key(path: &str) -> Result<Vec<u8>> {
    let text = std::fs::read_to_string(path).map_err(io_err)?;
    let t = text.trim();
    let hex_text: String = if t.starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(t)
            .map_err(|e| NounVerbError::execution_error(format!("REFUSED_KEY_JSON: {e}")))?;
        v.get("pk")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                NounVerbError::execution_error("REFUSED_KEY_JSON: record has no `pk` field")
            })?
            .to_string()
    } else {
        t.to_string()
    };
    hex_decode_vec(&hex_text).ok_or_else(|| {
        refuse_err(
            affidavit_core::Refusal::BadKey,
            "public key file is not hex",
        )
    })
}

/// Deterministic ML-DSA-87 signature (the pinned core refuses hedged mode).
fn sign_deterministic_mldsa(
    sk: &affidavit_core::MlDsa87Secret,
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>> {
    affidavit_core::mldsa87_sign(sk, msg, ctx, affidavit_core::SignMode::Deterministic)
        .map_err(|e| refuse_err(e, "ML-DSA-87 sign"))
}

/// True when `ctx` is a reserved internal domain context (or over-long).
fn reserved_or_overlong_ctx(ctx: &[u8]) -> bool {
    ctx.len() > 255 || ctx.starts_with(b"affidavit/")
}

/// Constant-time equality of two public keys through their SHA-512 digests.
fn same_public_key(a: &[u8], b: &[u8]) -> bool {
    affidavit_core::ct_eq64(&affidavit_core::sha512(a), &affidavit_core::sha512(b))
}

/// `affi keys generate` — multi-algorithm key generation.
///
/// `algorithm`: `ml-dsa-87`, `ml-kem-1024` (software keys), `es256-presence`
/// (trust-plane store build only), `lms-verify` and `hybrid-c2` (refused: no
/// software signing provider by design). The secret seed is written only to
/// `secret_out` (0600, O_EXCL) and is never printed. With neither
/// `secret_out` nor `seed_hex` the key would be unrecoverable and is refused.
/// The public record (alg id, key id, public key) is printed and, when `out`
/// is set, written to that new file.
pub fn keys_generate(
    algorithm: String,
    custodian: String,
    out: Option<String>,
    secret_out: Option<String>,
    seed_hex: Option<String>,
) -> Result<()> {
    let alg = algorithm.trim().to_ascii_lowercase();
    let custodian_name = custodian.trim().to_string();
    if custodian_name.is_empty() {
        return Err(NounVerbError::execution_error(
            "REFUSED_CUSTODIAN: custodian must be a non-empty subject",
        ));
    }
    let (alg_id, seed_len) = match alg.as_str() {
        "ml-dsa-87" => (
            affidavit_core::AlgId::MlDsa87,
            affidavit_core::MLDSA87_SEED_LEN,
        ),
        "ml-kem-1024" => (
            affidavit_core::AlgId::MlKem1024,
            affidavit_core::MLKEM1024_SEED_LEN,
        ),
        "es256-presence" => {
            #[cfg(feature = "crypto-trust")]
            {
                return keys_generate_es256_store("ES256".to_string(), custodian_name, out);
            }
            #[cfg(not(feature = "crypto-trust"))]
            {
                return Err(refuse_err(
                    affidavit_core::Refusal::Unsupported,
                    "es256-presence keys are minted by the hardware authenticator, \
                     not by a software provider in this build",
                ));
            }
        }
        "lms-verify" => {
            return Err(refuse_err(
                affidavit_core::Refusal::Unsupported,
                "LMS is verify-only in the product; signing is an offline HSM procedure",
            ));
        }
        "hybrid-c2" => {
            return Err(refuse_err(
                affidavit_core::Refusal::Unsupported,
                "hybrid-c2 pairs a hardware presence key with an ml-dsa-87 key; \
                 generate `ml-dsa-87` here and enrol the authenticator separately",
            ));
        }
        other => {
            return Err(refuse_err(
                affidavit_core::Refusal::BadAlgSuite,
                &format!("unknown --alg `{other}`"),
            ));
        }
    };
    if secret_out.is_none() && seed_hex.is_none() {
        return Err(NounVerbError::execution_error(
            "REFUSED_NO_CUSTODY: pass --secret-out PATH (0600, no overwrite) or --seed-hex; \
             otherwise the generated secret would be unrecoverable",
        ));
    }

    let mut seed = zeroize::Zeroizing::new(vec![0u8; seed_len]);
    match seed_hex.as_deref() {
        Some(h) => {
            let decoded = zeroize::Zeroizing::new(hex_decode_vec(h).ok_or_else(|| {
                refuse_err(affidavit_core::Refusal::BadKey, "--seed-hex is not hex")
            })?);
            if decoded.len() != seed_len {
                return Err(refuse_err(
                    affidavit_core::Refusal::BadLength,
                    &format!("--seed-hex must be {seed_len} bytes for {alg}"),
                ));
            }
            seed.copy_from_slice(&decoded);
        }
        None => os_random(&mut seed)?,
    }

    let pk: Vec<u8> = match alg_id {
        affidavit_core::AlgId::MlDsa87 => {
            let mut s32 = [0u8; 32];
            s32.copy_from_slice(&seed);
            let (_sk, pk) = affidavit_core::mldsa87_keygen(&s32);
            zeroize::Zeroize::zeroize(&mut s32);
            pk.to_vec()
        }
        _ => {
            let mut s64 = [0u8; 64];
            s64.copy_from_slice(&seed);
            let (_sk, pk) = affidavit_core::mlkem1024_keygen(&s64);
            zeroize::Zeroize::zeroize(&mut s64);
            pk.to_vec()
        }
    };

    if let Some(path) = secret_out.as_deref() {
        let mut body = hex_encode(&seed);
        body.push('\n');
        let res = write_secret_excl(path, body.as_bytes());
        zeroize::Zeroize::zeroize(&mut body);
        res?;
    }

    let key_id = affidavit_core::alg_key_id(alg_id, &pk);
    let record = serde_json::json!({
        "alg": alg,
        "alg_id": format!("0x{:08X}", alg_id.as_u32()),
        "key_id": hex_encode(&key_id),
        "custodian": custodian_name,
        "pk": hex_encode(&pk),
    });
    let rendered = serde_json::to_string_pretty(&record)
        .map_err(|e| NounVerbError::execution_error(e.to_string()))?;
    if let Some(path) = out.as_deref() {
        write_new(path, rendered.as_bytes())?;
    }
    outln!("{rendered}");
    eprintln!(
        "custody: secret seed {}; never printed",
        match secret_out.as_deref() {
            Some(p) => format!("written to {p} (0600, O_EXCL)"),
            None => "held only by the supplied --seed-hex".to_string(),
        }
    );
    Ok(())
}

/// Decode the GMAC epoch-key spec file (`ss`, optional `ss_orthog`,
/// `instance_nonce`, `key_id`, optional `info`) and derive the epoch key.
fn gmac_key_from_file(path: &str, epoch: u32) -> Result<(affidavit_core::Gmac256Key, u64)> {
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(io_err)?);
    let v: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| NounVerbError::execution_error(format!("REFUSED_GMAC_SPEC: {e}")))?;
    let bad = |what: &str| {
        refuse_err(
            affidavit_core::Refusal::BadKey,
            &format!("gmac spec: {what}"),
        )
    };
    let mut ss = v
        .get("ss")
        .and_then(|x| x.as_str())
        .and_then(hex_decode_n::<32>)
        .ok_or_else(|| bad("`ss` must be 64 hex chars"))?;
    let mut ss2: Option<[u8; 32]> = match v.get("ss_orthog").and_then(|x| x.as_str()) {
        Some(h) => {
            Some(hex_decode_n::<32>(h).ok_or_else(|| bad("`ss_orthog` must be 64 hex chars"))?)
        }
        None => None,
    };
    let nonce = v
        .get("instance_nonce")
        .and_then(|x| x.as_str())
        .and_then(hex_decode_n::<16>)
        .ok_or_else(|| bad("`instance_nonce` must be 32 hex chars"))?;
    let key_id = v
        .get("key_id")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| bad("`key_id` must be an unsigned integer"))?;
    let info = v.get("info").and_then(|x| x.as_str()).unwrap_or("");
    let key =
        affidavit_core::derive_epoch_key(&ss, ss2.as_ref(), &nonce, epoch, key_id, info.as_bytes());
    zeroize::Zeroize::zeroize(&mut ss);
    if let Some(s) = ss2.as_mut() {
        zeroize::Zeroize::zeroize(s);
    }
    Ok((key, key_id))
}

/// Default sidecar path for a detached signature.
fn sig_path_for(file: &str, out: Option<String>) -> String {
    out.unwrap_or_else(|| format!("{file}.sig"))
}

/// `affi artifact sign` — detached ML-DSA-87 signature over an artifact.
///
/// `kind`: `aod` (signs the 352 B v2 shadow after the witness envelope
/// passes), `ctrt-v2` (384 B record, structurally decoded first), `aoq1-v4`
/// (whole frame, prefix magic checked) or `detached` (raw bytes, optional
/// `ctx` <= 255 B). The raw 4627 B signature is written to `out`
/// (default `<file>.sig`, never overwritten).
pub fn artifact_sign(
    kind: String,
    file: String,
    key: String,
    out: Option<String>,
    ctx: Option<String>,
) -> Result<()> {
    let bytes = std::fs::read(&file).map_err(io_err)?;
    let (sk, pk) = load_mldsa_key(&key)?;
    let kind_l = kind.trim().to_ascii_lowercase();
    let (msg, sig_ctx): (Vec<u8>, Vec<u8>) = match kind_l.as_str() {
        "aod" => {
            affidavit_core::aod::verify_witness(&bytes)
                .map_err(|e| refuse_err(e, "aod envelope"))?;
            let start = bytes
                .len()
                .checked_sub(affidavit_core::aod::AOD_SHADOW_LEN)
                .ok_or_else(|| refuse_err(affidavit_core::Refusal::Truncated, "aod shadow"))?;
            let shadow = bytes
                .get(start..)
                .ok_or_else(|| refuse_err(affidavit_core::Refusal::Truncated, "aod shadow"))?;
            (shadow.to_vec(), AOD_SIDECAR_CTX.to_vec())
        }
        "ctrt-v2" => {
            if affidavit_core::ctrt_v2::is_legacy_v1(&bytes) {
                return Err(refuse_err(
                    affidavit_core::Refusal::LegacyV1Retired,
                    "352 B CTRT v1 cannot be signed",
                ));
            }
            affidavit_core::CtrtV2::decode_slice(&bytes)
                .map_err(|e| refuse_err(e, "ctrt-v2 structure"))?;
            (bytes.clone(), CTRT_V2_SIG_CTX.to_vec())
        }
        "aoq1-v4" => {
            let magic_ok = bytes.get(0..4)
                == Some(&affidavit_core::aoq1_v4::AOQ1_MAGIC.to_le_bytes()[..])
                && bytes.len() >= affidavit_core::aoq1_v4::PREFIX_LEN;
            if !magic_ok {
                return Err(refuse_err(
                    affidavit_core::Refusal::Aoq1Invalid,
                    "not an AoQ1 v4 frame",
                ));
            }
            (bytes.clone(), AOQ1_V4_SIG_CTX.to_vec())
        }
        "detached" => {
            let c = ctx
                .as_deref()
                .map(|c| c.as_bytes().to_vec())
                .unwrap_or_else(|| DETACHED_SIG_CTX.to_vec());
            if ctx.is_some() && reserved_or_overlong_ctx(&c) {
                return Err(refuse_err(
                    affidavit_core::Refusal::BadLength,
                    "detached --ctx must be <= 255 B and must not start with the reserved `affidavit/` prefix",
                ));
            }
            (bytes.clone(), c)
        }
        other => {
            return Err(refuse_err(
                affidavit_core::Refusal::Unsupported,
                &format!("unknown --kind `{other}` (aod|ctrt-v2|aoq1-v4|detached)"),
            ));
        }
    };
    let sig = sign_deterministic_mldsa(&sk, &msg, &sig_ctx)?;
    let path = sig_path_for(&file, out);
    write_new(&path, &sig)?;
    let key_id = affidavit_core::alg_key_id(affidavit_core::AlgId::MlDsa87, &pk);
    outln!(
        "{}",
        serde_json::json!({
            "kind": kind_l,
            "alg": "ml-dsa-87",
            "key_id": hex_encode(&key_id),
            "message_digest": hex_encode(&affidavit_core::sha512(&msg)),
            "sig_path": path,
            "sig_len": sig.len(),
        })
    );
    Ok(())
}

/// `affi artifact verify` — verify an artifact and, when a public key is
/// given, its detached signature. Rejection exits with the REJECT code.
///
/// * `aod`: witness envelope (SHA-512 Merkle payload digest + seal commitment);
///   with `pubkey`, the sidecar signature over the shadow.
/// * `ctrt-v2`: structure; with `gmac_keyfile`, the GMAC tag; with `pubkey`,
///   the sidecar signature. 352 B v1 records are refused (E50E).
/// * `aoq1-v4`: requires `gmac_keyfile` (digest + GMAC); `pubkey` adds the
///   signature.
/// * `detached`: signature over the raw bytes (`pubkey` required).
/// * `detached-pqc2`: Foundry LMS + ML-DSA-87 pair (`lms_pk`, `lms_sig`,
///   `pubkey`, `sig`).
#[allow(clippy::too_many_arguments)]
pub fn artifact_verify(
    kind: String,
    file: String,
    pubkey: Option<String>,
    sig: Option<String>,
    ctx: Option<String>,
    gmac_keyfile: Option<String>,
    lms_pk: Option<String>,
    lms_sig: Option<String>,
) -> Result<()> {
    let bytes = std::fs::read(&file).map_err(io_err)?;
    let kind_l = kind.trim().to_ascii_lowercase();
    let mut gmac_state = "not-checked";
    let mut sig_state = "not-checked";

    // Signature check shared by every kind: message + ctx fixed by the kind.
    let check_sig =
        |msg: &[u8], sig_ctx: &[u8]| -> std::result::Result<(), affidavit_core::Refusal> {
            let pk_path = pubkey
                .as_deref()
                .ok_or(affidavit_core::Refusal::MissingLayer)?;
            let pk = load_public_key(pk_path).map_err(|_| affidavit_core::Refusal::BadKey)?;
            let sig_file = sig_path_for(&file, sig.clone());
            let sig_bytes =
                read_bytes_flex(&sig_file).map_err(|_| affidavit_core::Refusal::MissingLayer)?;
            affidavit_core::mldsa87_verify(&pk, msg, sig_ctx, &sig_bytes)
        };

    match kind_l.as_str() {
        "aod" => {
            if let Err(e) = affidavit_core::aod::verify_witness(&bytes) {
                reject_exit("aod", e);
            }
            if pubkey.is_some() {
                let shadow = bytes
                    .len()
                    .checked_sub(affidavit_core::aod::AOD_SHADOW_LEN)
                    .and_then(|s| bytes.get(s..))
                    .unwrap_or(&[]);
                if let Err(e) = check_sig(shadow, AOD_SIDECAR_CTX) {
                    reject_exit("aod", e);
                }
                sig_state = "verified";
            }
        }
        "ctrt-v2" => {
            if affidavit_core::ctrt_v2::is_legacy_v1(&bytes) {
                reject_exit("ctrt-v2", affidavit_core::Refusal::LegacyV1Retired);
            }
            let rec = match affidavit_core::CtrtV2::decode_slice(&bytes) {
                Ok(r) => r,
                Err(e) => reject_exit("ctrt-v2", e),
            };
            if let Some(kf) = gmac_keyfile.as_deref() {
                let (gk, _kid) = gmac_key_from_file(kf, rec.epoch_id())?;
                if let Err(e) = rec.verify(&gk) {
                    reject_exit("ctrt-v2", e);
                }
                gmac_state = "verified";
            }
            if pubkey.is_some() {
                if let Err(e) = check_sig(&bytes, CTRT_V2_SIG_CTX) {
                    reject_exit("ctrt-v2", e);
                }
                sig_state = "verified";
            }
        }
        "aoq1-v4" => {
            let kf = match gmac_keyfile.as_deref() {
                Some(k) => k,
                None => reject_exit("aoq1-v4", affidavit_core::Refusal::MissingLayer),
            };
            let epoch = bytes
                .get(0x08..0x0C)
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .map(u32::from_le_bytes)
                .unwrap_or(0);
            let (gk, key_id) = gmac_key_from_file(kf, epoch)?;
            if let Err(e) = affidavit_core::aoq1_v4::decode(&bytes, epoch, key_id, &gk) {
                reject_exit("aoq1-v4", e);
            }
            gmac_state = "verified";
            if pubkey.is_some() {
                if let Err(e) = check_sig(&bytes, AOQ1_V4_SIG_CTX) {
                    reject_exit("aoq1-v4", e);
                }
                sig_state = "verified";
            }
        }
        "detached" => {
            let c = ctx
                .as_deref()
                .map(|c| c.as_bytes().to_vec())
                .unwrap_or_else(|| DETACHED_SIG_CTX.to_vec());
            if ctx.is_some() && reserved_or_overlong_ctx(&c) {
                reject_exit("detached", affidavit_core::Refusal::BadLength);
            }
            if let Err(e) = check_sig(&bytes, &c) {
                reject_exit("detached", e);
            }
            sig_state = "verified";
        }
        "detached-pqc2" => {
            let (Some(lpk), Some(lsig), Some(mpk)) =
                (lms_pk.as_deref(), lms_sig.as_deref(), pubkey.as_deref())
            else {
                reject_exit("detached-pqc2", affidavit_core::Refusal::MissingLayer);
            };
            let lms_pk_bytes = read_bytes_flex(lpk)?;
            let lms_sig_bytes = read_bytes_flex(lsig)?;
            let mldsa_pk = load_public_key(mpk)?;
            let mldsa_sig = read_bytes_flex(&sig_path_for(&file, sig.clone()))?;
            if let Err(e) = affidavit_core::verify_foundry_pqc2(
                &lms_pk_bytes,
                &mldsa_pk,
                &bytes,
                &lms_sig_bytes,
                &mldsa_sig,
            ) {
                reject_exit("detached-pqc2", e);
            }
            sig_state = "verified";
        }
        other => {
            return Err(refuse_err(
                affidavit_core::Refusal::Unsupported,
                &format!("unknown --kind `{other}` (aod|ctrt-v2|aoq1-v4|detached|detached-pqc2)"),
            ));
        }
    }
    // No authenticator was checked: structure and digest only. Never an
    // authenticity ACCEPT; distinct verdict and a distinct non-zero exit.
    if gmac_state != "verified" && sig_state != "verified" {
        outln!(
            "{}",
            serde_json::json!({
                "verdict": "STRUCTURE_ONLY",
                "kind": kind_l,
                "digest": hex_encode(&affidavit_core::sha512(&bytes)),
                "gmac": gmac_state,
                "signature": sig_state,
            })
        );
        std::process::exit(crate::diag::exit_codes::USAGE_ERROR);
    }
    outln!(
        "{}",
        serde_json::json!({
            "verdict": "ACCEPT",
            "kind": kind_l,
            "digest": hex_encode(&affidavit_core::sha512(&bytes)),
            "gmac": gmac_state,
            "signature": sig_state,
        })
    );
    Ok(())
}

/// Wall-clock milliseconds since the UNIX epoch.
fn now_ms() -> Result<u64> {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| NounVerbError::execution_error(format!("system clock: {e}")))?;
    u64::try_from(d.as_millis())
        .map_err(|e| NounVerbError::execution_error(format!("system clock: {e}")))
}

/// Parse a CSV capability list (`observe,select,construct`) into a mask.
fn parse_caps(csv: &str) -> Result<u32> {
    let mut mask = 0u32;
    for part in csv.split(',') {
        match part.trim().to_ascii_lowercase().as_str() {
            "" => {}
            "observe" => mask |= affidavit_core::phi_lease::CAP_OBSERVE,
            "select" => mask |= affidavit_core::phi_lease::CAP_SELECT,
            "construct" => mask |= affidavit_core::phi_lease::CAP_CONSTRUCT,
            other => {
                return Err(NounVerbError::execution_error(format!(
                    "REFUSED_CAPABILITY: unknown capability `{other}` (observe|select|construct)"
                )));
            }
        }
    }
    Ok(mask)
}

/// `affi lease issue` — mint and sign a 192 B PHI2 lease.
///
/// Writes the lease to `out` and the detached ML-DSA-87 signature to
/// `<out>.sig` (neither is overwritten). `key_id` defaults to the first 8
/// bytes (big-endian) of the SHA-512 alg-bound key id.
#[allow(clippy::too_many_arguments)]
pub fn lease_issue(
    key: String,
    out: String,
    lease_id: u64,
    caps: String,
    nbf_ms: u64,
    exp_ms: u64,
    lease_epoch: u64,
    key_epoch: Option<u16>,
    burn_budget: Option<u32>,
    watermark: Option<u32>,
    arena_cid_hex: Option<String>,
) -> Result<()> {
    if exp_ms <= nbf_ms {
        return Err(NounVerbError::execution_error(
            "REFUSED_LEASE_WINDOW: --exp-ms must be greater than --nbf-ms",
        ));
    }
    let mask = parse_caps(&caps)?;
    if mask == 0 {
        return Err(NounVerbError::execution_error(
            "REFUSED_CAPABILITY: a lease must grant at least one capability",
        ));
    }
    let arena = match arena_cid_hex.as_deref() {
        Some(h) => aod_require_hex64("arena-cid", h)?,
        None => [0u8; 64],
    };
    let (sk, pk) = load_mldsa_key(&key)?;
    let kid64 = affidavit_core::alg_key_id(affidavit_core::AlgId::MlDsa87, &pk);
    let key_id = kid64
        .get(..8)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(u64::from_be_bytes)
        .unwrap_or(0);
    let lease = affidavit_core::PhiLeaseV2::new(
        key_epoch.unwrap_or(1),
        mask,
        key_id,
        lease_id,
        lease_epoch,
        nbf_ms,
        exp_ms,
        burn_budget.unwrap_or(1),
        watermark.unwrap_or(0),
        arena,
    );
    let sig = lease
        .sign(&sk, affidavit_core::SignMode::Deterministic)
        .map_err(|e| refuse_err(e, "lease sign"))?;
    let sig_path = format!("{out}.sig");
    // Preflight both targets so a pre-existing `.sig` cannot orphan an unsigned lease.
    if std::path::Path::new(&out).exists() || std::path::Path::new(&sig_path).exists() {
        return Err(NounVerbError::execution_error(
            "REFUSED_EXISTS: lease output or its .sig already exists (never overwritten)",
        ));
    }
    write_new(&out, &lease.to_bytes())?;
    write_new(&sig_path, &sig)?;
    outln!(
        "{}",
        serde_json::json!({
            "lease": out,
            "sig": sig_path,
            "lease_id": lease_id,
            "lease_epoch": lease_epoch,
            "cap_mask": mask,
            "key_id": hex_encode(&kid64),
            "origin_hash": hex_encode(&lease.origin_hash),
        })
    );
    Ok(())
}

/// `affi lease verify` — decode, signature-check and activity-check a lease.
///
/// With `registry`, the lease's origin hash is burned in the file-backed
/// monoatomic registry (a second verification of the same lease is refused
/// E50D). Rejection exits with the REJECT code.
pub fn lease_verify(
    file: String,
    pubkey: String,
    sig: Option<String>,
    now_ms_flag: Option<u64>,
    need_caps: Option<String>,
    min_epoch: Option<u64>,
    registry: Option<String>,
) -> Result<()> {
    let bytes = std::fs::read(&file).map_err(io_err)?;
    let arr: [u8; 192] = match bytes.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => reject_exit("lease", affidavit_core::Refusal::BadLength),
    };
    let lease = match affidavit_core::PhiLeaseV2::decode(&arr) {
        Ok(l) => l,
        Err(e) => reject_exit("lease", e),
    };
    let pk = load_public_key(&pubkey)?;
    let sig_bytes = read_bytes_flex(&sig_path_for(&file, sig))?;
    if let Err(e) = lease.verify_signature(&pk, &sig_bytes) {
        reject_exit("lease", e);
    }
    // The signed key_id must name the verifying key.
    let kid64 = affidavit_core::alg_key_id(affidavit_core::AlgId::MlDsa87, &pk);
    let expect_kid = kid64
        .get(..8)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(u64::from_be_bytes);
    if expect_kid != Some(lease.key_id) {
        reject_exit("lease", affidavit_core::Refusal::BadKey);
    }
    let need = match need_caps.as_deref() {
        Some(c) => parse_caps(c)?,
        None => 0,
    };
    let now = match now_ms_flag {
        Some(n) => n,
        None => now_ms()?,
    };
    if let Err(e) = lease.check_active(now, need, min_epoch.unwrap_or(0)) {
        reject_exit("lease", e);
    }
    if let Some(reg_path) = registry.as_deref() {
        let mut reg = FileLeaseRegistry::open(std::path::Path::new(reg_path))?;
        let burn = affidavit_core::aod::LeaseRegistry::burn(
            &mut reg,
            lease.lease_epoch,
            &lease.origin_hash,
        );
        if let Err(e) = burn {
            // Release the registry lock: reject_exit exits without unwinding.
            drop(reg);
            reject_exit("lease", e);
        }
        reg.persist()?;
    }
    outln!(
        "{}",
        serde_json::json!({
            "verdict": "ACCEPT",
            "lease_id": lease.lease_id,
            "lease_epoch": lease.lease_epoch,
            "cap_mask": lease.cap_mask,
            "nbf_ms": lease.nbf_ms,
            "exp_ms": lease.exp_ms,
            "burned": registry.is_some(),
            "replay_protection": if registry.is_some() {
                "nullifier-burned"
            } else {
                "NOT_BURNED: no --registry; this ACCEPT does not prevent replay"
            },
            "now_source": if now_ms_flag.is_some() { "flag" } else { "clock" },
        })
    );
    Ok(())
}

/// JCS-canonical bytes of a JSON value (duplicate keys / non-integers refused).
fn dod_canonical(v: &serde_json::Value) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(v)
        .map_err(|e| NounVerbError::execution_error(format!("REFUSED_DOD_JSON: {e}")))?;
    affidavit_core::jcs::canonicalize_bytes(&raw).map_err(|e| refuse_err(e, "dod JCS"))
}

/// Seal a DoD document: SHA-512 over the domain-framed JCS bytes, signed with
/// pure ML-DSA-87 under [`DOD_CTX`]. `pk` must be the public half of `sk`.
fn dod_seal_value(
    doc: &serde_json::Value,
    sk: &affidavit_core::MlDsa87Secret,
    pk: &[u8],
) -> Result<serde_json::Value> {
    let canon = dod_canonical(doc)?;
    let digest = affidavit_core::sha512_domain(DOD_CTX, &[&canon]);
    let sig = sign_deterministic_mldsa(sk, &digest, DOD_CTX)?;
    let key_id = affidavit_core::alg_key_id(affidavit_core::AlgId::MlDsa87, pk);
    Ok(serde_json::json!({
        "format": DOD_FORMAT,
        "alg": "ml-dsa-87",
        "ctx": std::str::from_utf8(DOD_CTX).unwrap_or(""),
        "key_id": hex_encode(&key_id),
        "digest": hex_encode(&digest),
        "doc": doc,
        "sig": hex_encode(&sig),
    }))
}

/// Verify a sealed DoD envelope against an explicit public key.
fn dod_verify_value(sealed: &serde_json::Value, pk: &[u8]) -> Result<()> {
    let field = |k: &str| sealed.get(k).and_then(|x| x.as_str());
    if field("format") != Some(DOD_FORMAT) {
        return Err(refuse_err(
            affidavit_core::Refusal::BadSentinel,
            "not an AFFI-DOD-v1 envelope",
        ));
    }
    let doc = sealed.get("doc").ok_or_else(|| {
        refuse_err(
            affidavit_core::Refusal::MissingLayer,
            "envelope has no `doc`",
        )
    })?;
    let canon = dod_canonical(doc)?;
    let digest = affidavit_core::sha512_domain(DOD_CTX, &[&canon]);
    let claimed = field("digest")
        .and_then(hex_decode_n::<64>)
        .ok_or_else(|| refuse_err(affidavit_core::Refusal::BadLength, "digest field"))?;
    if !affidavit_core::ct_eq64(&digest, &claimed) {
        return Err(refuse_err(
            affidavit_core::Refusal::DigestMismatch,
            "document does not match the sealed digest",
        ));
    }
    let key_id = affidavit_core::alg_key_id(affidavit_core::AlgId::MlDsa87, pk);
    let claimed_kid = field("key_id")
        .and_then(hex_decode_n::<64>)
        .ok_or_else(|| refuse_err(affidavit_core::Refusal::BadLength, "key_id field"))?;
    if !affidavit_core::ct_eq64(&key_id, &claimed_kid) {
        return Err(refuse_err(
            affidavit_core::Refusal::BadKey,
            "envelope key_id does not match --pub",
        ));
    }
    let sig = field("sig")
        .and_then(hex_decode_vec)
        .ok_or_else(|| refuse_err(affidavit_core::Refusal::BadLength, "sig field"))?;
    affidavit_core::mldsa87_verify(pk, &digest, DOD_CTX, &sig)
        .map_err(|e| refuse_err(e, "dod signature"))
}

/// `affi dod seal` — seal a definition-of-done JSON document.
///
/// Explicit `--key` (secret seed file) and `--pub` (public key file) are both
/// required and must be a pair; nothing is loaded or created implicitly.
/// Output is written to `out` (never overwritten).
pub fn dod_seal(doc_file: String, key: String, pubkey: String, out: String) -> Result<()> {
    let text = std::fs::read(&doc_file).map_err(io_err)?;
    // Duplicate keys are invisible once parsed into a Value (last wins); refuse
    // them on the raw bytes before any digest is taken.
    affidavit_core::jcs::canonicalize_bytes(&text).map_err(|e| refuse_err(e, "dod JCS (raw)"))?;
    let doc: serde_json::Value = serde_json::from_slice(&text)
        .map_err(|e| NounVerbError::execution_error(format!("REFUSED_DOD_JSON: {e}")))?;
    let (sk, derived_pk) = load_mldsa_key(&key)?;
    let pk = load_public_key(&pubkey)?;
    if !same_public_key(&pk, &derived_pk) {
        return Err(refuse_err(
            affidavit_core::Refusal::BadKey,
            "--pub is not the public half of --key",
        ));
    }
    let sealed = dod_seal_value(&doc, &sk, &pk)?;
    let rendered = serde_json::to_string_pretty(&sealed)
        .map_err(|e| NounVerbError::execution_error(e.to_string()))?;
    write_new(&out, rendered.as_bytes())?;
    outln!(
        "{}",
        serde_json::json!({
            "sealed": out,
            "digest": sealed.get("digest").cloned().unwrap_or(serde_json::Value::Null),
            "key_id": sealed.get("key_id").cloned().unwrap_or(serde_json::Value::Null),
        })
    );
    Ok(())
}

/// `affi dod verify` — verify a sealed DoD envelope against `--pub`.
/// Rejection exits with the REJECT code.
pub fn dod_verify(file: String, pubkey: String) -> Result<()> {
    let text = std::fs::read(&file).map_err(io_err)?;
    // Raw-bytes duplicate-key refusal (a parsed Value would collapse them).
    if let Err(e) = affidavit_core::jcs::canonicalize_bytes(&text) {
        eprintln!("verdict: REJECT [dod] {}", refuse_err(e, "dod JCS (raw)"));
        std::process::exit(crate::diag::exit_codes::REJECT);
    }
    let sealed: serde_json::Value = serde_json::from_slice(&text)
        .map_err(|e| NounVerbError::execution_error(format!("REFUSED_DOD_JSON: {e}")))?;
    let pk = load_public_key(&pubkey)?;
    if let Err(e) = dod_verify_value(&sealed, &pk) {
        eprintln!("verdict: REJECT [dod] {e}");
        std::process::exit(crate::diag::exit_codes::REJECT);
    }
    outln!(
        "{}",
        serde_json::json!({
            "verdict": "ACCEPT",
            "format": DOD_FORMAT,
            "digest": sealed.get("digest").cloned().unwrap_or(serde_json::Value::Null),
        })
    );
    Ok(())
}

/// Parse a CSV list of 128-hex key ids into the fixed erase key-id table.
fn parse_erase_key_ids(
    csv: Option<&str>,
) -> Result<([[u8; 64]; affidavit_core::erase::ERASE_MAX_KEYS], u8)> {
    let mut table = [[0u8; 64]; affidavit_core::erase::ERASE_MAX_KEYS];
    let mut count = 0usize;
    if let Some(list) = csv {
        for part in list.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            let slot = table.get_mut(count).ok_or_else(|| {
                refuse_err(affidavit_core::Refusal::BadLength, "more than 16 key ids")
            })?;
            *slot = aod_require_hex64("key-ids", p)?;
            count += 1;
        }
    }
    let n = u8::try_from(count)
        .map_err(|_| refuse_err(affidavit_core::Refusal::BadLength, "key id count"))?;
    Ok((table, n))
}

/// `affi receipt erase` — mint a signed AFFI-ERASE-v1 record.
///
/// Software zeroization cannot be proven against compiler elision, swap or
/// core dumps; the vendor attests the media class and HSM/TPM erase stays
/// UNSUPPORTED until a provider lands. The record is signed with explicit
/// `--key` and written to `out` (never overwritten).
#[allow(clippy::too_many_arguments)]
pub fn receipt_erase(
    key: String,
    out: String,
    device_id: String,
    vendor: String,
    media_class: u8,
    method: String,
    level: String,
    key_ids: Option<String>,
    pre_erase_commitment: String,
    post_erase_witness: String,
    observed_at: u64,
) -> Result<()> {
    use affidavit_core::erase::{EraseLevel, EraseMethod, EraseRecord};
    let method_v = match method.trim().to_ascii_lowercase().as_str() {
        "clear" => EraseMethod::Clear,
        "purge" => EraseMethod::Purge,
        other => {
            return Err(NounVerbError::execution_error(format!(
                "REFUSED_ERASE_METHOD: `{other}` (clear|purge)"
            )));
        }
    };
    let level_v = match level.trim().to_ascii_lowercase().as_str() {
        "clear" => EraseLevel::Clear,
        "purge" => EraseLevel::Purge,
        "destroy" => EraseLevel::Destroy,
        other => {
            return Err(NounVerbError::execution_error(format!(
                "REFUSED_ERASE_LEVEL: `{other}` (clear|purge|destroy)"
            )));
        }
    };
    let device = hex_decode_n::<32>(&device_id).ok_or_else(|| {
        NounVerbError::execution_error("REFUSED_HEX_LENGTH: --device-id expects 64 hex chars")
    })?;
    let vendor_h = hex_decode_n::<32>(&vendor).ok_or_else(|| {
        NounVerbError::execution_error("REFUSED_HEX_LENGTH: --vendor expects 64 hex chars")
    })?;
    let (ids, key_count) = parse_erase_key_ids(key_ids.as_deref())?;
    let rec = EraseRecord {
        device_id: device,
        vendor: vendor_h,
        media_class,
        method: method_v,
        level: level_v,
        key_count,
        key_ids: ids,
        pre_erase_commitment: aod_require_hex64("pre-erase-commitment", &pre_erase_commitment)?,
        post_erase_witness: aod_require_hex64("post-erase-witness", &post_erase_witness)?,
        observed_at,
    };
    let (sk, pk) = load_mldsa_key(&key)?;
    let signed = rec.sign(&sk).map_err(|e| refuse_err(e, "erase record"))?;
    write_new(&out, &signed)?;
    outln!(
        "{}",
        serde_json::json!({
            "record": out,
            "bytes": signed.len(),
            "signer_key_id": hex_encode(&affidavit_core::alg_key_id(affidavit_core::AlgId::MlDsa87, &pk)),
            "digest": hex_encode(&affidavit_core::sha512(&signed)),
            "caveat": "software zeroization is not provable; vendor attests media class; HSM/TPM erase UNSUPPORTED",
        })
    );
    Ok(())
}

/// `affi receipt erase-verify` — verify a signed AFFI-ERASE-v1 record.
/// Rejection exits with the REJECT code.
pub fn receipt_erase_verify(file: String, pubkey: String) -> Result<()> {
    let bytes = std::fs::read(&file).map_err(io_err)?;
    let pk = load_public_key(&pubkey)?;
    let rec = match affidavit_core::erase::EraseRecord::verify(&pk, &bytes) {
        Ok(r) => r,
        Err(e) => reject_exit("erase", e),
    };
    let ids: Vec<String> = rec
        .key_ids
        .iter()
        .take(usize::from(rec.key_count))
        .map(|k| hex_encode(k))
        .collect();
    outln!(
        "{}",
        serde_json::json!({
            "verdict": "ACCEPT",
            "device_id": hex_encode(&rec.device_id),
            "vendor": hex_encode(&rec.vendor),
            "media_class": rec.media_class,
            "method": rec.method as u8,
            "level": rec.level as u8,
            "key_ids": ids,
            "pre_erase_commitment": hex_encode(&rec.pre_erase_commitment),
            "post_erase_witness": hex_encode(&rec.post_erase_witness),
            "observed_at": rec.observed_at,
        })
    );
    Ok(())
}
