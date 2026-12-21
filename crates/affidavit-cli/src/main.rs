//! `affi-v26-12-18` — Unified Phase 0 operator binary.

#![forbid(unsafe_code)]

use affidavit_cbom::{export_cbom_v2, CbomAsset, CbomComponentSpec};
use affidavit_cli::{
    check_paper_bundle, check_rdf_hygiene, compute_ni_sha512,
    outreach::gate::validate_outreach_text, scan_consumer_dir_for_crypto,
    scan_dirs_for_legacy_artifacts, verify_manifest_seal_with_rules,
};
use affidavit_fips_selftest::run_power_up_casts;
use affidavit_git::{attest_repo, hex128};
use affidavit_ring0::sha512_digest;
use affidavit_transport_gate::check_openssl_version_str;
use affidavit_wire::{validate_loop_transition, ArrowSlabHeader};
use std::path::Path;
use std::process::{Command, ExitCode};

fn probe_local_openssl() -> Result<(String, String), u32> {
    for path in [
        "/opt/homebrew/opt/openssl@3.5/bin/openssl",
        "/opt/homebrew/opt/openssl@4/bin/openssl",
    ] {
        let p = Path::new(path);
        if p.exists() {
            let resolved = std::fs::canonicalize(p)
                .map(|c| c.display().to_string())
                .unwrap_or_else(|_| path.to_string());
            let out = Command::new(path)
                .env_clear()
                .env("LC_ALL", "C")
                .arg("version")
                .output()
                .map_err(|_| 0xEB0Au32)?;
            if out.status.success() {
                let text = String::from_utf8(out.stdout).map_err(|_| 0xEB0Au32)?;
                let _v = check_openssl_version_str(&text).map_err(|r| r.code())?;
                return Ok((text.trim().to_string(), resolved));
            }
        }
    }
    Err(0xEB0Au32)
}

const EXPECTED_CBOM_COMPONENTS: &[&str] = &[
    "affidavit",
    "affidavit-core",
    "affidavit-wasm",
    "affidavit-gatekeeper-wasm",
    "affidavit-ring0",
    "affidavit-crypto-core",
    "affidavit-crypto-agility",
    "affidavit-wire",
    "affidavit-git",
    "affidavit-lifecycle",
    "affidavit-cbom",
    "affidavit-fips-selftest",
    "affidavit-hsm-pkcs11",
    "affidavit-transport-gate",
    "affidavit-ffi-wasm",
    "affidavit-cli",
    "affidavit-courts",
    "affidavit_gatekeeper_verify_witness.wasm",
];

struct ComponentMeta {
    ctype: &'static str,
    posture: &'static str,
    ws_deps: &'static [&'static str],
    alg_ids: &'static [&'static str],
    extra: &'static [(&'static str, &'static str)],
}

fn component_meta(name: &str) -> Result<ComponentMeta, u32> {
    let (ctype, posture, ws_deps, alg_ids, extra) = match name {
        "affidavit" => ("application", "crypto", &["affidavit-core"][..], &["sha-512"][..], &[][..]),
        "affidavit-core" => (
            "library",
            "crypto",
            &[][..],
            &["ml-dsa-87", "ml-kem-1024", "aes-256-gcm", "aes-256-gmac", "hmac-sha-512", "hkdf-sha-512", "sha-512", "sha-256", "sha3-256", "sha3-512", "shake-128", "shake-256", "lms-sha256-m24", "lms-sha256-m32"][..],
            &[("affidavit:default-feature-profile", "urn:oid:1.3.6.1.4.1.0.20.1")][..],
        ),
        "affidavit-wasm" => (
            "library",
            "crypto",
            &["affidavit-core"][..],
            &["sha-512", "sha-256", "aes-256-gmac", "hkdf-sha-512", "ml-dsa-87", "lms-sha256-m24", "lms-sha256-m32"][..],
            &[("affidavit:default-feature-profile", "urn:oid:1.3.6.1.4.1.0.20.1")][..],
        ),
        "affidavit-gatekeeper-wasm" => (
            "library",
            "crypto",
            &["affidavit-core"][..],
            &["ml-dsa-87", "lms-sha256-m24", "lms-sha256-m32", "sha-512", "sha-256"][..],
            &[("affidavit:mldsa-usage", "verify-only"), ("affidavit:default-feature-profile", "urn:oid:1.3.6.1.4.1.0.20.1")][..],
        ),
        "affidavit-ring0" => ("library", "crypto", &[][..], &["sha-512", "hmac-sha-512"][..], &[][..]),
        "affidavit-crypto-core" => (
            "library",
            "crypto",
            &["affidavit-ring0", "affidavit-core"][..],
            &["sha-512", "hmac-sha-512", "hkdf-sha-512", "aes-256-gcm", "aes-256-gmac", "ml-dsa-87", "ml-kem-1024"][..],
            &[("affidavit:default-feature-profile", "urn:oid:1.3.6.1.4.1.0.20.1")][..],
        ),
        "affidavit-crypto-agility" => ("library", "crypto", &["affidavit-ring0"][..], &["hmac-sha-512", "hkdf-sha-512"][..], &[][..]),
        "affidavit-wire" => ("library", "policy-only (no crypto)", &["affidavit-ring0"][..], &[][..], &[][..]),
        "affidavit-git" => ("library", "crypto", &["affidavit-ring0"][..], &["sha-512"][..], &[][..]),
        "affidavit-lifecycle" => ("library", "crypto", &["affidavit-ring0"][..], &["sha-512", "hmac-sha-512"][..], &[("affidavit:threshold-scheme", "Shamir-GF256-0x11B")][..]),
        "affidavit-cbom" => ("library", "crypto", &["affidavit-ring0"][..], &["sha-512"][..], &[][..]),
        "affidavit-fips-selftest" => ("library", "crypto", &["affidavit-ring0"][..], &["sha-512", "hmac-sha-512", "hkdf-sha-512"][..], &[("affidavit:selftest-scope", "sha512/hmac/hkdf-only")][..]),
        "affidavit-hsm-pkcs11" => ("library", "policy-only (no crypto)", &["affidavit-ring0"][..], &[][..], &[][..]),
        "affidavit-transport-gate" => ("library", "policy-only (no crypto)", &["affidavit-ring0"][..], &[][..], &[][..]),
        "affidavit-ffi-wasm" => ("library", "policy-only (no crypto)", &["affidavit-ring0", "affidavit-wire"][..], &[][..], &[("affidavit:stub-status", "alignment-constants-only")][..]),
        "affidavit-cli" => ("application", "crypto", &["affidavit-ring0", "affidavit-wire", "affidavit-crypto-agility", "affidavit-git", "affidavit-cbom", "affidavit-fips-selftest", "affidavit-hsm-pkcs11", "affidavit-transport-gate", "affidavit-ffi-wasm"][..], &["sha-512"][..], &[][..]),
        "affidavit-courts" => (
            "library",
            "test-only",
            &["affidavit-ring0", "affidavit-crypto-core", "affidavit-crypto-agility", "affidavit-wire", "affidavit-git", "affidavit-lifecycle", "affidavit-cbom", "affidavit-fips-selftest", "affidavit-hsm-pkcs11", "affidavit-transport-gate", "affidavit-ffi-wasm", "affidavit-cli"][..],
            &[][..],
            &[("affidavit:default-feature-profile", "urn:oid:1.3.6.1.4.1.0.20.1")][..],
        ),
        "affidavit_gatekeeper_verify_witness.wasm" => (
            "file",
            "crypto",
            &["affidavit-gatekeeper-wasm"][..],
            &["ml-dsa-87", "lms-sha256-m24", "lms-sha256-m32", "sha-512", "sha-256"][..],
            &[("affidavit:mldsa-usage", "verify-only")][..],
        ),
        _ => return Err(0xEB06u32),
    };
    Ok(ComponentMeta { ctype, posture, ws_deps, alg_ids, extra })
}

fn bom_ref_for(name: &str) -> String {
    if name.ends_with(".wasm") {
        format!("artifact:{name}")
    } else {
        format!("pkg:cargo/{name}")
    }
}

fn push_manifest_asset(
    manifest: &Path,
    name: &str,
    assets: &mut Vec<CbomComponentSpec>,
) -> Result<(), u32> {
    if !manifest.is_file() {
        return Err(0xEB06u32);
    }
    let bytes = std::fs::read(manifest).map_err(|_| 0xEB06u32)?;
    let digest = hex128(sha512_digest(&bytes).as_bytes());
    let m = component_meta(name)?;
    let alg_label = m.alg_ids.first().copied().unwrap_or("none");
    let profile_oid = match name {
        "affidavit"
        | "affidavit-core"
        | "affidavit-wasm"
        | "affidavit-gatekeeper-wasm"
        | "affidavit-crypto-core"
        | "affidavit-courts" => "urn:oid:1.3.6.1.4.1.0.20.1",
        _ => "urn:oid:1.3.6.1.4.1.0.20.2",
    };
    assets.push(CbomComponentSpec {
        asset: CbomAsset {
            name: name.to_string(),
            algorithm: alg_label.to_string(),
            sha512_hex: digest,
            profile_oid: profile_oid.to_string(),
            has_conflict: false,
        },
        component_type: m.ctype,
        bom_ref: bom_ref_for(name),
        hash_scope: "Cargo.toml",
        crypto_posture: m.posture,
        workspace_deps: m.ws_deps.iter().map(|d| bom_ref_for(d)).collect(),
        algorithm_ids: m.alg_ids.to_vec(),
        extra_properties: m.extra.to_vec(),
    });
    Ok(())
}

fn collect_workspace_cbom_assets(repo: &Path) -> Result<Vec<CbomComponentSpec>, u32> {
    let mut assets = Vec::new();
    push_manifest_asset(&repo.join("Cargo.toml"), "affidavit", &mut assets)?;
    for pkg in ["affidavit-core", "affidavit-wasm", "affidavit-gatekeeper-wasm"] {
        push_manifest_asset(&repo.join(pkg).join("Cargo.toml"), pkg, &mut assets)?;
    }
    for group in ["crates", "courts"] {
        let dir = repo.join(group);
        if !dir.is_dir() {
            continue;
        }
        let entries = std::fs::read_dir(&dir).map_err(|_| 0xEB06u32)?;
        for entry in entries {
            let path = entry.map_err(|_| 0xEB06u32)?.path();
            let manifest = path.join("Cargo.toml");
            if !manifest.is_file() {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or(0xEB06u32)?;
            push_manifest_asset(&manifest, name, &mut assets)?;
        }
    }
    let gk = repo.join("affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm");
    if gk.is_file() {
        let bytes = std::fs::read(&gk).map_err(|_| 0xEB06u32)?;
        let digest = hex128(sha512_digest(&bytes).as_bytes());
        let name = "affidavit_gatekeeper_verify_witness.wasm";
        let m = component_meta(name)?;
        assets.push(CbomComponentSpec {
            asset: CbomAsset {
                name: name.to_string(),
                algorithm: "ml-dsa-87".to_string(),
                sha512_hex: digest,
                profile_oid: "urn:oid:1.3.6.1.4.1.0.20.1".to_string(),
                has_conflict: false,
            },
            component_type: m.ctype,
            bom_ref: bom_ref_for(name),
            hash_scope: "wasm-artifact",
            crypto_posture: m.posture,
            workspace_deps: m.ws_deps.iter().map(|d| bom_ref_for(d)).collect(),
            algorithm_ids: m.alg_ids.to_vec(),
            extra_properties: m.extra.to_vec(),
        });
    }
    assets.sort_by(|a, b| a.asset.name.cmp(&b.asset.name));
    Ok(assets)
}

fn decode_hex_nibble(b: u8) -> Result<u8, u32> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(0xE501u32),
    }
}

fn decode_hex64(hex: &str) -> Result<[u8; 64], u32> {
    if hex.chars().any(char::is_whitespace) {
        return Err(0xE501u32);
    }
    let bytes = hex.as_bytes();
    if bytes.len() != 128 {
        return Err(0xE501u32);
    }
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(0xE501u32);
    }
    let mut out = [0u8; 64];
    for (slot, &[hi_b, lo_b]) in out.iter_mut().zip(pairs.iter()) {
        let hi = decode_hex_nibble(hi_b)?;
        let lo = decode_hex_nibble(lo_b)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn parse_u8_strict(raw: &str) -> Result<u8, u32> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(0xE501u32);
    }
    raw.parse::<u8>().map_err(|_| 0xE501u32)
}

fn parse_u64_strict(raw: &str) -> Result<u64, u32> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(0xE501u32);
    }
    raw.parse::<u64>().map_err(|_| 0xE501u32)
}

fn is_blank_or_zero_width(text: &str) -> bool {
    text.chars().all(|c| {
        c.is_whitespace() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{FEFF}' | '\u{2060}')
    })
}

fn run() -> Result<(), u32> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    match cmd {
        "ni-sha512" => {
            if args.len() != 3 {
                return Err(0xE501u32);
            }
            let path = args.get(2).ok_or(0xE501u32)?;
            let bytes = std::fs::read(path).map_err(|_| 0xE503u32)?;
            println!("{}", compute_ni_sha512(&bytes));
            Ok(())
        }
        "verify-manifest" => {
            if args.len() != 4 && args.len() != 5 {
                return Err(0xE501u32);
            }
            let ttl = args.get(2).ok_or(0xE501u32)?;
            let toml = args.get(3).ok_or(0xE501u32)?;
            let rules_path = args.get(4).map(String::as_str).unwrap_or("rules/affidavit_v26_12_18_ifr.n3");
            let ttl_bytes = std::fs::read(ttl).map_err(|_| 0xE503u32)?;
            let ttl_str = std::str::from_utf8(&ttl_bytes).map_err(|_| 0xE501u32)?;
            check_rdf_hygiene(ttl_str).map_err(|r| r.code())?;
            let rules_bytes = std::fs::read(rules_path).map_err(|_| 0xE811u32)?;
            let mut toml_file = std::fs::OpenOptions::new()
                .read(true)
                .open(toml)
                .map_err(|_| 0xE811u32)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let meta = toml_file.metadata().map_err(|_| 0xE811u32)?;
                if !meta.file_type().is_file() {
                    return Err(0xE811u32);
                }
                let mode = meta.permissions().mode() & 0o777;
                if mode != 0o444 {
                    return Err(0xE811u32);
                }
            }
            let mut toml_str = String::new();
            std::io::Read::read_to_string(&mut toml_file, &mut toml_str).map_err(|_| 0xE811u32)?;
            verify_manifest_seal_with_rules(&ttl_bytes, Some(&rules_bytes), &toml_str)
                .map_err(|r| r.code())?;
            println!("OK: manifest seal verified (source_graph + graphlaw_rules + manifest_body)");
            Ok(())
        }
        "paper-check" => {
            if args.len() != 3 {
                return Err(0xE501u32);
            }
            let target = Path::new(args.get(2).ok_or(0xE501u32)?);
            let mut files = Vec::new();
            if target.is_dir() {
                fn collect_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), u32> {
                    for entry in std::fs::read_dir(dir).map_err(|_| 0xE503u32)? {
                        let p = entry.map_err(|_| 0xE503u32)?.path();
                        if p.is_dir() {
                            collect_files(&p, out)?;
                        } else if p.is_file() {
                            out.push(p);
                        }
                    }
                    Ok(())
                }
                collect_files(target, &mut files)?;
                files.sort();
            } else {
                files.push(target.to_path_buf());
            }
            for f in &files {
                let content = std::fs::read_to_string(f).map_err(|_| 0xE503u32)?;
                check_paper_bundle(&content).map_err(|r| r.code())?;
                if f.extension().and_then(|e| e.to_str()) == Some("ttl") {
                    check_rdf_hygiene(&content).map_err(|r| r.code())?;
                }
            }
            println!("OK: paper bundle redaction gate passed (files={})", files.len());
            Ok(())
        }
        "attest-git" => {
            if args.len() > 3 {
                return Err(0xE501u32);
            }
            let repo = args.get(2).map(String::as_str).unwrap_or(".");
            let att = attest_repo(Path::new(repo)).map_err(|r| r.code())?;
            if att
                .branch
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b == b'=')
            {
                return Err(0xE501u32);
            }
            println!(
                "commit={} branch={} files={} merkle_sha512={}",
                att.commit_oid,
                att.branch,
                att.file_count,
                hex128(&att.merkle_root)
            );
            Ok(())
        }
        "selftest" => {
            if args.len() > 3 {
                return Err(0xE501u32);
            }
            let repo = Path::new(args.get(2).map(String::as_str).unwrap_or("."));
            let w = run_power_up_casts().map_err(|r| r.code())?;
            let (ssl_ver, ssl_resolved) = probe_local_openssl()?;
            let mut scan_dirs: Vec<std::path::PathBuf> = std::env::var_os("PATH")
                .map(|p| std::env::split_paths(&p).collect())
                .unwrap_or_default();
            scan_dirs.push(repo.to_path_buf());
            scan_dirs.push(repo.join("target/release"));
            scan_dirs.push(repo.join("target/debug"));
            scan_dirs.push(repo.join("bin"));
            let scan = scan_dirs_for_legacy_artifacts(&scan_dirs).map_err(|(code, detail)| {
                eprintln!("legacy scan refused: {detail}");
                code.code()
            })?;
            println!(
                "OK: CAST checks={} (sha512/hmac/hkdf-single+multi only; aead/ml-kem/ml-dsa=not-run) openssl=\"{ssl_ver}\" openssl_resolved=\"{ssl_resolved}\" linked_runtime_tls=not-checked legacy_scan=clean(dirs={} entries={} dirs_skipped={})",
                w.checks_passed(),
                scan.dirs_scanned,
                scan.entries_scanned,
                scan.dirs_skipped,
            );
            Ok(())
        }
        "cbom" => {
            let spec = match args.len() {
                2 | 3 => "1.7",
                5 if args.get(3).map(String::as_str) == Some("--spec") => {
                    args.get(4).map(String::as_str).ok_or(0xE501u32)?
                }
                _ => return Err(0xE501u32),
            };
            let repo = args.get(2).map(String::as_str).unwrap_or(".");
            let assets = collect_workspace_cbom_assets(Path::new(repo))?;
            let exp = export_cbom_v2(spec, EXPECTED_CBOM_COMPONENTS, &assets).map_err(|r| r.code())?;
            print!("{}", exp.json);
            Ok(())
        }
        "blackboard-check" => {
            if args.len() != 3 {
                return Err(0xE501u32);
            }
            let hex = args.get(2).ok_or(0xE501u32)?;
            let raw = decode_hex64(hex)?;
            let _hdr = ArrowSlabHeader::from_le_bytes(&raw).map_err(|r| r.code())?;
            println!("OK: AOSL 64B header valid");
            Ok(())
        }
        "scan-crypto" => {
            if args.len() != 3 {
                return Err(0xE501u32);
            }
            let dir = args.get(2).ok_or(0xE501u32)?;
            if dir.trim().is_empty() {
                return Err(0xE501u32);
            }
            let report = scan_consumer_dir_for_crypto(Path::new(dir)).map_err(|(r, detail)| {
                eprintln!("crypto scan refused: {detail}");
                r.code()
            })?;
            println!(
                "OK: crypto scan clean (dirs={} files={} dirs_skipped={})",
                report.dirs_scanned, report.files_scanned, report.dirs_skipped
            );
            Ok(())
        }
        "outreach-check" => {
            if args.len() != 3 {
                return Err(0xE501u32);
            }
            let path = args.get(2).ok_or(0xE501u32)?;
            if path.trim().is_empty() {
                return Err(0xE501u32);
            }
            let bytes = std::fs::read(path).map_err(|_| 0xE503u32)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| 0xE501u32)?;
            if is_blank_or_zero_width(text) {
                return Err(0xE501u32);
            }
            validate_outreach_text(text).map_err(|err| u32::from(err.code()))?;
            println!("OK: outreach text passed 0xE549/0xEB0F/0xE605");
            Ok(())
        }
        "loop-check" => {
            if args.len() != 7 {
                return Err(0xE501u32);
            }
            let from_stage = parse_u8_strict(args.get(2).ok_or(0xE501u32)?)?;
            let to_stage = parse_u8_strict(args.get(3).ok_or(0xE501u32)?)?;
            let from_epoch = parse_u64_strict(args.get(4).ok_or(0xE501u32)?)?;
            let to_epoch = parse_u64_strict(args.get(5).ok_or(0xE501u32)?)?;
            let kappa = parse_u8_strict(args.get(6).ok_or(0xE501u32)?)?;
            validate_loop_transition(from_stage, to_stage, from_epoch, to_epoch, kappa)
                .map_err(|r| r.code())?;
            println!(
                "OK: loop transition admitted (stage {from_stage}->{to_stage}, epoch {from_epoch}->{to_epoch})"
            );
            Ok(())
        }
        "ledger-compat" | "cq-compat" => {
            eprintln!("affi-v26-12-18: {cmd} refused — legacy binary retired (0xEB0D)");
            Err(0xEB0Du32)
        }
        "help" | "--help" | "-h" => {
            println!("usage: affi-v26-12-18 <ni-sha512|verify-manifest|paper-check|attest-git|selftest|cbom|blackboard-check|scan-crypto|outreach-check|loop-check|ledger-compat|cq-compat>");
            Ok(())
        }
        _ => {
            eprintln!("unknown subcommand: {cmd}");
            Err(0xE501u32)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => {
            eprintln!("REFUSED: 0x{code:04X}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decode_hex64, is_blank_or_zero_width, parse_u64_strict, parse_u8_strict,
        validate_loop_transition,
    };
    use affidavit_ring0::RefusalCode;

    #[test]
    fn decode_hex64_rejects_whitespace_odd_and_invalid_hex() {
        let valid_lower = "414f534c010000000000000000000000010000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000";
        let valid_upper = valid_lower.to_ascii_uppercase();
        assert!(decode_hex64(valid_lower).is_ok());
        assert!(decode_hex64(&valid_upper).is_ok());

        // Leading, trailing, internal ASCII and Unicode whitespace.
        assert_eq!(decode_hex64(&format!(" {valid_lower}")), Err(0xE501));
        assert_eq!(decode_hex64(&format!("{valid_lower}\n")), Err(0xE501));
        let mut embedded_space = String::from("41 4f");
        embedded_space.push_str(&"0".repeat(123));
        assert_eq!(decode_hex64(&embedded_space), Err(0xE501));
        let mut embedded_nbsp = String::from("41\u{00A0}");
        embedded_nbsp.push_str(&"0".repeat(124));
        assert_eq!(decode_hex64(&embedded_nbsp), Err(0xE501));

        // Odd lengths.
        assert_eq!(decode_hex64(&"0".repeat(127)), Err(0xE501));
        assert_eq!(decode_hex64(&"0".repeat(129)), Err(0xE501));
        assert_eq!(decode_hex64("a"), Err(0xE501));

        // Invalid hex characters and 0x prefix.
        let mut bad_char = String::from("414g");
        bad_char.push_str(&"0".repeat(124));
        assert_eq!(decode_hex64(&bad_char), Err(0xE501));
        let mut prefixed = String::from("0x");
        prefixed.push_str(&"0".repeat(126));
        assert_eq!(decode_hex64(&prefixed), Err(0xE501));
        assert_eq!(decode_hex64(""), Err(0xE501));
    }

    #[test]
    fn strict_integer_parsers_reject_signs_whitespace_and_overflow() {
        assert_eq!(parse_u8_strict("1"), Ok(1));
        assert_eq!(parse_u8_strict("255"), Ok(255));
        assert_eq!(parse_u8_strict(""), Err(0xE501));
        assert_eq!(parse_u8_strict("+1"), Err(0xE501));
        assert_eq!(parse_u8_strict("-1"), Err(0xE501));
        assert_eq!(parse_u8_strict(" 1"), Err(0xE501));
        assert_eq!(parse_u8_strict("1 "), Err(0xE501));
        assert_eq!(parse_u8_strict("0x01"), Err(0xE501));
        assert_eq!(parse_u8_strict("1_0"), Err(0xE501));
        assert_eq!(parse_u8_strict("256"), Err(0xE501));

        assert_eq!(parse_u64_strict("1"), Ok(1));
        assert_eq!(parse_u64_strict("18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_u64_strict(""), Err(0xE501));
        assert_eq!(parse_u64_strict("+1"), Err(0xE501));
        assert_eq!(parse_u64_strict("-1"), Err(0xE501));
        assert_eq!(parse_u64_strict(" 1"), Err(0xE501));
        assert_eq!(parse_u64_strict("18446744073709551616"), Err(0xE501));
    }

    #[test]
    fn outreach_blank_and_zero_width_only_rejected() {
        assert!(is_blank_or_zero_width(""));
        assert!(is_blank_or_zero_width("   \n\t  "));
        assert!(is_blank_or_zero_width("\u{200B}\u{FEFF}\u{2060} "));
        assert!(!is_blank_or_zero_width("Phase 0 brief; ga_eligible = false."));
    }

    #[test]
    fn loop_transition_cli_contract_cases() {
        assert_eq!(validate_loop_transition(1, 2, 1, 1, 1), Ok(()));
        assert_eq!(validate_loop_transition(2, 3, 1, 1, 1), Ok(()));
        assert_eq!(validate_loop_transition(3, 4, 1, 1, 1), Ok(()));
        assert_eq!(validate_loop_transition(4, 5, 1, 1, 1), Ok(()));
        assert_eq!(validate_loop_transition(5, 1, 1, 2, 1), Ok(()));

        assert_eq!(
            validate_loop_transition(0, 1, 1, 1, 1),
            Err(RefusalCode::E547BrokenCausalLink)
        );
        assert_eq!(
            validate_loop_transition(1, 2, 1, 1, 0),
            Err(RefusalCode::E501BadEnvelope)
        );
        assert_eq!(
            validate_loop_transition(1, 2, 0, 1, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );
        assert_eq!(
            validate_loop_transition(5, 1, u64::MAX, u64::MAX, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );
        assert_eq!(
            validate_loop_transition(3, 4, 1, 1, 2),
            Err(RefusalCode::E812IfrRefusal)
        );
        assert_eq!(
            validate_loop_transition(1, 3, 1, 1, 1),
            Err(RefusalCode::E547BrokenCausalLink)
        );
    }
}
