//! `affi-v26-12-18` — Unified Phase 0 operator binary.

#![forbid(unsafe_code)]

use affidavit_cbom::{export_cbom, CbomAsset};
use affidavit_cli::{
    check_no_legacy_duplicates, check_paper_bundle, check_rdf_hygiene, compute_ni_sha512,
    verify_manifest_seal,
};
use affidavit_fips_selftest::run_power_up_casts;
use affidavit_git::{attest_repo, hex128};
use affidavit_transport_gate::check_openssl_version;
use std::path::Path;
use std::process::ExitCode;

fn run() -> Result<(), u32> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    match cmd {
        "ni-sha512" => {
            let path = args.get(2).ok_or(0xE501u32)?;
            let bytes = std::fs::read(path).map_err(|_| 0xE503u32)?;
            println!("{}", compute_ni_sha512(&bytes));
            Ok(())
        }
        "verify-manifest" => {
            let ttl = args.get(2).ok_or(0xE501u32)?;
            let toml = args.get(3).ok_or(0xE501u32)?;
            let ttl_bytes = std::fs::read(ttl).map_err(|_| 0xE503u32)?;
            let ttl_str = std::str::from_utf8(&ttl_bytes).map_err(|_| 0xE501u32)?;
            check_rdf_hygiene(ttl_str).map_err(|r| r.code())?;
            let toml_str = std::fs::read_to_string(toml).map_err(|_| 0xE811u32)?;
            verify_manifest_seal(&ttl_bytes, &toml_str).map_err(|r| r.code())?;
            println!("OK: manifest seal verified");
            Ok(())
        }
        "paper-check" => {
            let path = args.get(2).ok_or(0xE501u32)?;
            let content = std::fs::read_to_string(path).map_err(|_| 0xE503u32)?;
            check_paper_bundle(&content).map_err(|r| r.code())?;
            println!("OK: paper bundle redaction gate passed");
            Ok(())
        }
        "attest-git" => {
            let repo = args.get(2).map(String::as_str).unwrap_or(".");
            let att = attest_repo(Path::new(repo)).map_err(|r| r.code())?;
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
            let _w = run_power_up_casts().map_err(|r| r.code())?;
            check_openssl_version(3, 5, 9).map_err(|r| r.code())?;
            check_no_legacy_duplicates(&["affi", "affi-v26-12-18"]).map_err(|r| r.code())?;
            println!("OK: IG 10.2.A CAST + edge check + legacy check passed");
            Ok(())
        }
        "cbom" => {
            let repo = args.get(2).map(String::as_str).unwrap_or(".");
            let att = attest_repo(Path::new(repo)).map_err(|r| r.code())?;
            let digest = hex128(&att.merkle_root);
            let assets = vec![
                CbomAsset {
                    name: "affidavit-ring0".to_string(),
                    algorithm: "SHA-512".to_string(),
                    sha512_hex: digest.clone(),
                    profile_oid: "urn:oid:1.3.6.1.4.1.0.20.2".to_string(),
                    has_conflict: false,
                },
                CbomAsset {
                    name: "affidavit-crypto-core".to_string(),
                    algorithm: "ML-DSA-87+ML-KEM-1024+AES-256-GCM".to_string(),
                    sha512_hex: digest.clone(),
                    profile_oid: "urn:oid:1.3.6.1.4.1.0.20.2".to_string(),
                    has_conflict: false,
                },
                CbomAsset {
                    name: "affidavit-crypto-agility".to_string(),
                    algorithm: "FRODOKEM_1344_AES".to_string(),
                    sha512_hex: digest,
                    profile_oid: "urn:oid:1.3.6.1.4.1.0.20.2".to_string(),
                    has_conflict: false,
                },
            ];
            let exp = export_cbom(
                "1.7",
                &[
                    "affidavit-ring0",
                    "affidavit-crypto-core",
                    "affidavit-crypto-agility",
                ],
                &assets,
            )
            .map_err(|r| r.code())?;
            print!("{}", exp.json);
            Ok(())
        }
        "ledger-compat" | "cq-compat" => {
            println!("affi-v26-12-18: {cmd} routed via unified private boundary (legacy binary retired)");
            Ok(())
        }
        _ => {
            println!("usage: affi-v26-12-18 <ni-sha512|verify-manifest|paper-check|attest-git|selftest|cbom|ledger-compat|cq-compat>");
            Ok(())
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
