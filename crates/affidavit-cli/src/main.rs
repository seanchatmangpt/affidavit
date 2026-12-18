//! `affi-v26-12-18` — Unified Phase 0 operator binary.

#![forbid(unsafe_code)]

use affidavit_cbom::{export_cbom, CbomAsset};
use affidavit_cli::{
    check_paper_bundle, check_rdf_hygiene, compute_ni_sha512, verify_manifest_seal,
};
use affidavit_fips_selftest::run_power_up_casts;
use affidavit_git::{attest_repo, hex128};
use affidavit_ring0::sha512_digest;
use affidavit_transport_gate::check_openssl_version_str;
use std::path::Path;
use std::process::{Command, ExitCode};

fn probe_local_openssl() -> Result<String, u32> {
    for path in [
        "/opt/homebrew/opt/openssl@3.5/bin/openssl",
        "/opt/homebrew/opt/openssl@4/bin/openssl",
    ] {
        if Path::new(path).exists() {
            let out = Command::new(path)
                .arg("version")
                .output()
                .map_err(|_| 0xEB0Au32)?;
            if out.status.success() {
                let text = String::from_utf8(out.stdout).map_err(|_| 0xEB0Au32)?;
                let _v = check_openssl_version_str(&text).map_err(|r| r.code())?;
                return Ok(text.trim().to_string());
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

fn push_manifest_asset(
    manifest: &Path,
    name: &str,
    assets: &mut Vec<CbomAsset>,
) -> Result<(), u32> {
    if !manifest.is_file() {
        return Err(0xEB06u32);
    }
    let bytes = std::fs::read(manifest).map_err(|_| 0xEB06u32)?;
    let digest = hex128(sha512_digest(&bytes).as_bytes());
    assets.push(CbomAsset {
        name: name.to_string(),
        algorithm: "SHA-512".to_string(),
        sha512_hex: digest,
        profile_oid: "urn:oid:1.3.6.1.4.1.0.20.2".to_string(),
        has_conflict: false,
    });
    Ok(())
}

fn collect_workspace_cbom_assets(repo: &Path) -> Result<Vec<CbomAsset>, u32> {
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
        assets.push(CbomAsset {
            name: "affidavit_gatekeeper_verify_witness.wasm".to_string(),
            algorithm: "ML-DSA-87+SHA-512".to_string(),
            sha512_hex: digest,
            profile_oid: "urn:oid:1.3.6.1.4.1.0.20.2".to_string(),
            has_conflict: false,
        });
    }
    assets.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(assets)
}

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
            if args.len() != 4 {
                return Err(0xE501u32);
            }
            let ttl = args.get(2).ok_or(0xE501u32)?;
            let toml = args.get(3).ok_or(0xE501u32)?;
            let ttl_bytes = std::fs::read(ttl).map_err(|_| 0xE503u32)?;
            let ttl_str = std::str::from_utf8(&ttl_bytes).map_err(|_| 0xE501u32)?;
            check_rdf_hygiene(ttl_str).map_err(|r| r.code())?;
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
            let w = run_power_up_casts().map_err(|r| r.code())?;
            let ssl_ver = probe_local_openssl()?;
            println!(
                "OK: CAST checks={} (sha512/hmac/hkdf only; aead/ml-kem/ml-dsa=not-run) openssl=\"{ssl_ver}\" legacy_scan=not-run",
                w.checks_passed()
            );
            Ok(())
        }
        "cbom" => {
            let repo = args.get(2).map(String::as_str).unwrap_or(".");
            let assets = collect_workspace_cbom_assets(Path::new(repo))?;
            let exp = export_cbom("1.7", EXPECTED_CBOM_COMPONENTS, &assets).map_err(|r| r.code())?;
            print!("{}", exp.json);
            Ok(())
        }
        "ledger-compat" | "cq-compat" => {
            eprintln!("affi-v26-12-18: {cmd} refused — legacy binary retired (0xEB0D)");
            Err(0xEB0Du32)
        }
        "help" | "--help" | "-h" => {
            println!("usage: affi-v26-12-18 <ni-sha512|verify-manifest|paper-check|attest-git|selftest|cbom|ledger-compat|cq-compat>");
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
