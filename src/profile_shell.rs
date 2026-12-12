//! Profile-pinned, std-only line shell shared by `affi-shell-cnsa2` and
//! `affi-shell-eu-nato`. All output goes through the caller-supplied writer.

use std::io::{BufRead, Write};

/// Unique per-profile marker so the two binaries differ byte-wise.
#[cfg(feature = "profile-eu-nato-hybrid")]
pub const AFFI_PROFILE_BIN: &str = "affi-shell:profile-eu-nato-hybrid";
/// Unique per-profile marker so the two binaries differ byte-wise.
#[cfg(not(feature = "profile-eu-nato-hybrid"))]
pub const AFFI_PROFILE_BIN: &str = "affi-shell:profile-cnsa2-nss";

const HELP: &str = "commands: help | profile | admit <alg>... | admit-hsm <level> <alg>... | exit | quit";

/// Exit code used when any admission is refused or the profile mismatches.
const EXIT_REFUSED: i32 = 3;
/// Exit code used on writer failure.
const EXIT_IO: i32 = 1;

/// Run the shell over `input`, writing to `out`. Returns the process exit code.
pub fn run<R: BufRead, W: Write>(
    input: R,
    mut out: W,
    expect: affidavit_core::profile::Profile,
) -> i32 {
    if affidavit_core::profile::ACTIVE != expect {
        return match writeln!(out, "REFUSED_CRYPTO_PROFILE_MISMATCH [0xE824]") {
            Ok(()) => EXIT_REFUSED,
            Err(_) => EXIT_IO,
        };
    }
    if writeln!(
        out,
        "{} profile={} oid={} (type 'help')",
        AFFI_PROFILE_BIN,
        affidavit_core::profile::PROFILE_NAME,
        affidavit_core::profile::PROFILE_OID
    )
    .is_err()
    {
        return EXIT_IO;
    }

    let mut code = 0i32;
    for line in input.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => return EXIT_IO,
        };
        let mut parts = line.split_ascii_whitespace();
        let verb = match parts.next() {
            Some(v) => v,
            None => continue,
        };
        let rest: Vec<&str> = parts.collect();
        let written = match verb {
            "exit" | "quit" => return code,
            "help" => writeln!(out, "{HELP}"),
            "profile" => writeln!(
                out,
                "{} {}",
                affidavit_core::profile::PROFILE_NAME,
                affidavit_core::profile::PROFILE_OID
            ),
            "admit" => admit_line(&mut out, &rest, None, &mut code),
            "admit-hsm" => match rest.split_first() {
                Some((lvl, algs)) => match lvl.parse::<u8>() {
                    Ok(level) => admit_line(&mut out, algs, Some(level), &mut code),
                    Err(_) => writeln!(out, "error: Invalid HSM level"),
                },
                None => writeln!(out, "error: admit-hsm requires <level> <alg>..."),
            },
            _ => writeln!(out, "error: Unknown command"),
        };
        if written.is_err() {
            return EXIT_IO;
        }
    }
    code
}

fn admit_line<W: Write>(
    out: &mut W,
    algs: &[&str],
    hsm: Option<u8>,
    code: &mut i32,
) -> std::io::Result<()> {
    if algs.is_empty() {
        // Fail closed: an empty algorithm set proves nothing and must never be admitted vacuously.
        *code = EXIT_REFUSED;
        return writeln!(out, "REFUSED_EMPTY_ADMISSION [0xE812]");
    }
    match affidavit_core::profile::admit(affidavit_core::profile::ACTIVE, algs, hsm) {
        Ok(_) => writeln!(out, "ADMIT"),
        Err(r) => {
            *code = EXIT_REFUSED;
            writeln!(out, "REFUSED_{} [0x{:04X}]", r.name(), r.code())
        }
    }
}
