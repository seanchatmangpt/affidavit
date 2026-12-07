use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn offline_fmam_verify_verifies_50_receipts_and_refuses_1bit_tamper() {
    let bin = env!("CARGO_BIN_EXE_fmam_verify");
    let pkt = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/zero_trust_packet_50.bin");
    assert!(
        pkt.exists(),
        "missing generated fixture packet: {}",
        pkt.display()
    );

    let out = Command::new(bin)
        .arg("verify")
        .arg(&pkt)
        .output()
        .expect("spawn fmam_verify verify");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "verify failed: {stdout}\n{stderr}");
    assert!(stdout.contains("VERIFIED ALIVE: receipts=50"));
    assert!(stdout.contains("pqc=ML-DSA-65"));

    let t_out = Command::new(bin)
        .arg("tamper-test")
        .arg(&pkt)
        .output()
        .expect("spawn fmam_verify tamper-test");
    assert!(
        t_out.status.success(),
        "tamper-test failed: {}",
        String::from_utf8_lossy(&t_out.stderr)
    );

    // Real mutated disk file must exit non-zero
    let mut dirty = fs::read(&pkt).expect("read pkt");
    dirty[100] ^= 0x40;
    let tmp = std::env::temp_dir().join("fmam_verify_bad_pk_test.bin");
    fs::write(&tmp, &dirty).expect("write tmp");
    let bad = Command::new(bin)
        .arg("verify")
        .arg(&tmp)
        .output()
        .expect("spawn fmam_verify on mutated disk file");
    let _ = fs::remove_file(&tmp);
    assert!(!bad.status.success(), "mutated packet must fail closed");
}
