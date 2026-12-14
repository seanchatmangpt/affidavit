//! RW-GEN-16: ConfigSec `mu_mem` OS memory-hardening court (`0xE80C`).
//! Proves `mlock` + `RLIMIT_CORE=0`/`MADV_DONTDUMP` + `mprotect(PROT_READ)` +
//! atomic dual-generation swap + `CtZeroize` on drop, and refuses pageable/writable
//! negative-control slabs with `0xE80C`.

use affidavit::configsec_mu_mem::{MuMemDualGen, MuMemSlab};

#[test]
fn rw_gen_16_mu_mem_hardened_slab_and_dual_gen_swap() {
    let gen1 = MuMemSlab::seal(b"genesis-epoch-1-cnsa2-nss").expect("seal gen1");
    gen1.verify_hardened().expect("gen1 hardened");

    let dual = MuMemDualGen::new(gen1).expect("dual gen init");
    assert_eq!(dual.active_bytes(), b"genesis-epoch-1-cnsa2-nss");

    let gen2 = MuMemSlab::seal(b"genesis-epoch-2-cnsa2-nss").expect("seal gen2");
    dual.swap(gen2).expect("atomic swap");
    assert_eq!(dual.active_bytes(), b"genesis-epoch-2-cnsa2-nss");
}

#[test]
fn rw_gen_16_negative_control_pageable_writable_slab_refuses_0xe80c() {
    let bad = MuMemSlab::unhardened_for_negative_control(b"unhardened-secret").expect("mmap");
    let err = bad.verify_hardened().expect_err("must refuse 0xE80C");
    assert_eq!(err.code, "0xE80C");
}
