//! L19 / R3-03: `WitnessKeyPair` wipes its signing seed on drop.

use affidavit::ed25519_witness::WitnessKeyPair;
use core::mem::{size_of, ManuallyDrop};

#[test]
fn witness_seed_is_wiped_after_drop() {
    let seed = [0xABu8; 32];
    let mut kp = ManuallyDrop::new(WitnessKeyPair::from_seed(&seed));
    assert_eq!(kp.seed(), seed, "non-vacuity: seed present before drop");

    let ptr: *mut WitnessKeyPair = &mut *kp;
    let len = size_of::<WitnessKeyPair>();
    // Non-vacuity (memory level): before drop the raw struct bytes contain the
    // 32-byte seed (dalek 2.x SigningKey stores the seed inline), so the
    // post-drop absence below is a real wipe observation.
    // SAFETY: `ptr` points to a live, initialized value; read-only byte view
    // of its own storage, dropped before the mutation-free drop_in_place.
    let before = unsafe { core::slice::from_raw_parts(ptr as *const u8, len) };
    assert!(
        before.windows(32).any(|w| w == seed),
        "non-vacuity: seed bytes must be present in struct memory before drop"
    );
    // SAFETY: `ptr` points to a live value inside ManuallyDrop, so the storage
    // remains valid after drop_in_place; the value is never used or dropped
    // again, and we only read raw bytes of that allocation to observe the wipe.
    let bytes = unsafe {
        core::ptr::drop_in_place(ptr);
        core::slice::from_raw_parts(ptr as *const u8, len)
    };
    assert!(
        !bytes.windows(32).any(|w| w == seed),
        "signing seed bytes survived drop"
    );
}

#[test]
fn witness_key_pair_still_signs_and_verifies() {
    let kp = WitnessKeyPair::generate();
    let sig = kp.sign(b"l19");
    assert!(affidavit::ed25519_witness::verify_witness(&kp.public(), b"l19", &sig).is_ok());
}
