//! RFC-AOQ-26.12.8 vector court: the reference implementation must reproduce the document's
//! vectors octet for octet (derive_session_keys, seal layout, triage, anchor, IV, GMAC tag)
//! and must open the frame it sealed. This file is distributed with the RFC under
//! docs/sjira/v26.12.8/aoq-vectors/ in seanchatmangpt/affidavit; copy it into tests/ to run.
#![allow(dead_code)]
use fmam_aoq4::anchor::Aoq4AnchorHeader;
use fmam_aoq4::frame::Aoq4Frame;
use fmam_aoq4::header::Aoq4HotHeader;
use fmam_aoq4::keyschedule::derive_session_keys;
use fmam_aoq4::session::{Event, Session, State};

fn h(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

const RFC_FRAME: &str = "414f513404000100a0c2000043a1320a010000000000000001000000000000004000000000000000000000000000000071ff98ad73f91bf76b95f29f98fcff68ee4320ebaf3fdb4f2c832b137200c08e235e0fa7bbd0eb1740c7063ba8a0d151da77e003398e1714a955d475b05e3e950b639503b452ec185de4229bc4873949790a4949fc9552c4119c5bfdc64a3eef509597abf7a213de0df9b38189a01d1b2d92d6e6c00e97fa735979406a94c2807037fe9af722bdb0edc3e75b14341d5e000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
const RFC_TAG: &str = "71ff98ad73f91bf76b95f29f98fcff68";
const RFC_K_I2R: &str = "949a9aac0d4bd65fb1edb6775eb8958ca027ddcab3ed4823a641bfebe22b7bed";

fn established_epoch1() -> Session {
    let mut s = Session::new();
    s.step(Event::Hello { seeded: true }).unwrap();
    s.step(Event::FinishVerified).unwrap();
    s.step(Event::RekeyInit).unwrap();
    s.step(Event::RekeyDone).unwrap();
    assert_eq!(s.state(), State::Established);
    assert_eq!(s.epoch(), 1);
    s
}

#[test]
fn reference_reproduces_the_rfc_frame_vector() {
    let n_i: [u8; 32] = h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").try_into().unwrap();
    let n_r: [u8; 32] = h("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f").try_into().unwrap();
    let ss: Vec<u8> = h("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
    let th: [u8; 64] = h("964f07de27b52de37e6c42bd8316bb9220036a36659ebc498bb444b9d9a430b32beeaa678576f7d35cdb196997362bfa4493663d32fb8ed9f447ae79f565b247").try_into().unwrap();
    let keys = derive_session_keys(0xC2A0, &n_i, &n_r, &ss, &th, true).unwrap();
    assert_eq!(hex(&keys.k_i2r), RFC_K_I2R, "k_i2r differs from the RFC vector");
    let hot = Aoq4HotHeader {
        magic: *b"AOQ4", wire_version: 4, frame_flags: 0x0001, profile_id: 0xC2A0,
        opcode_or_refusal: 0, triage_or_band: 0, epoch_id: 1, sequence_no: 1,
        payload_byte_len: 0, route_tag: 0, header_gmac_tag: [0u8; 16],
    };
    let anchor = Aoq4AnchorHeader::for_slab(&(0u8..64).collect::<Vec<u8>>(),
        b"AOQ4 v26.12.8 RFC test ontology octets", b"AOQ4 v26.12.8 RFC test phi_lease token");
    let frame = Aoq4Frame { hot, anchor: Some(anchor), payload: (0u8..64).collect() };
    let sealed = frame.clone().seal(&keys, true).unwrap();
    assert_eq!(sealed.len(), 256, "frame length");
    assert_eq!(hex(&sealed), RFC_FRAME, "frame octets differ from the RFC vector");
    assert_eq!(hex(&sealed[0x30..0x40]), RFC_TAG, "tag differs from the RFC vector");
    let mut receiver = established_epoch1();
    let opened = Aoq4Frame::open(&sealed, &keys, true, &mut receiver).unwrap();
    assert_eq!(opened.payload, frame.payload);
}
