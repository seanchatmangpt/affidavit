//! Court 4: lease claim race, epoch floor, replay window boundaries, IV uniqueness,
//! origin-hash mismatch refusal. Real threads, real atomics, final-state assertions.

use affidavit_core::gmac::IvCounter;
use affidavit_core::phi_lease::{
    LeaseTable, PhiLeaseV2, ReplayWindow, CAP_CONSTRUCT, CAP_OBSERVE, CAP_SELECT,
};
use affidavit_core::refuse::Refusal;
use std::collections::HashSet;
use std::sync::{Arc, Barrier};
use std::thread;

const THREADS: usize = 32;

fn lease(lease_epoch: u64) -> PhiLeaseV2 {
    PhiLeaseV2::new(
        1,
        CAP_OBSERVE | CAP_SELECT,
        7,
        9,
        lease_epoch,
        100,
        200,
        3,
        4,
        [0xAB; 64],
    )
}

#[test]
fn claim_race_32_threads_one_winner_per_nullifier() {
    let table = Arc::new(LeaseTable::new(256, 0).expect("table"));
    let barrier = Arc::new(Barrier::new(THREADS));
    let nullifiers: Vec<[u8; 64]> = (0..4u8).map(|i| [0x40 + i; 64]).collect();
    let handles: Vec<_> = (0..THREADS)
        .map(|_t| {
            let table = Arc::clone(&table);
            let barrier = Arc::clone(&barrier);
            let nullifiers = nullifiers.clone();
            thread::spawn(move || {
                barrier.wait();
                // Every thread contends on every nullifier; record wins and refusals.
                let mut wins = Vec::new();
                let mut bad = 0usize;
                for (i, n) in nullifiers.iter().enumerate() {
                    match table.burn(1, n) {
                        Ok(()) => wins.push(i),
                        Err(Refusal::LeaseSpentOrExpired) => {}
                        Err(_) => bad += 1,
                    }
                }
                (wins, bad)
            })
        })
        .collect();
    let mut per_null = vec![0usize; nullifiers.len()];
    let mut bad_total = 0usize;
    for h in handles {
        let (wins, bad) = h.join().expect("join");
        bad_total += bad;
        for w in wins {
            per_null[w] += 1;
        }
    }
    assert_eq!(bad_total, 0, "only E50D refusals permitted on losers");
    assert_eq!(per_null, vec![1; nullifiers.len()]);
    // Final state: every nullifier is now spent.
    for n in &nullifiers {
        assert_eq!(table.burn(1, n), Err(Refusal::LeaseSpentOrExpired));
    }
}

#[test]
fn distinct_nullifiers_all_win_under_contention() {
    let table = Arc::new(LeaseTable::new(128, 0).expect("table"));
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|t| {
            let table = Arc::clone(&table);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let mut n = [0u8; 64];
                n[0] = t as u8;
                n[63] = 0x77;
                barrier.wait();
                table.burn(0, &n).is_ok()
            })
        })
        .collect();
    let wins = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .filter(|b| *b)
        .count();
    assert_eq!(wins, THREADS);
}

/// Nullifier sharing word 0 (so the slot tag is identical) and differing only in a tail word;
/// only the full-nullifier side-array comparison can tell these apart.
fn tail_only(t: usize) -> [u8; 64] {
    let mut n = [0x55u8; 64];
    n[56] = t as u8;
    n[63] = (t >> 8) as u8 ^ 0x01;
    n
}

/// Burn, retrying only the documented retryable E508 (stalled writer) a bounded number of times.
fn burn_retry(table: &LeaseTable, n: &[u8; 64]) -> Result<(), Refusal> {
    let mut last = Err(Refusal::BoundsOrSlack);
    for _ in 0..10_000 {
        last = table.burn(0, n);
        if last != Err(Refusal::BoundsOrSlack) {
            return last;
        }
        thread::yield_now();
    }
    last
}

#[test]
fn tail_only_distinct_nullifiers_all_win_on_full_table_and_replay_refused() {
    // 32 slots, 32 contenders: the table ends exactly full, so every probe-collision path and
    // the side-array equality check are exercised (tags are all identical).
    let table = Arc::new(LeaseTable::new(THREADS, 0).expect("table"));
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|t| {
            let table = Arc::clone(&table);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                burn_retry(&table, &tail_only(t))
            })
        })
        .collect();
    for h in handles {
        assert_eq!(
            h.join().expect("join"),
            Ok(()),
            "distinct tail-only nullifier must burn"
        );
    }
    // Final state: each is spent (E50D, found by full compare), none aliased to another.
    for t in 0..THREADS {
        assert_eq!(
            table.burn(0, &tail_only(t)),
            Err(Refusal::LeaseSpentOrExpired),
            "t={t}"
        );
    }
    // Table is full: a fresh distinct nullifier cannot be placed and is not reported spent.
    assert_eq!(
        table.burn(0, &tail_only(THREADS)),
        Err(Refusal::BoundsOrSlack)
    );
}

#[test]
fn tail_only_same_tag_race_one_winner_per_nullifier() {
    // Two tail-only-distinct nullifiers, all threads contending on both.
    let table = Arc::new(LeaseTable::new(8, 0).expect("table"));
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let table = Arc::clone(&table);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                (0..2usize)
                    .map(|i| burn_retry(&table, &tail_only(i)))
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut wins = [0usize; 2];
    for h in handles {
        for (i, r) in h.join().expect("join").into_iter().enumerate() {
            match r {
                Ok(()) => wins[i] += 1,
                Err(Refusal::LeaseSpentOrExpired) => {}
                Err(e) => panic!("unexpected refusal {:#x}", e.code()),
            }
        }
    }
    assert_eq!(wins, [1, 1]);
}

#[test]
fn table_full_refuses_with_e508_and_does_not_burn() {
    let table = LeaseTable::new(2, 0).expect("table");
    assert_eq!(table.burn(0, &tail_only(0)), Ok(()));
    assert_eq!(table.burn(0, &tail_only(1)), Ok(()));
    let err = table.burn(0, &tail_only(2)).expect_err("full");
    assert_eq!(err, Refusal::BoundsOrSlack);
    assert_eq!(err.code(), 0xE508);
    // Existing entries are still reported spent on a full table.
    assert_eq!(
        table.burn(0, &tail_only(0)),
        Err(Refusal::LeaseSpentOrExpired)
    );
    assert_eq!(
        table.burn(0, &tail_only(1)),
        Err(Refusal::LeaseSpentOrExpired)
    );
}

#[test]
fn epoch_floor_refuses_below_min_epoch_with_e50d() {
    let table = LeaseTable::new(16, 5).expect("table");
    let n = [9u8; 64];
    let err = table.burn(4, &n).expect_err("below floor");
    assert_eq!(err, Refusal::LeaseSpentOrExpired);
    assert_eq!(err.code(), 0xE50D);
    // Refused burn must not have consumed the nullifier.
    assert_eq!(table.burn(5, &n), Ok(()));
    // Raising the floor is monotonic.
    table.raise_min_epoch(10);
    table.raise_min_epoch(3);
    assert_eq!(table.min_epoch(), 10);
    assert_eq!(table.burn(9, &[1u8; 64]), Err(Refusal::LeaseSpentOrExpired));
    assert_eq!(table.burn(10, &[1u8; 64]), Ok(()));
}

#[test]
fn check_active_epoch_floor_and_window() {
    let l = lease(5);
    assert!(l.check_active(150, CAP_OBSERVE, 5).is_ok());
    assert_eq!(
        l.check_active(150, CAP_OBSERVE, 6),
        Err(Refusal::LeaseSpentOrExpired)
    );
    assert_eq!(
        l.check_active(150, CAP_CONSTRUCT, 5),
        Err(Refusal::LeaseSpentOrExpired)
    );
    assert!(l.check_active(99, CAP_OBSERVE, 5).is_err());
    assert!(l.check_active(200, CAP_OBSERVE, 5).is_err());
}

#[test]
fn replay_window_boundaries() {
    let w = ReplayWindow::new(4).expect("window");
    assert!(ReplayWindow::new(0).is_err());
    assert_eq!(w.admit(10), Ok(()));
    assert_eq!(w.admit(10), Err(Refusal::ReplayRejected));
    // highest=10, size=4: seq 7 is the oldest still inside, 6 is outside.
    assert_eq!(w.admit(7), Ok(()));
    assert_eq!(w.admit(6), Err(Refusal::SeqWindow));
    assert_eq!(w.admit(7), Err(Refusal::ReplayRejected));
    assert_eq!(w.admit(0), Err(Refusal::SeqWindow));
    // Fresh in-window seq between the edges.
    assert_eq!(w.admit(8), Ok(()));
    assert_eq!(w.admit(9), Ok(()));
    // Advance far; previous edge becomes stale.
    assert_eq!(w.admit(100), Ok(()));
    assert_eq!(w.admit(9), Err(Refusal::SeqWindow));
}

#[test]
fn replay_window_u64_wrap() {
    let w = ReplayWindow::new(4).expect("window");
    // u64::MAX cannot be marked (seq+1 overflows): refused, never wrapped to 0.
    assert_eq!(w.admit(u64::MAX), Err(Refusal::SeqWindow));
    assert_eq!(w.admit(u64::MAX - 1), Ok(()));
    assert_eq!(w.admit(u64::MAX - 1), Err(Refusal::ReplayRejected));
    assert_eq!(w.admit(u64::MAX), Err(Refusal::SeqWindow));
    // Seq 0 after reaching the top must not be re-admitted as a wrapped value.
    assert_eq!(w.admit(0), Err(Refusal::SeqWindow));
    // Window edge at the top of the space.
    assert_eq!(w.admit(u64::MAX - 5), Err(Refusal::SeqWindow));
    assert_eq!(w.admit(u64::MAX - 4), Ok(()));
}

#[test]
fn replay_race_32_threads_one_winner() {
    let w = Arc::new(ReplayWindow::new(64).expect("window"));
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let w = Arc::clone(&w);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                w.admit(7)
            })
        })
        .collect();
    let results: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results
        .iter()
        .filter_map(|r| r.err())
        .all(|e| e == Refusal::ReplayRejected));
}

#[test]
fn gmac_iv_counter_unique_across_32_threads() {
    const PER: usize = 2000;
    let ctr = Arc::new(IvCounter::new(0xC0DE));
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let ctr = Arc::clone(&ctr);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                (0..PER)
                    .map(|_| ctr.next().expect("iv"))
                    .collect::<Vec<[u8; 12]>>()
            })
        })
        .collect();
    let mut all: HashSet<[u8; 12]> = HashSet::new();
    let mut total = 0usize;
    for h in handles {
        for iv in h.join().expect("join") {
            assert_eq!(&iv[..4], &0xC0DEu32.to_be_bytes());
            all.insert(iv);
            total += 1;
        }
    }
    assert_eq!(total, THREADS * PER);
    assert_eq!(all.len(), total, "duplicate IV issued");
}

#[test]
fn gmac_iv_lanes_disjoint_and_exhaustion_refuses_e514() {
    let a = IvCounter::new(1);
    let b = IvCounter::new(2);
    assert_ne!(a.next().expect("a"), b.next().expect("b"));
    a.set_seq(u64::MAX - 1);
    let last = a.next().expect("last issuable");
    assert_eq!(&last[4..], &(u64::MAX - 1).to_be_bytes());
    assert_eq!(a.next(), Err(Refusal::GmacSeqExhausted));
    assert_eq!(a.next(), Err(Refusal::GmacSeqExhausted));
    assert_eq!(Refusal::GmacSeqExhausted.code(), 0xE514);
}

#[test]
fn origin_hash_mismatch_refused() {
    let l = lease(5);
    let good = l.to_bytes();
    assert!(PhiLeaseV2::decode(&good).is_ok());
    // Mutate a covered field (key_id) without recomputing origin_hash.
    let mut t = good;
    t[0x10] ^= 1;
    assert_eq!(PhiLeaseV2::decode(&t).err(), Some(Refusal::OriginMismatch));
    // Mutate the dataset cid.
    let mut c = good;
    c[0x40] ^= 0x80;
    assert_eq!(PhiLeaseV2::decode(&c).err(), Some(Refusal::OriginMismatch));
    // Mutate the origin hash itself.
    let mut o = good;
    o[0x80] ^= 1;
    assert_eq!(PhiLeaseV2::decode(&o).err(), Some(Refusal::OriginMismatch));
    assert_eq!(Refusal::OriginMismatch.code(), 0xE51F);
}
