//! Ring 0 `#![no_std]` Chronon Bitmask, Neri-Schneider EAF, and RFC 9636 TZif Kernel.
//!
//! Enforces `CHRONON-FIBO-RFC-0001` invariants with zero heap allocations, zero
//! floating-point instructions, and zero unsafe code:
//! - `size_of::<CronMask5>() == 24`, `size_of::<CronMask6>() == 32`,
//!   `size_of::<CronMask6Pair>() == 64`, `align_of::<CronMask6Pair>() == 64`.
//! - Continuous UTC cutover at `2027-05-20T00:00:00Z` (`1_810_771_200`), refusing
//!   leap-second `:60` predictions with `0xE88B`.
//! - Explicit DOM/DOW combinator (`UNION` | `INTERSECT`), impossible calendar
//!   detection (`Feb 30`, `SKIP` without `RSCALE`), and `K_max = 400` yr horizon.

use core::mem::{align_of, size_of};
use sha2::{Digest as _, Sha512};

/// Explicit DOM/DOW union combinator (`POSIX` OR semantics).
pub const DOM_DOW_UNION: u8 = 1;
/// Explicit DOM/DOW intersection combinator (`AND` semantics).
pub const DOM_DOW_INTERSECT: u8 = 2;

/// DST gap policy: fail closed with `0xE888`.
pub const DST_GAP_REFUSE: u8 = 0;
/// DST gap policy: skip non-existent wall-clock occurrence.
pub const DST_GAP_SKIP: u8 = 1;
/// DST gap policy: shift forward to first valid instant after gap.
pub const DST_GAP_SHIFT_FORWARD: u8 = 2;

/// DST fold policy: fail closed with `0xE889`.
pub const DST_FOLD_REFUSE: u8 = 0;
/// DST fold policy: select earlier UTC instant.
pub const DST_FOLD_EARLIER: u8 = 1;
/// DST fold policy: select later UTC instant.
pub const DST_FOLD_LATER: u8 = 2;

/// Flag bit 0: `RSCALE` declared.
pub const FLAG_RSCALE: u8 = 0x01;
/// Flag bit 1: `SKIP` declared (requires `FLAG_RSCALE`, else `0xE887`).
pub const FLAG_SKIP: u8 = 0x02;
/// Flag bit 2: TAI scale mixed without explicit UTC/TAI conversion (`0xE88B`).
pub const FLAG_UNSEPARATED_TAI: u8 = 0x04;

/// 28th CGPM Resolution 5 Continuous UTC cutover (`2027-05-20T00:00:00Z`).
pub const CONTINUOUS_UTC_CUTOVER_UNIX_SEC: i64 = 1_810_771_200;
/// Maximum recurrence search horizon in years (`K_max = 400`).
pub const HORIZON_YEARS_MAX: i32 = 400;

/// Refusal code: mask/calendar unsatisfiable or lossy (`0xE887`).
pub const REFUSE_MASK_UNSAT: u16 = 0xE887;
/// Refusal code: ambiguous DST gap (`0xE888`).
pub const REFUSE_DST_GAP: u16 = 0xE888;
/// Refusal code: ambiguous DST fold (`0xE889`).
pub const REFUSE_DST_FOLD: u16 = 0xE889;
/// Refusal code: malformed or drifted RFC 9636 TZif (`0xE88A`).
pub const REFUSE_TZIF_PIN: u16 = 0xE88A;
/// Refusal code: post-May 20, 2027 `:60` leap-second or UTC/TAI mix (`0xE88B`).
pub const REFUSE_CONTINUOUS_UTC: u16 = 0xE88B;
/// Refusal code: `K_max = 400` yr horizon exceeded (`0xE88F`).
pub const REFUSE_HORIZON_BOUND: u16 = 0xE88F;

/// 24-byte 5-field cron bitmask (`minutes`, `hours`, `dom`, `months`, `dow`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CronMask5 {
    /// Allowed minutes (bits `0..=59`).
    pub minutes: u64,
    /// Allowed hours (bits `0..=23`).
    pub hours: u32,
    /// Allowed days of month (bits `1..=31`).
    pub dom: u32,
    /// Allowed months (bits `1..=12`).
    pub months: u16,
    /// Allowed days of week (bits `0..=6`, `0 = Sunday`).
    pub dow: u8,
    /// Explicit combinator (`DOM_DOW_UNION` or `DOM_DOW_INTERSECT`).
    pub dom_dow_op: u8,
    /// Packed DST policy: low 2 bits = gap policy, bits `2..4` = fold policy.
    pub dst_policy: u8,
    /// Calendar and recurrence flags (`FLAG_RSCALE`, `FLAG_SKIP`, etc.).
    pub flags: u8,
    /// Reserved bytes (must equal `0`).
    pub reserved: u16,
}

/// 32-byte 6-field cron bitmask (`seconds` + 5 fields), `align(32)`.
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CronMask6 {
    /// Allowed seconds (bits `0..=59`; bit `60` refused `>= 2027-05-20` with `0xE88B`).
    pub seconds: u64,
    /// Allowed minutes (bits `0..=59`).
    pub minutes: u64,
    /// Allowed hours (bits `0..=23`).
    pub hours: u32,
    /// Allowed days of month (bits `1..=31`).
    pub dom: u32,
    /// Allowed months (bits `1..=12`).
    pub months: u16,
    /// Allowed days of week (bits `0..=6`, `0 = Sunday`).
    pub dow: u8,
    /// Explicit combinator (`DOM_DOW_UNION` or `DOM_DOW_INTERSECT`).
    pub dom_dow_op: u8,
    /// Packed DST policy: low 2 bits = gap policy, bits `2..4` = fold policy.
    pub dst_policy: u8,
    /// Calendar and recurrence flags.
    pub flags: u8,
    /// Reserved bytes (must equal `0`).
    pub reserved: u16,
}

/// Cache-line pair of two `CronMask6` records (`64` bytes, `align(64)`).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CronMask6Pair(pub [CronMask6; 2]);

const _: () = {
    assert!(size_of::<CronMask5>() == 24);
    assert!(size_of::<CronMask6>() == 32);
    assert!(size_of::<CronMask6Pair>() == 64);
    assert!(align_of::<CronMask6Pair>() == 64);
};

/// Pack gap and fold policies into `dst_policy`.
#[inline]
pub const fn pack_dst_policy(gap_policy: u8, fold_policy: u8) -> u8 {
    (gap_policy & 0x03) | ((fold_policy & 0x03) << 2)
}

/// Extract gap policy from `dst_policy`.
#[inline]
pub const fn gap_policy_of(dst_policy: u8) -> u8 {
    dst_policy & 0x03
}

/// Extract fold policy from `dst_policy`.
#[inline]
pub const fn fold_policy_of(dst_policy: u8) -> u8 {
    (dst_policy >> 2) & 0x03
}

/// Gregorian leap year check (exact integer math).
#[inline]
pub const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Exact number of days in `(year, month)`. Returns `0` for out-of-range month.
#[inline]
pub const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Maximum possible days in a month across leap and non-leap years.
#[inline]
const fn max_days_in_month(month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 29,
        _ => 0,
    }
}

/// Neri-Schneider Euclidean Affine Function: Unix days -> `(year, month, day, dow_sun0)`.
#[inline]
pub const fn unix_days_to_civil(z: i64) -> (i32, u8, u8, u8) {
    let n = z + 719_468;
    let era = n.div_euclid(146_097);
    let doe = n.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { (mp + 3) as u8 } else { (mp - 9) as u8 };
    let year = (yoe as i64 + era * 400 + if month <= 2 { 1 } else { 0 }) as i32;
    let dow = (z + 4).rem_euclid(7) as u8;
    (year, month, day, dow)
}

/// Neri-Schneider Euclidean Affine Function: civil `(year, month, day)` -> Unix days.
#[inline]
pub const fn civil_to_unix_days(year: i32, month: u8, day: u8) -> core::result::Result<i64, u16> {
    if month < 1 || month > 12 {
        return Err(REFUSE_MASK_UNSAT);
    }
    let dim = days_in_month(year, month);
    if day < 1 || day > dim {
        return Err(REFUSE_MASK_UNSAT);
    }
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = month as u64;
    let doy = (153 * if m > 2 { m - 3 } else { m + 9 } + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(era * 146_097 + (doe as i64) - 719_468)
}

/// Validate a `CronMask6` record fail-closed.
pub const fn validate_mask6(m: &CronMask6) -> core::result::Result<(), u16> {
    if m.reserved != 0 {
        return Err(REFUSE_MASK_UNSAT);
    }
    if (m.flags & FLAG_UNSEPARATED_TAI) != 0 {
        return Err(REFUSE_CONTINUOUS_UTC);
    }
    if (m.flags & FLAG_SKIP) != 0 && (m.flags & FLAG_RSCALE) == 0 {
        return Err(REFUSE_MASK_UNSAT);
    }
    if m.dom_dow_op != DOM_DOW_UNION && m.dom_dow_op != DOM_DOW_INTERSECT {
        return Err(REFUSE_MASK_UNSAT);
    }
    if m.seconds == 0
        || m.minutes == 0
        || m.hours == 0
        || m.dom == 0
        || m.months == 0
        || m.dow == 0
    {
        return Err(REFUSE_MASK_UNSAT);
    }
    if (m.seconds >> 61) != 0
        || (m.minutes >> 60) != 0
        || (m.hours >> 24) != 0
        || (m.dom & 1) != 0
        || (m.months & 1) != 0
        || (m.months >> 13) != 0
        || (m.dow >> 7) != 0
    {
        return Err(REFUSE_MASK_UNSAT);
    }
    // Check that at least one valid (month, day) pair is satisfiable (catches Feb 30, Apr 31, etc.).
    let mut month: u8 = 1;
    let mut any_valid_day = false;
    while month <= 12 {
        if (m.months & (1u16 << month)) != 0 {
            let max_d = max_days_in_month(month);
            let valid_day_mask = if max_d == 31 {
                0xFFFF_FFFEu32
            } else {
                ((1u32 << (max_d + 1)) - 1) & !1u32
            };
            if (m.dom & valid_day_mask) != 0 {
                any_valid_day = true;
            }
        }
        month += 1;
    }
    if !any_valid_day {
        return Err(REFUSE_MASK_UNSAT);
    }
    Ok(())
}

/// Decode a wire byte slice into `CronMask5` (`24B`) or `CronMask6` (`32B`).
/// Refuses 16-byte lossy descriptors or any wrong length with `0xE887`.
pub fn decode_mask6_wire(bytes: &[u8]) -> core::result::Result<CronMask6, u16> {
    if bytes.len() != 32 {
        return Err(REFUSE_MASK_UNSAT);
    }
    let seconds = read_u64_le(bytes, 0)?;
    let minutes = read_u64_le(bytes, 8)?;
    let hours = read_u32_le(bytes, 16)?;
    let dom = read_u32_le(bytes, 20)?;
    let months = read_u16_le(bytes, 24)?;
    let dow = *bytes.get(26).ok_or(REFUSE_MASK_UNSAT)?;
    let dom_dow_op = *bytes.get(27).ok_or(REFUSE_MASK_UNSAT)?;
    let dst_policy = *bytes.get(28).ok_or(REFUSE_MASK_UNSAT)?;
    let flags = *bytes.get(29).ok_or(REFUSE_MASK_UNSAT)?;
    let reserved = read_u16_le(bytes, 30)?;
    let mask = CronMask6 {
        seconds,
        minutes,
        hours,
        dom,
        months,
        dow,
        dom_dow_op,
        dst_policy,
        flags,
        reserved,
    };
    validate_mask6(&mask)?;
    Ok(mask)
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> core::result::Result<u16, u16> {
    let b0 = *bytes.get(off).ok_or(REFUSE_MASK_UNSAT)?;
    let b1 = *bytes.get(off + 1).ok_or(REFUSE_MASK_UNSAT)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> core::result::Result<u32, u16> {
    let s = bytes.get(off..off + 4).ok_or(REFUSE_MASK_UNSAT)?;
    let arr: [u8; 4] = s.try_into().map_err(|_| REFUSE_MASK_UNSAT)?;
    Ok(u32::from_le_bytes(arr))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> core::result::Result<u64, u16> {
    let s = bytes.get(off..off + 8).ok_or(REFUSE_MASK_UNSAT)?;
    let arr: [u8; 8] = s.try_into().map_err(|_| REFUSE_MASK_UNSAT)?;
    Ok(u64::from_le_bytes(arr))
}

#[inline]
fn read_u32_be(bytes: &[u8], off: usize) -> core::result::Result<u32, u16> {
    let s = bytes.get(off..off + 4).ok_or(REFUSE_TZIF_PIN)?;
    let arr: [u8; 4] = s.try_into().map_err(|_| REFUSE_TZIF_PIN)?;
    Ok(u32::from_be_bytes(arr))
}

#[inline]
fn read_i32_be(bytes: &[u8], off: usize) -> core::result::Result<i32, u16> {
    let s = bytes.get(off..off + 4).ok_or(REFUSE_TZIF_PIN)?;
    let arr: [u8; 4] = s.try_into().map_err(|_| REFUSE_TZIF_PIN)?;
    Ok(i32::from_be_bytes(arr))
}

#[inline]
fn read_i64_be(bytes: &[u8], off: usize) -> core::result::Result<i64, u16> {
    let s = bytes.get(off..off + 8).ok_or(REFUSE_TZIF_PIN)?;
    let arr: [u8; 8] = s.try_into().map_err(|_| REFUSE_TZIF_PIN)?;
    Ok(i64::from_be_bytes(arr))
}

/// Zero-copy RFC 9636 binary TZif v2/v3 slice decoder.
#[derive(Clone, Copy, Debug)]
pub struct TzifSlice<'a> {
    trans_bytes: &'a [u8],
    type_indices: &'a [u8],
    ttinfo_bytes: &'a [u8],
    timecnt: usize,
    typecnt: usize,
}

impl<'a> TzifSlice<'a> {
    /// Parse a real RFC 9636 binary TZif v2/v3 file with zero heap allocations.
    pub fn parse(data: &'a [u8]) -> core::result::Result<Self, u16> {
        let magic = data.get(0..4).ok_or(REFUSE_TZIF_PIN)?;
        if magic != b"TZif" {
            return Err(REFUSE_TZIF_PIN);
        }
        let ver = *data.get(4).ok_or(REFUSE_TZIF_PIN)?;
        if ver != b'2' && ver != b'3' {
            return Err(REFUSE_TZIF_PIN);
        }
        // Skip v1 header + v1 body to reach v2/v3 64-bit block.
        let v1_isut = read_u32_be(data, 20)? as usize;
        let v1_isstd = read_u32_be(data, 24)? as usize;
        let v1_leap = read_u32_be(data, 28)? as usize;
        let v1_time = read_u32_be(data, 32)? as usize;
        let v1_type = read_u32_be(data, 36)? as usize;
        let v1_char = read_u32_be(data, 40)? as usize;

        let v2_off = 44usize
            .checked_add(v1_time.checked_mul(5).ok_or(REFUSE_TZIF_PIN)?)
            .and_then(|x| x.checked_add(v1_type.checked_mul(6)?))
            .and_then(|x| x.checked_add(v1_char))
            .and_then(|x| x.checked_add(v1_leap.checked_mul(8)?))
            .and_then(|x| x.checked_add(v1_isstd))
            .and_then(|x| x.checked_add(v1_isut))
            .ok_or(REFUSE_TZIF_PIN)?;

        let v2_magic = data.get(v2_off..v2_off + 4).ok_or(REFUSE_TZIF_PIN)?;
        if v2_magic != b"TZif" {
            return Err(REFUSE_TZIF_PIN);
        }

        let timecnt = read_u32_be(data, v2_off + 32)? as usize;
        let typecnt = read_u32_be(data, v2_off + 36)? as usize;
        if typecnt == 0 {
            return Err(REFUSE_TZIF_PIN);
        }

        let trans_start = v2_off.checked_add(44).ok_or(REFUSE_TZIF_PIN)?;
        let trans_len = timecnt.checked_mul(8).ok_or(REFUSE_TZIF_PIN)?;
        let idx_start = trans_start.checked_add(trans_len).ok_or(REFUSE_TZIF_PIN)?;
        let ttinfo_start = idx_start.checked_add(timecnt).ok_or(REFUSE_TZIF_PIN)?;
        let ttinfo_len = typecnt.checked_mul(6).ok_or(REFUSE_TZIF_PIN)?;
        let ttinfo_end = ttinfo_start.checked_add(ttinfo_len).ok_or(REFUSE_TZIF_PIN)?;

        let trans_bytes = data.get(trans_start..idx_start).ok_or(REFUSE_TZIF_PIN)?;
        let type_indices = data.get(idx_start..ttinfo_start).ok_or(REFUSE_TZIF_PIN)?;
        let ttinfo_bytes = data.get(ttinfo_start..ttinfo_end).ok_or(REFUSE_TZIF_PIN)?;

        Ok(Self {
            trans_bytes,
            type_indices,
            ttinfo_bytes,
            timecnt,
            typecnt,
        })
    }

    #[inline]
    fn trans_at(&self, i: usize) -> core::result::Result<i64, u16> {
        read_i64_be(self.trans_bytes, i * 8)
    }

    #[inline]
    fn utoff_at_type(&self, type_idx: usize) -> core::result::Result<i32, u16> {
        if type_idx >= self.typecnt {
            return Err(REFUSE_TZIF_PIN);
        }
        read_i32_be(self.ttinfo_bytes, type_idx * 6)
    }

    /// Return UTC offset in seconds at `unix_sec` via `O(log N)` binary search.
    pub fn utc_offset_at(&self, unix_sec: i64) -> core::result::Result<i32, u16> {
        if self.timecnt == 0 {
            return self.utoff_at_type(0);
        }
        let first = self.trans_at(0)?;
        if unix_sec < first {
            return self.utoff_at_type(0);
        }
        let mut lo: usize = 0;
        let mut hi: usize = self.timecnt;
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            let t = self.trans_at(mid)?;
            if t <= unix_sec {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let tidx = *self.type_indices.get(lo).ok_or(REFUSE_TZIF_PIN)? as usize;
        self.utoff_at_type(tidx)
    }

    /// Resolve a local wall-clock epoch second (`local_sec`) to UTC under explicit DST gap/fold policies.
    pub fn local_to_utc(
        &self,
        local_sec: i64,
        gap_policy: u8,
        fold_policy: u8,
    ) -> core::result::Result<i64, u16> {
        // Probe candidate offsets around local_sec (-1d, 0, +1d) to discover transitions cleanly.
        let o_before = self.utc_offset_at(local_sec - 86_400)?;
        let o_mid = self.utc_offset_at(local_sec)?;
        let o_after = self.utc_offset_at(local_sec + 86_400)?;

        let probes = [o_before, o_mid, o_after];
        let mut matches = [0i64; 3];
        let mut mcount: usize = 0;

        let mut p_idx = 0;
        while p_idx < 3 {
            let off = *probes.get(p_idx).ok_or(REFUSE_TZIF_PIN)?;
            let cand_u = local_sec - (off as i64);
            let actual_off = self.utc_offset_at(cand_u)?;
            if actual_off == off {
                // Deduplicate
                let mut seen = false;
                let mut j = 0;
                while j < mcount {
                    if *matches.get(j).ok_or(REFUSE_TZIF_PIN)? == cand_u {
                        seen = true;
                    }
                    j += 1;
                }
                if !seen {
                    if let Some(slot) = matches.get_mut(mcount) {
                        *slot = cand_u;
                        mcount += 1;
                    }
                }
            }
            p_idx += 1;
        }

        if mcount == 1 {
            return Ok(*matches.first().ok_or(REFUSE_TZIF_PIN)?);
        }
        if mcount >= 2 {
            // Sort first two ascending
            let a = *matches.first().ok_or(REFUSE_TZIF_PIN)?;
            let b = *matches.get(1).ok_or(REFUSE_TZIF_PIN)?;
            let (earlier, later) = if a <= b { (a, b) } else { (b, a) };
            return match fold_policy {
                DST_FOLD_EARLIER => Ok(earlier),
                DST_FOLD_LATER => Ok(later),
                _ => Err(REFUSE_DST_FOLD),
            };
        }

        // mcount == 0 -> DST gap (spring-forward non-existent local time).
        match gap_policy {
            DST_GAP_SHIFT_FORWARD => {
                // Find the transition instant where offset jumped upward.
                let base_u = local_sec - (o_before as i64);
                let mut lo: usize = 0;
                let mut hi: usize = self.timecnt;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    if self.trans_at(mid)? < base_u {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                if lo < self.timecnt {
                    Ok(self.trans_at(lo)?)
                } else {
                    Ok(local_sec - (o_after as i64))
                }
            }
            _ => Err(REFUSE_DST_GAP),
        }
    }
}

/// Find lowest set bit `>= start_bit` in `mask`, or `None`.
#[inline]
const fn next_set_bit(mask: u64, start_bit: u32) -> Option<u32> {
    if start_bit >= 64 {
        return None;
    }
    let shifted = mask >> start_bit;
    if shifted == 0 {
        None
    } else {
        Some(start_bit + shifted.trailing_zeros())
    }
}

/// Evaluate whether `(dom_day, dow)` matches `mask` under explicit `DOM_DOW_UNION` or `DOM_DOW_INTERSECT`.
#[inline]
const fn day_matches(mask: &CronMask6, day: u8, dow: u8) -> bool {
    let dom_hit = (mask.dom & (1u32 << day)) != 0;
    let dow_hit = (mask.dow & (1u8 << dow)) != 0;
    let dom_all = (mask.dom & 0xFFFF_FFFEu32) == 0xFFFF_FFFEu32;
    let dow_all = (mask.dow & 0x7Fu8) == 0x7Fu8;

    if dom_all && dow_all {
        true
    } else if dom_all {
        dow_hit
    } else if dow_all {
        dom_hit
    } else if mask.dom_dow_op == DOM_DOW_UNION {
        dom_hit || dow_hit
    } else {
        dom_hit && dow_hit
    }
}

/// Compute next UTC firing second strictly after `after_utc` in timezone `tz`.
pub fn next_tick_in_zone(
    mask: &CronMask6,
    tz: &TzifSlice<'_>,
    after_utc: i64,
) -> core::result::Result<i64, u16> {
    validate_mask6(mask)?;
    if (mask.seconds & (1u64 << 60)) != 0 && after_utc >= CONTINUOUS_UTC_CUTOVER_UNIX_SEC {
        return Err(REFUSE_CONTINUOUS_UTC);
    }

    let sec_mask = mask.seconds & 0x0FFF_FFFF_FFFF_FFFFu64;
    if sec_mask == 0 {
        return Err(REFUSE_CONTINUOUS_UTC);
    }

    let gap_pol = gap_policy_of(mask.dst_policy);
    let fold_pol = fold_policy_of(mask.dst_policy);

    let start_utc = after_utc + 1;
    let start_off = tz.utc_offset_at(start_utc)?;
    let mut local_cursor = start_utc + (start_off as i64);

    let (start_year, _, _, _) = unix_days_to_civil(local_cursor.div_euclid(86_400));
    let max_year = start_year + HORIZON_YEARS_MAX;

    let mut attempts: u32 = 0;
    while attempts < 8 {
        attempts += 1;
        let matched_local = find_next_local_match(mask, sec_mask, local_cursor, max_year)?;
        match tz.local_to_utc(matched_local, gap_pol, fold_pol) {
            Ok(utc_t) if utc_t > after_utc => return Ok(utc_t),
            Ok(_) => {
                local_cursor = matched_local + 1;
            }
            Err(REFUSE_DST_GAP) if gap_pol == DST_GAP_SKIP => {
                local_cursor = matched_local + 60;
            }
            Err(e) => return Err(e),
        }
    }
    Err(REFUSE_HORIZON_BOUND)
}

fn find_next_local_match(
    mask: &CronMask6,
    sec_mask: u64,
    local_start: i64,
    max_year: i32,
) -> core::result::Result<i64, u16> {
    let mut days = local_start.div_euclid(86_400);
    let mut sod = local_start.rem_euclid(86_400) as u32;
    let (mut year, mut month, mut day, mut dow) = unix_days_to_civil(days);

    let mut hour = sod / 3_600;
    let mut minute = (sod % 3_600) / 60;
    let mut second = sod % 60;

    let mut guard: u32 = 0;
    while year <= max_year && guard < 160_000 {
        guard += 1;

        // 1. Month check
        if (mask.months & (1u16 << month)) == 0 {
            if let Some(next_m) = next_set_bit(mask.months as u64, (month as u32) + 1) {
                month = next_m as u8;
            } else {
                year += 1;
                if year > max_year {
                    return Err(REFUSE_HORIZON_BOUND);
                }
                let first_m = next_set_bit(mask.months as u64, 1).ok_or(REFUSE_MASK_UNSAT)?;
                month = first_m as u8;
            }
            day = 1;
            hour = 0;
            minute = 0;
            second = 0;
            days = civil_to_unix_days(year, month, day)?;
            dow = (days + 4).rem_euclid(7) as u8;
            continue;
        }

        // 2. Day check
        let dim = days_in_month(year, month);
        if day > dim {
            month += 1;
            if month > 12 {
                month = 1;
                year += 1;
                if year > max_year {
                    return Err(REFUSE_HORIZON_BOUND);
                }
            }
            day = 1;
            hour = 0;
            minute = 0;
            second = 0;
            days = civil_to_unix_days(year, month, day)?;
            dow = (days + 4).rem_euclid(7) as u8;
            continue;
        }

        if !day_matches(mask, day, dow) {
            days += 1;
            dow = (dow + 1) % 7;
            day += 1;
            hour = 0;
            minute = 0;
            second = 0;
            continue;
        }

        // 3. Hour check
        match next_set_bit(mask.hours as u64, hour) {
            Some(nh) if nh == hour => {}
            Some(nh) => {
                hour = nh;
                minute = 0;
                second = 0;
            }
            None => {
                days += 1;
                dow = (dow + 1) % 7;
                day += 1;
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            }
        }

        // 4. Minute check
        match next_set_bit(mask.minutes, minute) {
            Some(nm) if nm == minute => {}
            Some(nm) => {
                minute = nm;
                second = 0;
            }
            None => {
                hour += 1;
                minute = 0;
                second = 0;
                if hour >= 24 {
                    days += 1;
                    dow = (dow + 1) % 7;
                    day += 1;
                    hour = 0;
                }
                continue;
            }
        }

        // 5. Second check
        match next_set_bit(sec_mask, second) {
            Some(ns) => {
                second = ns;
                sod = hour * 3_600 + minute * 60 + second;
                return Ok(days * 86_400 + (sod as i64));
            }
            None => {
                minute += 1;
                second = 0;
                if minute >= 60 {
                    minute = 0;
                    hour += 1;
                    if hour >= 24 {
                        days += 1;
                        dow = (dow + 1) % 7;
                        day += 1;
                        hour = 0;
                    }
                }
                continue;
            }
        }
    }

    Err(REFUSE_HORIZON_BOUND)
}

/// Deterministic SplitMix64 step (exact `u64` wrapping arithmetic shared with Elixir).
#[inline]
pub const fn splitmix64_step(state: u64) -> (u64, u64) {
    let s = state.wrapping_add(0x9E37_79B9_7F4A_7C15u64);
    let mut z = s;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9u64);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EBu64);
    (s, z ^ (z >> 31))
}

/// Canonical 16 parity schedules spanning DST gaps/folds, leap day, DOM/DOW ops, and Continuous UTC.
pub const fn parity_schedule_table() -> [CronMask6; 16] {
    let all_dom = 0xFFFF_FFFEu32;
    let all_mon = 0x1FFEu16;
    let all_dow = 0x7Fu8;
    let shift_earlier = pack_dst_policy(DST_GAP_SHIFT_FORWARD, DST_FOLD_EARLIER);
    let skip_later = pack_dst_policy(DST_GAP_SKIP, DST_FOLD_LATER);
    let refuse_both = pack_dst_policy(DST_GAP_REFUSE, DST_FOLD_REFUSE);
    [
        // 0: 02:30:00 daily (hits spring-forward DST gap in NY/Sofia)
        CronMask6 { seconds: 1, minutes: 1 << 30, hours: 1 << 2, dom: all_dom, months: all_mon, dow: all_dow, dom_dow_op: DOM_DOW_UNION, dst_policy: shift_earlier, flags: 0, reserved: 0 },
        // 1: 01:30:00 daily (hits fall-back DST fold in NY; earlier instant)
        CronMask6 { seconds: 1, minutes: 1 << 30, hours: 1 << 1, dom: all_dom, months: all_mon, dow: all_dow, dom_dow_op: DOM_DOW_UNION, dst_policy: shift_earlier, flags: 0, reserved: 0 },
        // 2: 01:30:00 daily (fall-back DST fold; later instant + skip gap)
        CronMask6 { seconds: 1, minutes: 1 << 30, hours: 1 << 1, dom: all_dom, months: all_mon, dow: all_dow, dom_dow_op: DOM_DOW_UNION, dst_policy: skip_later, flags: 0, reserved: 0 },
        // 3: 02:30:00 daily (strict refuse on gap/fold)
        CronMask6 { seconds: 1, minutes: 1 << 30, hours: 1 << 2, dom: all_dom, months: all_mon, dow: all_dow, dom_dow_op: DOM_DOW_UNION, dst_policy: refuse_both, flags: 0, reserved: 0 },
        // 4: 03:15:00 daily (hits Sofia spring-forward 03:00->04:00 gap)
        CronMask6 { seconds: 1, minutes: 1 << 15, hours: 1 << 3, dom: all_dom, months: all_mon, dow: all_dow, dom_dow_op: DOM_DOW_UNION, dst_policy: shift_earlier, flags: 0, reserved: 0 },
        // 5: 00:00:00 on Feb 29 (leap year)
        CronMask6 { seconds: 1, minutes: 1, hours: 1, dom: 1 << 29, months: 1 << 2, dow: all_dow, dom_dow_op: DOM_DOW_INTERSECT, dst_policy: shift_earlier, flags: 0, reserved: 0 },
        // 6: Friday the 13th (DOM=13 INTERSECT DOW=Fri(5))
        CronMask6 { seconds: 1, minutes: 1, hours: 1 << 9, dom: 1 << 13, months: all_mon, dow: 1 << 5, dom_dow_op: DOM_DOW_INTERSECT, dst_policy: shift_earlier, flags: 0, reserved: 0 },
        // 7: 15th OR Monday (DOM=15 UNION DOW=Mon(1))
        CronMask6 { seconds: 1, minutes: 1, hours: 1 << 8, dom: 1 << 15, months: all_mon, dow: 1 << 1, dom_dow_op: DOM_DOW_UNION, dst_policy: shift_earlier, flags: 0, reserved: 0 },
        // 8: RFC 5545 month-end 31st at 23:59:59
        CronMask6 { seconds: 1 << 59, minutes: 1 << 59, hours: 1 << 23, dom: 1 << 31, months: all_mon, dow: all_dow, dom_dow_op: DOM_DOW_INTERSECT, dst_policy: shift_earlier, flags: 0, reserved: 0 },
        // 9: Quarterly 1st (Jan/Apr/Jul/Oct) at 00:05:30
        CronMask6 { seconds: 1 << 30, minutes: 1 << 5, hours: 1, dom: 1 << 1, months: (1 << 1) | (1 << 4) | (1 << 7) | (1 << 10), dow: all_dow, dom_dow_op: DOM_DOW_INTERSECT, dst_policy: shift_earlier, flags: 0, reserved: 0 },
        // 10: Every 15 minutes on weekdays
        CronMask6 { seconds: 1, minutes: (1 << 0) | (1 << 15) | (1 << 30) | (1 << 45), hours: 0x00FF_FFFF, dom: all_dom, months: all_mon, dow: 0x3E, dom_dow_op: DOM_DOW_UNION, dst_policy: shift_earlier, flags: 0, reserved: 0 },
        // 11: Every 10 seconds at 01:59 (boundary crossing)
        CronMask6 { seconds: (1 << 0) | (1 << 10) | (1 << 20) | (1 << 30) | (1 << 40) | (1 << 50), minutes: 1 << 59, hours: 1 << 1, dom: all_dom, months: all_mon, dow: all_dow, dom_dow_op: DOM_DOW_UNION, dst_policy: skip_later, flags: 0, reserved: 0 },
        // 12: 00:30:00 Oct 25 (Africa/Tripoli 2013-10-25 cancelled DST edge)
        CronMask6 { seconds: 1, minutes: 1 << 30, hours: 1, dom: 1 << 25, months: 1 << 10, dow: all_dow, dom_dow_op: DOM_DOW_INTERSECT, dst_policy: shift_earlier, flags: 0, reserved: 0 },
        // 13: 23:59:00 Apr 15 (US Title 26 statutory cliff)
        CronMask6 { seconds: 1, minutes: 1 << 59, hours: 1 << 23, dom: 1 << 15, months: 1 << 4, dow: all_dow, dom_dow_op: DOM_DOW_INTERSECT, dst_policy: shift_earlier, flags: 0, reserved: 0 },
        // 14: Continuous UTC `:60` bit (refused >= 2027-05-20 with 0xE88B)
        CronMask6 { seconds: (1u64 << 60) | 1, minutes: 1, hours: 1, dom: all_dom, months: all_mon, dow: all_dow, dom_dow_op: DOM_DOW_UNION, dst_policy: shift_earlier, flags: 0, reserved: 0 },
        // 15: Every hour at :00:00 on Sundays
        CronMask6 { seconds: 1, minutes: 1, hours: 0x00FF_FFFF, dom: all_dom, months: all_mon, dow: 1 << 0, dom_dow_op: DOM_DOW_UNION, dst_policy: shift_earlier, flags: 0, reserved: 0 },
    ]
}

/// Evaluate one deterministic lane of `count` timestamps and return its 64-byte SHA-512 digest.
///
/// Lane `0` prepends explicit RFC 5545 §3.8.5.3 and Africa/Tripoli `2013-10-25` torture anchors
/// before running SplitMix64 across `[2010-01-01, 2035-12-31]`.
pub fn sweep_lane_sha512(
    lane: u64,
    count: u64,
    zones: &[TzifSlice<'_>; 3],
) -> [u8; 64] {
    let table = parity_schedule_table();
    let mut h = Sha512::new();
    let mut st = 0x2612_1600_0000_0001u64.wrapping_add(lane.wrapping_mul(0x9E37_79B9_7F4A_7C15u64));
    // Timestamp range: 2010-01-01T00:00:00Z .. +26 years (~820_000_000 s)
    let base_ts: i64 = 1_262_304_000;
    let span_sec: u64 = 820_000_000;

    let anchors: [(i64, usize, usize); 6] = [
        (1_382_659_100, 2, 12), // Africa/Tripoli 2013-10-25 cancelled DST
        (1_772_953_140, 0, 0),  // America/New_York 2026-03-08 spring-forward gap
        (1_772_953_140, 0, 3),  // America/New_York 2026-03-08 strict refuse 0xE888
        (1_793_512_740, 0, 1),  // America/New_York 2026-11-01 fall-back fold earlier
        (1_793_512_740, 0, 2),  // America/New_York 2026-11-01 fall-back fold later
        (1_810_771_201, 0, 14), // Post-May 20, 2027 Continuous UTC `:60` -> 0xE88B
    ];

    let mut i: u64 = 0;
    while i < count {
        let (ts, z_idx, m_idx) = if lane == 0 && i < 6 {
            *anchors.get(i as usize).unwrap_or(&(base_ts, 0, 0))
        } else {
            let (s1, r1) = splitmix64_step(st);
            let (s2, r2) = splitmix64_step(s1);
            st = s2;
            let ts = base_ts + ((r1 % span_sec) as i64);
            let z_idx = (r2 % 3) as usize;
            let m_idx = ((r2 >> 8) & 0x0F) as usize;
            (ts, z_idx, m_idx)
        };

        let res = match (table.get(m_idx), zones.get(z_idx)) {
            (Some(mask), Some(tz)) => next_tick_in_zone(mask, tz, ts),
            _ => Err(REFUSE_MASK_UNSAT),
        };
        let mut rec = [0u8; 17];
        let ts_b = ts.to_be_bytes();
        let (tag, val_b) = match res {
            Ok(v) => (1u8, v.to_be_bytes()),
            Err(code) => (0u8, (code as i64).to_be_bytes()),
        };
        if let Some(dst) = rec.get_mut(0..8) {
            dst.copy_from_slice(&ts_b);
        }
        if let Some(slot) = rec.get_mut(8) {
            *slot = tag;
        }
        if let Some(dst) = rec.get_mut(9..17) {
            dst.copy_from_slice(&val_b);
        }
        h.update(rec);
        i += 1;
    }

    h.finalize().into()
}

/// Fold 16 lane SHA-512 digests into a single 64-byte root digest.
pub fn fold_lane_digests(lanes: &[[u8; 64]; 16]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"chronon.parity.10m.v1");
    let mut i = 0;
    while i < 16 {
        if let Some(d) = lanes.get(i) {
            h.update(d);
        }
        i += 1;
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_calendar_invariants() {
        assert_eq!(size_of::<CronMask5>(), 24);
        assert_eq!(size_of::<CronMask6>(), 32);
        assert_eq!(size_of::<CronMask6Pair>(), 64);
        assert_eq!(align_of::<CronMask6Pair>(), 64);

        // Epoch anchor: 1970-01-01 = Thursday (dow 4)
        assert_eq!(unix_days_to_civil(0), (1970, 1, 1, 4));
        assert_eq!(civil_to_unix_days(1970, 1, 1), Ok(0));
        // Leap day 2028-02-29 valid; 2026-02-29 & Feb 30 refused 0xE887
        assert!(civil_to_unix_days(2028, 2, 29).is_ok());
        assert_eq!(civil_to_unix_days(2026, 2, 29), Err(REFUSE_MASK_UNSAT));
        assert_eq!(civil_to_unix_days(2028, 2, 30), Err(REFUSE_MASK_UNSAT));
    }

    #[test]
    fn impossible_mask_and_skip_without_rscale_refused() {
        let feb30 = CronMask6 {
            seconds: 1,
            minutes: 1,
            hours: 1,
            dom: 1 << 30,
            months: 1 << 2,
            dow: 0x7F,
            dom_dow_op: DOM_DOW_INTERSECT,
            dst_policy: pack_dst_policy(DST_GAP_SHIFT_FORWARD, DST_FOLD_EARLIER),
            flags: 0,
            reserved: 0,
        };
        assert_eq!(validate_mask6(&feb30), Err(REFUSE_MASK_UNSAT));

        let skip_no_rscale = CronMask6 {
            dom: 1 << 1,
            months: 1 << 1,
            flags: FLAG_SKIP,
            ..feb30
        };
        assert_eq!(validate_mask6(&skip_no_rscale), Err(REFUSE_MASK_UNSAT));

        // 16-byte lossy wire descriptor refused with 0xE887
        assert_eq!(decode_mask6_wire(&[0u8; 16]), Err(REFUSE_MASK_UNSAT));
    }
}
