#![allow(unsafe_code)]

//! `ConfigSec` `μ_mem` OS memory-hardening primitive (Slot 3 / `0xE80C`).
//!
//! Enforces:
//! - Page-aligned anonymous `mmap`
//! - `mlock` (swap-pinned)
//! - Platform core-dump exclusion (`RLIMIT_CORE = 0` on macOS; `MADV_DONTDUMP` on Linux)
//! - `mprotect(PROT_READ)` (read-only seal)
//! - Atomic dual-generation pointer swap (`MuMemDualGen`)
//! - Constant-time `zeroize::Zeroize` (`CtZeroize`) + `munlock` + `munmap` on drop.

use std::ptr::NonNull;
use std::sync::{Arc, RwLock};
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSecMemError {
    pub code: &'static str,
    pub reason: String,
}

impl ConfigSecMemError {
    pub fn e80c(reason: impl Into<String>) -> Self {
        Self {
            code: "0xE80C",
            reason: reason.into(),
        }
    }
}

/// Hardened volatile slab (`mlock` + dump-excluded + `PROT_READ` + `Zeroize` on drop).
pub struct MuMemSlab {
    ptr: NonNull<u8>,
    map_len: usize,
    data_len: usize,
    pinned_no_swap: bool,
    dump_excluded: bool,
    read_only: bool,
}

impl MuMemSlab {
    /// Allocate, populate, `mlock`, exclude from core dumps, and seal `PROT_READ`.
    pub fn seal(payload: &[u8]) -> Result<Self, ConfigSecMemError> {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_size = usize::try_from(page).unwrap_or(4096).max(4096);
        let needed = payload.len().max(1);
        let map_len = needed.div_ceil(page_size) * page_size;

        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED || raw.is_null() {
            return Err(ConfigSecMemError::e80c("mmap failed"));
        }
        let ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| ConfigSecMemError::e80c("null mmap pointer"))?;

        unsafe {
            std::ptr::write_bytes(ptr.as_ptr(), 0, map_len);
            if !payload.is_empty() {
                std::ptr::copy_nonoverlapping(payload.as_ptr(), ptr.as_ptr(), payload.len());
            }
        }

        let pinned_no_swap = unsafe { libc::mlock(ptr.as_ptr().cast(), map_len) } == 0;
        let dump_excluded = exclude_from_coredump(ptr.as_ptr(), map_len);
        let read_only =
            unsafe { libc::mprotect(ptr.as_ptr().cast(), map_len, libc::PROT_READ) } == 0;

        let slab = Self {
            ptr,
            map_len,
            data_len: payload.len(),
            pinned_no_swap,
            dump_excluded,
            read_only,
        };
        slab.verify_hardened()?;
        Ok(slab)
    }

    /// Construct an unhardened (pageable/writable) negative-control slab for `RW-GEN-16`.
    pub fn unhardened_for_negative_control(payload: &[u8]) -> Result<Self, ConfigSecMemError> {
        let map_len = payload.len().max(4096);
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED || raw.is_null() {
            return Err(ConfigSecMemError::e80c("mmap failed"));
        }
        let ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| ConfigSecMemError::e80c("null mmap pointer"))?;
        unsafe {
            if !payload.is_empty() {
                std::ptr::copy_nonoverlapping(payload.as_ptr(), ptr.as_ptr(), payload.len());
            }
        }
        Ok(Self {
            ptr,
            map_len,
            data_len: payload.len(),
            pinned_no_swap: false,
            dump_excluded: false,
            read_only: false,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.data_len) }
    }

    pub fn verify_hardened(&self) -> Result<(), ConfigSecMemError> {
        if !self.pinned_no_swap {
            return Err(ConfigSecMemError::e80c("slab is pageable (mlock missing)"));
        }
        if !self.dump_excluded {
            return Err(ConfigSecMemError::e80c("slab is not dump-excluded"));
        }
        if !self.read_only {
            return Err(ConfigSecMemError::e80c("slab is writable (PROT_READ missing)"));
        }
        Ok(())
    }
}

impl Drop for MuMemSlab {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::mprotect(
                self.ptr.as_ptr().cast(),
                self.map_len,
                libc::PROT_READ | libc::PROT_WRITE,
            );
            let slice = std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.map_len);
            slice.zeroize();
            if self.pinned_no_swap {
                let _ = libc::munlock(self.ptr.as_ptr().cast(), self.map_len);
            }
            let _ = libc::munmap(self.ptr.as_ptr().cast(), self.map_len);
        }
    }
}

fn exclude_from_coredump(ptr: *mut u8, len: usize) -> bool {
    #[cfg(target_os = "linux")]
    {
        unsafe { libc::madvise(ptr.cast(), len, libc::MADV_DONTDUMP) == 0 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ptr, len);
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) == 0 }
    }
}

/// Atomic dual-generation swap over sealed `MuMemSlab`s (`Arc`-guarded against UAF).
pub struct MuMemDualGen {
    active: RwLock<Arc<MuMemSlab>>,
}

impl MuMemDualGen {
    pub fn new(initial: MuMemSlab) -> Result<Self, ConfigSecMemError> {
        initial.verify_hardened()?;
        Ok(Self {
            active: RwLock::new(Arc::new(initial)),
        })
    }

    pub fn active_slab(&self) -> Arc<MuMemSlab> {
        self.active
            .read()
            .expect("MuMemDualGen lock poisoned")
            .clone()
    }

    pub fn active_bytes(&self) -> Vec<u8> {
        self.active_slab().as_bytes().to_vec()
    }

    /// Atomically swap in `next`, then zeroize + drop the previous generation once readers release.
    pub fn swap(&self, next: MuMemSlab) -> Result<(), ConfigSecMemError> {
        next.verify_hardened()?;
        let mut guard = self.active.write().expect("MuMemDualGen lock poisoned");
        *guard = Arc::new(next);
        Ok(())
    }
}
