//! Best-effort locked memory for the key material a session holds.
//!
//! A [`LockedSecret`] keeps a secret string in its own page-aligned
//! allocation and asks the OS to keep those pages out of swap (`mlock`,
//! via `memsec`; on Linux `memsec` also excludes them from core dumps).
//! Each secret gets whole pages of its own, so unlocking one secret never
//! unlocks another that happens to share a page.
//!
//! Locking is hardening, not a requirement. When the OS refuses — a low
//! `RLIMIT_MEMLOCK` (64 KiB is the Docker default) or a limit of zero —
//! the secret is kept in an ordinary [`Zeroizing`] buffer instead, exactly
//! as before locking existed, and a warning is logged once per process.
//! Creating a secret never fails because of the lock, and reading one
//! never fails at all: the pages stay readable, so there is no reseal
//! step that could fail or abort.
//!
//! Either way the bytes are wiped on drop: the locked pages are zeroed by
//! this module itself before they are unlocked and freed.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

/// A secret string held in locked memory when the OS allows it, otherwise
/// in a zeroizing heap buffer. Wiped on drop; never printed by `Debug`.
pub struct LockedSecret {
    storage: Storage,
}

enum Storage {
    /// Locked, page-aligned memory owned by this value.
    #[cfg(unix)]
    Locked(imp::LockedPages),
    /// The fallback: an ordinary heap buffer, wiped on drop.
    Unlocked(Zeroizing<String>),
}

/// Whether the lock-failure warning has been logged in this process.
static WARNED: AtomicBool = AtomicBool::new(false);

impl LockedSecret {
    /// Hold `secret`, locked in memory if the OS allows it.
    pub fn new(secret: &str) -> Self {
        Self::with_locker(secret, try_lock)
    }

    /// Hold `secret`, using `lock` to obtain locked storage. `lock`
    /// returning `None` selects the zeroizing fallback.
    fn with_locker(secret: &str, lock: impl FnOnce(&str) -> Option<Storage>) -> Self {
        let storage = lock(secret).unwrap_or_else(|| {
            if !WARNED.swap(true, Ordering::Relaxed) {
                log::warn!(
                    "could not lock session secrets in memory (check the memory-lock limit, \
                     `ulimit -l`); holding them in zeroizing buffers instead"
                );
            }
            Storage::Unlocked(Zeroizing::new(secret.to_owned()))
        });
        Self { storage }
    }

    /// Read the secret (handle with care; never log it).
    pub fn expose(&self) -> &str {
        match &self.storage {
            #[cfg(unix)]
            Storage::Locked(pages) => pages.as_str(),
            Storage::Unlocked(buffer) => buffer,
        }
    }

    /// Whether the secret sits in locked memory (false: the fallback).
    #[cfg(test)]
    pub fn is_locked(&self) -> bool {
        match self.storage {
            #[cfg(unix)]
            Storage::Locked(_) => true,
            Storage::Unlocked(_) => false,
        }
    }
}

impl Clone for LockedSecret {
    fn clone(&self) -> Self {
        Self::new(self.expose())
    }
}

impl fmt::Debug for LockedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LockedSecret(***)")
    }
}

#[cfg(unix)]
fn try_lock(secret: &str) -> Option<Storage> {
    imp::LockedPages::new(secret).map(Storage::Locked)
}

/// The daemon is Unix-only; elsewhere sessions never exist, but the type
/// still compiles (the CLI links this crate on Windows), so it falls back.
#[cfg(not(unix))]
fn try_lock(_secret: &str) -> Option<Storage> {
    None
}

#[cfg(unix)]
mod imp {
    use std::alloc::{self, Layout};
    use std::ptr::NonNull;

    /// Page-aligned, whole-page memory holding one UTF-8 secret, locked
    /// with `mlock` for as long as this value lives.
    pub(super) struct LockedPages {
        ptr: NonNull<u8>,
        layout: Layout,
        len: usize,
    }

    // SAFETY: `LockedPages` owns its allocation exclusively (no aliasing
    // pointers escape except through `&self` borrows), like a `Box<[u8]>`.
    unsafe impl Send for LockedPages {}
    unsafe impl Sync for LockedPages {}

    impl LockedPages {
        /// Copy `secret` into freshly allocated, locked pages. `None` when
        /// the allocation or the lock is refused; nothing is left behind.
        pub(super) fn new(secret: &str) -> Option<Self> {
            let page = page_size();
            // At least one page, so an empty secret still has a valid
            // allocation; rounded up so no other data shares the pages.
            let size = secret.len().max(1).checked_next_multiple_of(page)?;
            let layout = Layout::from_size_align(size, page).ok()?;
            // SAFETY: `layout` has a non-zero size.
            let ptr = NonNull::new(unsafe { alloc::alloc_zeroed(layout) })?;
            // SAFETY: `ptr` is valid for `size` bytes, which we own.
            if !unsafe { memsec::mlock(ptr.as_ptr(), size) } {
                // Nothing secret has been written yet: free and fall back.
                // SAFETY: allocated above with this exact layout.
                unsafe { alloc::dealloc(ptr.as_ptr(), layout) };
                return None;
            }
            // SAFETY: `secret.len() <= size`; the regions cannot overlap.
            unsafe {
                std::ptr::copy_nonoverlapping(secret.as_ptr(), ptr.as_ptr(), secret.len());
            }
            Some(Self {
                ptr,
                layout,
                len: secret.len(),
            })
        }

        /// The held secret.
        pub(super) fn as_str(&self) -> &str {
            // SAFETY: the first `len` bytes were copied from a `&str` and
            // are never mutated until drop.
            unsafe {
                let bytes = std::slice::from_raw_parts(self.ptr.as_ptr(), self.len);
                std::str::from_utf8_unchecked(bytes)
            }
        }
    }

    impl LockedPages {
        /// Overwrite the whole allocation with zeroes (volatile writes the
        /// compiler cannot drop) and forget the secret's length.
        fn wipe(&mut self) {
            use zeroize::Zeroize;
            // SAFETY: we own these `layout.size()` bytes exclusively (`&mut
            // self`), and they were zero-initialised at allocation, so the
            // whole range is initialised.
            unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.layout.size()) }
                .zeroize();
            self.len = 0;
        }
    }

    impl Drop for LockedPages {
        fn drop(&mut self) {
            // Wipe first, ourselves: the wipe must not depend on what
            // `munlock` does or on whether it succeeds.
            self.wipe();
            // SAFETY: we own these `layout.size()` bytes, allocated with
            // this exact layout. A failed `munlock` changes nothing here:
            // the pages are already wiped and are freed either way.
            unsafe {
                memsec::munlock(self.ptr.as_ptr(), self.layout.size());
                alloc::dealloc(self.ptr.as_ptr(), self.layout);
            }
        }
    }

    fn page_size() -> usize {
        // SAFETY: `sysconf` has no preconditions.
        match unsafe { libc::sysconf(libc::_SC_PAGESIZE) } {
            n if n > 0 => n as usize,
            _ => 4096,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn wiping_zeroes_every_byte_of_the_allocation() {
            let Some(mut pages) = LockedPages::new("canary-pw") else {
                // The test host refuses locking; nothing to wipe here.
                return;
            };
            assert_eq!(pages.as_str(), "canary-pw");
            pages.wipe();
            assert_eq!(pages.as_str(), "");
            // SAFETY: the allocation is live until `pages` drops below.
            let bytes =
                unsafe { std::slice::from_raw_parts(pages.ptr.as_ptr(), pages.layout.size()) };
            assert!(
                bytes.iter().all(|&b| b == 0),
                "the whole allocation is wiped"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_lock_falls_back_to_a_readable_zeroizing_buffer() {
        let secret = LockedSecret::with_locker("canary-pw", |_| None);
        assert!(!secret.is_locked());
        assert_eq!(secret.expose(), "canary-pw");
        assert!(WARNED.load(Ordering::Relaxed), "the fallback is logged");
        // A fallback secret clones and hides itself like a locked one.
        assert_eq!(secret.clone().expose(), "canary-pw");
        assert!(!format!("{secret:?}").contains("canary"));
    }

    #[cfg(unix)]
    #[test]
    fn a_locked_secret_reads_back_and_hides_from_debug() {
        let Some(pages) = imp::LockedPages::new("canary-pw") else {
            // The test host refuses locking (e.g. `ulimit -l 0`); the
            // fallback path is covered above.
            return;
        };
        let secret = LockedSecret {
            storage: Storage::Locked(pages),
        };
        assert!(secret.is_locked());
        assert_eq!(secret.expose(), "canary-pw");
        assert!(!format!("{secret:?}").contains("canary"));
    }

    #[test]
    fn empty_and_multi_page_secrets_round_trip() {
        assert_eq!(LockedSecret::new("").expose(), "");
        let long = "x".repeat(70_000);
        assert_eq!(LockedSecret::new(&long).expose(), long);
    }
}
