//! Shared byte-denominated buffer budget used by dynamic payload queues.
//!
//! The optional `session-memory` Cargo feature enables instance-wide byte
//! accounting. When the feature is disabled, [`ByteBudget`] still exposes the
//! same API and [`BufferLease`] still tracks its local byte count (used by
//! per-session buffering bounds), but reservations never fail at a global
//! ceiling and no atomic shared budget is maintained.

#[cfg(feature = "session-memory")]
use std::fmt;
#[cfg(feature = "session-memory")]
use std::sync::Arc;
#[cfg(feature = "session-memory")]
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[cfg(feature = "session-memory")]
#[derive(Debug)]
struct Inner {
    capacity: usize,
    used: AtomicUsize,
    denials: AtomicU64,
}

/// A cloneable per-instance byte budget.
///
/// With `session-memory` enabled, `try_reserve` atomically charges the
/// requested byte count with a CAS loop and the returned [`BufferLease`]
/// releases the charge when dropped, or can grow while keeping the
/// reservation exact. Without the feature, reservations are always admitted
/// and no shared counter is updated.
#[cfg(feature = "session-memory")]
#[derive(Clone)]
pub struct ByteBudget {
    inner: Arc<Inner>,
}

#[cfg(feature = "session-memory")]
impl ByteBudget {
    /// Builds a budget that can reserve at most `bytes` bytes at a time.
    #[must_use]
    pub fn new(bytes: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                capacity: bytes,
                used: AtomicUsize::new(0),
                denials: AtomicU64::new(0),
            }),
        }
    }

    /// Total byte capacity of this budget.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }

    /// Bytes currently available for reservation.
    #[must_use]
    pub fn available(&self) -> usize {
        let used = self.inner.used.load(Ordering::Relaxed);
        self.inner.capacity.saturating_sub(used)
    }

    /// Number of reservations or growth attempts that were rejected.
    #[must_use]
    pub fn denials(&self) -> u64 {
        self.inner.denials.load(Ordering::Relaxed)
    }

    /// Reserves `bytes` bytes without waiting.
    ///
    /// Returns `None` when the request exceeds the budget or available bytes.
    #[must_use]
    pub fn try_reserve(&self, bytes: usize) -> Option<BufferLease> {
        if bytes > 0 && !try_charge(&self.inner, bytes) {
            self.inner.denials.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(BufferLease {
            inner: Arc::clone(&self.inner),
            bytes,
        })
    }
}

#[cfg(feature = "session-memory")]
impl fmt::Debug for ByteBudget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ByteBudget")
            .field("capacity", &self.inner.capacity)
            .field("available", &self.available())
            .finish()
    }
}

#[cfg(feature = "session-memory")]
fn try_charge(inner: &Inner, bytes: usize) -> bool {
    let mut used = inner.used.load(Ordering::Relaxed);
    loop {
        let Some(next) = used.checked_add(bytes) else {
            return false;
        };
        if next > inner.capacity {
            return false;
        }
        match inner
            .used
            .compare_exchange_weak(used, next, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => return true,
            Err(actual) => used = actual,
        }
    }
}

/// A held reservation of bytes in a [`ByteBudget`].
///
/// With `session-memory` enabled, dropping the lease returns the reserved
/// bytes to the shared budget. Without the feature, it only tracks the local
/// byte count.
#[cfg(feature = "session-memory")]
#[derive(Debug)]
pub struct BufferLease {
    inner: Arc<Inner>,
    bytes: usize,
}

#[cfg(feature = "session-memory")]
impl BufferLease {
    /// Bytes currently reserved by this lease.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Reserves `additional` more bytes in the same budget.
    ///
    /// On failure the lease is unchanged and `false` is returned.
    pub fn try_grow(&mut self, additional: usize) -> bool {
        if additional == 0 {
            return true;
        }
        let Some(next) = self.bytes.checked_add(additional) else {
            self.inner.denials.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        if !try_charge(&self.inner, additional) {
            self.inner.denials.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.bytes = next;
        true
    }
}

#[cfg(feature = "session-memory")]
impl Drop for BufferLease {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.inner.used.fetch_sub(self.bytes, Ordering::Relaxed);
        }
    }
}

/// A cloneable byte budget placeholder when `session-memory` is disabled.
///
/// The configured capacity is preserved for diagnostics, but reservations
/// are always granted without a global charge.
#[cfg(not(feature = "session-memory"))]
#[derive(Clone, Debug)]
pub struct ByteBudget {
    capacity: usize,
}

#[cfg(not(feature = "session-memory"))]
impl ByteBudget {
    /// Builds a placeholder budget that reports `bytes` capacity.
    #[must_use]
    pub fn new(bytes: usize) -> Self {
        Self { capacity: bytes }
    }

    /// Total configured byte capacity of this budget.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Always reports the full configured capacity; no bytes are charged.
    #[must_use]
    pub fn available(&self) -> usize {
        self.capacity
    }

    /// Always zero because the global byte budget is not enforced.
    #[must_use]
    pub fn denials(&self) -> u64 {
        0
    }

    /// Always admits the reservation without updating a shared counter.
    #[must_use]
    pub fn try_reserve(&self, bytes: usize) -> Option<BufferLease> {
        Some(BufferLease { bytes })
    }
}

/// A local byte-count token when `session-memory` is disabled.
#[cfg(not(feature = "session-memory"))]
#[derive(Debug)]
pub struct BufferLease {
    bytes: usize,
}

#[cfg(not(feature = "session-memory"))]
impl BufferLease {
    /// Bytes tracked by this lease.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Adds to the local byte count; returns `false` only on overflow.
    pub fn try_grow(&mut self, additional: usize) -> bool {
        let Some(next) = self.bytes.checked_add(additional) else {
            return false;
        };
        self.bytes = next;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "session-memory")]
    #[test]
    fn reserves_grows_and_releases() {
        let budget = ByteBudget::new(1024);
        let mut lease = budget.try_reserve(400).expect("400 bytes");
        assert_eq!(lease.bytes(), 400);
        assert_eq!(budget.available(), 624);
        assert!(lease.try_grow(400));
        assert_eq!(lease.bytes(), 800);
        assert_eq!(budget.available(), 224);
        assert!(!lease.try_grow(300));
        assert_eq!(lease.bytes(), 800);
        assert!(budget.try_reserve(300).is_none());
        assert_eq!(budget.denials(), 2);
        drop(lease);
        assert_eq!(budget.available(), 1024);
    }

    #[cfg(feature = "session-memory")]
    #[test]
    fn concurrent_reservations_respect_capacity() {
        let budget = ByteBudget::new(64);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let budget = budget.clone();
                    scope.spawn(move || {
                        (0..64)
                            .filter_map(|_| budget.try_reserve(1))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let mut all = Vec::new();
            for handle in handles {
                all.extend(handle.join().expect("thread"));
            }
            assert_eq!(all.len(), 64);
        });
        assert_eq!(budget.available(), 64);
        assert!(budget.denials() > 0);
    }

    #[cfg(not(feature = "session-memory"))]
    #[test]
    fn disabled_budget_always_admits() {
        let budget = ByteBudget::new(16);
        let mut lease = budget.try_reserve(8).expect("no global cap");
        assert_eq!(lease.bytes(), 8);
        assert!(lease.try_grow(16));
        assert_eq!(lease.bytes(), 24);
        assert_eq!(budget.available(), 16);
        assert_eq!(budget.denials(), 0);
    }

    #[test]
    fn zero_byte_lease_is_free() {
        let budget = ByteBudget::new(16);
        let lease = budget.try_reserve(0).expect("zero");
        assert_eq!(lease.bytes(), 0);
        assert_eq!(budget.available(), 16);
    }
}
