//! Shared byte-denominated buffer budget used by dynamic payload queues.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// A cloneable per-instance byte budget.
///
/// `try_reserve` acquires permits equal to the requested byte count. The
/// returned [`BufferLease`] releases them when dropped, or can grow with the
/// owning buffer while keeping the reservation exact.
#[derive(Clone)]
pub struct ByteBudget {
    permits: Arc<Semaphore>,
    capacity: usize,
    denials: Arc<AtomicU64>,
}

impl ByteBudget {
    /// Builds a budget that can reserve at most `bytes` bytes at a time.
    #[must_use]
    pub fn new(bytes: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(bytes)),
            capacity: bytes,
            denials: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Total byte capacity of this budget.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Bytes currently available for reservation.
    #[must_use]
    pub fn available(&self) -> usize {
        self.permits.available_permits()
    }

    /// Number of reservations or growth attempts that were rejected.
    #[must_use]
    pub fn denials(&self) -> u64 {
        self.denials.load(Ordering::Relaxed)
    }

    /// Reserves `bytes` bytes without waiting.
    ///
    /// Returns `None` when the request exceeds the budget or available bytes.
    #[must_use]
    pub fn try_reserve(&self, bytes: usize) -> Option<BufferLease> {
        if bytes == 0 {
            return Some(BufferLease {
                permits: Arc::clone(&self.permits),
                denials: Arc::clone(&self.denials),
                held: Vec::new(),
                bytes: 0,
            });
        }
        let Some(count) = to_permits(bytes) else {
            self.denials.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let Some(permit) = self.permits.clone().try_acquire_many_owned(count).ok() else {
            self.denials.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        Some(BufferLease {
            permits: Arc::clone(&self.permits),
            denials: Arc::clone(&self.denials),
            held: vec![permit],
            bytes,
        })
    }
}

impl fmt::Debug for ByteBudget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ByteBudget")
            .field("capacity", &self.capacity)
            .field("available", &self.permits.available_permits())
            .finish()
    }
}

/// A held reservation of bytes in a [`ByteBudget`].
#[derive(Debug)]
pub struct BufferLease {
    permits: Arc<Semaphore>,
    denials: Arc<AtomicU64>,
    held: Vec<OwnedSemaphorePermit>,
    bytes: usize,
}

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
        let Some(count) = to_permits(additional) else {
            self.denials.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let Ok(permit) = self.permits.clone().try_acquire_many_owned(count) else {
            self.denials.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        self.held.push(permit);
        self.bytes += additional;
        true
    }
}

fn to_permits(bytes: usize) -> Option<u32> {
    u32::try_from(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn zero_byte_lease_is_free() {
        let budget = ByteBudget::new(16);
        let lease = budget.try_reserve(0).expect("zero");
        assert_eq!(lease.bytes(), 0);
        assert_eq!(budget.available(), 16);
    }
}
