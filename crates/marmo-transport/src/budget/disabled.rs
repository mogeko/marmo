//! No-op byte budget used when `session-memory` is disabled.

/// A cloneable byte budget placeholder when `session-memory` is disabled.
///
/// The configured capacity is preserved for diagnostics, but reservations
/// are always granted without a global charge.
#[derive(Clone, Debug)]
pub struct ByteBudget {
    capacity: usize,
}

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
#[derive(Debug)]
pub struct BufferLease {
    bytes: usize,
}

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
