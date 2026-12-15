/// Length of an epoch in seconds (1 day).
pub const EPOCH_SECS: u64 = 60 * 60 * 24;

/// Seconds since the Unix epoch, constructed from the caller time.
pub struct Timestamp(pub u64);

/// An index for an epoch.
///
/// Serialized as a 4-byte big-endian unsigned integer.
/// Used for indexing key bundles and server message storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Epoch(u32);

impl Epoch {
    pub const LEN: usize = 4;

    pub const fn new(index: u32) -> Self {
        Self(index)
    }

    pub const fn index(&self) -> u32 {
        self.0
    }

    /// Convert a timestamp to an epoch index.
    /// `Epoch(t) = floor(t / EPOCH_SECS)`.
    /// Returns `None` if the epoch index is too large to fit in a `u32`.
    pub fn from_timestamp(t: Timestamp) -> Option<Self> {
        let epoch = t.0 / EPOCH_SECS;
        // A system time duration is a u64, while epochs are indexed by a u32.
        if epoch > u32::MAX as u64 {
            None
        } else {
            Some(Self(epoch as u32))
        }
    }

    /// Returns true if the given timestamp is within this epoch.
    pub fn contains(&self, t: Timestamp) -> bool {
        Self::from_timestamp(t) == Some(*self)
    }

    pub fn to_be_bytes(&self) -> [u8; Self::LEN] {
        self.0.to_be_bytes()
    }

    pub fn from_be_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(u32::from_be_bytes(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn le_roundtrip(i in any::<u32>()) {
            prop_assert_eq!(Epoch::from_be_bytes(Epoch(i).to_be_bytes()), Epoch(i));
        }
    }

    #[test]
    fn test_epoch_from_timestamp() {
        assert_eq!(Epoch::from_timestamp(Timestamp(0)), Some(Epoch(0)));
        assert_eq!(
            Epoch::from_timestamp(Timestamp(EPOCH_SECS - 1)),
            Some(Epoch(0))
        );
        assert_eq!(Epoch::from_timestamp(Timestamp(EPOCH_SECS)), Some(Epoch(1)));
        assert!(Epoch(1).contains(Timestamp(2 * EPOCH_SECS - 1)));
        assert!(!Epoch(1).contains(Timestamp(2 * EPOCH_SECS)));
    }

    #[test]
    fn test_epoch_at_boundary() {
        let boundary = (u32::MAX as u64 + 1) * EPOCH_SECS;
        assert_eq!(
            Epoch::from_timestamp(Timestamp(boundary - 1)),
            Some(Epoch(u32::MAX))
        );
        assert_eq!(Epoch::from_timestamp(Timestamp(boundary)), None);
        assert_eq!(Epoch::from_timestamp(Timestamp(u64::MAX)), None);
    }

    #[test]
    fn test_encoding_is_u32_be() {
        assert_eq!(Epoch(1).to_be_bytes(), (1u32).to_be_bytes());
        assert_eq!(
            Epoch(0x04030201).to_be_bytes(),
            (0x04030201u32).to_be_bytes()
        );
    }
}
