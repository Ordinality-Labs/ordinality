//! Configuration thresholds for direct-to-packfile promotion in [`FsStoreBatch`](super::super::FsStoreBatch).

/// Default number of staged objects in a single [`FsStoreBatch`](super::super::FsStoreBatch)
/// before promoting to direct packfile streaming.
pub const DEFAULT_DIRECT_PACK_OBJECT_THRESHOLD: u64 = 256;

/// Default total raw payload bytes in a single [`FsStoreBatch`](super::super::FsStoreBatch)
/// before promoting to direct packfile streaming (32 MiB).
pub const DEFAULT_DIRECT_PACK_BYTE_THRESHOLD: u64 = 32 * 1024 * 1024;

/// Environment variable disabling automatic packing (and direct-to-pack
/// batching) when set to `"0"` or `"false"` (case-insensitive).
const AUTO_PACK_ENV: &str = "ORD_AUTO_PACK";

/// Threshold configuration controlling when [`FsStoreBatch`](super::super::FsStoreBatch)
/// promotes large write batches from loose staging to direct packfile streaming.
///
/// A `0` threshold disables that trigger; `(0, 0)` ([`Self::DISABLED`]) forces
/// loose staging for the entire batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchPackConfig {
    /// Minimum number of newly staged objects before promoting to direct-to-pack.
    pub object_threshold: u64,
    /// Minimum total raw object bytes before promoting to direct-to-pack.
    pub byte_threshold: u64,
}

impl BatchPackConfig {
    /// Forces loose staging for the entire batch.
    pub const DISABLED: Self = Self {
        object_threshold: 0,
        byte_threshold: 0,
    };

    /// Default promotion thresholds (256 objects or 32 MiB raw payload).
    pub const DEFAULT: Self = Self {
        object_threshold: DEFAULT_DIRECT_PACK_OBJECT_THRESHOLD,
        byte_threshold: DEFAULT_DIRECT_PACK_BYTE_THRESHOLD,
    };

    /// Resolves the default configuration, honoring `ORD_AUTO_PACK=0|false`.
    pub(in super::super) fn from_env_default() -> Self {
        if let Some(raw) = std::env::var_os(AUTO_PACK_ENV)
            && let Some(text) = raw.to_str()
        {
            let trimmed = text.trim();
            if trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
                return Self::DISABLED;
            }
        }
        Self::DEFAULT
    }

    /// Returns whether the accumulated `(object_count, raw_bytes)` reaches
    /// either configured promotion threshold.
    pub(super) fn should_promote(&self, object_count: u64, raw_bytes: u64) -> bool {
        let count_hit = self.object_threshold > 0 && object_count >= self.object_threshold;
        let bytes_hit = self.byte_threshold > 0 && raw_bytes >= self.byte_threshold;
        count_hit || bytes_hit
    }
}

impl Default for BatchPackConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}
