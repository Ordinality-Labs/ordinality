use std::fs::Metadata;
use std::path::Path;

#[cfg(not(windows))]
use super::fingerprint_of_metadata;
#[cfg(windows)]
use super::fingerprint_of_path;
#[cfg(doc)]
use super::FINGERPRINT_FAST_PATH_MARGIN_NS;
use super::{
    mtime_ns, unix_fingerprint_settled_threshold_ns, WcFingerprint, WcRecord, WcState,
    FAST_PATH_MARGIN_NS,
};

impl WcState {
    /// Cheap metadata pre-check verifying `rec.size`, `rec.mtime_ns`, non-zero
    /// mtime, and the settled timestamp margin at `written_ms` before callers
    /// query a platform path fingerprint.
    fn may_be_fresh_at(written_ms: u64, rec: &WcRecord, size: u64, mtime_ns: u64) -> bool {
        if rec.size != size || rec.mtime_ns != mtime_ns || rec.mtime_ns == 0 {
            return false;
        }
        let Some(taken) = written_ms.checked_mul(1_000_000) else {
            return false;
        };
        match rec.fingerprint {
            Some(WcFingerprint::Unix { ctime_ns, .. }) => {
                unix_fingerprint_settled_threshold_ns(rec.mtime_ns, ctime_ns)
                    .is_some_and(|needed| taken >= needed)
            }
            Some(WcFingerprint::Windows { .. }) | None => rec
                .mtime_ns
                .checked_add(FAST_PATH_MARGIN_NS)
                .is_some_and(|needed| taken >= needed),
        }
    }

    /// Cheap metadata pre-check verifying `rec.size`, `rec.mtime_ns`, and the
    /// settled timestamp margin before callers request a platform path
    /// fingerprint.
    pub fn may_be_fresh(&self, rec: &WcRecord, size: u64, mtime_ns: u64) -> bool {
        Self::may_be_fresh_at(self.written_ms, rec, size, mtime_ns)
    }

    /// Whether `rec` may be trusted without reading the file at `written_ms`,
    /// given the file's current `size`, `mtime_ns`, and platform
    /// [`WcFingerprint`] (Requirement 8.7).
    ///
    /// On Unix with sub-second timestamps, a matching [`WcFingerprint::Unix`]
    /// (`dev`, `ino`, `ctime_ns`, `mode`) allows trusting the record once
    /// `written_ms` is at least [`FINGERPRINT_FAST_PATH_MARGIN_NS`] past both
    /// `mtime_ns` and `ctime_ns`. When `rec.fingerprint` is `None` (symlinks
    /// and legacy records without a stored fingerprint), or when timestamps
    /// have coarse whole-second granularity (`mtime_ns` and `ctime_ns` are
    /// both whole seconds), this falls back to [`FAST_PATH_MARGIN_NS`]. When
    /// `rec.fingerprint` is `Some(_)`, a missing (`None`) or mismatched
    /// current fingerprint is never trusted.
    pub fn is_fresh_at(
        written_ms: u64,
        rec: &WcRecord,
        size: u64,
        mtime_ns: u64,
        fingerprint: Option<WcFingerprint>,
    ) -> bool {
        if !Self::may_be_fresh_at(written_ms, rec, size, mtime_ns) {
            return false;
        }
        match (rec.fingerprint, fingerprint) {
            (Some(recorded), Some(current)) => recorded == current,
            (Some(_), None) => false,
            (None, _) => true,
        }
    }

    /// Whether `rec` may be trusted without reading the file, given the
    /// file's current `size`, `mtime_ns`, and platform [`WcFingerprint`]
    /// (Requirement 8.7). The caller also compares the kind.
    pub fn is_fresh(
        &self,
        rec: &WcRecord,
        size: u64,
        mtime_ns: u64,
        fingerprint: Option<WcFingerprint>,
    ) -> bool {
        Self::is_fresh_at(self.written_ms, rec, size, mtime_ns, fingerprint)
    }

    /// Whether a regular file at `path` with `meta` may be trusted without
    /// reading its bytes. Pre-checks `size`, `mtime_ns`, and the settled
    /// timestamp margin before querying [`super::fingerprint_of_path`] on Windows
    /// (or [`super::fingerprint_of_metadata`] on Unix).
    pub fn is_fresh_regular_file(&self, rec: &WcRecord, path: &Path, meta: &Metadata) -> bool {
        let size = meta.len();
        let mtime = mtime_ns(meta);
        if !self.may_be_fresh(rec, size, mtime) {
            return false;
        }
        #[cfg(windows)]
        let fp = rec
            .fingerprint
            .is_some()
            .then(|| fingerprint_of_path(path))
            .flatten();
        #[cfg(not(windows))]
        let fp = {
            let _ = path;
            fingerprint_of_metadata(meta)
        };
        self.is_fresh(rec, size, mtime, fp)
    }
}
