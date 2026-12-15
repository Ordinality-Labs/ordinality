//! Shared exact repository-relative path validation for merge evidence.
//!
//! Merge paths are exact bytes: they are not UTF-8-normalized, case-folded or
//! otherwise rewritten. The structural boundary rejects empty paths and
//! segments, `.` and `..` segments, embedded NUL bytes and oversized paths.

/// Largest raw repository-relative path in bytes.
pub(crate) const MAX_PATH_BYTES: usize = 4_096;
/// Largest raw path segment in bytes.
pub(crate) const MAX_PATH_SEGMENT_BYTES: usize = 255;

fn valid_segment(segment: &[u8]) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_PATH_SEGMENT_BYTES
        && segment != b"."
        && segment != b".."
        && !segment.contains(&0)
}

/// Whether `path` is one exact repository-relative merge path.
pub(crate) fn valid_exact_path(path: &[u8]) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH_BYTES
        && path.split(|byte| *byte == b'/').all(valid_segment)
}
