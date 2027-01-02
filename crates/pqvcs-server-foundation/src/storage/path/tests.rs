use super::StoragePath;
use crate::storage::{MAX_STORAGE_PATH_BYTES, MAX_STORAGE_SEGMENTS, MAX_STORAGE_SEGMENT_BYTES};
use pqvcs_server_error::error::{DomainError, RefusalReason};
use std::cmp::Ordering;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ReferenceStoragePath {
    segments: Vec<Vec<u8>>,
    encoded_len: usize,
}

impl ReferenceStoragePath {
    fn root() -> Self {
        Self {
            segments: Vec::new(),
            encoded_len: 0,
        }
    }

    fn parse(bytes: &[u8]) -> Result<Self, DomainError> {
        if bytes.is_empty() {
            return Ok(Self::root());
        }
        if bytes.len() > MAX_STORAGE_PATH_BYTES {
            return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
        }
        let mut segments = Vec::new();
        for segment in bytes.split(|byte| *byte == b'/') {
            if segment.is_empty()
                || segment == b"."
                || segment == b".."
                || segment.len() > MAX_STORAGE_SEGMENT_BYTES
                || segment
                    .iter()
                    .any(|byte| *byte == b'\\' || *byte == 0 || *byte < 0x20)
            {
                return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
            }
            segments.push(segment.to_vec());
            if segments.len() > MAX_STORAGE_SEGMENTS {
                return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
            }
        }
        Ok(Self::from_valid_segments(segments))
    }

    fn from_valid_segments(segments: Vec<Vec<u8>>) -> Self {
        let segment_bytes = segments
            .iter()
            .fold(0usize, |total, segment| total.saturating_add(segment.len()));
        let separators = segments.len().saturating_sub(1);
        Self {
            segments,
            encoded_len: segment_bytes.saturating_add(separators),
        }
    }

    fn is_root(&self) -> bool {
        self.segments.is_empty()
    }

    fn segments(&self) -> Vec<&[u8]> {
        self.segments.iter().map(Vec::as_slice).collect()
    }

    fn encoded_len(&self) -> usize {
        self.encoded_len
    }

    fn parent(&self) -> Self {
        let mut segments = self.segments.clone();
        segments.pop();
        Self::from_valid_segments(segments)
    }

    fn starts_with(&self, prefix: &Self) -> bool {
        self.segments.starts_with(&prefix.segments)
    }

    fn as_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len);
        for (index, segment) in self.segments.iter().enumerate() {
            if index != 0 {
                out.push(b'/');
            }
            out.extend_from_slice(segment);
        }
        out
    }
}

#[test]
fn storage_path_matches_reference_vec_model_across_operations_and_ordering() {
    let inputs: &[&[u8]] = &[
        b"",
        b"a",
        b"a ",
        b"a-",
        b"a/b",
        b"a/c",
        b"a-b",
        b"a-b/c",
        b"a /a",
        b"a/z",
        b"a/b/c",
        b"a/b/c/d",
        b"a/bc",
        b"aa/b",
        b"unpublished/ledger",
        b"unpublished/ledger/0000000000000000",
        b"unpublished/ledger2/0000000000000000",
        b"high/\x7f/\x80/\xff",
    ];

    let mut actual_paths = vec![StoragePath::root()];
    let mut ref_paths = vec![ReferenceStoragePath::root()];

    for raw in inputs {
        let actual = StoragePath::parse(raw).unwrap();
        let expected = ReferenceStoragePath::parse(raw).unwrap();
        assert_eq!(actual.is_root(), expected.is_root());
        assert_eq!(actual.encoded_len(), expected.encoded_len());
        assert_eq!(actual.segments().collect::<Vec<_>>(), expected.segments());
        assert_eq!(actual.as_bytes(), expected.as_bytes());
        actual_paths.push(actual.clone());
        ref_paths.push(expected.clone());

        // Exercise repeated parent() derivation all the way to root.
        let mut cur_actual = actual;
        let mut cur_expected = expected;
        for _ in 0..=4 {
            cur_actual = cur_actual.parent();
            cur_expected = cur_expected.parent();
            assert_eq!(cur_actual.is_root(), cur_expected.is_root());
            assert_eq!(cur_actual.encoded_len(), cur_expected.encoded_len());
            assert_eq!(
                cur_actual.segments().collect::<Vec<_>>(),
                cur_expected.segments()
            );
            assert_eq!(cur_actual.as_bytes(), cur_expected.as_bytes());
            actual_paths.push(cur_actual.clone());
            ref_paths.push(cur_expected.clone());
        }
    }

    // Verify pairwise Eq, Ord, and starts_with against the reference model,
    // including parent-derived paths vs freshly parsed paths.
    for (a_actual, a_ref) in actual_paths.iter().zip(ref_paths.iter()) {
        for (b_actual, b_ref) in actual_paths.iter().zip(ref_paths.iter()) {
            assert_eq!(a_actual == b_actual, a_ref == b_ref);
            assert_eq!(a_actual.cmp(b_actual), a_ref.cmp(b_ref));
            assert_eq!(a_actual.partial_cmp(b_actual), a_ref.partial_cmp(b_ref));
            assert_eq!(
                a_actual.starts_with(b_actual),
                a_ref.starts_with(b_ref),
                "starts_with mismatch for {:?} vs {:?}",
                a_actual.as_bytes(),
                b_actual.as_bytes()
            );
        }
    }

    // Explicit prefix-collision ordering checks: 0x00 < 0x20 < b'-' (0x2D) < b'/' (0x2F).
    let a_slash_c = StoragePath::parse(b"a/c").unwrap();
    let a_dash_b_slash_c = StoragePath::parse(b"a-b/c").unwrap();
    assert!(a_slash_c < a_dash_b_slash_c);

    let a_slash_z = StoragePath::parse(b"a/z").unwrap();
    let a_space_slash_a = StoragePath::parse(b"a /a").unwrap();
    assert!(a_slash_z < a_space_slash_a);
}

#[test]
fn storage_path_parent_equality_sharing_and_validation_bounds() {
    let deep = StoragePath::parse(b"alpha/beta/gamma").unwrap();
    let parent_derived = deep.parent();
    let parent_parsed = StoragePath::parse(b"alpha/beta").unwrap();

    // Parent-derived and freshly parsed paths are equal, order identically, and format identically.
    assert_eq!(parent_derived, parent_parsed);
    assert_eq!(parent_derived.cmp(&parent_parsed), Ordering::Equal);
    assert_eq!(
        format!("{parent_derived:?}"),
        format!("{parent_parsed:?}"),
        "Debug output must depend only on active_bytes"
    );
    assert!(Arc::ptr_eq(&deep.bytes, &parent_derived.bytes));
    assert!(Arc::ptr_eq(&deep.bytes, &deep.clone().bytes));

    // Walking parent() to root drops the child buffer and reuses the shared empty root buffer.
    let single = parent_derived.parent();
    assert_eq!(single, StoragePath::parse(b"alpha").unwrap());
    assert!(Arc::ptr_eq(&deep.bytes, &single.bytes));
    let root_from_parent = single.parent();
    assert!(root_from_parent.is_root());
    assert_eq!(root_from_parent, StoragePath::root());
    assert_eq!(root_from_parent.segments().count(), 0);
    assert!(Arc::ptr_eq(
        &root_from_parent.bytes,
        &StoragePath::root().bytes
    ));

    // Validation boundaries and rejections match the reference model.
    let max_seg = vec![b'x'; MAX_STORAGE_SEGMENT_BYTES];
    assert!(StoragePath::parse(&max_seg).is_ok());
    let over_seg = vec![b'x'; MAX_STORAGE_SEGMENT_BYTES + 1];
    assert_eq!(
        StoragePath::parse(&over_seg),
        Err(DomainError::refused(RefusalReason::InvalidStoragePath))
    );

    let max_segs: Vec<u8> = std::iter::repeat_n("a", MAX_STORAGE_SEGMENTS)
        .collect::<Vec<_>>()
        .join("/")
        .into_bytes();
    assert_eq!(
        StoragePath::parse(&max_segs).unwrap().segments().count(),
        MAX_STORAGE_SEGMENTS
    );
    let over_segs: Vec<u8> = std::iter::repeat_n("a", MAX_STORAGE_SEGMENTS + 1)
        .collect::<Vec<_>>()
        .join("/")
        .into_bytes();
    assert_eq!(
        StoragePath::parse(&over_segs),
        Err(DomainError::refused(RefusalReason::InvalidStoragePath))
    );

    // Build a valid path of exact MAX_STORAGE_PATH_BYTES (128 + 7 * 127 + 7 slashes = 1024).
    let mut exact_max = Vec::with_capacity(MAX_STORAGE_PATH_BYTES);
    for i in 0..8 {
        if i > 0 {
            exact_max.push(b'/');
        }
        let seg_len = if i == 0 { 128 } else { 127 };
        exact_max.extend(std::iter::repeat_n(b'k', seg_len));
    }
    assert_eq!(exact_max.len(), MAX_STORAGE_PATH_BYTES);
    assert_eq!(
        StoragePath::parse(&exact_max).unwrap().encoded_len(),
        MAX_STORAGE_PATH_BYTES
    );

    let mut over_max = exact_max;
    over_max.push(b'k');
    assert_eq!(
        StoragePath::parse(&over_max),
        Err(DomainError::refused(RefusalReason::InvalidStoragePath))
    );

    let invalid_inputs: &[&[u8]] = &[
        b"/", b"/a", b"a/", b"a//b", b".", b"..", b"a/./b", b"a/../b", b"a\\b", b"a\0b", b"a\x1fb",
        b"\x01",
    ];
    for raw in invalid_inputs {
        assert_eq!(
            StoragePath::parse(raw),
            Err(DomainError::refused(RefusalReason::InvalidStoragePath)),
            "expected invalid input {raw:?} to be rejected"
        );
        assert_eq!(
            ReferenceStoragePath::parse(raw),
            Err(DomainError::refused(RefusalReason::InvalidStoragePath))
        );
    }
}

fn build_valid_path_of_len(target_len: usize, fill: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(target_len);
    let mut remaining = target_len;
    while remaining > 0 {
        if !out.is_empty() {
            out.push(b'/');
            remaining = remaining.saturating_sub(1);
        }
        // Leave room for a trailing segment of at least 1 byte when more bytes remain.
        let seg_len = if remaining <= MAX_STORAGE_SEGMENT_BYTES {
            remaining
        } else if remaining == MAX_STORAGE_SEGMENT_BYTES + 1 {
            MAX_STORAGE_SEGMENT_BYTES - 1
        } else {
            MAX_STORAGE_SEGMENT_BYTES
        };
        out.extend(std::iter::repeat_n(fill, seg_len));
        remaining = remaining.saturating_sub(seg_len);
    }
    assert_eq!(out.len(), target_len);
    out
}

fn assert_matches_reference(raw: &[u8]) {
    match (StoragePath::parse(raw), ReferenceStoragePath::parse(raw)) {
        (Ok(actual), Ok(expected)) => {
            assert_eq!(actual.is_root(), expected.is_root());
            assert_eq!(actual.encoded_len(), expected.encoded_len());
            assert_eq!(actual.segments().collect::<Vec<_>>(), expected.segments());
            assert_eq!(actual.as_bytes(), expected.as_bytes());
            let actual_parent = actual.parent();
            let expected_parent = expected.parent();
            assert_eq!(actual_parent.is_root(), expected_parent.is_root());
            assert_eq!(actual_parent.encoded_len(), expected_parent.encoded_len());
            assert_eq!(
                actual_parent.segments().collect::<Vec<_>>(),
                expected_parent.segments()
            );
            assert_eq!(actual_parent.as_bytes(), expected_parent.as_bytes());
        }
        (Err(actual_err), Err(expected_err)) => {
            assert_eq!(
                actual_err,
                DomainError::refused(RefusalReason::InvalidStoragePath)
            );
            assert_eq!(actual_err, expected_err);
        }
        (actual, expected) => {
            panic!(
                "StoragePath::parse({raw:?}) = {actual:?}, but ReferenceStoragePath::parse = {expected:?}"
            );
        }
    }
}

#[test]
fn storage_path_single_pass_boundaries_match_reference() {
    // Stack buffer boundary (255, 256), heap fallback boundary (257), and max length (1024).
    for &len in &[255usize, 256, 257, MAX_STORAGE_PATH_BYTES] {
        let ascii_path = build_valid_path_of_len(len, b'p');
        assert_eq!(StoragePath::parse(&ascii_path).unwrap().encoded_len(), len);
        assert_matches_reference(&ascii_path);

        // Non-UTF-8 bytes >= 0x20 remain valid across both stack and heap buffer paths.
        let mut non_utf8_path = build_valid_path_of_len(len, 0x80);
        if let Some(first) = non_utf8_path.first_mut() {
            *first = 0x7f;
        }
        if let Some(last) = non_utf8_path.last_mut() {
            *last = 0xff;
        }
        assert_eq!(
            StoragePath::parse(&non_utf8_path).unwrap().encoded_len(),
            len
        );
        assert_matches_reference(&non_utf8_path);

        // Trailing slash at each boundary length must be rejected identically.
        let mut trailing_slash = build_valid_path_of_len(len, b'q');
        if let Some(last) = trailing_slash.last_mut() {
            *last = b'/';
        }
        assert_eq!(
            StoragePath::parse(&trailing_slash),
            Err(DomainError::refused(RefusalReason::InvalidStoragePath))
        );
        assert_matches_reference(&trailing_slash);
    }

    // Dot-like valid segments and non-UTF-8 segments.
    let valid_edge_cases: &[&[u8]] = &[
        b"...",
        b".a",
        b"a.",
        b"..a",
        b"a..",
        b".a.",
        b"a/.../b",
        b"a/.a/b",
        b"a/a./b",
        b"a/...",
        b"a/.a",
        b"a/a.",
        b"\x7f",
        b"\x80",
        b"\xff",
        b"\x80/\xfe/\xff",
        b"prefix/\x7f\x80\xff/suffix",
    ];
    for raw in valid_edge_cases {
        assert!(
            StoragePath::parse(raw).is_ok(),
            "expected valid edge case {raw:?} to be accepted"
        );
        assert_matches_reference(raw);
    }

    // Trailing dot segments, trailing slashes, and control bytes must be rejected.
    let invalid_edge_cases: &[&[u8]] = &[
        b"a/.",
        b"a/..",
        b"./a",
        b"../a",
        b"a/b/",
        b"a/b/.",
        b"a/b/..",
        b"a/b//c",
        b"a/b\\\xff",
        b"\x80/\x1f",
        b"\x80/\x00",
    ];
    for raw in invalid_edge_cases {
        assert_eq!(
            StoragePath::parse(raw),
            Err(DomainError::refused(RefusalReason::InvalidStoragePath)),
            "expected invalid edge case {raw:?} to be rejected"
        );
        assert_matches_reference(raw);
    }

    // Every ASCII control byte (0x00..=0x1f) is rejected, while 0x20..=0xff (except '/' and '\\')
    // are accepted as single-byte segments.
    for byte in 0u8..=u8::MAX {
        let raw = [byte];
        assert_matches_reference(&raw);
    }
}
