//! Shared crate-internal validation helpers for `pqvcs-server-qualification`.

use crate::evidence_gate::FreezeTree;

pub(crate) fn lowercase_hex(text: &str, len: usize) -> bool {
    if text.len() != len {
        return false;
    }
    for &byte in text.as_bytes() {
        if !matches!(byte, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

pub(crate) fn valid_object_id(text: &str) -> bool {
    lowercase_hex(text, 40)
}

pub(crate) fn valid_sha256(text: &str) -> bool {
    lowercase_hex(text, 64)
}

pub(crate) fn valid_identity(text: &str, max_len: usize) -> bool {
    if text.is_empty() || text.len() > max_len {
        return false;
    }
    for &byte in text.as_bytes() {
        if !matches!(
            byte,
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'.' | b'_' | b'-' | b':' | b'@' | b'/'
        ) {
            return false;
        }
    }
    true
}

pub(crate) fn freeze_ids_valid(freeze: FreezeTree<'_>) -> bool {
    valid_object_id(freeze.commit) && valid_object_id(freeze.tree)
}

pub(crate) fn same_freeze(actual: FreezeTree<'_>, expected: FreezeTree<'_>) -> bool {
    actual.commit == expected.commit && actual.tree == expected.tree
}

pub(crate) fn ascii_text(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    for &byte in text.as_bytes() {
        if !matches!(byte, 0x20..=0x7E) {
            return false;
        }
    }
    true
}

pub(crate) fn valid_ident_segment(segment: &str) -> bool {
    let Some((&first, rest)) = segment.as_bytes().split_first() else {
        return false;
    };
    if !matches!(first, b'A'..=b'Z' | b'a'..=b'z' | b'_') {
        return false;
    }
    for &byte in rest {
        if !matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_') {
            return false;
        }
    }
    true
}

pub(crate) fn valid_test_selector(selector: &str) -> bool {
    let mut segments = selector.split("::");
    let (Some(first), Some(second)) = (segments.next(), segments.next()) else {
        return false;
    };
    if !valid_ident_segment(first) || !valid_ident_segment(second) {
        return false;
    }
    for segment in segments {
        if !valid_ident_segment(segment) {
            return false;
        }
    }
    true
}

pub(crate) fn valid_feature_id(feature: &str) -> bool {
    let Some((&first, rest)) = feature.as_bytes().split_first() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    for &byte in rest {
        if !matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-') {
            return false;
        }
    }
    true
}

pub(crate) fn valid_case_id(case: &str) -> bool {
    let Some((&first, rest)) = case.as_bytes().split_first() else {
        return false;
    };
    if !matches!(first, b'a'..=b'z' | b'_') {
        return false;
    }
    for &byte in rest {
        if !matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-') {
            return false;
        }
    }
    true
}

pub(crate) fn nonzero_digest(digest: &[u8]) -> bool {
    digest.iter().any(|byte| *byte != 0)
}

pub(crate) trait IncompleteReport {
    const MAX_IDENTITY_LEN: usize;

    fn invalid_freeze_ids(&mut self) -> &mut Vec<String>;
    fn freeze_mismatches(&mut self) -> &mut Vec<String>;
    fn invalid_digests(&mut self) -> &mut Vec<String>;
    fn invalid_identities(&mut self) -> &mut Vec<String>;
}

pub(crate) fn check_freeze<R: IncompleteReport>(
    out: &mut R,
    label: &str,
    actual: FreezeTree<'_>,
    expected: FreezeTree<'_>,
) {
    if !freeze_ids_valid(actual) {
        out.invalid_freeze_ids().push(label.to_owned());
    }
    if !same_freeze(actual, expected) {
        out.freeze_mismatches().push(label.to_owned());
    }
}

pub(crate) fn check_digest<R: IncompleteReport>(out: &mut R, label: &str, value: &str) {
    if !valid_sha256(value) {
        out.invalid_digests().push(label.to_owned());
    }
}

pub(crate) fn check_identity<R: IncompleteReport>(out: &mut R, label: &str, value: &str) {
    if !valid_identity(value, R::MAX_IDENTITY_LEN) {
        out.invalid_identities().push(label.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Default)]
    struct MockReport {
        invalid_freeze_ids: Vec<String>,
        freeze_mismatches: Vec<String>,
        invalid_digests: Vec<String>,
        invalid_identities: Vec<String>,
    }

    impl IncompleteReport for MockReport {
        const MAX_IDENTITY_LEN: usize = 160;

        fn invalid_freeze_ids(&mut self) -> &mut Vec<String> {
            &mut self.invalid_freeze_ids
        }

        fn freeze_mismatches(&mut self) -> &mut Vec<String> {
            &mut self.freeze_mismatches
        }

        fn invalid_digests(&mut self) -> &mut Vec<String> {
            &mut self.invalid_digests
        }

        fn invalid_identities(&mut self) -> &mut Vec<String> {
            &mut self.invalid_identities
        }
    }

    #[test]
    fn lowercase_hex_object_id_and_sha256_enforce_length_and_case() {
        let oid = "0123456789abcdef0123456789abcdef01234567";
        let oid_upper = "0123456789ABCDEF0123456789abcdef01234567";
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sha_upper = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeF";

        assert!(valid_object_id(oid));
        assert!(!valid_object_id(oid_upper));
        assert!(!valid_object_id(&oid[..39]));
        assert!(!valid_object_id(&format!("{oid}0")));
        assert!(!valid_object_id(""));

        assert!(valid_sha256(sha));
        assert!(!valid_sha256(sha_upper));
        assert!(!valid_sha256(&sha[..63]));
        assert!(!valid_sha256(&format!("{sha}0")));
        assert!(!lowercase_hex("abcdg", 5));
        assert!(lowercase_hex("09af", 4));
    }

    #[test]
    fn valid_identity_respects_distinct_length_caps_and_charset() {
        for cap in [128usize, 160, 256] {
            let at_cap = "a".repeat(cap);
            let over_cap = "a".repeat(cap + 1);
            assert!(valid_identity(&at_cap, cap));
            assert!(!valid_identity(&over_cap, cap));
        }

        assert!(!valid_identity("", 128));
        assert!(valid_identity("release/bot_1:role-name@host.example", 128));
        assert!(!valid_identity("has\0null", 256));
        assert!(!valid_identity("has space", 160));
        assert!(!valid_identity("bad\\slash", 160));
        assert!(!valid_identity("non-ascii-é", 160));
    }

    #[test]
    fn ascii_text_rejects_empty_control_and_non_ascii() {
        assert!(ascii_text("hello world ~!@#"));
        assert!(!ascii_text(""));
        assert!(!ascii_text("line\nbreak"));
        assert!(!ascii_text("null\0byte"));
        assert!(!ascii_text("café"));
    }

    #[test]
    fn valid_ident_segment_checks_rust_identifier_rules() {
        assert!(valid_ident_segment("_leading_underscore_1"));
        assert!(valid_ident_segment("Alpha9"));
        assert!(!valid_ident_segment(""));
        assert!(!valid_ident_segment("9starts_with_digit"));
        assert!(!valid_ident_segment("has-hyphen"));
        assert!(!valid_ident_segment("a::b"));
    }

    #[test]
    fn nonzero_digest_checks_slices_and_arrays() {
        let zero_48 = [0u8; 48];
        let mut nonzero_48 = [0u8; 48];
        nonzero_48[47] = 1;

        assert!(!nonzero_digest(&[]));
        assert!(!nonzero_digest(&zero_48));
        assert!(nonzero_digest(&nonzero_48));
    }

    #[test]
    fn incomplete_report_helpers_route_failures_to_trait_accessors() {
        let good_oid = "a".repeat(40);
        let other_oid = "b".repeat(40);
        let bad_oid = "A".repeat(40);
        let good_sha = "c".repeat(64);

        let expected = FreezeTree {
            commit: &good_oid,
            tree: &good_oid,
        };
        let mismatched = FreezeTree {
            commit: &other_oid,
            tree: &good_oid,
        };
        let malformed = FreezeTree {
            commit: &bad_oid,
            tree: &good_oid,
        };

        assert!(freeze_ids_valid(expected));
        assert!(!freeze_ids_valid(malformed));
        assert!(same_freeze(expected, expected));
        assert!(!same_freeze(mismatched, expected));

        let mut report = MockReport::default();
        check_freeze(&mut report, "ok", expected, expected);
        check_freeze(&mut report, "mismatch", mismatched, expected);
        check_freeze(&mut report, "malformed", malformed, expected);
        check_digest(&mut report, "good_sha", &good_sha);
        check_digest(&mut report, "bad_sha", "not-a-sha");
        check_identity(&mut report, "good_id", "reviewer@example.org");
        check_identity(&mut report, "overlong_id", &"x".repeat(161));
        check_identity(&mut report, "nul_id", "bad\0id");

        assert_eq!(report.invalid_freeze_ids, vec!["malformed"]);
        assert_eq!(report.freeze_mismatches, vec!["mismatch", "malformed"]);
        assert_eq!(report.invalid_digests, vec!["bad_sha"]);
        assert_eq!(report.invalid_identities, vec!["overlong_id", "nul_id"]);
    }
}
