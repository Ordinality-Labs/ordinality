//! Resolving divergent Git and ord ref changes and parking commits.
//!
//! The import step uses these names and pure helpers; the sync step owns the
//! bounded re-import when Git moves between planning and the transaction.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_kernel::hash::ObjectId;

use pqvcs_cli_core::display::{escape, shell_quote};
use pqvcs_cli_core::wc::portable::fold_key;

/// Percent-encodes `%` and `/` in a parked branch segment so every newly
/// created parked ref has exactly two path components under `refs/ord/parked/`.
fn encode_parked_branch(branch: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(branch.len());
    for &byte in branch {
        match byte {
            b'%' => out.extend_from_slice(b"%25"),
            b'/' => out.extend_from_slice(b"%2F"),
            _ => out.push(byte),
        }
    }
    out
}

/// Strictly decodes uppercase `%25` and `%2F` in a single-segment parked
/// branch component. Rejects empty segments, raw `/`, and malformed escapes.
fn decode_parked_branch(encoded: &[u8]) -> Option<Vec<u8>> {
    if encoded.is_empty() || encoded.contains(&b'/') {
        return None;
    }
    let mut out = Vec::with_capacity(encoded.len());
    let mut rest = encoded;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%' {
            let (code, after) = tail.split_at_checked(2)?;
            match code {
                b"25" => out.push(b'%'),
                b"2F" => out.push(b'/'),
                _ => return None,
            }
            rest = after;
        } else {
            out.push(byte);
            rest = tail;
        }
    }
    Some(out)
}

fn parked_ref_for(base: &[u8], number: &[u8]) -> Vec<u8> {
    let encoded = encode_parked_branch(base);
    [b"refs/ord/parked/", encoded.as_slice(), b"/", number].concat()
}

fn parse_parked_ref(name: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let parked = name.strip_prefix(b"refs/ord/parked/")?;
    let slash = parked.iter().rposition(|&b| b == b'/')?;
    let encoded_branch = parked.get(..slash)?;
    let number = parked.get(slash.saturating_add(1)..)?;
    if number.is_empty() || !number.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let branch = decode_parked_branch(encoded_branch)?;
    Some((branch, number))
}

fn ref_paths_collide(left: &[u8], right: &[u8], ignorecase: bool) -> bool {
    let (left_folded, right_folded);
    let (left, right) = if ignorecase {
        left_folded = fold_key(left);
        right_folded = fold_key(right);
        (left_folded.as_slice(), right_folded.as_slice())
    } else {
        (left, right)
    };
    left == right
        || right
            .strip_prefix(left)
            .is_some_and(|rest| rest.starts_with(b"/"))
        || left
            .strip_prefix(right)
            .is_some_and(|rest| rest.starts_with(b"/"))
}

/// The View branch for a Managed_Ref, or `None` when the ref is not managed.
///
/// `refs/heads/<branch>` maps to `<branch>` and a well-formed
/// `refs/ord/parked/<encoded-branch>/<n>` maps to `parked:<branch>:<n>`. The
/// number is kept as its decimal bytes: Git ref names are byte strings and the
/// spec puts no u64 bound on `<n>`.
pub fn branch_for_ref(name: &[u8]) -> Option<Vec<u8>> {
    if let Some(branch) = name.strip_prefix(b"refs/heads/") {
        return (!branch.is_empty()).then(|| branch.to_vec());
    }
    let (branch, number) = parse_parked_ref(name)?;
    Some([b"parked:", branch.as_slice(), b":", number].concat())
}

/// The Managed_Ref for a View branch. A well-formed Parked_Branch is exported
/// under `refs/ord/parked/`; every other branch is a head ref.
pub(crate) fn ref_for_branch(branch: &[u8]) -> Vec<u8> {
    if let Some((name, number)) = parked_parts(branch) {
        return parked_ref_for(name, number);
    }
    [b"refs/heads/", branch].concat()
}

/// The View tag for a Git tag ref (`refs/tags/<tag>`), or `None` otherwise.
pub(crate) fn tag_for_ref(name: &[u8]) -> Option<Vec<u8>> {
    name.strip_prefix(b"refs/tags/")
        .filter(|tag| !tag.is_empty())
        .map(<[u8]>::to_vec)
}

/// The Git ref for a View tag (`refs/tags/<tag>`).
pub(crate) fn ref_for_tag(tag: &[u8]) -> Vec<u8> {
    [b"refs/tags/", tag].concat()
}

/// The short remote-tracking name `<remote>/<branch>` for a Git remote ref
/// (`refs/remotes/<remote>/<branch>`), or `None` otherwise.
pub fn remote_branch_for_ref(name: &[u8]) -> Option<Vec<u8>> {
    pqvcs_kernel::git::is_remote_tracking_ref_name(name)
        .then(|| name.strip_prefix(b"refs/remotes/").map(<[u8]>::to_vec))
        .flatten()
}

/// The original branch part of a Managed_Ref: the head branch, or the branch
/// a parked ref belongs to. `HEAD` is handled by the caller because it is not
/// a key in the ref map.
/// The branch a well-formed Parked_Branch belongs to.
pub fn base_for_parked_branch(branch: &[u8]) -> Option<&[u8]> {
    parked_parts(branch).map(|(base, _)| base)
}

/// The percent-encoded Git ref name for a well-formed Parked_Branch
/// `parked:<branch>:<n>`, or `None` when `branch` is not a well-formed
/// Parked_Branch.
pub fn parked_ref_for_branch(branch: &[u8]) -> Option<Vec<u8>> {
    let (base, number) = parked_parts(branch)?;
    Some(parked_ref_for(base, number))
}

/// The base name used to park displaced commits for a ref: `<branch>` for
/// `refs/heads/<branch>`, `tags/<tag>` for `refs/tags/<tag>`, or the parked
/// ref's own base for `refs/ord/parked/<encoded-base>/<n>`. `HEAD` is handled
/// by the caller because it is not a key in the ref map.
pub(crate) fn base_for_ref(name: &[u8]) -> Option<Vec<u8>> {
    if let Some(branch) = name.strip_prefix(b"refs/heads/") {
        return (!branch.is_empty()).then(|| branch.to_vec());
    }
    if let Some(tag) = name.strip_prefix(b"refs/tags/") {
        return (!tag.is_empty()).then(|| [b"tags/", tag].concat());
    }
    let (branch, _) = parse_parked_ref(name)?;
    Some(branch)
}

fn parked_parts(branch: &[u8]) -> Option<(&[u8], &[u8])> {
    let parked = branch.strip_prefix(b"parked:")?;
    let mut parts = parked.rsplitn(2, |&byte| byte == b':');
    let number = parts.next()?;
    let name = parts.next()?;
    if name.is_empty() || number.is_empty() || !number.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some((name, number))
}

fn significant(digits: &[u8]) -> &[u8] {
    let start = digits
        .iter()
        .position(|&digit| digit != b'0')
        .unwrap_or(digits.len());
    match digits.get(start..) {
        Some(rest) if !rest.is_empty() => rest,
        _ => b"0",
    }
}

fn decimal_gt(left: &[u8], right: &[u8]) -> bool {
    let left = significant(left);
    let right = significant(right);
    left.len() > right.len() || (left.len() == right.len() && left > right)
}

fn increment_decimal(digits: &[u8]) -> Vec<u8> {
    let mut out = significant(digits).to_vec();
    let mut carry = true;
    for digit in out.iter_mut().rev() {
        if !carry {
            break;
        }
        if *digit == b'9' {
            *digit = b'0';
        } else {
            *digit = digit.saturating_add(1);
            carry = false;
        }
    }
    if carry {
        out.insert(0, b'1');
    }
    out
}

/// A newly allocated Parked_Branch and its Git ref.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParkedName {
    /// The View branch `parked:<branch>:<n>`.
    pub branch: Vec<u8>,
    /// The Git ref `refs/ord/parked/<branch>/<n>`.
    pub git_ref: Vec<u8>,
}

/// The highest parked number already used for each branch.
///
/// Numbers are arbitrary-precision decimal byte strings. A deleted parked
/// branch still counts when its old View appears in the operation log: the
/// number is a recovery name, not a reusable object slot.
#[derive(Debug, Default)]
pub(crate) struct ParkedNumbering {
    ignorecase: bool,
    highest: BTreeMap<Vec<u8>, Vec<u8>>,
    observed_refs: BTreeSet<Vec<u8>>,
}

impl ParkedNumbering {
    /// Creates an empty tracker. When `ignorecase` is true (case-insensitive
    /// Git `files` ref backend), branch and ref keys are folded with
    /// [`fold_key`] so case-colliding parked refs advance the same counter.
    pub(crate) fn new(ignorecase: bool) -> Self {
        Self {
            ignorecase,
            highest: BTreeMap::new(),
            observed_refs: BTreeSet::new(),
        }
    }

    fn key(&self, raw: &[u8]) -> Vec<u8> {
        if self.ignorecase {
            fold_key(raw)
        } else {
            raw.to_vec()
        }
    }

    /// Records one View branch if it is a well-formed Parked_Branch.
    pub(crate) fn observe_branch(&mut self, branch: &[u8]) {
        if let Some((base, number)) = parked_parts(branch) {
            self.observe_number(base, number);
        }
    }

    /// Records one Managed_Ref if it is a parked ref.
    ///
    /// All raw parked refs under `refs/ord/parked/<branch>/<n>` (including
    /// pre-existing unencoded multi-segment refs) are recorded for
    /// directory-file collision checks, while only strictly decoded parked
    /// refs advance `highest`.
    pub(crate) fn observe_ref(&mut self, name: &[u8]) {
        let Some(parked) = name.strip_prefix(b"refs/ord/parked/") else {
            return;
        };
        let Some(slash) = parked.iter().rposition(|&b| b == b'/') else {
            return;
        };
        let Some(raw_branch) = parked.get(..slash) else {
            return;
        };
        let Some(number) = parked.get(slash.saturating_add(1)..) else {
            return;
        };
        if raw_branch.is_empty() || number.is_empty() || !number.iter().all(u8::is_ascii_digit) {
            return;
        }
        self.observed_refs.insert(self.key(name));
        if let Some(base) = decode_parked_branch(raw_branch) {
            self.observe_number(&base, number);
        }
    }

    fn observe_number(&mut self, base: &[u8], number: &[u8]) {
        let key = self.key(base);
        if self
            .highest
            .get(&key)
            .is_none_or(|highest| decimal_gt(number, highest))
        {
            self.highest.insert(key, number.to_vec());
        }
    }

    /// Allocates `parked:<base>:<n>` one past the highest number observed for
    /// `base`, skipping any candidate ref that collides with an observed
    /// parked ref path, and records it so a second allocation is unique.
    pub(crate) fn allocate(&mut self, base: &[u8]) -> ParkedName {
        let key = self.key(base);
        let mut number = self
            .highest
            .get(&key)
            .map_or_else(|| b"1".to_vec(), |digits| increment_decimal(digits));
        let mut git_ref = parked_ref_for(base, &number);
        while self
            .observed_refs
            .iter()
            .any(|existing| ref_paths_collide(&git_ref, existing, self.ignorecase))
        {
            number = increment_decimal(&number);
            git_ref = parked_ref_for(base, &number);
        }
        self.highest.insert(key, number.clone());
        self.observed_refs.insert(self.key(&git_ref));
        ParkedName {
            branch: [b"parked:", base, b":", &number].concat(),
            git_ref,
        }
    }
}

/// One commit parked by the drift rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Parked {
    /// The new Parked_Branch.
    pub branch: Vec<u8>,
    /// Its Git ref.
    pub git_ref: Vec<u8>,
    /// The Revision holding the parked Git commit.
    pub revision: ObjectId,
}

/// The user report for one parked commit (design.md import step 7). Every
/// variable Git-derived byte string is display-escaped before interpolation.
pub(crate) fn parked_message(
    branch: &[u8],
    git_ref: &[u8],
    message: &[u8],
    change_prefix: &str,
) -> String {
    let first_message_line = message.split(|&byte| byte == b'\n').next().unwrap_or(&[]);
    format!(
        "parked {} (git ref {}): {}; get it back with 'ord restore --from {}' or 'git cherry-pick {}'",
        escape(branch),
        escape(git_ref),
        escape(first_message_line),
        escape(change_prefix.as_bytes()),
        shell_quote(&escape(git_ref))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_refs_map_to_view_branches() {
        assert_eq!(branch_for_ref(b"refs/heads/main"), Some(b"main".to_vec()));
        assert_eq!(
            branch_for_ref(b"refs/heads/feature/topic"),
            Some(b"feature/topic".to_vec())
        );
        assert_eq!(
            branch_for_ref(b"refs/ord/parked/feature%2Ftopic/12"),
            Some(b"parked:feature/topic:12".to_vec())
        );
        assert_eq!(branch_for_ref(b"refs/ord/parked/feature/topic/12"), None);
        assert_eq!(branch_for_ref(b"refs/ord/parked/main/x1"), None);
        assert_eq!(branch_for_ref(b"refs/ord/other/main/1"), None);
        assert_eq!(branch_for_ref(b"refs/tags/v1"), None);
    }

    #[test]
    fn view_branches_map_to_managed_refs() {
        assert_eq!(ref_for_branch(b"main"), b"refs/heads/main");
        assert_eq!(
            ref_for_branch(b"parked:feature/topic:12"),
            b"refs/ord/parked/feature%2Ftopic/12"
        );
        assert_eq!(
            ref_for_branch(b"parked:not-a-number"),
            b"refs/heads/parked:not-a-number"
        );
    }

    #[test]
    fn parked_ref_percent_encoding_round_trips_and_rejects_malformed() {
        for base in [
            b"main".as_slice(),
            b"foo/1",
            b"foo%2F1",
            b"a/b%25c%d",
            b"percent%",
        ] {
            let view_branch = [b"parked:", base, b":7"].concat();
            let git_ref = ref_for_branch(&view_branch);
            assert_eq!(branch_for_ref(&git_ref), Some(view_branch));
            assert_eq!(base_for_ref(&git_ref), Some(base.to_vec()));
        }
        assert_eq!(
            ref_for_branch(b"parked:foo/1:1"),
            b"refs/ord/parked/foo%2F1/1"
        );
        assert_eq!(
            ref_for_branch(b"parked:foo%2F1:1"),
            b"refs/ord/parked/foo%252F1/1"
        );
        assert_ne!(
            ref_for_branch(b"parked:foo/1:1"),
            ref_for_branch(b"parked:foo%2F1:1")
        );

        for malformed in [
            b"refs/ord/parked/foo/1/1".as_slice(),
            b"refs/ord/parked/foo%2f1/1",
            b"refs/ord/parked/foo%201/1",
            b"refs/ord/parked/foo%2/1",
            b"refs/ord/parked/foo%/1",
        ] {
            assert_eq!(branch_for_ref(malformed), None, "{malformed:?}");
            assert_eq!(base_for_ref(malformed), None, "{malformed:?}");
        }
    }

    #[test]
    fn parked_numbering_uses_the_highest_decimal_number() {
        let mut numbering = ParkedNumbering::default();
        numbering.observe_branch(b"parked:main:009");
        numbering.observe_ref(b"refs/ord/parked/main/10");
        numbering.observe_ref(b"refs/ord/parked/feature%2Fx/1");
        let first = numbering.allocate(b"main");
        assert_eq!(first.branch, b"parked:main:11");
        assert_eq!(first.git_ref, b"refs/ord/parked/main/11");
        assert_eq!(numbering.allocate(b"main").branch, b"parked:main:12");
        let feature = numbering.allocate(b"feature/x");
        assert_eq!(feature.branch, b"parked:feature/x:2");
        assert_eq!(feature.git_ref, b"refs/ord/parked/feature%2Fx/2");
        assert_eq!(numbering.allocate(b"HEAD").branch, b"parked:HEAD:1");
    }

    #[test]
    fn parked_numbering_avoids_foo_and_foo_slash_1_collisions_in_both_orders() {
        let mut foo_first = ParkedNumbering::default();
        let a = foo_first.allocate(b"foo");
        let b = foo_first.allocate(b"foo/1");
        assert_eq!(a.branch, b"parked:foo:1");
        assert_eq!(a.git_ref, b"refs/ord/parked/foo/1");
        assert_eq!(b.branch, b"parked:foo/1:1");
        assert_eq!(b.git_ref, b"refs/ord/parked/foo%2F1/1");
        assert!(!ref_paths_collide(&a.git_ref, &b.git_ref, false));

        let mut nested_first = ParkedNumbering::default();
        let c = nested_first.allocate(b"foo/1");
        let d = nested_first.allocate(b"foo");
        assert_eq!(c.branch, b"parked:foo/1:1");
        assert_eq!(c.git_ref, b"refs/ord/parked/foo%2F1/1");
        assert_eq!(d.branch, b"parked:foo:1");
        assert_eq!(d.git_ref, b"refs/ord/parked/foo/1");
        assert!(!ref_paths_collide(&c.git_ref, &d.git_ref, false));
    }

    #[test]
    fn parked_numbering_skips_slots_colliding_with_legacy_unencoded_refs() {
        let mut numbering = ParkedNumbering::default();
        numbering.observe_ref(b"refs/ord/parked/foo/1/1");
        numbering.observe_ref(b"refs/ord/parked/foo/2/9");
        let allocated = numbering.allocate(b"foo");
        assert_eq!(allocated.branch, b"parked:foo:3");
        assert_eq!(allocated.git_ref, b"refs/ord/parked/foo/3");

        let nested = numbering.allocate(b"foo/1");
        assert_eq!(nested.branch, b"parked:foo/1:1");
        assert_eq!(nested.git_ref, b"refs/ord/parked/foo%2F1/1");
    }

    #[test]
    fn parked_numbering_does_not_overflow_large_decimal_refs() {
        let mut numbering = ParkedNumbering::default();
        numbering.observe_ref(b"refs/ord/parked/main/99999999999999999999999999");
        assert_eq!(
            numbering.allocate(b"main").branch,
            b"parked:main:100000000000000000000000000"
        );
    }

    #[test]
    fn parked_numbering_folds_keys_when_ignorecase_is_true() {
        let mut numbering = ParkedNumbering::new(true);
        numbering.observe_ref(b"refs/ord/parked/Main/1");
        let allocated = numbering.allocate(b"main");
        assert_eq!(allocated.branch, b"parked:main:2");
        assert_eq!(allocated.git_ref, b"refs/ord/parked/main/2");

        let next = numbering.allocate(b"MAIN");
        assert_eq!(next.branch, b"parked:MAIN:3");
        assert_eq!(next.git_ref, b"refs/ord/parked/MAIN/3");

        numbering.observe_branch(b"parked:Feature:4");
        let feature = numbering.allocate(b"feature");
        assert_eq!(feature.branch, b"parked:feature:5");
        assert_eq!(feature.git_ref, b"refs/ord/parked/feature/5");

        // Unicode simple-uppercase folding matches `fold_key`.
        numbering.observe_ref("refs/ord/parked/Café/1".as_bytes());
        let unicode = numbering.allocate("café".as_bytes());
        assert_eq!(unicode.branch, "parked:café:2".as_bytes());
        assert_eq!(unicode.git_ref, "refs/ord/parked/café/2".as_bytes());
    }

    #[test]
    fn parked_numbering_skips_case_colliding_prefix_refs_when_ignorecase_is_true() {
        assert!(ref_paths_collide(
            b"refs/ord/parked/Foo/1",
            b"refs/ord/parked/foo/1",
            true
        ));
        assert!(ref_paths_collide(
            b"refs/ord/parked/Foo/1",
            b"refs/ord/parked/foo/1/2",
            true
        ));
        assert!(ref_paths_collide(
            b"refs/ord/parked/foo/1/2",
            b"refs/ord/parked/Foo/1",
            true
        ));
        assert!(!ref_paths_collide(
            b"refs/ord/parked/Foo/1",
            b"refs/ord/parked/foo/1/2",
            false
        ));

        let mut numbering = ParkedNumbering::new(true);
        numbering.observe_ref(b"refs/ord/parked/Foo/1/2");
        let allocated = numbering.allocate(b"foo");
        assert_eq!(allocated.branch, b"parked:foo:2");
        assert_eq!(allocated.git_ref, b"refs/ord/parked/foo/2");
    }

    #[test]
    fn parked_numbering_keeps_exact_bytes_when_ignorecase_is_false() {
        let mut numbering = ParkedNumbering::new(false);
        numbering.observe_ref(b"refs/ord/parked/Main/1");
        numbering.observe_ref(b"refs/ord/parked/Foo/1/2");

        let main = numbering.allocate(b"main");
        assert_eq!(main.branch, b"parked:main:1");
        assert_eq!(main.git_ref, b"refs/ord/parked/main/1");

        let upper = numbering.allocate(b"Main");
        assert_eq!(upper.branch, b"parked:Main:2");
        assert_eq!(upper.git_ref, b"refs/ord/parked/Main/2");

        let foo = numbering.allocate(b"foo");
        assert_eq!(foo.branch, b"parked:foo:1");
        assert_eq!(foo.git_ref, b"refs/ord/parked/foo/1");
    }

    #[test]
    fn parked_message_shell_quotes_cherry_pick_ref() {
        let message = parked_message(
            b"parked:main/'$(id):1",
            b"refs/ord/parked/main/'$(id)/1",
            b"shell branch",
            "zzyxwvut",
        );
        assert!(
            message.contains("git cherry-pick 'refs/ord/parked/main/'\\''$(id)/1'"),
            "{message}"
        );
        assert!(
            !message.contains("git cherry-pick refs/ord/parked/main/'$(id)/1"),
            "{message}"
        );
    }

    #[test]
    fn base_for_ref_maps_tags_to_distinct_namespace_without_branch_collision() {
        assert_eq!(base_for_ref(b"refs/heads/v1"), Some(b"v1".to_vec()));
        assert_eq!(base_for_ref(b"refs/tags/v1"), Some(b"tags/v1".to_vec()));
        assert_eq!(
            base_for_ref(b"refs/tags/release/v1"),
            Some(b"tags/release/v1".to_vec())
        );
        assert_eq!(base_for_ref(b"refs/tags/"), None);

        let mut numbering = ParkedNumbering::default();
        let branch_parked = numbering.allocate(&base_for_ref(b"refs/heads/v1").unwrap());
        let tag_parked = numbering.allocate(&base_for_ref(b"refs/tags/v1").unwrap());
        assert_eq!(branch_parked.branch, b"parked:v1:1");
        assert_eq!(branch_parked.git_ref, b"refs/ord/parked/v1/1");
        assert_eq!(tag_parked.branch, b"parked:tags/v1:1");
        assert_eq!(tag_parked.git_ref, b"refs/ord/parked/tags%2Fv1/1");
        assert_ne!(branch_parked.branch, tag_parked.branch);
        assert_ne!(branch_parked.git_ref, tag_parked.git_ref);
        assert_eq!(
            branch_for_ref(&tag_parked.git_ref),
            Some(tag_parked.branch.clone())
        );
        assert_eq!(
            ref_for_branch(&tag_parked.branch),
            tag_parked.git_ref.clone()
        );
        assert_eq!(base_for_ref(&tag_parked.git_ref), Some(b"tags/v1".to_vec()));
    }

    #[test]
    fn parked_message_escapes_git_derived_text() {
        let message = parked_message(
            b"parked:feature\nx:2",
            b"refs/ord/parked/feature\nx/2",
            b"line one\x1b[31m\nline two",
            "zzyxwvut",
        );
        assert_eq!(
            message,
            "parked parked:feature\\x0ax:2 (git ref refs/ord/parked/feature\\x0ax/2): line one\\x1b[31m; get it back with 'ord restore --from zzyxwvut' or 'git cherry-pick 'refs/ord/parked/feature\\x0ax/2''"
        );
        assert!(!message.contains(['\x1b', '\n']));
    }

    #[test]
    fn parked_ref_for_branch_encodes_slashes_and_percents_and_rejects_malformed() {
        assert_eq!(
            parked_ref_for_branch(b"parked:main:1"),
            Some(b"refs/ord/parked/main/1".to_vec())
        );
        assert_eq!(
            parked_ref_for_branch(b"parked:feature/sub:2"),
            Some(b"refs/ord/parked/feature%2Fsub/2".to_vec())
        );
        assert_eq!(
            parked_ref_for_branch(b"parked:100%done:3"),
            Some(b"refs/ord/parked/100%25done/3".to_vec())
        );
        assert_eq!(
            parked_ref_for_branch(b"parked:team/100%2Ffix:4"),
            Some(b"refs/ord/parked/team%2F100%252Ffix/4".to_vec())
        );

        for malformed in [
            b"main".as_slice(),
            b"parked:",
            b"parked::1",
            b"parked:main",
            b"parked:main:",
            b"parked:main:abc",
            b"parked:feature/x:1a",
        ] {
            assert_eq!(parked_ref_for_branch(malformed), None, "{malformed:?}");
        }
    }
}
