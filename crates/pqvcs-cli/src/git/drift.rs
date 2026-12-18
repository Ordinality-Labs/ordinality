//! Resolving divergent Git and ord ref changes and parking commits.
//!
//! The import step uses these names and pure helpers; the sync step owns the
//! bounded re-import when Git moves between planning and the transaction.

use std::collections::BTreeMap;

use pqvcs_kernel::hash::ObjectId;

use crate::display::{escape, shell_quote_bytes};

/// The View branch for a Managed_Ref, or `None` when the ref is not managed.
///
/// `refs/heads/<branch>` maps to `<branch>` and a well-formed
/// `refs/sor/parked/<branch>/<n>` maps to `parked:<branch>:<n>`. The number
/// is kept as its decimal bytes: Git ref names are byte strings and the spec
/// puts no u64 bound on `<n>`.
pub(crate) fn branch_for_ref(name: &[u8]) -> Option<Vec<u8>> {
    if let Some(branch) = name.strip_prefix(b"refs/heads/") {
        return (!branch.is_empty()).then(|| branch.to_vec());
    }
    let parked = name.strip_prefix(b"refs/sor/parked/")?;
    let slash = parked.iter().rposition(|&b| b == b'/')?;
    let branch = parked.get(..slash)?;
    let number = parked.get(slash.saturating_add(1)..)?;
    if branch.is_empty() || number.is_empty() || !number.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some([b"parked:", branch, b":", number].concat())
}

/// The Managed_Ref for a View branch. A well-formed Parked_Branch is exported
/// under `refs/sor/parked/`; every other branch is a head ref.
pub(crate) fn ref_for_branch(branch: &[u8]) -> Vec<u8> {
    if let Some(parked) = branch.strip_prefix(b"parked:") {
        let mut parts = parked.rsplitn(2, |&byte| byte == b':');
        if let (Some(number), Some(name)) = (parts.next(), parts.next()) {
            if !name.is_empty() && !number.is_empty() && number.iter().all(u8::is_ascii_digit) {
                return [b"refs/sor/parked/", name, b"/", number].concat();
            }
        }
    }
    [b"refs/heads/", branch].concat()
}

/// The original branch part of a Managed_Ref: the head branch, or the branch
/// a parked ref belongs to. `HEAD` is handled by the caller because it is not
/// a key in the ref map.
/// The branch a well-formed Parked_Branch belongs to.
pub(crate) fn base_for_parked_branch(branch: &[u8]) -> Option<&[u8]> {
    parked_parts(branch).map(|(base, _)| base)
}

pub(crate) fn base_for_ref(name: &[u8]) -> Option<Vec<u8>> {
    if let Some(branch) = name.strip_prefix(b"refs/heads/") {
        return (!branch.is_empty()).then(|| branch.to_vec());
    }
    let parked = name.strip_prefix(b"refs/sor/parked/")?;
    let slash = parked.iter().rposition(|&b| b == b'/')?;
    let branch = parked.get(..slash)?;
    let number = parked.get(slash.saturating_add(1)..)?;
    if branch.is_empty() || number.is_empty() || !number.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(branch.to_vec())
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
    /// The Git ref `refs/sor/parked/<branch>/<n>`.
    pub git_ref: Vec<u8>,
}

/// The highest parked number already used for each branch.
///
/// Numbers are arbitrary-precision decimal byte strings. A deleted parked
/// branch still counts when its old View appears in the operation log: the
/// number is a recovery name, not a reusable object slot.
#[derive(Debug, Default)]
pub(crate) struct ParkedNumbering {
    highest: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl ParkedNumbering {
    /// Records one View branch if it is a well-formed Parked_Branch.
    pub(crate) fn observe_branch(&mut self, branch: &[u8]) {
        if let Some((base, number)) = parked_parts(branch) {
            self.observe_number(base, number);
        }
    }

    /// Records one Managed_Ref if it is a well-formed parked ref.
    pub(crate) fn observe_ref(&mut self, name: &[u8]) {
        let Some(parked) = name.strip_prefix(b"refs/sor/parked/") else {
            return;
        };
        let Some(slash) = parked.iter().rposition(|&b| b == b'/') else {
            return;
        };
        let (base, slash_number) = parked.split_at(slash);
        let Some(number) = slash_number.get(1..) else {
            return;
        };
        if !base.is_empty() && !number.is_empty() && number.iter().all(u8::is_ascii_digit) {
            self.observe_number(base, number);
        }
    }

    fn observe_number(&mut self, base: &[u8], number: &[u8]) {
        if self
            .highest
            .get(base)
            .is_none_or(|highest| decimal_gt(number, highest))
        {
            self.highest.insert(base.to_vec(), number.to_vec());
        }
    }

    /// Allocates `parked:<base>:<n>` one past the highest number observed for
    /// `base`, and records it so a second allocation in one import is unique.
    pub(crate) fn allocate(&mut self, base: &[u8]) -> ParkedName {
        let number = self
            .highest
            .get(base)
            .map_or_else(|| b"1".to_vec(), |digits| increment_decimal(digits));
        self.highest.insert(base.to_vec(), number.clone());
        ParkedName {
            branch: [b"parked:", base, b":", &number].concat(),
            git_ref: [b"refs/sor/parked/", base, b"/", &number].concat(),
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
    let base = format!(
        "parked {} (git ref {}): {}; get it back with 'ord restore --from {}'",
        escape(branch),
        escape(git_ref),
        escape(first_message_line),
        escape(change_prefix.as_bytes()),
    );
    match shell_quote_bytes(git_ref) {
        Some(quoted) => format!("{base} or 'git cherry-pick {quoted}'"),
        None => base,
    }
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
            branch_for_ref(b"refs/sor/parked/feature/topic/12"),
            Some(b"parked:feature/topic:12".to_vec())
        );
        assert_eq!(branch_for_ref(b"refs/sor/parked/main/x1"), None);
        assert_eq!(branch_for_ref(b"refs/sor/other/main/1"), None);
        assert_eq!(branch_for_ref(b"refs/tags/v1"), None);
    }

    #[test]
    fn view_branches_map_to_managed_refs() {
        assert_eq!(ref_for_branch(b"main"), b"refs/heads/main");
        assert_eq!(
            ref_for_branch(b"parked:feature/topic:12"),
            b"refs/sor/parked/feature/topic/12"
        );
        assert_eq!(
            ref_for_branch(b"parked:not-a-number"),
            b"refs/heads/parked:not-a-number"
        );
    }

    #[test]
    fn parked_numbering_uses_the_highest_decimal_number() {
        let mut numbering = ParkedNumbering::default();
        numbering.observe_branch(b"parked:main:009");
        numbering.observe_ref(b"refs/sor/parked/main/10");
        numbering.observe_ref(b"refs/sor/parked/feature/x/1");
        let first = numbering.allocate(b"main");
        assert_eq!(first.branch, b"parked:main:11");
        assert_eq!(first.git_ref, b"refs/sor/parked/main/11");
        assert_eq!(numbering.allocate(b"main").branch, b"parked:main:12");
        assert_eq!(
            numbering.allocate(b"feature/x").branch,
            b"parked:feature/x:2"
        );
        assert_eq!(numbering.allocate(b"HEAD").branch, b"parked:HEAD:1");
    }

    #[test]
    fn parked_numbering_does_not_overflow_large_decimal_refs() {
        let mut numbering = ParkedNumbering::default();
        numbering.observe_ref(b"refs/sor/parked/main/99999999999999999999999999");
        assert_eq!(
            numbering.allocate(b"main").branch,
            b"parked:main:100000000000000000000000000"
        );
    }

    #[test]
    fn parked_message_shell_quotes_cherry_pick_ref() {
        let message = parked_message(
            b"parked:main/'$(id):1",
            b"refs/sor/parked/main/'$(id)/1",
            b"shell branch",
            "zzyxwvut",
        );
        assert!(
            message.contains("git cherry-pick 'refs/sor/parked/main/'\\''$(id)/1'"),
            "{message}"
        );
        assert!(
            !message.contains("git cherry-pick refs/sor/parked/main/'$(id)/1"),
            "{message}"
        );
    }

    #[test]
    fn parked_message_quotes_utf8_and_backslash_refs_without_double_escaping() {
        let message = parked_message(
            "parked:café\\dev:1".as_bytes(),
            "refs/sor/parked/café\\dev/1".as_bytes(),
            "résumé".as_bytes(),
            "zzyxwvut",
        );
        assert_eq!(
            message,
            "parked parked:café\\\\dev:1 (git ref refs/sor/parked/café\\\\dev/1): résumé; get it back with 'ord restore --from zzyxwvut' or 'git cherry-pick 'refs/sor/parked/café\\dev/1''"
        );
    }

    #[test]
    fn parked_message_escapes_git_derived_text_and_omits_unsafe_cherry_pick_hint() {
        let message = parked_message(
            b"parked:feature\nx:2",
            b"refs/sor/parked/feature\nx/2",
            b"line one\x1b[31m\nline two",
            "zzyxwvut",
        );
        assert_eq!(
            message,
            "parked parked:feature\\x0ax:2 (git ref refs/sor/parked/feature\\x0ax/2): line one\\x1b[31m; get it back with 'ord restore --from zzyxwvut'"
        );
        assert!(!message.contains(['\x1b', '\n']));

        let invalid = parked_message(
            b"parked:bad\xff:3",
            b"refs/sor/parked/bad\xff/3",
            b"msg",
            "zzyxwvut",
        );
        assert!(!invalid.contains("git cherry-pick"), "{invalid}");

        let bidi = parked_message(
            "parked:bad\u{202e}:4".as_bytes(),
            "refs/sor/parked/bad\u{202e}/4".as_bytes(),
            b"msg",
            "zzyxwvut",
        );
        assert!(!bidi.contains("git cherry-pick"), "{bidi}");
        assert!(!bidi.contains('\u{202e}'), "{bidi}");
    }
}
