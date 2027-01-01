//! Resolving divergent Git and ord ref changes and parking commits.
//!
//! The import step uses these names and pure helpers; the sync step owns the
//! bounded re-import when Git moves between planning and the transaction.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_kernel::hash::ObjectId;

use super::refs::fold_ref_key;
use pqvcs_cli_core::display::{escape, shell_quote};
use pqvcs_cli_core::wc::portable::NameFolding;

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

#[doc(hidden)]
pub fn ref_paths_collide(left: &[u8], right: &[u8], folding: NameFolding) -> bool {
    let (left_folded, right_folded);
    let (left, right) = if folding.any() {
        left_folded = fold_ref_key(folding, left);
        right_folded = fold_ref_key(folding, right);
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
#[doc(hidden)]
pub fn branch_for_ref(name: &[u8]) -> Option<Vec<u8>> {
    if let Some(branch) = name.strip_prefix(b"refs/heads/") {
        return (!branch.is_empty()).then(|| branch.to_vec());
    }
    let (branch, number) = parse_parked_ref(name)?;
    Some([b"parked:", branch.as_slice(), b":", number].concat())
}

/// The Managed_Ref for a View branch. A well-formed Parked_Branch is exported
/// under `refs/ord/parked/`; every other branch is a head ref.
pub fn ref_for_branch(branch: &[u8]) -> Vec<u8> {
    if let Some((name, number)) = parked_parts(branch) {
        return parked_ref_for(name, number);
    }
    [b"refs/heads/", branch].concat()
}

/// The View tag for a Git tag ref (`refs/tags/<tag>`), or `None` otherwise.
#[doc(hidden)]
pub(crate) fn tag_for_ref(name: &[u8]) -> Option<Vec<u8>> {
    name.strip_prefix(b"refs/tags/")
        .filter(|tag| !tag.is_empty())
        .map(<[u8]>::to_vec)
}

/// The Git ref for a View tag (`refs/tags/<tag>`).
#[doc(hidden)]
pub(crate) fn ref_for_tag(tag: &[u8]) -> Vec<u8> {
    [b"refs/tags/", tag].concat()
}

/// The short remote-tracking name `<remote>/<branch>` for a Git remote ref
/// (`refs/remotes/<remote>/<branch>`), or `None` otherwise.
pub(crate) fn remote_branch_for_ref(name: &[u8]) -> Option<Vec<u8>> {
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
#[doc(hidden)]
pub fn base_for_ref(name: &[u8]) -> Option<Vec<u8>> {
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
#[doc(hidden)]
pub struct ParkedName {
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
#[doc(hidden)]
pub struct ParkedNumbering {
    folding: NameFolding,
    highest: BTreeMap<Vec<u8>, Vec<u8>>,
    observed_refs: BTreeSet<Vec<u8>>,
}

impl ParkedNumbering {
    /// Creates an empty tracker. When `folding.any()` is true (case- or
    /// normalization-insensitive Git `files` ref backend), branch and ref keys
    /// are folded with [`NameFolding::key`] so colliding parked refs advance
    /// the same counter.
    #[doc(hidden)]
    pub fn new(folding: NameFolding) -> Self {
        Self {
            folding,
            highest: BTreeMap::new(),
            observed_refs: BTreeSet::new(),
        }
    }

    fn key(&self, raw: &[u8]) -> Vec<u8> {
        if self.folding.any() {
            fold_ref_key(self.folding, raw)
        } else {
            raw.to_vec()
        }
    }

    /// Records one View branch if it is a well-formed Parked_Branch.
    #[doc(hidden)]
    pub fn observe_branch(&mut self, branch: &[u8]) {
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
    #[doc(hidden)]
    pub fn observe_ref(&mut self, name: &[u8]) {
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
    #[doc(hidden)]
    pub fn allocate(&mut self, base: &[u8]) -> ParkedName {
        let key = self.key(base);
        let mut number = self
            .highest
            .get(&key)
            .map_or_else(|| b"1".to_vec(), |digits| increment_decimal(digits));
        let mut git_ref = parked_ref_for(base, &number);
        while self
            .observed_refs
            .iter()
            .any(|existing| ref_paths_collide(&git_ref, existing, self.folding))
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
#[doc(hidden)]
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
#[doc(hidden)]
pub fn parked_message(
    branch: &[u8],
    git_ref: &[u8],
    message: &[u8],
    change_prefix: &str,
) -> String {
    let first_message_line = message.split(|&byte| byte == b'\n').next().unwrap_or(&[]);
    let change_escaped = escape(change_prefix.as_bytes());
    format!(
        "parked {} (git ref {}): {}; get it back with 'ord cherry-pick {}', 'ord restore --from {}', or 'git cherry-pick {}'",
        escape(branch),
        escape(git_ref),
        escape(first_message_line),
        change_escaped,
        change_escaped,
        shell_quote(&escape(git_ref))
    )
}
