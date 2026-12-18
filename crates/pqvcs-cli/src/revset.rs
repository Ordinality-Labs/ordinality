//! Revision resolution: `@`, `@-`, active branch names and prefixes (Requirements 11.6, 11.7).
//!
//! - `@` is the Working_Copy_Change's Revision in the current View, and `@-`
//!   its first parent.
//! - Any active branch name in the current View (such as `main`, a feature
//!   branch, or `parked:<branch>:<n>`) resolves to that branch's Revision
//!   before falling back to prefixes.
//! - A Change_ID prefix (letters `k` to `z`, at least 4) names that Change's
//!   latest Revision among all Revisions the Operation_Log names as created,
//!   Rescue_Revisions included.
//! - A Revision prefix (lowercase hex, at least 6, optionally after the
//!   Repository's hash name and a colon, such as `sha384:`) names the
//!   Revision whose digest starts with it.
//!
//! An unknown name is [`CliError::UnknownRevision`]; a prefix that matches
//! more than one is [`CliError::AmbiguousRevision`] with up to five candidates.
//!
//! shortcut: prefixes read every created Revision's Change from the store on
//! each call; add a Change_ID index to [`OpIndex`] if that shows in timings.

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;

/// Shortest Change_ID prefix accepted.
pub const MIN_CHANGE_PREFIX: usize = 4;
/// Shortest Revision prefix accepted, in hex digits.
pub const MIN_REVISION_PREFIX: usize = 6;
/// Most candidates listed for an ambiguous prefix.
const MAX_CANDIDATES: usize = 5;

/// The Revision `expr` names.
pub fn resolve(repo: &Repo, idx: &OpIndex, expr: &str) -> Result<ObjectId, CliError> {
    let unknown = || CliError::UnknownRevision(expr.to_owned());
    match expr {
        "@" => Ok(current_view(repo, idx)?.working_copy),
        "@-" => {
            let wc = current_view(repo, idx)?.working_copy;
            load_change(repo, &wc)?
                .parents
                .into_iter()
                .next()
                .ok_or_else(unknown)
        }
        _ => {
            if let Some(view_id) = idx.current_view() {
                let bytes = repo.store().get(view_id)?;
                let view = View::decode(&bytes).map_err(KernelError::from)?;
                if let Some(rev) = view.branch(expr.as_bytes()) {
                    return Ok(rev.clone());
                }
            }
            if let Some(nibbles) = ChangeId::parse_prefix(expr) {
                if nibbles.len() >= MIN_CHANGE_PREFIX {
                    return by_change_prefix(repo, idx, expr, &nibbles);
                }
            } else if let Some(digits) = revision_digits(repo, expr) {
                return by_revision_prefix(idx, expr, digits);
            }
            Err(unknown())
        }
    }
}

/// The hex digits of a Revision prefix, or `None` if `expr` isn't one.
fn revision_digits<'a>(repo: &Repo, expr: &'a str) -> Option<&'a str> {
    let name = repo.config().hash.name();
    let digits = match expr.split_once(':') {
        Some((n, d)) if n == name => d,
        Some(_) => return None,
        None => expr,
    };
    let is_hex = digits
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (is_hex && digits.len() >= MIN_REVISION_PREFIX).then_some(digits)
}

fn by_revision_prefix(idx: &OpIndex, expr: &str, digits: &str) -> Result<ObjectId, CliError> {
    let matches: Vec<&ObjectId> = idx
        .revisions()
        .iter()
        .filter(|r| hex::encode(r.digest()).starts_with(digits))
        .collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(CliError::UnknownRevision(expr.to_owned())),
        many => Err(CliError::AmbiguousRevision {
            prefix: expr.to_owned(),
            candidates: many
                .iter()
                .take(MAX_CANDIDATES)
                .map(|r| r.render())
                .collect(),
        }),
    }
}

fn by_change_prefix(
    repo: &Repo,
    idx: &OpIndex,
    expr: &str,
    nibbles: &[u8],
) -> Result<ObjectId, CliError> {
    // Each matching Change_ID with its latest Revision, in first-seen order.
    let mut found: Vec<(ChangeId, ObjectId)> = Vec::new();
    for rev in idx.revisions() {
        let id = load_change(repo, rev)?.id;
        let digits = id.0.iter().flat_map(|b| [b >> 4, b & 0x0f]);
        if !digits.zip(nibbles).all(|(a, b)| a == *b) {
            continue;
        }
        match found.iter_mut().find(|(c, _)| *c == id) {
            Some(entry) => entry.1 = rev.clone(),
            None => found.push((id, rev.clone())),
        }
    }
    match found.as_slice() {
        [(_, latest)] => Ok(latest.clone()),
        [] => Err(CliError::UnknownRevision(expr.to_owned())),
        many => Err(CliError::AmbiguousRevision {
            prefix: expr.to_owned(),
            candidates: many
                .iter()
                .take(MAX_CANDIDATES)
                .map(|(c, _)| c.render())
                .collect(),
        }),
    }
}

/// The current View, from the store. [`CliError::UnknownRevision`] for an
/// empty Operation_Log.
fn current_view(repo: &Repo, idx: &OpIndex) -> Result<View, CliError> {
    let id = idx
        .current_view()
        .ok_or_else(|| CliError::UnknownRevision("@".to_owned()))?;
    let bytes = repo.store().get(id)?;
    Ok(View::decode(&bytes).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    let bytes = repo.store().get(id)?;
    Ok(Change::decode(&bytes).map_err(KernelError::from)?)
}

/// Signature-dependent tests: they record signed Operations, so they run in
/// both builds (the `backend_tests` marker of issue #20).
#[cfg(test)]
mod backend_tests {
    use pqvcs_kernel::record::op_type;

    use super::*;
    use crate::ops::record;
    use crate::ops::test_support::*;

    fn change_with_prefix(first: u8) -> ChangeId {
        let mut id = ChangeId::random().unwrap();
        id.0[0] = first;
        id
    }

    #[test]
    fn at_at_minus_and_main() {
        let mut f = fixture();
        init(&mut f);
        let parent = revision(&f.repo, ChangeId::random().unwrap(), None, b"p");
        let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&parent), b"wc");
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &view(&wc, Some(&parent)),
            &[parent.clone(), wc.clone()],
            None,
        )
        .unwrap();
        assert_eq!(resolve(&f.repo, &f.idx, "@").unwrap(), wc);
        assert_eq!(resolve(&f.repo, &f.idx, "@-").unwrap(), parent);
        assert_eq!(resolve(&f.repo, &f.idx, "main").unwrap(), parent);
    }

    #[test]
    fn at_minus_and_main_unset_are_unknown() {
        let mut f = fixture();
        init(&mut f);
        for expr in ["@-", "main"] {
            let err = resolve(&f.repo, &f.idx, expr).unwrap_err();
            assert!(matches!(err, CliError::UnknownRevision(e) if e == expr));
        }
    }

    #[test]
    fn change_prefix_names_the_latest_revision_including_rescues() {
        let mut f = fixture();
        init(&mut f);
        let c = change_with_prefix(0x12);
        let (_, first) = snapshot(&mut f, c, b"1");
        let (_, second) = snapshot(&mut f, c, b"2");
        assert_ne!(first, second);
        let prefix = &c.render()[..6];
        assert_eq!(resolve(&f.repo, &f.idx, prefix).unwrap(), second);

        // A Rescue_Revision has its own Change_ID and resolves by it.
        let rescued = change_with_prefix(0x34);
        let rescue = revision(&f.repo, rescued, Some(&second), b"rescued");
        let v = f.idx.current_view().cloned().unwrap();
        let v = View::decode(&f.repo.store().get(&v).unwrap()).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RESCUE,
            &v,
            std::slice::from_ref(&rescue),
            None,
        )
        .unwrap();
        assert_eq!(resolve(&f.repo, &f.idx, &rescued.render()).unwrap(), rescue);
    }

    #[test]
    fn ambiguous_change_prefix_lists_candidates() {
        let mut f = fixture();
        init(&mut f);
        let a = change_with_prefix(0xab);
        let mut b = change_with_prefix(0xab);
        b.0[1] = a.0[1];
        snapshot(&mut f, a, b"a");
        snapshot(&mut f, b, b"b");
        let prefix = &a.render()[..4];
        match resolve(&f.repo, &f.idx, prefix).unwrap_err() {
            CliError::AmbiguousRevision {
                prefix: p,
                candidates,
            } => {
                assert_eq!(p, prefix);
                assert!(candidates.contains(&a.render()));
                assert!(candidates.contains(&b.render()));
            }
            other => panic!("expected ambiguity, got {other}"),
        }
    }

    #[test]
    fn revision_prefix_with_and_without_the_hash_name() {
        let mut f = fixture();
        init(&mut f);
        let (_, rev) = snapshot(&mut f, ChangeId::random().unwrap(), b"r");
        let hex = hex::encode(rev.digest());
        assert_eq!(resolve(&f.repo, &f.idx, &hex[..8]).unwrap(), rev);
        let named = format!("sha384:{}", &hex[..8]);
        assert_eq!(resolve(&f.repo, &f.idx, &named).unwrap(), rev);
        assert_eq!(resolve(&f.repo, &f.idx, &rev.render()).unwrap(), rev);
        for bad in [&hex[..5], "sha512:abcdef12", "ABCDEF12"] {
            let err = resolve(&f.repo, &f.idx, bad).unwrap_err();
            assert!(matches!(err, CliError::UnknownRevision(_)), "{bad}: {err}");
        }
    }

    #[test]
    fn ambiguous_revision_prefix_lists_at_most_five_candidates() {
        let mut f = fixture();
        init(&mut f);
        for i in 0..6u8 {
            snapshot(&mut f, ChangeId::random().unwrap(), &[i]);
        }
        assert_eq!(f.idx.revisions().len(), 7);
        // The empty prefix (below the minimum, so asked of the matcher
        // directly) matches all seven Revisions.
        match by_revision_prefix(&f.idx, "x", "").unwrap_err() {
            CliError::AmbiguousRevision { prefix, candidates } => {
                assert_eq!(prefix, "x");
                let first: Vec<String> =
                    f.idx.revisions()[..5].iter().map(|r| r.render()).collect();
                assert_eq!(candidates, first);
            }
            other => panic!("expected ambiguity, got {other}"),
        }
    }

    #[test]
    fn short_or_unknown_prefixes_are_unknown() {
        let mut f = fixture();
        init(&mut f);
        let c = change_with_prefix(0x56);
        snapshot(&mut f, c, b"x");
        for expr in [&c.render()[..3], "kkkkkkkk", "@@", ""] {
            let err = resolve(&f.repo, &f.idx, expr).unwrap_err();
            assert!(matches!(err, CliError::UnknownRevision(_)), "{expr}: {err}");
        }
    }

    #[test]
    fn active_branches_including_parked_resolve_before_prefixes() {
        let mut f = fixture();
        init(&mut f);
        let parked = revision(&f.repo, change_with_prefix(0x11), None, b"parked");
        let topic = revision(&f.repo, change_with_prefix(0x22), None, b"topic");
        let wc = revision(&f.repo, change_with_prefix(0x33), Some(&topic), b"wc");
        let view = View::new(
            wc.clone(),
            vec![
                (b"feature/topic".to_vec(), topic.clone()),
                (b"parked:main:1".to_vec(), parked.clone()),
                (b"zzzz".to_vec(), parked.clone()),
            ],
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &view,
            &[parked.clone(), wc.clone()],
            None,
        )
        .unwrap();
        assert_eq!(resolve(&f.repo, &f.idx, "parked:main:1").unwrap(), parked);
        assert_eq!(resolve(&f.repo, &f.idx, "feature/topic").unwrap(), topic);
        assert_eq!(resolve(&f.repo, &f.idx, "zzzz").unwrap(), parked);
        assert!(matches!(
            resolve(&f.repo, &f.idx, "parked:main:2").unwrap_err(),
            CliError::UnknownRevision(ref expr) if expr == "parked:main:2"
        ));
    }
}
