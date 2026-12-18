//! Revision resolution: `@`, local branches, prefixes, and first-parent offsets
//! (Requirements 11.6, 11.7).
//!
//! - `@` is the Working_Copy_Change's Revision in the current View.
//! - Any branch name in [`View::branches`] resolves to its Revision; exact
//!   branch matching runs before suffix splitting and before prefix matching,
//!   so names containing `-`, `~`, `/`, `:` or `k`–`z` letters resolve directly.
//! - A Change_ID prefix (letters `k` to `z`, at least 4) names that Change's
//!   latest Revision among all Revisions the Operation_Log names as created,
//!   Rescue_Revisions included.
//! - A Revision prefix (lowercase hex, at least 6, optionally after the
//!   Repository's hash name and a colon, such as `sha384:`) names the
//!   Revision whose digest starts with it.
//! - Any base revision may be followed by repeated `-` suffixes (such as `@-`,
//!   `@--`, `topic-`) or `~N` offsets with `N >= 1` (such as `@~2`, `main~3`),
//!   walking `Change.parents.first()` for each step.
//!
//! An unknown name or out-of-bounds parent walk is [`CliError::UnknownRevision`];
//! a prefix that matches more than one is [`CliError::AmbiguousRevision`] with
//! up to five candidates.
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
    if expr.is_empty() {
        return Err(unknown());
    }
    let view = current_view(repo, idx)?;
    let mut remaining = expr;
    let mut steps: usize = 0;
    loop {
        if let Some(base) = resolve_exact_base(view.as_ref(), remaining) {
            return walk_first_parents(repo, base, steps, expr);
        }
        if let Some(prefix) = remaining.strip_suffix('-') {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps = steps.checked_add(1).ok_or_else(unknown)?;
            remaining = prefix;
            continue;
        }
        if let Some((prefix, count)) = strip_tilde_offset(remaining) {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps = steps.checked_add(count).ok_or_else(unknown)?;
            remaining = prefix;
            continue;
        }
        let base = resolve_prefix_base(repo, idx, remaining, expr)?;
        return walk_first_parents(repo, base, steps, expr);
    }
}

/// Resolves `@` or an exact branch name in `view`.
fn resolve_exact_base(view: Option<&View>, name: &str) -> Option<ObjectId> {
    let view = view?;
    if name == "@" {
        return Some(view.working_copy.clone());
    }
    view.branch(name.as_bytes()).cloned()
}

/// Strips a trailing `~N` offset with `N >= 1` (ASCII digits only).
fn strip_tilde_offset(expr: &str) -> Option<(&str, usize)> {
    let (prefix, digits) = expr.rsplit_once('~')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let count: usize = digits.parse().ok()?;
    (count > 0).then_some((prefix, count))
}

/// Resolves a Change_ID or Revision prefix base.
fn resolve_prefix_base(
    repo: &Repo,
    idx: &OpIndex,
    base: &str,
    full_expr: &str,
) -> Result<ObjectId, CliError> {
    if let Some(nibbles) = ChangeId::parse_prefix(base) {
        if nibbles.len() >= MIN_CHANGE_PREFIX {
            return by_change_prefix(repo, idx, base, full_expr, &nibbles);
        }
    } else if let Some(digits) = revision_digits(repo, base) {
        return by_revision_prefix(idx, base, full_expr, digits);
    }
    Err(CliError::UnknownRevision(full_expr.to_owned()))
}

/// Walks `steps` first-parent hops from `start`.
fn walk_first_parents(
    repo: &Repo,
    mut current: ObjectId,
    steps: usize,
    expr: &str,
) -> Result<ObjectId, CliError> {
    for _ in 0..steps {
        current = load_change(repo, &current)?
            .parents
            .into_iter()
            .next()
            .ok_or_else(|| CliError::UnknownRevision(expr.to_owned()))?;
    }
    Ok(current)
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

fn by_revision_prefix(
    idx: &OpIndex,
    prefix: &str,
    full_expr: &str,
    digits: &str,
) -> Result<ObjectId, CliError> {
    let matches: Vec<&ObjectId> = idx
        .revisions()
        .iter()
        .filter(|r| hex::encode(r.digest()).starts_with(digits))
        .collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(CliError::UnknownRevision(full_expr.to_owned())),
        many => Err(CliError::AmbiguousRevision {
            prefix: prefix.to_owned(),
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
    prefix: &str,
    full_expr: &str,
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
        [] => Err(CliError::UnknownRevision(full_expr.to_owned())),
        many => Err(CliError::AmbiguousRevision {
            prefix: prefix.to_owned(),
            candidates: many
                .iter()
                .take(MAX_CANDIDATES)
                .map(|(c, _)| c.render())
                .collect(),
        }),
    }
}

/// The current View, from the store, or `None` for an empty Operation_Log.
fn current_view(repo: &Repo, idx: &OpIndex) -> Result<Option<View>, CliError> {
    let Some(id) = idx.current_view() else {
        return Ok(None);
    };
    let bytes = repo.store().get(id)?;
    Ok(Some(View::decode(&bytes).map_err(KernelError::from)?))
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
        match by_revision_prefix(&f.idx, "x", "x", "").unwrap_err() {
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

    #[test]
    fn resolves_non_main_hyphenated_parked_and_kz_branch_names() {
        let mut f = fixture();
        init(&mut f);
        let r0 = revision(&f.repo, ChangeId::random().unwrap(), None, b"r0");
        let r1 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"r1");
        let r2 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r1), b"r2");
        let r3 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r2), b"r3");
        // A Change_ID whose rendered prefix starts with "work".
        let nibbles = ChangeId::parse_prefix("work").unwrap();
        let mut work_change = ChangeId::random().unwrap();
        work_change.0[0] = (nibbles[0] << 4) | nibbles[1];
        work_change.0[1] = (nibbles[2] << 4) | nibbles[3];
        assert!(work_change.render().starts_with("work"));
        let r_collision = revision(&f.repo, work_change, Some(&r0), b"collision");
        let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r3), b"wc");

        for rev in [&r0, &r1, &r2, &r_collision] {
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &view(rev, None),
                std::slice::from_ref(rev),
                None,
            )
            .unwrap();
        }
        let v = View::new(
            wc.clone(),
            vec![
                (b"main".to_vec(), r1.clone()),
                (b"topic".to_vec(), r2.clone()),
                (b"fix-auth".to_vec(), r3.clone()),
                (b"parked:HEAD:1".to_vec(), r2.clone()),
                (b"release/v1~rc1".to_vec(), r1.clone()),
                (b"work".to_vec(), r3.clone()),
            ],
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &v,
            &[r3.clone(), wc.clone()],
            None,
        )
        .unwrap();

        assert_eq!(resolve(&f.repo, &f.idx, "main").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "topic").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "fix-auth").unwrap(), r3);
        assert_eq!(resolve(&f.repo, &f.idx, "parked:HEAD:1").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "release/v1~rc1").unwrap(), r1);
        // Exact branch "work" beats Change_ID prefix "work" (k-z collision).
        assert_eq!(resolve(&f.repo, &f.idx, "work").unwrap(), r3);
        // Full Change_ID still resolves the colliding revision.
        assert_eq!(
            resolve(&f.repo, &f.idx, &work_change.render()).unwrap(),
            r_collision
        );
    }

    #[test]
    fn resolves_chained_parent_and_tilde_offsets_and_rejects_invalid_ones() {
        let mut f = fixture();
        init(&mut f);
        let r0 = revision(&f.repo, ChangeId::random().unwrap(), None, b"r0");
        let r1 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"r1");
        let r2 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r1), b"r2");
        let r3 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r2), b"r3");
        let c3 = Change::decode(&f.repo.store().get(&r3).unwrap())
            .unwrap()
            .id;
        let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r3), b"wc");

        for rev in [&r0, &r1, &r2] {
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &view(rev, None),
                std::slice::from_ref(rev),
                None,
            )
            .unwrap();
        }
        let v = View::new(
            wc.clone(),
            vec![
                (b"main".to_vec(), r3.clone()),
                (b"fix-auth".to_vec(), r3.clone()),
                (b"parked:HEAD:1".to_vec(), r2.clone()),
            ],
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &v,
            &[r3.clone(), wc.clone()],
            None,
        )
        .unwrap();

        assert_eq!(resolve(&f.repo, &f.idx, "@-").unwrap(), r3);
        assert_eq!(resolve(&f.repo, &f.idx, "@--").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "@---").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "@----").unwrap(), r0);
        assert_eq!(resolve(&f.repo, &f.idx, "@~1").unwrap(), r3);
        assert_eq!(resolve(&f.repo, &f.idx, "@~2").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "@~4").unwrap(), r0);
        assert_eq!(resolve(&f.repo, &f.idx, "@-~2").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "@~2-").unwrap(), r1);

        assert_eq!(resolve(&f.repo, &f.idx, "main-").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "main~3").unwrap(), r0);
        assert_eq!(resolve(&f.repo, &f.idx, "fix-auth-").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "fix-auth--").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "fix-auth~2").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "parked:HEAD:1~2").unwrap(), r0);

        // Change_ID and Revision prefixes also accept offsets.
        let change_expr = format!("{}~2", &c3.render()[..6]);
        assert_eq!(resolve(&f.repo, &f.idx, &change_expr).unwrap(), r1);
        let rev_expr = format!("{}~2", &hex::encode(r3.digest())[..8]);
        assert_eq!(resolve(&f.repo, &f.idx, &rev_expr).unwrap(), r1);

        // Walking past root and invalid suffixes fail cleanly with UnknownRevision.
        for bad in [
            "@-----",
            "@~5",
            "main~4",
            "parked:HEAD:1~3",
            "@~0",
            "main~0",
            "@~",
            "@~abc",
            "@~-1",
            "@~+1",
            "@~999999999999999999999999999999",
            "~1",
            "-",
            "--",
        ] {
            let err = resolve(&f.repo, &f.idx, bad).unwrap_err();
            assert!(
                matches!(err, CliError::UnknownRevision(ref e) if e == bad),
                "{bad}: {err}"
            );
        }
    }
}
