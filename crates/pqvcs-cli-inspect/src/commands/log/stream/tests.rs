use std::collections::{BTreeMap, HashMap};

use pqvcs_cli_engine::revset;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_test_support::CountingStore;

use super::super::super::diff::PatchRenderMode;
use super::super::super::log_graph::RenderOptions;
use super::super::{empty_revisions_output, Listing, LogFormat, RevisionQuery};
use crate::ops::record;
use crate::ops::test_support::{fixture, init, Fixture};

fn change_reads<S: ObjectStore>(store: &CountingStore<S>) -> usize {
    store
        .get_ids()
        .iter()
        .filter(|id| {
            store
                .inner()
                .get(id)
                .is_ok_and(|bytes| Change::decode(&bytes).is_ok())
        })
        .count()
}

fn base_query<'a>(limit: usize, revision: Option<&'a str>) -> RevisionQuery<'a> {
    RevisionQuery {
        limit,
        revision,
        revset_aliases: None,
        all: false,
        no_graph: false,
        format: LogFormat::Text,
        render_options: RenderOptions::ascii_plain(),
        grep: None,
        diff_filter: None,
        author: None,
        template: None,
        since_ms: None,
        until_ms: None,
        stat: false,
        name_status: false,
        patch: false,
        patch_mode: PatchRenderMode::Raw,
        reverse: false,
        follow: false,
        find_renames: None,
        json: false,
        paths: &[],
    }
}

#[test]
fn lazy_revset_and_early_pipe_close_stop_decoding_older_commits() {
    let mut f = fixture();
    let mut parent = init(&mut f);
    let mut chain = vec![parent.clone()];
    let empty_tree = f
        .repo
        .store()
        .put(&pqvcs_kernel::history::Tree::empty().encode().unwrap())
        .unwrap();
    for i in 1..40u64 {
        let tag = if i % 2 == 0 { "even" } else { "odd" };
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![parent],
            predecessors: Vec::new(),
            tree: empty_tree.clone(),
            description: format!("rev-{i:03} {tag}").into_bytes(),
            time: 10_000 + i * 1_000,
        };
        let rev = f.repo.store().put(&change.encode().unwrap()).unwrap();
        chain.push(rev.clone());
        parent = rev;
    }
    let head = chain.last().unwrap().clone();
    let v = View::new(head.clone(), vec![(b"main".to_vec(), head.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&head),
        None,
    )
    .unwrap();

    // 1. `ancestors(@)` with `-n 5` uses the lazy frontier and stops after 5 Change reads.
    let counting = CountingStore::new(f.repo.store());
    let mut listing = Listing::open_with_store(&f.repo, &counting, &f.idx, |_| None).unwrap();
    let out = listing
        .revisions(&base_query(5, Some("ancestors(@)")))
        .unwrap();
    assert_eq!(out.lines().count(), 5);
    assert_eq!(
        change_reads(&counting),
        5,
        "lazy ancestors(@) -n 5 should decode exactly 5 commits"
    );

    // 2. `-r main -n 5` also uses the lazy frontier and stops after 5 Change reads.
    let counting_main = CountingStore::new(f.repo.store());
    let mut listing_main =
        Listing::open_with_store(&f.repo, &counting_main, &f.idx, |_| None).unwrap();
    let main_out = listing_main
        .revisions(&base_query(5, Some("main")))
        .unwrap();
    assert_eq!(main_out.lines().count(), 5);
    assert_eq!(
        change_reads(&counting_main),
        5,
        "lazy -r main -n 5 should decode exactly 5 commits"
    );

    // 3. Lazy range `main~5..main` stops at lower bound without walking older commits.
    let counting_range = CountingStore::new(f.repo.store());
    let mut listing_range =
        Listing::open_with_store(&f.repo, &counting_range, &f.idx, |_| None).unwrap();
    let range_out = listing_range
        .revisions(&base_query(usize::MAX, Some("main~5..main")))
        .unwrap();
    assert_eq!(range_out.lines().count(), 5);
    assert!(
        change_reads(&counting_range) <= 10,
        "lazy range main~5..main should not decode 40 commits (decoded {})",
        change_reads(&counting_range)
    );

    // 4. Lazy filtered revset `ancestors(@) & description(even)` with `-n 3` stops early.
    let counting_filter = CountingStore::new(f.repo.store());
    let mut listing_filter =
        Listing::open_with_store(&f.repo, &counting_filter, &f.idx, |_| None).unwrap();
    let filter_out = listing_filter
        .revisions(&base_query(3, Some("ancestors(@) & description(even)")))
        .unwrap();
    assert_eq!(filter_out.lines().count(), 3);
    assert!(
        change_reads(&counting_filter) <= 8,
        "lazy filtered revset should stop early (decoded {})",
        change_reads(&counting_filter)
    );

    // 5. Unbounded `ord log` stopping early on BrokenPipe (emit returning Ok(false))
    //    after 4 chunks stops walking history immediately.
    let counting_pipe = CountingStore::new(f.repo.store());
    let mut listing_pipe =
        Listing::open_with_store(&f.repo, &counting_pipe, &f.idx, |_| None).unwrap();
    let mut emitted = 0usize;
    listing_pipe
        .stream_revisions(&base_query(usize::MAX, None), &mut |_chunk| {
            emitted += 1;
            Ok(emitted < 4)
        })
        .unwrap();
    assert_eq!(emitted, 4);
    assert!(
        change_reads(&counting_pipe) <= 6,
        "early pipe stop should not decode full 40-commit history (decoded {})",
        change_reads(&counting_pipe)
    );

    // 6. Eager fallback (`heads()`) still works accurately.
    let mut listing_eager = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
    let heads_out = listing_eager
        .revisions(&RevisionQuery {
            revset_aliases: Some(&BTreeMap::new()),
            ..base_query(usize::MAX, Some("heads()"))
        })
        .unwrap();
    assert_eq!(heads_out.lines().count(), 1);
}

fn put_blob(store: &dyn ObjectStore, data: &[u8]) -> ObjectId {
    let blob = Blob {
        content: data.to_vec(),
    };
    store.put(&blob.encode().unwrap()).unwrap()
}

fn put_tree(store: &dyn ObjectStore, entries: &[(&[u8], EntryKind, &ObjectId)]) -> ObjectId {
    let mut list: Vec<TreeEntry> = entries
        .iter()
        .map(|(name, kind, target)| TreeEntry {
            name: name.to_vec(),
            kind: *kind,
            target: (*target).clone(),
        })
        .collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));
    let tree = Tree::new(list).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn record_commit(
    f: &mut Fixture,
    parents: Vec<ObjectId>,
    tree: ObjectId,
    desc: &str,
    time: u64,
    update_main: bool,
) -> ObjectId {
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: Vec::new(),
        tree,
        description: desc.as_bytes().to_vec(),
        time,
    };
    let rev = f.repo.store().put(&change.encode().unwrap()).unwrap();
    if update_main {
        let v = View::new(rev.clone(), vec![(b"main".to_vec(), rev.clone())]).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &v,
            std::slice::from_ref(&rev),
            None,
        )
        .unwrap();
    }
    rev
}

fn build_linear_chain(count: u64, with_files: bool) -> (Fixture, Vec<ObjectId>) {
    let mut f = fixture();
    let mut parent = init(&mut f);
    let mut chain = vec![parent.clone()];
    let empty_tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    for i in 1..count {
        let tree = if with_files {
            let content = format!("line 1\nline 2\nrev-{i:03}\n");
            let blob = put_blob(f.repo.store(), content.as_bytes());
            put_tree(f.repo.store(), &[(b"file.txt", EntryKind::File, &blob)])
        } else {
            empty_tree.clone()
        };
        let tag = if i % 2 == 0 { "even" } else { "odd" };
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![parent],
            predecessors: Vec::new(),
            tree,
            description: format!("rev-{i:03} {tag}").into_bytes(),
            time: 10_000u64.saturating_add(i.saturating_mul(1_000)),
        };
        let rev = f.repo.store().put(&change.encode().unwrap()).unwrap();
        chain.push(rev.clone());
        parent = rev;
    }
    let head = chain.last().unwrap().clone();
    let v = View::new(head.clone(), vec![(b"main".to_vec(), head.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&head),
        None,
    )
    .unwrap();
    (f, chain)
}

fn run_eager<S: ObjectStore>(listing: &mut Listing<'_, S>, query: &RevisionQuery<'_>) -> String {
    let view = listing.view().unwrap();
    let empty_aliases = BTreeMap::new();
    let revset_aliases = query.revset_aliases.unwrap_or(&empty_aliases);
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let (repo, store, idx) = (listing.repo, listing.store, listing.idx);
    let selected = if query.all {
        let mut set = revset::all_reachable_cached(repo, store, idx, &mut changes).unwrap();
        if let Some(expr) = query.revision {
            let extra = revset::resolve_log_set_cached(
                repo,
                store,
                idx,
                expr,
                revset_aliases,
                listing,
                &mut changes,
            )
            .unwrap();
            set.extend(extra);
        }
        set
    } else if let Some(expr) = query.revision {
        revset::resolve_log_set_cached(
            repo,
            store,
            idx,
            expr,
            revset_aliases,
            listing,
            &mut changes,
        )
        .unwrap()
    } else if let Some(ref view) = view {
        let active_wc = listing.repo.workspace_working_copy(view).unwrap().clone();
        revset::ancestors_of_cached(store, [active_wc], &mut changes).unwrap()
    } else {
        return empty_revisions_output(query);
    };
    listing
        .finish_eager_selection(selected, view.as_ref(), query, &mut changes)
        .unwrap()
}

#[test]
fn bounded_lazy_json_and_exports_decode_exact_limit_on_linear_chain() {
    let (f, _chain) = build_linear_chain(40, false);

    let cases: [(&str, bool, LogFormat); 4] = [
        ("json", true, LogFormat::Text),
        ("dot", false, LogFormat::Dot),
        ("mermaid", false, LogFormat::Mermaid),
        ("html", false, LogFormat::Html),
    ];

    for (label, json, format) in cases {
        let query = RevisionQuery {
            json,
            format,
            ..base_query(5, None)
        };
        let counting = CountingStore::new(f.repo.store());
        let mut listing = Listing::open_with_store(&f.repo, &counting, &f.idx, |_| None).unwrap();
        let lazy_out = listing.revisions(&query).unwrap();
        assert_eq!(
            change_reads(&counting),
            5,
            "ord log -n 5 ({label}) should decode exactly 5 Change objects on a 40-commit chain"
        );

        let mut eager_listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
        let eager_out = run_eager(&mut eager_listing, &query);
        assert_eq!(
            lazy_out, eager_out,
            "bounded lazy output should match eager output for {label}"
        );
    }
}

#[test]
fn bounded_lazy_filtered_json_matches_eager_on_branching_dag() {
    let mut f = fixture();
    let base_blob = put_blob(
        f.repo.store(),
        b"alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\n",
    );
    let base_tree = put_tree(f.repo.store(), &[(b"old.txt", EntryKind::File, &base_blob)]);
    let root = init(&mut f);
    let c1 = record_commit(
        &mut f,
        vec![root],
        base_tree.clone(),
        "fix base",
        20_000,
        false,
    );

    // Branch A: chore (skipped by --grep fix) -> rename old.txt -> new.txt ("fix rename")
    let a1_blob = put_blob(
        f.repo.store(),
        b"alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\nother\n",
    );
    let a1_tree = put_tree(
        f.repo.store(),
        &[
            (b"old.txt", EntryKind::File, &base_blob),
            (b"side.txt", EntryKind::File, &a1_blob),
        ],
    );
    let a1 = record_commit(
        &mut f,
        vec![c1.clone()],
        a1_tree,
        "chore side file",
        21_000,
        false,
    );

    let a2_blob = put_blob(
        f.repo.store(),
        b"alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\nrenamed\n",
    );
    let a2_tree = put_tree(
        f.repo.store(),
        &[
            (b"new.txt", EntryKind::File, &a2_blob),
            (b"side.txt", EntryKind::File, &a1_blob),
        ],
    );
    let a2 = record_commit(
        &mut f,
        vec![a1],
        a2_tree.clone(),
        "fix rename",
        22_000,
        false,
    );

    // Branch B: chore (skipped) -> fix branch b -> chore tip
    let b1_blob = put_blob(f.repo.store(), b"branch b v1\n");
    let b1_tree = put_tree(
        f.repo.store(),
        &[
            (b"old.txt", EntryKind::File, &base_blob),
            (b"b.txt", EntryKind::File, &b1_blob),
        ],
    );
    let b1 = record_commit(
        &mut f,
        vec![c1.clone()],
        b1_tree,
        "chore branch b",
        23_000,
        false,
    );

    let b2_blob = put_blob(f.repo.store(), b"branch b v2\n");
    let b2_tree = put_tree(
        f.repo.store(),
        &[
            (b"old.txt", EntryKind::File, &base_blob),
            (b"b.txt", EntryKind::File, &b2_blob),
        ],
    );
    let b2 = record_commit(&mut f, vec![b1], b2_tree, "fix branch b", 24_000, false);
    let b3 = record_commit(
        &mut f,
        vec![b2],
        base_tree,
        "chore branch b tail",
        25_000,
        false,
    );

    // Merge commit combining branch A (a2) and branch B (b3)
    let merge_blob = put_blob(
        f.repo.store(),
        b"alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\nrenamed\nmerged\n",
    );
    let merge_tree = put_tree(
        f.repo.store(),
        &[
            (b"new.txt", EntryKind::File, &merge_blob),
            (b"side.txt", EntryKind::File, &a1_blob),
            (b"b.txt", EntryKind::File, &b2_blob),
        ],
    );
    let _merge = record_commit(
        &mut f,
        vec![a2, b3],
        merge_tree,
        "fix merge both",
        26_000,
        true,
    );

    let new_path = [vec![b"new.txt".to_vec()]];
    let side_path = [vec![b"side.txt".to_vec()]];

    let queries: Vec<(&str, RevisionQuery<'_>)> = vec![
        (
            "grep fix limit 3",
            RevisionQuery {
                json: true,
                grep: Some("fix"),
                ..base_query(3, None)
            },
        ),
        (
            "grep fix limit 10",
            RevisionQuery {
                json: true,
                grep: Some("fix"),
                ..base_query(10, None)
            },
        ),
        (
            "grep fix dot",
            RevisionQuery {
                format: LogFormat::Dot,
                grep: Some("fix"),
                ..base_query(4, None)
            },
        ),
        (
            "author filter",
            RevisionQuery {
                json: true,
                author: Some("unknown"),
                ..base_query(3, None)
            },
        ),
        (
            "path filter side.txt",
            RevisionQuery {
                json: true,
                paths: &side_path,
                ..base_query(5, None)
            },
        ),
        (
            "follow new.txt",
            RevisionQuery {
                json: true,
                follow: true,
                paths: &new_path,
                ..base_query(5, None)
            },
        ),
        (
            "revset ancestors(@) & description(fix)",
            RevisionQuery {
                json: true,
                ..base_query(3, Some("ancestors(@) & description(fix)"))
            },
        ),
    ];

    for (label, query) in queries {
        let mut lazy_listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
        let lazy_out = lazy_listing.revisions(&query).unwrap();

        let mut eager_listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
        let eager_out = run_eager(&mut eager_listing, &query);

        assert_eq!(
            lazy_out, eager_out,
            "bounded lazy output diverged from eager output for {label}"
        );
    }
}

#[test]
fn limit_zero_emits_empty_payloads_and_validates_revset() {
    let (f, _chain) = build_linear_chain(10, false);

    let cases: [(&str, bool, LogFormat, &str); 4] = [
        ("json", true, LogFormat::Text, "\"revisions\":[]"),
        ("dot", false, LogFormat::Dot, "digraph"),
        ("mermaid", false, LogFormat::Mermaid, "flowchart"),
        ("html", false, LogFormat::Html, "<!DOCTYPE html>"),
    ];

    for (label, json, format, expected_substr) in cases {
        let query = RevisionQuery {
            json,
            format,
            ..base_query(0, None)
        };
        let counting = CountingStore::new(f.repo.store());
        let mut listing = Listing::open_with_store(&f.repo, &counting, &f.idx, |_| None).unwrap();
        let out = listing.revisions(&query).unwrap();
        assert_eq!(
            change_reads(&counting),
            0,
            "limit 0 without -r ({label}) should decode 0 Change objects"
        );
        assert_eq!(
            out,
            empty_revisions_output(&query),
            "limit 0 ({label}) should match empty_revisions_output"
        );
        assert!(
            out.contains(expected_substr),
            "limit 0 ({label}) output should contain {expected_substr}"
        );

        // Valid revset with limit 0 emits the same empty payload.
        let valid_rev_query = RevisionQuery {
            json,
            format,
            ..base_query(0, Some("ancestors(@)"))
        };
        let mut valid_listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
        let valid_out = valid_listing.revisions(&valid_rev_query).unwrap();
        assert_eq!(valid_out, empty_revisions_output(&valid_rev_query));

        // Invalid revset with limit 0 must still fail validation.
        let invalid_rev_query = RevisionQuery {
            json,
            format,
            ..base_query(0, Some("ancestors(("))
        };
        let mut invalid_listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
        assert!(
            invalid_listing.revisions(&invalid_rev_query).is_err(),
            "limit 0 ({label}) with invalid revset must return an error"
        );
    }
}

#[test]
fn bounded_lazy_json_stat_and_name_status_decode_only_displayed_plus_first_parents() {
    let (f, _chain) = build_linear_chain(40, true);

    for (label, stat, name_status) in [("stat", true, false), ("name-status", false, true)] {
        let query = RevisionQuery {
            json: true,
            stat,
            name_status,
            ..base_query(5, None)
        };
        let counting = CountingStore::new(f.repo.store());
        let mut listing = Listing::open_with_store(&f.repo, &counting, &f.idx, |_| None).unwrap();
        let lazy_out = listing.revisions(&query).unwrap();
        assert!(
            change_reads(&counting) <= 6,
            "ord log -n 5 --json --{label} should decode only displayed commits plus direct first parent (decoded {})",
            change_reads(&counting)
        );
        assert!(
            lazy_out.contains("\"path\":\"file.txt\""),
            "ord log -n 5 --json --{label} should include file summary entries"
        );

        let mut eager_listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
        let eager_out = run_eager(&mut eager_listing, &query);
        assert_eq!(
            lazy_out, eager_out,
            "ord log -n 5 --json --{label} should match eager output"
        );
    }
}
