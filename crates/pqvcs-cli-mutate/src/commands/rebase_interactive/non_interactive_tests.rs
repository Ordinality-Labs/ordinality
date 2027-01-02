use super::*;
use crate::env::EnvGuard;
use crate::keys::{AgentCredentials, AGENT_KEY_VAR, AGENT_RUN_VAR};
use crate::term::Presentation;
use pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR;

#[test]
fn interactive_rebase_entry_points_block_non_interactive_even_with_editor() {
    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove(AGENT_RUN_VAR);
    env.remove(AGENT_KEY_VAR);
    env.set("EDITOR", "false");
    env.set("VISUAL", "false");

    let base_ctx = RunContext::without_directory(Presentation::plain());
    let agent_ctx = base_ctx
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));

    let base_args = RebaseArgs {
        revision: None,
        source: None,
        branch: None,
        destination: Vec::new(),
        insert_after: None,
        insert_before: None,
        interactive: true,
        base: Some("main".to_owned()),
        autosquash: false,
        no_autosquash: false,
        exec: Vec::new(),
        continue_rebase: false,
        abort: false,
        force: false,
        dry_run: false,
        no_reuse_resolutions: false,
    };
    let dest_args = RebaseArgs {
        revision: None,
        source: Some("@-".to_owned()),
        branch: None,
        destination: vec!["main".to_owned()],
        insert_after: None,
        insert_before: None,
        interactive: true,
        base: None,
        autosquash: false,
        no_autosquash: false,
        exec: Vec::new(),
        continue_rebase: false,
        abort: false,
        force: false,
        dry_run: false,
        no_reuse_resolutions: false,
    };

    for (label, ctx, env_val) in [
        (
            "--non-interactive",
            base_ctx.clone().with_non_interactive(true),
            None,
        ),
        ("ORD_NON_INTERACTIVE=1", base_ctx.clone(), Some("1")),
        ("active agent run", agent_ctx, None),
    ] {
        if let Some(v) = env_val {
            env.set(NON_INTERACTIVE_VAR, v);
        }
        let err = super::super::rebase::interactive::rebase_interactive_with_terminal(
            &base_args, &ctx, true,
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::InteractiveRequired { .. }),
            "rebase -i <base> under {label}: {err:?}"
        );

        let err = super::super::rebase::interactive::rebase_interactive_with_terminal(
            &dest_args, &ctx, true,
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::InteractiveRequired { .. }),
            "rebase -i -d <dest> under {label}: {err:?}"
        );
        env.remove(NON_INTERACTIVE_VAR);
    }
}

#[test]
fn collect_live_conflicts_reports_live_conflicted_revisions_and_skips_superseded() {
    use std::collections::{HashMap, VecDeque};

    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::store::MemoryStore;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let clean_tree = store
        .put(&Tree::new(Vec::new()).unwrap().encode().unwrap())
        .unwrap();
    let stale_conflict_tree = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"stale.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: clean_tree.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let live_conflict_tree = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"live.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: clean_tree.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let make_change = |tree: ObjectId| {
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree,
            description: Vec::new(),
            time: SystemClock.now(),
        };
        store.put(&change.encode().unwrap()).unwrap()
    };

    let orig_a = make_change(clean_tree.clone());
    let orig_b = make_change(clean_tree.clone());
    let superseded_rev = make_change(stale_conflict_tree);
    let resolved_rev = make_change(clean_tree);
    let live_conflicted_rev = make_change(live_conflict_tree);

    let mut rewritten = HashMap::new();
    rewritten.insert(orig_a, resolved_rev.clone());
    rewritten.insert(orig_b, live_conflicted_rev.clone());

    let state = RebaseState {
        original_view_id: resolved_rev.clone(),
        current_head: live_conflicted_rev.clone(),
        had_commit_step: true,
        trailing_empty_wc: None,
        rewritten,
        created: vec![
            superseded_rev,
            resolved_rev.clone(),
            live_conflicted_rev.clone(),
        ],
        remaining: VecDeque::new(),
        no_reuse_resolutions: false,
    };

    let mut cache = TreeCache::new(&store);
    let conflicts =
        output::collect_live_conflicts_with_cache(&store, &mut cache, &state, &live_conflicted_rev)
            .unwrap();
    assert_eq!(
        conflicts,
        vec![(live_conflicted_rev, vec![b"live.txt".to_vec()])]
    );
}

#[test]
fn collect_live_conflicts_zero_subtree_reads_on_warm_clean_revisions() {
    use std::collections::{HashMap, VecDeque};

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
    use pqvcs_kernel_test_support::CountingStore;

    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let blob = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"clean leaf content\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let deep_tree = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"keep.txt".to_vec(),
                kind: EntryKind::File,
                target: blob.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let shared_sib = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"deep".to_vec(),
                kind: EntryKind::Directory,
                target: deep_tree.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let mut created = Vec::new();
    let mut rewritten = HashMap::new();
    let mut roots = Vec::new();
    for i in 0..4usize {
        let rev_blob = store_file(
            &store,
            HashAlgorithm::Sha384,
            format!("rev-{i}\n").as_bytes(),
            &ChunkerParams::default(),
        )
        .unwrap();
        let root_tree = store
            .put(
                &Tree::new(vec![
                    TreeEntry {
                        name: format!("file_{i}.txt").into_bytes(),
                        kind: EntryKind::File,
                        target: rev_blob,
                    },
                    TreeEntry {
                        name: b"sib".to_vec(),
                        kind: EntryKind::Directory,
                        target: shared_sib.clone(),
                    },
                ])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        let orig = Change {
            id: ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: root_tree.clone(),
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let orig_id = store.put(&orig.encode().unwrap()).unwrap();
        let rebased = Change {
            id: orig.id,
            parents: Vec::new(),
            predecessors: vec![orig_id.clone()],
            tree: root_tree.clone(),
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let rebased_id = store.put(&rebased.encode().unwrap()).unwrap();
        rewritten.insert(orig_id, rebased_id.clone());
        created.push(rebased_id);
        roots.push(root_tree);
    }

    let final_wc_rev = created.last().unwrap().clone();
    let state = RebaseState {
        original_view_id: created[0].clone(),
        current_head: final_wc_rev.clone(),
        had_commit_step: true,
        trailing_empty_wc: None,
        rewritten,
        created: created.clone(),
        remaining: VecDeque::new(),
        no_reuse_resolutions: false,
    };

    // Cold pass with one shared TreeCache: shared_sib and deep_tree are each
    // read at most once across all 4 live revisions.
    let mut cache = TreeCache::new(&store);
    store.reset();
    let cold_conflicts =
        output::collect_live_conflicts_with_cache(&store, &mut cache, &state, &final_wc_rev)
            .unwrap();
    assert!(cold_conflicts.is_empty());
    assert_eq!(
        store.get_count_for(&shared_sib),
        1,
        "shared sibling subtree should be read once across all live revisions"
    );
    assert_eq!(
        store.get_count_for(&deep_tree),
        1,
        "nested deep subtree should be read once across all live revisions"
    );

    // Warm pass: every revision root is already cached clean, so zero tree or
    // subtree reads occur — only the 4 Change objects are loaded.
    store.reset();
    let warm_conflicts =
        output::collect_live_conflicts_with_cache(&store, &mut cache, &state, &final_wc_rev)
            .unwrap();
    assert!(warm_conflicts.is_empty());
    assert_eq!(
        store.get_count(),
        created.len(),
        "warm clean revisions should perform zero tree/subtree reads (only Change loads)"
    );
    for root in &roots {
        assert_eq!(store.get_count_for(root), 0);
    }
    assert_eq!(store.get_count_for(&shared_sib), 0);
    assert_eq!(store.get_count_for(&deep_tree), 0);
}
