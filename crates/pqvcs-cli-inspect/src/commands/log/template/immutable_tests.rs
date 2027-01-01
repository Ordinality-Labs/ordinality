use std::collections::HashMap;

use pqvcs_cli_core::commit_graph::CommitGraphCache;
use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_core::prefs::{
    local_preferences_path, write_preferences, LogTemplate, PrefKey, Preferences,
};
use pqvcs_cli_engine::commands::diff_core::{PatchRenderMode, WhitespaceOptions};
use pqvcs_cli_engine::commands::log_graph::RenderOptions;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_test_support::CountingStore;

use super::super::{Listing, LogFormat, RevisionQuery};

fn put_rev(
    store: &dyn ObjectStore,
    tree: &ObjectId,
    parents: Vec<ObjectId>,
    description: &str,
    time: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: description.as_bytes().to_vec(),
        time,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

fn query_with_template<'a>(template: &'a LogTemplate, limit: usize) -> RevisionQuery<'a> {
    RevisionQuery {
        limit,
        revision: None,
        revset_aliases: None,
        all: false,
        no_graph: true,
        format: LogFormat::Text,
        render_options: RenderOptions::ascii_plain(),
        grep: None,
        diff_filter: None,
        author: None,
        template: Some(template),
        since_ms: None,
        until_ms: None,
        stat: false,
        name_status: false,
        patch: false,
        no_patch: false,
        patch_mode: PatchRenderMode::Raw,
        whitespace: WhitespaceOptions::default(),
        reverse: false,
        follow: false,
        find_renames: None,
        show_signature: false,
        shortlog: false,
        summary: false,
        numbered: false,
        json: false,
        paths: &[],
        line_ranges: &[],
    }
}

#[test]
fn bounded_immutable_template_renders_exact_badges_without_walking_history() {
    const HISTORY: usize = 300;
    let mut f = fixture();
    init(&mut f);
    let tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();

    let mut prev = put_rev(f.repo.store(), &tree, vec![], "rev-0", 1);
    let mut chain = vec![prev.clone()];
    for seq in 1..HISTORY {
        prev = put_rev(
            f.repo.store(),
            &tree,
            vec![prev],
            &format!("rev-{seq}"),
            (seq as u64).saturating_add(1),
        );
        chain.push(prev.clone());
    }
    let trunk = chain[HISTORY - 6].clone();
    let tip = chain[HISTORY - 1].clone();

    let v = View::new(tip.clone(), vec![(b"main".to_vec(), trunk.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&tip),
        None,
    )
    .unwrap();
    CommitGraphCache::persist_view(&f.repo, f.repo.store(), &v);

    let tpl = LogTemplate::parse("{description_first_line} {immutable}").unwrap();
    let counting = CountingStore::new(f.repo.store());
    counting.reset();

    let mut listing = Listing::open_with_store(&f.repo, &counting, &f.idx, |_| None).unwrap();
    let mut output = String::new();
    let q = query_with_template(&tpl, 10);
    listing
        .stream_revisions(&q, &mut |chunk| {
            output.push_str(chunk);
            Ok(true)
        })
        .unwrap();

    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(lines.len(), 10);
    // Top 5 commits (299..=295) are above `main` -> mutable (no "immutable" badge).
    for (idx, line) in lines.iter().take(5).enumerate() {
        let expected_seq = HISTORY - 1 - idx;
        assert!(
            line.contains(&format!("rev-{expected_seq}")) && !line.contains("immutable"),
            "expected mutable row for rev-{expected_seq}, got `{line}`"
        );
    }
    // Next 5 commits (294..=290) are `main` and its ancestors -> immutable.
    for (idx, line) in lines.iter().skip(5).enumerate() {
        let expected_seq = HISTORY - 6 - idx;
        assert!(
            line.contains(&format!("rev-{expected_seq}")) && line.contains("immutable"),
            "expected immutable row for rev-{expected_seq}, got `{line}`"
        );
    }

    // Must not decode the 290+ historical commits below the 10-row frontier.
    assert!(
        counting.get_count() <= 35,
        "bounded {{immutable}} log read {} objects on a {HISTORY}-commit repo (expected <= 35)",
        counting.get_count()
    );

    // Regression check: prepare_template_state itself must not eagerly walk immutable().
    counting.reset();
    let mut changes = HashMap::new();
    let empty_map = HashMap::new();
    let empty_conflicts = HashMap::new();
    let _state = listing
        .prepare_template_state(
            &tpl,
            &[],
            &mut changes,
            Some(&v),
            (&empty_map, &empty_map, &empty_conflicts, Some(&tip)),
        )
        .unwrap();
    assert_eq!(
        counting.get_count(),
        0,
        "prepare_template_state eagerly walked historical commits when commit-graph.cache was warm"
    );

    // Custom revset.immutable_heads override is respected.
    let mut prefs = Preferences::new();
    prefs
        .set(PrefKey::RevsetImmutableHeads, "@~2".to_owned())
        .unwrap();
    write_preferences(&local_preferences_path(f.repo.dir()), &prefs).unwrap();
    let mut output_custom = String::new();
    listing
        .stream_revisions(&q, &mut |chunk| {
            output_custom.push_str(chunk);
            Ok(true)
        })
        .unwrap();
    let custom_lines: Vec<&str> = output_custom.lines().collect();
    assert_eq!(custom_lines.len(), 10);
    assert!(!custom_lines[0].contains("immutable"));
    assert!(!custom_lines[1].contains("immutable"));
    assert!(custom_lines[2].contains("immutable"));
}
