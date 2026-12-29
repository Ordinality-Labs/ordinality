use std::collections::{HashMap, HashSet};

use pqvcs_cli_engine::commands::file_blame::{
    blame_dag_runs_with_options, BlameOptions, BlamePath, BlobCache, BLAME_BLOB_CACHE_BUDGET_BYTES,
};
use pqvcs_kernel::history::EntryKind;

use super::{put_blob, put_change, put_tree, PerObjectCountingStore};
use crate::wc::tree::TreeCache;

#[test]
fn blame_dag_runs_ignore_all_space_attributes_whitespace_edits_to_parent() {
    let store = PerObjectCountingStore::new();

    let b1 = put_blob(&store, b"fn main() {\n    let x = 1;\n}\n");
    let t1 = put_tree(&store, &[(b"ws.rs", EntryKind::File, &b1)]);
    let r1 = put_change(&store, 1, &[], &t1, 1_000);

    // r2 changes only indentation/spaces on line 2, and changes content on line 3.
    let b2 = put_blob(&store, b"fn main() {\n\t\tlet   x=1;\n} // end\n");
    let t2 = put_tree(&store, &[(b"ws.rs", EntryKind::File, &b2)]);
    let r2 = put_change(&store, 2, &[&r1], &t2, 2_000);

    let names = vec![b"ws.rs".to_vec()];
    let run_blame = |ignore_all_space: bool| {
        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
        let opts = BlameOptions {
            ignore_all_space,
            ..BlameOptions::default()
        };
        let runs = blame_dag_runs_with_options(
            &store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            &r2,
            BlamePath {
                names: &names,
                folding: crate::wc::portable::NameFolding::default(),
            },
            0..3,
            opts,
        )
        .unwrap();
        let mut out = Vec::new();
        for run in runs.runs() {
            for _ in 0..run.len {
                out.push(runs.revs()[run.rev_idx].clone());
            }
        }
        out
    };

    assert_eq!(run_blame(false), vec![r1.clone(), r2.clone(), r2.clone()]);
    assert_eq!(run_blame(true), vec![r1.clone(), r1, r2]);
}

#[test]
fn blame_dag_runs_ignore_revs_forwards_edits_splits_collapses_and_root_fallback() {
    let store = PerObjectCountingStore::new();

    // r1: base lines
    let b1 = put_blob(
        &store,
        b"keep1\nold_a\nsep\nold_b1\nold_b2\nold_b3\nkeep2\n",
    );
    let t1 = put_tree(&store, &[(b"fmt.txt", EntryKind::File, &b1)]);
    let r1 = put_change(&store, 1, &[], &t1, 1_000);

    // r2: edits old_a so we can verify 1->3 split forwards all 3 lines to r2,
    // and edits old_b2 so we can verify 3->1 collapse forwards to old_b1 (r1).
    let b2 = put_blob(
        &store,
        b"keep1\nold_a_r2\nsep\nold_b1\nold_b2_r2\nold_b3\nkeep2\n",
    );
    let t2 = put_tree(&store, &[(b"fmt.txt", EntryKind::File, &b2)]);
    let r2 = put_change(&store, 2, &[&r1], &t2, 2_000);

    // r3 (ignored):
    // - splits old_a_r2 (1 line) -> new_a1, new_a2, new_a3 (3 lines)
    // - collapses old_b1..old_b3 (3 lines) -> merged_b (1 line)
    // - pure insertion after keep2 -> pure_ins (forwards to adjacent parent line keep2)
    let b3 = put_blob(
        &store,
        b"keep1\nnew_a1\nnew_a2\nnew_a3\nsep\nmerged_b\nkeep2\npure_ins\n",
    );
    let t3 = put_tree(&store, &[(b"fmt.txt", EntryKind::File, &b3)]);
    let r3 = put_change(&store, 3, &[&r2], &t3, 3_000);

    let names = vec![b"fmt.txt".to_vec()];
    let mut ignore_revs = HashSet::new();
    ignore_revs.insert(r3.clone());
    let opts = BlameOptions {
        ignore_revs,
        ..BlameOptions::default()
    };

    let mut change_cache = HashMap::new();
    let mut tree_cache = TreeCache::new(&store);
    let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
    let runs = blame_dag_runs_with_options(
        &store,
        &mut change_cache,
        &mut tree_cache,
        &mut blob_cache,
        &r3,
        BlamePath {
            names: &names,
            folding: crate::wc::portable::NameFolding::default(),
        },
        0..8,
        opts,
    )
    .unwrap();

    let mut attributed = Vec::new();
    for run in runs.runs() {
        for _ in 0..run.len {
            attributed.push(runs.revs()[run.rev_idx].clone());
        }
    }
    assert_eq!(
        attributed,
        vec![
            r1.clone(), // keep1
            r2.clone(), // new_a1 -> old_a_r2
            r2.clone(), // new_a2 -> old_a_r2
            r2,         // new_a3 -> old_a_r2
            r1.clone(), // sep
            r1.clone(), // merged_b -> old_b1
            r1.clone(), // keep2
            r1.clone(), // pure_ins -> adjacent keep2
        ]
    );

    // Ignoring the root commit itself has no parent to forward to, so lines stay at r1.
    let mut root_ignore = HashSet::new();
    root_ignore.insert(r1.clone());
    let root_opts = BlameOptions {
        ignore_revs: root_ignore,
        ..BlameOptions::default()
    };
    let root_runs = blame_dag_runs_with_options(
        &store,
        &mut change_cache,
        &mut tree_cache,
        &mut blob_cache,
        &r1,
        BlamePath {
            names: &names,
            folding: crate::wc::portable::NameFolding::default(),
        },
        0..7,
        root_opts,
    )
    .unwrap();
    assert_eq!(root_runs.runs().len(), 1);
    assert_eq!(root_runs.revs()[root_runs.runs()[0].rev_idx], r1);
}
