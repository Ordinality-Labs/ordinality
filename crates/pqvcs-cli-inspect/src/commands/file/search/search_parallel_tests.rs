use std::fs;
use std::path::Path;

use pqvcs_cli_runtime::run_context::OutputBuffer;
use pqvcs_cli_runtime::term::{ColorChoice, Presentation, Verbosity};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{
    search_with_workers_for_test, SearchDispatchStats, PARALLEL_SEARCH_THRESHOLD, SEARCH_BATCH_SIZE,
};
use crate::commands::file::FileSearchArgs;
use crate::commands::RunContext;
use crate::error::CliError;
use crate::ops::record;
use crate::ops::test_support::{fixture, init, Fixture};

fn put_blob(f: &Fixture, content: &[u8]) -> ObjectId {
    store_file(
        f.repo.store(),
        HashAlgorithm::Sha384,
        content,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn put_tree(f: &Fixture, entries: &[(Vec<u8>, EntryKind, ObjectId)]) -> ObjectId {
    let mut tree_entries: Vec<TreeEntry> = entries
        .iter()
        .map(|(name, kind, target)| TreeEntry {
            name: name.clone(),
            kind: *kind,
            target: target.clone(),
        })
        .collect();
    tree_entries.sort_by(|a, b| a.name.cmp(&b.name));
    let tree = Tree::new(tree_entries).unwrap();
    f.repo.store().put(&tree.encode().unwrap()).unwrap()
}

fn commit_tree(f: &mut Fixture, tree: ObjectId, desc: &[u8]) -> ObjectId {
    let store = f.repo.store();
    let cur_view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![cur_view.default_working_copy().clone()],
        predecessors: vec![],
        tree,
        description: desc.to_vec(),
        time: 1_700_000_000_000,
    };
    let rev_id = store.put(&change.encode().unwrap()).unwrap();
    let view = cur_view
        .with_workspace_revision(View::DEFAULT_WORKSPACE, rev_id.clone())
        .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view,
        std::slice::from_ref(&rev_id),
        None,
    )
    .unwrap();
    rev_id
}

fn run_search_captured(
    root: &Path,
    args: &FileSearchArgs,
    presentation: Presentation,
    max_workers: usize,
) -> Result<(Vec<u8>, Vec<u8>, SearchDispatchStats), CliError> {
    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let ctx = RunContext::resolve_from(root, &[], None)
        .unwrap()
        .with_presentation(presentation)
        .with_output_buffers(stdout.clone(), stderr.clone());
    let stats = search_with_workers_for_test(args, &ctx, max_workers)?;
    Ok((stdout.take_bytes(), stderr.take_bytes(), stats))
}

fn base_args(pattern: &str, revision: Option<&str>) -> FileSearchArgs {
    FileSearchArgs {
        revision: revision.map(str::to_owned),
        fixed_strings: false,
        ignore_case: false,
        context: None,
        after_context: None,
        before_context: None,
        files_with_matches: false,
        count: false,
        pattern: pattern.to_owned(),
        paths: Vec::new(),
    }
}

#[test]
fn parallel_search_dispatches_batches_only_above_threshold_and_multi_worker() {
    let mut f = fixture();
    init(&mut f);

    // 1) Below threshold: even with 4 workers, runs inline (0 parallel batches).
    let mut small_entries = Vec::new();
    for i in 0..(PARALLEL_SEARCH_THRESHOLD - 1) {
        let content = format!("alpha line {i}\nneedle-{i}\nomega\n");
        let id = put_blob(&f, content.as_bytes());
        small_entries.push((
            format!("small_{i:03}.txt").into_bytes(),
            EntryKind::File,
            id,
        ));
    }
    let small_tree = put_tree(&f, &small_entries);
    let small_rev = commit_tree(&mut f, small_tree, b"small");
    let small_rev_hex = hex::encode(small_rev.digest());

    // 2) Above threshold (spanning 2 batches of SEARCH_BATCH_SIZE):
    //    workers = 1 stays inline, workers = 4 dispatches 2 parallel batches.
    let total_files = SEARCH_BATCH_SIZE + 16;
    let mut large_entries = Vec::with_capacity(total_files);
    for i in 0..total_files {
        let content = format!("header {i}\nneedle-{i}\nfooter\n");
        let id = put_blob(&f, content.as_bytes());
        large_entries.push((format!("file_{i:03}.txt").into_bytes(), EntryKind::File, id));
    }
    let large_tree = put_tree(&f, &large_entries);
    let large_rev = commit_tree(&mut f, large_tree, b"large");
    let large_rev_hex = hex::encode(large_rev.digest());

    // Release the Fixture's write lock so read-only `ord file search` can open the repo.
    let root = f.repo.root().to_path_buf();
    let _dir = f._dir;
    drop(f.idx);
    drop(f.repo);

    let args = base_args("needle", Some(&small_rev_hex));
    let (out_1, err_1, stats_1) =
        run_search_captured(&root, &args, Presentation::plain(), 1).unwrap();
    let (out_4, err_4, stats_4) =
        run_search_captured(&root, &args, Presentation::plain(), 4).unwrap();
    assert_eq!(stats_1.parallel_batches_dispatched, 0);
    assert_eq!(stats_4.parallel_batches_dispatched, 0);
    assert_eq!(out_1, out_4);
    assert_eq!(err_1, err_4);

    let args = base_args("needle", Some(&large_rev_hex));
    let (out_1, err_1, stats_1) =
        run_search_captured(&root, &args, Presentation::plain(), 1).unwrap();
    let (out_4, err_4, stats_4) =
        run_search_captured(&root, &args, Presentation::plain(), 4).unwrap();
    assert_eq!(stats_1.parallel_batches_dispatched, 0);
    assert_eq!(
        stats_4.parallel_batches_dispatched, 2,
        "expected parallel batch dispatch for {total_files} files with 4 workers"
    );
    assert_eq!(out_1, out_4);
    assert_eq!(err_1, err_4);
}

#[test]
fn parallel_search_matches_single_worker_byte_for_byte_across_all_modes_and_dirty_spilled_wc() {
    let mut f = fixture();
    init(&mut f);

    let total_text_files = SEARCH_BATCH_SIZE + 20;
    let mut entries = Vec::with_capacity(total_text_files + 4);

    for i in 0..total_text_files {
        let name = format!("f_{i:03}.txt");
        let content = if i % 3 == 0 {
            format!(
                "ctx-a {i}\nctx-b {i}\nMATCH alpha-{i}\nctx-c {i}\nctx-d {i}\nctx-e {i}\nMATCH beta-{i}\nctx-f {i}\n"
            )
        } else if i % 3 == 1 {
            format!("plain line {i}\nno hits here\n")
        } else {
            format!("pre {i}\nmatch gamma-{i}\npost {i}\n")
        };
        let id = put_blob(&f, content.as_bytes());
        let kind = if i % 10 == 0 {
            EntryKind::Executable
        } else {
            EntryKind::File
        };
        entries.push((name.as_bytes().to_vec(), kind, id));
        fs::write(f.repo.root().join(&name), content.as_bytes()).unwrap();
    }

    // Add a binary file that would match if not sniffed as binary.
    let mut binary_data = b"MATCH binary\x00payload\n".to_vec();
    binary_data.extend_from_slice(&vec![b'x'; 256]);
    let bin_id = put_blob(&f, &binary_data);
    entries.push((b"binary.bin".to_vec(), EntryKind::File, bin_id));
    fs::write(f.repo.root().join("binary.bin"), &binary_data).unwrap();

    // Add a conflicted entry (also write conflict markers on disk so `@` keeps it conflicted).
    let base_blob = put_blob(&f, b"MATCH base\n");
    let left_blob = put_blob(&f, b"MATCH left\n");
    let right_blob = put_blob(&f, b"MATCH right\n");
    let conflict = Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, base_blob),
        current: ConflictSide::entry(EntryKind::File, left_blob),
        other: ConflictSide::entry(EntryKind::File, right_blob),
    };
    let conflict_id = f.repo.store().put(&conflict.encode().unwrap()).unwrap();
    entries.push((b"conflicted.txt".to_vec(), EntryKind::Conflict, conflict_id));
    fs::write(
        f.repo.root().join("conflicted.txt"),
        b"<<<<<<< current\nMATCH left\n=======\nMATCH right\n>>>>>>> other\n",
    )
    .unwrap();

    let tree = put_tree(&f, &entries);
    let committed_rev = commit_tree(&mut f, tree, b"seed");
    let committed_rev_hex = hex::encode(committed_rev.digest());

    // Add dirty working-copy edits:
    // 1) Small in-memory edit (staged in overlay RAM).
    fs::write(
        f.repo.root().join("f_001.txt"),
        b"dirty-before\nMATCH dirty-in-memory\ndirty-after\n",
    )
    .unwrap();
    // 2) Large unsaved edits totaling > 2.5 MiB so ScanOverlayStore spills past
    //    its 2 MiB DEFAULT_MEMORY_BUDGET_BYTES into a temporary spill directory.
    let filler = "z".repeat(120);
    for spill_idx in 0..5usize {
        let mut big = String::with_capacity(600 * 1024);
        big.push_str(&format!("spilled-header-{spill_idx}\n"));
        for line_idx in 0..4_500usize {
            big.push_str(&format!("pad-{spill_idx}-{line_idx}-{filler}\n"));
        }
        big.push_str(&format!("MATCH dirty-spilled-{spill_idx}\n"));
        big.push_str("spilled-footer\n");
        fs::write(
            f.repo.root().join(format!("dirty_spill_{spill_idx}.txt")),
            &big,
        )
        .unwrap();
    }

    let colored = Presentation::resolve(ColorChoice::Always, true, None, false, Verbosity::Normal);

    let modes: Vec<(&str, FileSearchArgs, Presentation)> = vec![
        (
            "json-committed",
            base_args("MATCH", Some(&committed_rev_hex)),
            Presentation::json(),
        ),
        (
            "human-committed",
            base_args("MATCH", Some(&committed_rev_hex)),
            Presentation::plain(),
        ),
        (
            "json-dirty-wc",
            base_args("MATCH", None),
            Presentation::json(),
        ),
        (
            "human-plain-dirty",
            base_args("MATCH", None),
            Presentation::plain(),
        ),
        ("human-colored-dirty", base_args("MATCH", None), colored),
        (
            "context-C2-dirty",
            FileSearchArgs {
                context: Some(2),
                ..base_args("MATCH", None)
            },
            Presentation::plain(),
        ),
        (
            "context-A1-dirty",
            FileSearchArgs {
                after_context: Some(1),
                ..base_args("MATCH", None)
            },
            Presentation::plain(),
        ),
        (
            "context-B1-dirty",
            FileSearchArgs {
                before_context: Some(1),
                ..base_args("MATCH", None)
            },
            Presentation::plain(),
        ),
        (
            "files-with-matches-dirty",
            FileSearchArgs {
                files_with_matches: true,
                ..base_args("MATCH", None)
            },
            Presentation::plain(),
        ),
        (
            "count-dirty",
            FileSearchArgs {
                count: true,
                ..base_args("MATCH", None)
            },
            Presentation::plain(),
        ),
        (
            "fixed-ignore-case-dirty",
            FileSearchArgs {
                fixed_strings: true,
                ignore_case: true,
                ..base_args("match", None)
            },
            Presentation::plain(),
        ),
    ];

    // Release the Fixture's write lock so read-only `ord file search` can open the repo.
    let root = f.repo.root().to_path_buf();
    let _dir = f._dir;
    drop(f.idx);
    drop(f.repo);

    for (label, args, pres) in modes {
        let (out_1, err_1, stats_1) = run_search_captured(&root, &args, pres, 1).unwrap();
        let (out_4, err_4, stats_4) = run_search_captured(&root, &args, pres, 4).unwrap();
        assert_eq!(
            stats_1.parallel_batches_dispatched, 0,
            "{label}: 1 worker must stay inline"
        );
        assert!(
            stats_4.parallel_batches_dispatched >= 2,
            "{label}: 4 workers must dispatch parallel batches"
        );
        assert_eq!(
            out_1, out_4,
            "{label}: stdout mismatch between 1 and 4 workers"
        );
        assert_eq!(
            err_1, err_4,
            "{label}: stderr mismatch between 1 and 4 workers"
        );

        let out_str = String::from_utf8_lossy(&out_4);
        assert!(
            !out_str.contains("binary.bin"),
            "{label}: binary file must be skipped"
        );
        if args.revision.is_none() {
            assert!(
                out_str.contains("f_001.txt"),
                "{label}: in-memory dirty edit should match"
            );
            assert!(
                out_str.contains("dirty_spill_4.txt"),
                "{label}: spilled dirty edit should match"
            );
        } else {
            let err_str = String::from_utf8_lossy(&err_4);
            assert!(
                err_str.contains("skipping conflicted path conflicted.txt"),
                "{label}: conflicted path warning missing: {err_str:?}"
            );
        }
    }
}

#[test]
fn parallel_search_reports_lowest_index_error_deterministically() {
    let mut f = fixture();
    init(&mut f);

    let total_files = SEARCH_BATCH_SIZE + 8;
    let mut entries = Vec::with_capacity(total_files);
    let mut ids = Vec::with_capacity(total_files);
    for i in 0..total_files {
        let content = format!("unique-payload-{i}\nMATCH\n");
        let id = put_blob(&f, content.as_bytes());
        ids.push(id.clone());
        entries.push((format!("err_{i:03}.txt").into_bytes(), EntryKind::File, id));
    }
    let tree = put_tree(&f, &entries);
    let rev = commit_tree(&mut f, tree, b"errors");
    let rev_hex = hex::encode(rev.digest());

    // Delete two loose objects inside the first batch (indices 5 and 40).
    let low_id = &ids[5];
    let high_id = &ids[40];
    fs::remove_file(f.repo.store().object_path(low_id)).unwrap();
    fs::remove_file(f.repo.store().object_path(high_id)).unwrap();

    let root = f.repo.root().to_path_buf();
    let _dir = f._dir;
    drop(f.idx);
    drop(f.repo);

    let args = base_args("MATCH", Some(&rev_hex));
    let err_1 = run_search_captured(&root, &args, Presentation::plain(), 1).unwrap_err();
    let err_4 = run_search_captured(&root, &args, Presentation::plain(), 4).unwrap_err();

    match (&err_1, &err_4) {
        (
            CliError::Kernel(KernelError::NotFound(id1)),
            CliError::Kernel(KernelError::NotFound(id4)),
        ) => {
            assert_eq!(id1, low_id, "single-worker must report lowest missing id");
            assert_eq!(id4, low_id, "parallel search must report lowest missing id");
        }
        _ => panic!("expected NotFound errors, got err_1={err_1:?}, err_4={err_4:?}"),
    }
}
