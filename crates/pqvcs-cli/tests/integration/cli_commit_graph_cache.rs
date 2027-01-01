//! Integration tests verifying `.ord/commit-graph.cache` persistence,
//! transparent recovery from deletion or corruption, and strict read-only
//! preservation during `--dry-run`, read-only commands, and refused dirty
//! `ord switch`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::commit_graph::{CommitGraphCache, COMMIT_GRAPH_CACHE_FILE};
use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, ok_output as ok, write_work as write, OrdHarness,
};

fn commit_graph_path(ord: &OrdHarness) -> PathBuf {
    ord.work().join(".ord").join(COMMIT_GRAPH_CACHE_FILE)
}

fn snapshot_ord_top_level(ord_dir: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut snap = BTreeMap::new();
    for entry in fs::read_dir(ord_dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lock" || name == "lock.info" || name == "oplog.lock" {
            continue;
        }
        let path = entry.path();
        if path.is_file() {
            snap.insert(name, Some(fs::read(&path).unwrap()));
        } else {
            snap.insert(name, None);
        }
    }
    snap
}

#[test]
fn commit_graph_cache_recovers_transparently_and_never_mutates_on_read_only_or_refused_switch() {
    let ord = OrdHarness::shared("commit-graph-cache-lifecycle");
    init_repo(&ord);

    write(&ord, "a.txt", b"v1\n");
    ok(ord.run_in_process(["save", "-m", "c1"]));
    ok(ord.run_in_process(["tag", "set", "v1"]));

    write(&ord, "a.txt", b"v2\n");
    ok(ord.run_in_process(["save", "-m", "c2"]));
    ok(ord.run_in_process(["branch", "create", "other"]));

    let cache_path = commit_graph_path(&ord);
    assert!(
        cache_path.is_file(),
        "mutating commands must persist .ord/commit-graph.cache"
    );

    // 1. Delete .ord/commit-graph.cache -> read-only status & dry-run must
    //    succeed with no error and must NOT recreate the cache file.
    fs::remove_file(&cache_path).unwrap();
    ok(ord.run_in_process(["status"]));
    assert!(
        !cache_path.exists(),
        "read-only ord status must not recreate deleted .ord/commit-graph.cache"
    );
    ok(ord.run_in_process(["switch", "--dry-run", "other"]));
    assert!(
        !cache_path.exists(),
        "ord switch --dry-run must not recreate deleted .ord/commit-graph.cache"
    );

    // 2. Corrupt .ord/commit-graph.cache -> next mutation succeeds with no
    //    user-visible error and transparently rebuilds a valid cache.
    fs::write(&cache_path, b"CORRUPT_COMMIT_GRAPH_BYTES").unwrap();
    write(&ord, "b.txt", b"v3\n");
    let out = ok(ord.run_in_process(["save", "-m", "c3"]));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .to_ascii_lowercase();
    assert!(
        !combined.contains("corrupt") && !combined.contains("error"),
        "corrupt cache recovery must not surface user-visible error: {combined}"
    );
    assert!(
        cache_path.is_file(),
        "mutating ord save must rebuild .ord/commit-graph.cache after corruption"
    );
    let rebuilt_bytes = fs::read(&cache_path).unwrap();
    assert_ne!(
        rebuilt_bytes, b"CORRUPT_COMMIT_GRAPH_BYTES",
        "rebuilt .ord/commit-graph.cache must replace corrupt bytes"
    );

    // Verify rebuilt cache decodes cleanly.
    let repo = pqvcs_cli_core::repo::Repo::open(&ord.work(), pqvcs_cli_core::repo::LockMode::Read)
        .unwrap();
    let loaded = CommitGraphCache::load(&repo);
    assert!(
        !loaded.is_empty(),
        "rebuilt .ord/commit-graph.cache must load non-empty"
    );
    drop(repo);

    // 3. Refused dirty `ord switch` (without --carry / --discard) must leave
    //    `.ord/` completely untouched, including `.ord/commit-graph.cache`.
    write(&ord, "dirty.txt", b"unsaved edit\n");
    let ord_dir = ord.work().join(".ord");
    let before = snapshot_ord_top_level(&ord_dir);

    let refused = ord.run_in_process(["switch", "other"]);
    assert!(
        !refused.status.success(),
        "dirty switch without --carry or --discard must be refused"
    );
    let after = snapshot_ord_top_level(&ord_dir);
    assert_eq!(
        before, after,
        "refused dirty ord switch must leave .ord/ completely untouched"
    );
}
