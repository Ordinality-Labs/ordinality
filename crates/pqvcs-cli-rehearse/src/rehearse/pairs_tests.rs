use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use super::capped::{CappedStore, DEFAULT_CAP_BYTES};
use super::git_probe::GitAccess;
use super::inventory::Request;
use super::pairs::{
    rehearse_branch_against, rehearse_pair, run_pairs_in_session, scan_pair_paths, PairsRequest,
    Rehearsed,
};
use super::pairs_types::{CandidateState, Completion, PairClass};
use super::paths::changed_paths;
use crate::commands::open_index_read_only;
use crate::git::objects::{tree_body, GitTreeEntry, LooseWriter};
use crate::repo::Repo;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::tree::TreeCache;

struct TempRepo {
    dir: PathBuf,
    repo: Repo,
}

impl TempRepo {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-rehearse-pairs-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let repo = Repo::init(&dir, HashAlgorithm::Sha384, Profile::Default).unwrap();
        Self { dir, repo }
    }

    fn init_git(&self) -> LooseWriter {
        let status = std::process::Command::new("git")
            .args(["init", "--quiet", "--template=", "-b", "main"])
            .current_dir(&self.dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", &self.dir)
            .status()
            .expect("git init");
        assert!(status.success());
        crate::git::colocate::colocate(&self.repo).unwrap();
        LooseWriter::new(self.dir.join(".git").join("objects"), ObjectFormat::Sha1)
    }

    fn write_git_ref(&self, ref_name: &str, commit_hex: &str) {
        let path = self.dir.join(".git").join(ref_name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, format!("{commit_hex}\n")).unwrap();
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn path_set(paths: &[&[u8]]) -> BTreeSet<Vec<u8>> {
    paths.iter().map(|p| p.to_vec()).collect()
}

fn put_file(store: &dyn ObjectStore, hash: HashAlgorithm, bytes: &[u8]) -> ObjectId {
    store_file(store, hash, bytes, &ChunkerParams::default()).unwrap()
}

fn put_tree(store: &dyn ObjectStore, mut entries: Vec<TreeEntry>) -> ObjectId {
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn file_entry(name: &[u8], target: ObjectId) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::File,
        target,
    }
}

fn dir_entry(name: &[u8], target: ObjectId) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Directory,
        target,
    }
}

fn write_git_commit(writer: &LooseWriter, tree_hex: &[u8], parents: &[&str], msg: &str) -> String {
    let mut body = format!("tree {}\n", hex::encode(tree_hex));
    for parent in parents {
        body.push_str(&format!("parent {parent}\n"));
    }
    body.push_str(
        "author Test <test@ord.invalid> 1700000000 +0000\n\
         committer Test <test@ord.invalid> 1700000000 +0000\n\n",
    );
    body.push_str(msg);
    body.push('\n');
    let id = writer
        .write(GitObjectType::Commit, body.as_bytes())
        .unwrap();
    hex::encode(id.bytes())
}

#[test]
fn scan_pair_paths_disjoint_and_empty_sets() {
    assert_eq!(
        scan_pair_paths(&path_set(&[]), &path_set(&[])),
        (vec![], false)
    );
    assert_eq!(
        scan_pair_paths(&path_set(&[b"a.txt"]), &path_set(&[])),
        (vec![], false)
    );
    assert_eq!(
        scan_pair_paths(
            &path_set(&[b"a.txt", b"dir/x.rs"]),
            &path_set(&[b"b.txt", b"dir/y.rs"])
        ),
        (vec![], false)
    );
    // Shared byte prefixes without a `/` separator are not directory collisions.
    assert_eq!(
        scan_pair_paths(
            &path_set(&[b"foo", b"src/lib"]),
            &path_set(&[b"foobar", b"foo-bar", b"foo.txt", b"src/lib.rs"])
        ),
        (vec![], false)
    );
}

#[test]
fn scan_pair_paths_collects_exact_overlaps_sorted() {
    let (shared, _) = scan_pair_paths(
        &path_set(&[b"a.txt", b"c.txt", b"d/e.rs", b"z.txt"]),
        &path_set(&[b"b.txt", b"c.txt", b"d/e.rs", b"y.txt"]),
    );
    assert_eq!(shared, vec!["c.txt".to_owned(), "d/e.rs".to_owned()]);
}

#[test]
fn scan_pair_paths_detects_direct_prefix_collisions_both_directions() {
    let (shared, collision) = scan_pair_paths(&path_set(&[b"foo"]), &path_set(&[b"foo/bar"]));
    assert!(shared.is_empty());
    assert!(collision);

    let (shared, collision) = scan_pair_paths(&path_set(&[b"foo/bar"]), &path_set(&[b"foo"]));
    assert!(shared.is_empty());
    assert!(collision);
}

#[test]
fn scan_pair_paths_detects_prefix_collision_past_ascii_below_slash() {
    // '-' (0x2D) and '.' (0x2E) sort before '/' (0x2F). The scan must not
    // drop "foo" when advancing past "foo-bar" or "foo.txt".
    let (shared, collision) = scan_pair_paths(
        &path_set(&[b"foo"]),
        &path_set(&[b"foo-bar", b"foo.txt", b"foo/baz"]),
    );
    assert!(shared.is_empty());
    assert!(collision);

    // Reverse direction (intervening entries in first set).
    let (shared, collision) = scan_pair_paths(
        &path_set(&[b"foo-bar", b"foo.txt", b"foo/baz"]),
        &path_set(&[b"foo"]),
    );
    assert!(shared.is_empty());
    assert!(collision);

    // Nested live prefixes where the outer prefix collides after the inner one.
    let (shared, collision) =
        scan_pair_paths(&path_set(&[b"a", b"a-b"]), &path_set(&[b"a-b-c", b"a/e"]));
    assert!(shared.is_empty());
    assert!(collision);

    // Nested live prefixes where the inner prefix collides.
    let (shared, collision) =
        scan_pair_paths(&path_set(&[b"a", b"a-b"]), &path_set(&[b"a-b-c", b"a-b/d"]));
    assert!(shared.is_empty());
    assert!(collision);

    // Trailing entries past the prefix range do not false-positive.
    let (shared, collision) = scan_pair_paths(
        &path_set(&[b"foo"]),
        &path_set(&[b"foo-bar", b"foo.txt", b"foo0", b"zzz"]),
    );
    assert!(shared.is_empty());
    assert!(!collision);
}

#[test]
fn rehearse_pair_disjoint_short_circuits_with_zero_overlay_writes() {
    let tmp = TempRepo::new("disjoint-zero-writes");
    let hash = tmp.repo.config().hash;
    let backing = ScanOverlayStore::new(tmp.repo.store(), hash);
    let store = CappedStore::new(&backing, DEFAULT_CAP_BYTES);

    let base_blob = put_file(&store, hash, b"base\n");
    let a_blob = put_file(&store, hash, b"from-a\n");
    let b_blob = put_file(&store, hash, b"from-b\n");

    let base_tree = put_tree(&store, vec![file_entry(b"base.txt", base_blob.clone())]);
    let tree_a = put_tree(
        &store,
        vec![
            file_entry(b"base.txt", base_blob.clone()),
            file_entry(b"only_a.txt", a_blob),
        ],
    );
    let tree_b = put_tree(
        &store,
        vec![
            file_entry(b"base.txt", base_blob),
            file_entry(b"only_b.txt", b_blob),
        ],
    );

    let first = Rehearsed {
        index: 0,
        changed: changed_paths(&store, &base_tree, &tree_a).unwrap(),
        tree: tree_a,
    };
    let second = Rehearsed {
        index: 1,
        changed: changed_paths(&store, &base_tree, &tree_b).unwrap(),
        tree: tree_b,
    };

    let mut cache = TreeCache::new(&store);
    let used_before = store.used_bytes();
    let row = rehearse_pair(&store, &mut cache, &tmp.repo, &base_tree, &first, &second).unwrap();
    let used_after = store.used_bytes();

    assert_eq!(row.a, 0);
    assert_eq!(row.b, 1);
    assert_eq!(row.class, PairClass::CleanDisjoint);
    assert!(row.shared_paths.is_empty());
    assert!(row.conflicts.is_empty());
    assert!(row.error.is_none());
    assert_eq!(
        used_after, used_before,
        "disjoint pair rehearsal must write zero new bytes to CappedStore"
    );
}

#[test]
fn rehearse_pair_prefix_collision_bypasses_fast_path_and_reports_kind_mismatch() {
    let tmp = TempRepo::new("prefix-kind-mismatch");
    let hash = tmp.repo.config().hash;
    let backing = ScanOverlayStore::new(tmp.repo.store(), hash);
    let store = CappedStore::new(&backing, DEFAULT_CAP_BYTES);

    // Base has directory `foo/old.txt`.
    let old_blob = put_file(&store, hash, b"old\n");
    let base_foo_dir = put_tree(&store, vec![file_entry(b"old.txt", old_blob.clone())]);
    let base_tree = put_tree(&store, vec![dir_entry(b"foo", base_foo_dir)]);

    // Candidate A replaces directory `foo` with a regular file `foo`.
    let file_foo_blob = put_file(&store, hash, b"i am a file\n");
    let tree_a = put_tree(&store, vec![file_entry(b"foo", file_foo_blob)]);

    // Candidate B keeps `foo/old.txt` and adds `foo/bar`.
    let bar_blob = put_file(&store, hash, b"bar\n");
    let b_foo_dir = put_tree(
        &store,
        vec![
            file_entry(b"bar", bar_blob),
            file_entry(b"old.txt", old_blob),
        ],
    );
    let tree_b = put_tree(&store, vec![dir_entry(b"foo", b_foo_dir)]);

    let first = Rehearsed {
        index: 0,
        changed: changed_paths(&store, &base_tree, &tree_a).unwrap(),
        tree: tree_a,
    };
    let second = Rehearsed {
        index: 1,
        changed: changed_paths(&store, &base_tree, &tree_b).unwrap(),
        tree: tree_b,
    };
    assert!(first.changed.is_disjoint(&second.changed));

    let mut cache = TreeCache::new(&store);
    let row = rehearse_pair(&store, &mut cache, &tmp.repo, &base_tree, &first, &second).unwrap();
    assert_eq!(row.class, PairClass::Conflict);
    assert!(row.shared_paths.is_empty());
    assert_eq!(row.conflicts.len(), 1);
    assert_eq!(row.conflicts[0].path, "foo");
    assert_eq!(row.conflicts[0].kind, "kind-mismatch");

    // Symmetric order (directory side first, file side second).
    let row_rev =
        rehearse_pair(&store, &mut cache, &tmp.repo, &base_tree, &second, &first).unwrap();
    assert_eq!(row_rev.class, PairClass::Conflict);
    assert!(row_rev.shared_paths.is_empty());
    assert_eq!(row_rev.conflicts.len(), 1);
    assert_eq!(row_rev.conflicts[0].path, "foo");
    assert_eq!(row_rev.conflicts[0].kind, "kind-mismatch");
}

#[test]
fn rehearse_pair_prefix_collision_add_file_vs_add_dir_reports_conflict() {
    let tmp = TempRepo::new("prefix-add-add");
    let hash = tmp.repo.config().hash;
    let backing = ScanOverlayStore::new(tmp.repo.store(), hash);
    let store = CappedStore::new(&backing, DEFAULT_CAP_BYTES);

    let base_blob = put_file(&store, hash, b"base\n");
    let base_tree = put_tree(&store, vec![file_entry(b"base.txt", base_blob.clone())]);

    let file_foo = put_file(&store, hash, b"file foo\n");
    let tree_a = put_tree(
        &store,
        vec![
            file_entry(b"base.txt", base_blob.clone()),
            file_entry(b"foo", file_foo),
        ],
    );

    let bar_blob = put_file(&store, hash, b"bar\n");
    let foo_dir = put_tree(&store, vec![file_entry(b"bar", bar_blob)]);
    let tree_b = put_tree(
        &store,
        vec![
            file_entry(b"base.txt", base_blob),
            dir_entry(b"foo", foo_dir),
        ],
    );

    let first = Rehearsed {
        index: 0,
        changed: changed_paths(&store, &base_tree, &tree_a).unwrap(),
        tree: tree_a,
    };
    let second = Rehearsed {
        index: 1,
        changed: changed_paths(&store, &base_tree, &tree_b).unwrap(),
        tree: tree_b,
    };

    let mut cache = TreeCache::new(&store);
    let row = rehearse_pair(&store, &mut cache, &tmp.repo, &base_tree, &first, &second).unwrap();
    assert_eq!(row.class, PairClass::Conflict);
    assert!(row.shared_paths.is_empty());
    assert_eq!(row.conflicts.len(), 1);
    assert_eq!(row.conflicts[0].path, "foo");
}

#[test]
fn rehearse_pair_preserves_clean_overlap_and_content_conflict() {
    let tmp = TempRepo::new("overlap-and-conflict");
    let hash = tmp.repo.config().hash;
    let backing = ScanOverlayStore::new(tmp.repo.store(), hash);
    let store = CappedStore::new(&backing, DEFAULT_CAP_BYTES);

    let base_content = b"line 1\nline 2\nline 3\nline 4\nline 5\nline 6\n";
    let a_content = b"line 1 edited\nline 2\nline 3\nline 4\nline 5\nline 6\n";
    let b_clean_content = b"line 1\nline 2\nline 3\nline 4\nline 5\nline 6 edited\n";
    let b_conflict_content = b"line 1 conflict\nline 2\nline 3\nline 4\nline 5\nline 6\n";

    let base_tree = put_tree(
        &store,
        vec![file_entry(
            b"shared.txt",
            put_file(&store, hash, base_content),
        )],
    );
    let tree_a = put_tree(
        &store,
        vec![file_entry(b"shared.txt", put_file(&store, hash, a_content))],
    );
    let tree_b_clean = put_tree(
        &store,
        vec![file_entry(
            b"shared.txt",
            put_file(&store, hash, b_clean_content),
        )],
    );
    let tree_b_conflict = put_tree(
        &store,
        vec![file_entry(
            b"shared.txt",
            put_file(&store, hash, b_conflict_content),
        )],
    );

    let cand_a = Rehearsed {
        index: 0,
        changed: changed_paths(&store, &base_tree, &tree_a).unwrap(),
        tree: tree_a,
    };
    let cand_b_clean = Rehearsed {
        index: 1,
        changed: changed_paths(&store, &base_tree, &tree_b_clean).unwrap(),
        tree: tree_b_clean,
    };
    let cand_b_conflict = Rehearsed {
        index: 2,
        changed: changed_paths(&store, &base_tree, &tree_b_conflict).unwrap(),
        tree: tree_b_conflict,
    };

    let mut cache = TreeCache::new(&store);
    let clean = rehearse_pair(
        &store,
        &mut cache,
        &tmp.repo,
        &base_tree,
        &cand_a,
        &cand_b_clean,
    )
    .unwrap();
    assert_eq!(clean.class, PairClass::CleanOverlap);
    assert_eq!(clean.shared_paths, vec!["shared.txt".to_owned()]);
    assert!(clean.conflicts.is_empty());

    let conflict = rehearse_pair(
        &store,
        &mut cache,
        &tmp.repo,
        &base_tree,
        &cand_a,
        &cand_b_conflict,
    )
    .unwrap();
    assert_eq!(conflict.class, PairClass::Conflict);
    assert_eq!(conflict.shared_paths, vec!["shared.txt".to_owned()]);
    assert_eq!(conflict.conflicts.len(), 1);
    assert_eq!(conflict.conflicts[0].path, "shared.txt");
    assert_eq!(conflict.conflicts[0].kind, "content");
}

#[test]
fn many_disjoint_candidates_complete_without_hitting_tight_overlay_cap() {
    let tmp = TempRepo::new("many-disjoint-stress");
    let writer = tmp.init_git();

    let base_blob = writer.write(GitObjectType::Blob, b"base\n").unwrap();
    let base_tree_body = tree_body(&[GitTreeEntry {
        mode: 0o100644,
        name: b"base.txt".to_vec(),
        id: base_blob.clone(),
    }])
    .unwrap();
    let base_tree_id = writer.write(GitObjectType::Tree, &base_tree_body).unwrap();
    let base_commit = write_git_commit(&writer, base_tree_id.bytes(), &[], "base");

    const CANDIDATES: usize = 64;
    let mut branch_refs = Vec::with_capacity(CANDIDATES);
    for i in 0..CANDIDATES {
        let filename = format!("branch_{i:02}.txt");
        let content = format!("content for branch {i}\n");
        let blob = writer
            .write(GitObjectType::Blob, content.as_bytes())
            .unwrap();
        let tree_bytes = tree_body(&[
            GitTreeEntry {
                mode: 0o100644,
                name: b"base.txt".to_vec(),
                id: base_blob.clone(),
            },
            GitTreeEntry {
                mode: 0o100644,
                name: filename.into_bytes(),
                id: blob,
            },
        ])
        .unwrap();
        let tree_id = writer.write(GitObjectType::Tree, &tree_bytes).unwrap();
        let commit = write_git_commit(
            &writer,
            tree_id.bytes(),
            &[&base_commit],
            &format!("branch {i}"),
        );
        let ref_name = format!("refs/heads/b{i:02}");
        tmp.write_git_ref(&ref_name, &commit);
        branch_refs.push(ref_name);
    }
    writer.flush().unwrap();

    let idx = open_index_read_only(&tmp.repo).unwrap();
    let git = GitAccess::open(&tmp.repo);

    // First run with a generous cap to measure the exact integration footprint.
    let request_measure = PairsRequest {
        candidates: Request {
            explicit: Vec::new(),
            github: None,
            forge_candidates: None,
            limit: CANDIDATES,
        },
        base: Some(base_commit.clone()),
        cap_bytes: DEFAULT_CAP_BYTES,
    };
    let backing_measure = ScanOverlayStore::new(tmp.repo.store(), tmp.repo.config().hash);
    let store_measure = CappedStore::new(&backing_measure, DEFAULT_CAP_BYTES);
    let mut cache_measure = TreeCache::new(&store_measure);
    let session_measure = run_pairs_in_session(
        &tmp.repo,
        &idx,
        &git,
        &store_measure,
        &mut cache_measure,
        &request_measure,
    )
    .unwrap();
    let integration_bytes = store_measure.used_bytes();
    assert_eq!(session_measure.rehearsal.completion, Completion::Complete);
    assert_eq!(
        session_measure.rehearsal.pairs.len(),
        CANDIDATES * (CANDIDATES - 1) / 2
    );

    // Now run with `cap_bytes == integration_bytes` (zero slack for pair merges!).
    // Without the disjoint short-circuit, 2,016 tree merges would write new
    // merged root trees into the overlay and immediately trip `cap_reached()`.
    let request_tight = PairsRequest {
        cap_bytes: integration_bytes,
        ..request_measure
    };
    let backing_tight = ScanOverlayStore::new(tmp.repo.store(), tmp.repo.config().hash);
    let store_tight = CappedStore::new(&backing_tight, integration_bytes);
    let mut cache_tight = TreeCache::new(&store_tight);
    let session_tight = run_pairs_in_session(
        &tmp.repo,
        &idx,
        &git,
        &store_tight,
        &mut cache_tight,
        &request_tight,
    )
    .unwrap();

    assert!(!store_tight.cap_reached());
    assert_eq!(session_tight.rehearsal.completion, Completion::Complete);
    assert_eq!(session_tight.rehearsal.pairs.len(), 2016);
    assert!(session_tight
        .rehearsal
        .pairs
        .iter()
        .all(|pair| pair.class == PairClass::CleanDisjoint && pair.shared_paths.is_empty()));

    // Also verify `rehearse_branch_against` completes within the same tight cap.
    let report = rehearse_branch_against(
        &tmp.repo,
        &idx,
        &base_commit,
        &branch_refs[0],
        &branch_refs[1..],
        integration_bytes,
    )
    .unwrap();
    assert_eq!(report.completion, Completion::Complete);
    assert_eq!(report.head_state, CandidateState::Rehearsed);
    assert_eq!(report.siblings.len(), CANDIDATES - 1);
    assert!(report
        .siblings
        .iter()
        .all(|row| row.pair_class == Some(PairClass::CleanDisjoint)));
}

#[test]
fn rehearse_never_creates_or_mutates_commit_graph_cache() {
    use pqvcs_cli_core::commit_graph::CommitGraphCache;
    use pqvcs_cli_core::keys::Signer;
    use pqvcs_kernel::crypto::keys::KeyPair;
    use pqvcs_kernel::history::{Change, ChangeId, View};
    use pqvcs_kernel::record::op_type;

    let tmp = TempRepo::new("ro-commit-graph");
    let store = tmp.repo.store();
    let hash = tmp.repo.config().hash;

    let base_tree = put_tree(
        store,
        vec![file_entry(b"base.txt", put_file(store, hash, b"base\n"))],
    );
    let base_rev = store
        .put(
            &Change {
                id: ChangeId([1u8; 16]),
                parents: Vec::new(),
                predecessors: Vec::new(),
                tree: base_tree,
                description: b"base".to_vec(),
                time: 1,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    let a_tree = put_tree(
        store,
        vec![
            file_entry(b"base.txt", put_file(store, hash, b"base\n")),
            file_entry(b"a.txt", put_file(store, hash, b"a\n")),
        ],
    );
    let a_rev = store
        .put(
            &Change {
                id: ChangeId([2u8; 16]),
                parents: vec![base_rev.clone()],
                predecessors: Vec::new(),
                tree: a_tree,
                description: b"branch-a".to_vec(),
                time: 2,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    let b_tree = put_tree(
        store,
        vec![
            file_entry(b"base.txt", put_file(store, hash, b"base\n")),
            file_entry(b"b.txt", put_file(store, hash, b"b\n")),
        ],
    );
    let b_rev = store
        .put(
            &Change {
                id: ChangeId([3u8; 16]),
                parents: vec![base_rev.clone()],
                predecessors: Vec::new(),
                tree: b_tree,
                description: b"branch-b".to_vec(),
                time: 3,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    let (mut idx, _) = crate::ops::OpIndex::open(&tmp.repo).unwrap();
    let device = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    let init_view = View::new(base_rev.clone(), Vec::new()).unwrap();
    crate::ops::record(
        &tmp.repo,
        &mut idx,
        &device,
        op_type::INIT,
        &init_view,
        std::slice::from_ref(&base_rev),
        None,
    )
    .unwrap();
    let view = View::new(
        base_rev.clone(),
        vec![
            (b"main".to_vec(), base_rev.clone()),
            (b"feat-a".to_vec(), a_rev.clone()),
            (b"feat-b".to_vec(), b_rev.clone()),
        ],
    )
    .unwrap();
    crate::ops::record(
        &tmp.repo,
        &mut idx,
        &device,
        op_type::BRANCH,
        &view,
        &[],
        None,
    )
    .unwrap();

    let cache_path = CommitGraphCache::path(&tmp.repo);
    let _ = fs::remove_file(&cache_path);
    assert!(!cache_path.exists());

    let req = PairsRequest {
        candidates: Request {
            explicit: Vec::new(),
            github: None,
            forge_candidates: None,
            limit: 16,
        },
        base: Some("main".to_owned()),
        cap_bytes: DEFAULT_CAP_BYTES,
    };

    // 1. When `.ord/commit-graph.cache` is absent, `rehearse` must not create it.
    let res1 = super::pairs::rehearse(&tmp.repo, &req).unwrap();
    assert_eq!(res1.completion, Completion::Complete);
    assert!(!res1.pairs.is_empty());
    assert!(res1
        .pairs
        .iter()
        .all(|pair| pair.class == PairClass::CleanDisjoint));
    assert!(
        !cache_path.exists(),
        "read-only rehearse must not create .ord/commit-graph.cache"
    );

    // 2. When `.ord/commit-graph.cache` exists (partial: only base_rev indexed),
    //    `rehearse` must ingest feat-a/feat-b in memory only and never mutate the file.
    let mut partial = CommitGraphCache::new(tmp.repo.config().repository, hash);
    partial.ingest_revisions(store, [&base_rev], None).unwrap();
    partial.save(&tmp.repo);
    let before_bytes = fs::read(&cache_path).unwrap();

    let res2 = super::pairs::rehearse(&tmp.repo, &req).unwrap();
    assert_eq!(res2.completion, Completion::Complete);
    assert_eq!(res2.pairs.len(), res1.pairs.len());
    assert!(res2
        .pairs
        .iter()
        .all(|pair| pair.class == PairClass::CleanDisjoint));
    let after_bytes = fs::read(&cache_path).unwrap();
    assert_eq!(
        before_bytes, after_bytes,
        "read-only rehearse must not mutate .ord/commit-graph.cache"
    );
}
