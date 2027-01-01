use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{self};
use pqvcs_cli_git::git::index::ResetTarget;
use pqvcs_cli_git::git::objects::CatFile;
use pqvcs_cli_git::git::refs::{GitState, RefUpdate};
use pqvcs_cli_git::git::sync::retry::{index_retry_delay_ms, INDEX_RETRY_WAIT_HOOK};
use pqvcs_cli_git::git::sync::state::logical_sync_state;
use pqvcs_cli_git::git::MAX_EXPORT_MARKER_BYTES;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use rescue::ensure_rescue;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::ops::test_support::{fixture, init, undo, view, Fixture};
use pqvcs_cli_git::git::attributes::Attributes;
use pqvcs_cli_git::git::binary::test_support::{fake_git, isolate_git_env, real_git, EnvGuard};
use pqvcs_cli_git::git::convert::AttributeScratch;
use pqvcs_cli_git::git::mapping;
use pqvcs_cli_git::git::sync::rescue::RescueTreeImporter;
use pqvcs_cli_git::git::sync::{
    detect_interference, export, export_with_context, fault, filter_updates, head_commit,
    head_matches_plan, load, marker_exists, marker_path, parse_marker, recorded_rescue_base,
    rescue, resume_export, split_df_swap_deletions, store, sync_ref_map, write_marker,
    Interference, Marker, MarkerRescue, PendingIndex, PendingStage,
};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::history::{ChangeId, EntryKind, Tree, TreeEntry};
use std::fs;
use std::sync::{Arc, Mutex};

struct IndexRetryWaitGuard;

impl IndexRetryWaitGuard {
    fn new(hook: impl FnMut(u64) + 'static) -> Self {
        INDEX_RETRY_WAIT_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(hook));
        });
        Self
    }
}

struct Scratch {
    fixture: Fixture,
    _env: EnvGuard,
}

impl Scratch {
    fn new() -> Self {
        let mut env = EnvGuard::new();
        let mut fixture = fixture();
        let home = fixture.repo.dir().join("test-home");
        fs::create_dir(&home).unwrap();
        isolate_git_env(&mut env, &home);
        env.remove("ORD_GIT");
        init(&mut fixture);
        let root = fixture.repo.root();
        let out = real_git(root, &["init", "--template=", "-qb", "main"]);
        assert!(out.status.success(), "git init: {out:?}");
        Git::find(root).unwrap();
        pqvcs_cli_git::git::colocate::colocate(&fixture.repo).unwrap();
        let scratch = Self { fixture, _env: env };
        scratch.git(&["config", "user.name", "Sync Test"]);
        scratch.git(&["config", "user.email", "sync@ord.invalid"]);
        scratch.git(&["config", "core.autocrlf", "false"]);
        scratch
    }

    fn git(&self, args: &[&str]) -> Vec<u8> {
        let out = real_git(self.fixture.repo.root(), args);
        assert!(out.status.success(), "git {args:?}: {out:?}");
        out.stdout
    }

    fn save_empty(&mut self, tag: u8) {
        self.save_tree(tag, &Tree::empty());
    }

    fn save_tree(&mut self, tag: u8, tree: &Tree) -> ObjectId {
        let tree = store(&self.fixture.repo, tree).unwrap();
        let tip = store(
            &self.fixture.repo,
            &Change {
                id: ChangeId([tag; 16]),
                parents: vec![],
                predecessors: vec![],
                tree: tree.clone(),
                description: format!("tip {tag}\n").into_bytes(),
                time: 1_700_000_000_000,
            },
        )
        .unwrap();
        let wc = store(
            &self.fixture.repo,
            &Change {
                id: ChangeId([tag.wrapping_add(100); 16]),
                parents: vec![tip.clone()],
                predecessors: vec![],
                tree,
                description: b"working copy\n".to_vec(),
                time: 1_700_000_000_000,
            },
        )
        .unwrap();
        let view = view(&wc, Some(&tip));
        record(
            &self.fixture.repo,
            &mut self.fixture.idx,
            &self.fixture.device,
            op_type::SAVE,
            &view,
            &[tip, wc],
            None,
        )
        .unwrap()
    }

    fn save_file(&mut self, tag: u8, name: &[u8], data: &[u8]) -> ObjectId {
        let repo = &self.fixture.repo;
        let blob = store_file(
            repo.store(),
            repo.config().hash,
            data,
            &ChunkerParams::default(),
        )
        .unwrap();
        let tree = Tree::new(vec![TreeEntry {
            name: name.to_vec(),
            kind: EntryKind::File,
            target: blob,
        }])
        .unwrap();
        self.save_tree(tag, &tree)
    }

    fn resume(&mut self) -> Result<(), CliError> {
        resume_export(
            &self.fixture.repo,
            &mut self.fixture.idx,
            &self.fixture.device,
        )
    }

    fn git_dir(&self) -> PathBuf {
        self.fixture.repo.root().join(".git")
    }

    fn main(&self) -> Option<String> {
        let out = real_git(
            self.fixture.repo.root(),
            &["rev-parse", "--verify", "-q", "refs/heads/main"],
        );
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).unwrap().trim().to_owned())
    }

    fn export(&mut self) -> Result<(), CliError> {
        let mapping = mapping::load(&self.fixture.repo, &self.fixture.idx).unwrap();
        export(
            &self.fixture.repo,
            &mut self.fixture.idx,
            &self.fixture.device,
            &mapping,
        )
        .map(|_| ())
    }

    fn export_operations(&self) -> usize {
        self.fixture
            .idx
            .ops()
            .iter()
            .filter(|op| op.op_type == op_type::GIT_EXPORT)
            .count()
    }
}

fn remove_marker_line(text: &str, prefix: &str) -> String {
    text.lines()
        .filter(|line| !line.starts_with(prefix))
        .map(|line| format!("{line}\n"))
        .collect()
}

fn assert_marker_rejected(repo: &Repo, bytes: &[u8], error: &str) {
    fs::write(marker_path(repo), bytes).unwrap();
    assert!(
        matches!(
            parse_marker(repo, ObjectFormat::Sha1),
            Err(CliError::GitData(message)) if message == error
        ),
        "marker did not reject with {error}"
    );
}

fn rescue_operations(scratch: &Scratch) -> Vec<ObjectId> {
    scratch
        .fixture
        .idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RESCUE)
        .flat_map(|op| op.created.clone())
        .collect()
}

fn commit_on_ref_in(root: &Path, git_ref: &str, message: &str) -> String {
    let parent_out = real_git(root, &["rev-parse", "--verify", git_ref]);
    assert!(
        parent_out.status.success(),
        "parent rev-parse: {parent_out:?}"
    );
    let parent = String::from_utf8(parent_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let tree_spec = format!("{parent}^{{tree}}");
    let tree_out = real_git(root, &["rev-parse", "--verify", &tree_spec]);
    assert!(tree_out.status.success(), "tree rev-parse: {tree_out:?}");
    let tree = String::from_utf8(tree_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let commit_out = real_git(root, &["commit-tree", &tree, "-p", &parent, "-m", message]);
    assert!(commit_out.status.success(), "commit-tree: {commit_out:?}");
    let commit = String::from_utf8(commit_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let update = real_git(root, &["update-ref", git_ref, &commit]);
    assert!(update.status.success(), "update-ref: {update:?}");
    commit
}

fn commit_on_ref(scratch: &Scratch, git_ref: &str, message: &str) -> String {
    commit_on_ref_in(scratch.fixture.repo.root(), git_ref, message)
}

fn detach_head_in(root: &Path) -> String {
    let head_out = real_git(root, &["rev-parse", "--verify", "HEAD"]);
    assert!(head_out.status.success(), "HEAD rev-parse: {head_out:?}");
    let head = String::from_utf8(head_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let update = real_git(root, &["update-ref", "--no-deref", "HEAD", &head]);
    assert!(update.status.success(), "detach HEAD: {update:?}");
    head
}

fn detach_head_on_unbranched_commit_in(root: &Path, message: &str) -> String {
    let parent_out = real_git(root, &["rev-parse", "--verify", "HEAD"]);
    assert!(
        parent_out.status.success(),
        "parent rev-parse: {parent_out:?}"
    );
    let parent = String::from_utf8(parent_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let tree_spec = format!("{parent}^{{tree}}");
    let tree_out = real_git(root, &["rev-parse", "--verify", &tree_spec]);
    assert!(tree_out.status.success(), "tree rev-parse: {tree_out:?}");
    let tree = String::from_utf8(tree_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let commit_out = real_git(root, &["commit-tree", &tree, "-p", &parent, "-m", message]);
    assert!(commit_out.status.success(), "commit-tree: {commit_out:?}");
    let commit = String::from_utf8(commit_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let update = real_git(root, &["update-ref", "--no-deref", "HEAD", &commit]);
    assert!(update.status.success(), "detach HEAD: {update:?}");
    commit
}

fn import_and_undo(scratch: &mut Scratch) {
    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    let import_op = scratch
        .fixture
        .idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::GIT_IMPORT)
        .unwrap()
        .op_id
        .clone();
    undo(&mut scratch.fixture, &import_op);
}

fn install_race_commits(scratch: &Scratch, limit: usize) -> Arc<Mutex<Vec<String>>> {
    let root = scratch.fixture.repo.root().to_path_buf();
    let commits = Arc::new(Mutex::new(Vec::new()));
    let seen = commits.clone();
    fault::set(move |point| {
        if *point != fault::Point::BeforeRefsTransaction {
            return false;
        }
        let n = seen.lock().unwrap().len().saturating_add(1);
        if n > limit {
            return false;
        }
        let message = format!("race {n}");
        let out = real_git(&root, &["commit", "--allow-empty", "-qm", &message]);
        assert!(out.status.success(), "race commit: {out:?}");
        let id = real_git(&root, &["rev-parse", "HEAD"]);
        assert!(id.status.success(), "race rev-parse: {id:?}");
        seen.lock()
            .unwrap()
            .push(String::from_utf8(id.stdout).unwrap().trim().to_owned());
        false
    });
    commits
}

fn rescued_file(scratch: &Scratch, revision: &ObjectId, name: &[u8]) -> Vec<u8> {
    let repo = &scratch.fixture.repo;
    let change: Change = load(repo, revision).unwrap();
    let tree: Tree = load(repo, &change.tree).unwrap();
    let entry = tree.get(name).expect("rescued path");
    pqvcs_kernel::chunk::read_file(repo.store(), &entry.target).unwrap()
}

fn interrupt_export_at(scratch: &mut Scratch, stop: fault::Point) {
    fault::set(move |point| *point == stop);
    let result = scratch.export();
    fault::clear();
    assert!(result.is_err(), "export should stop at the fault point");
    assert!(marker_path(&scratch.fixture.repo).exists());
}

fn planned_main_commit(scratch: &Scratch) -> GitId {
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let planned: GitSyncRecord = load(&scratch.fixture.repo, &marker.sync).unwrap();
    head_commit(&planned.head, &sync_ref_map(&planned)).expect("planned HEAD commit")
}

fn assert_main_head_at(scratch: &Scratch, expected: &GitId) {
    let hex = format!("{}\n", hex::encode(expected.bytes()));
    assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
    assert_eq!(scratch.git(&["rev-parse", "HEAD"]), hex.as_bytes());
    assert_eq!(
        scratch.git(&["rev-parse", "refs/heads/main"]),
        hex.as_bytes()
    );
}

fn make_marker_legacy(scratch: &Scratch) {
    let path = marker_path(&scratch.fixture.repo);
    let text = fs::read_to_string(&path).unwrap();
    let legacy: String = text
        .lines()
        .filter(|line| {
            !line.starts_with("before-head = ")
                && !line.starts_with("before-head-commit = ")
                && !line.starts_with("before-ref = ")
                && !line.starts_with("before-raw-tag = ")
                && !line.starts_with("planned-raw-tag = ")
        })
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(path, legacy).unwrap();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker.before_head, None);
    assert_eq!(marker.before_head_commit, None);
    assert_eq!(marker.before_refs, None);
    assert_eq!(marker.before_raw_tags, None);
    assert_eq!(marker.planned_raw_tags, None);
}

fn restage_changing_file(root: &Path, generation: usize) {
    fs::write(
        root.join("changing.txt"),
        format!("generation {generation}\n"),
    )
    .unwrap();
    let out = real_git(root, &["add", "changing.txt"]);
    assert!(out.status.success(), "git add: {out:?}");
}

fn collect_object_files(objects_dir: &Path) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let mut stack = vec![objects_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.insert(path);
            }
        }
    }
    out
}

fn git_with_stdin(root: &Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = std::process::Command::new("git")
        .current_dir(root)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out.stdout
}

fn empty_marker(sync: ObjectId) -> Marker {
    Marker {
        workspace: None,
        sync,
        from: None,
        before_head: None,
        before_head_commit: None,
        before_refs: None,
        before_raw_tags: None,
        planned_raw_tags: None,
        index: None,
        rescue: None,
        exported: None,
        operation_cursor: None,
    }
}

fn save_branch_tip(scratch: &mut Scratch, branch: &[u8], tag: u8) {
    let current: View = load(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap();
    let tree = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
    let tip = store(
        &scratch.fixture.repo,
        &Change {
            id: ChangeId([tag; 16]),
            parents: vec![],
            predecessors: vec![],
            tree,
            description: format!("ord tip {tag}\n").into_bytes(),
            time: 1_700_000_000_000,
        },
    )
    .unwrap();
    let wc = store(
        &scratch.fixture.repo,
        &Change {
            id: ChangeId([tag.wrapping_add(100); 16]),
            parents: vec![tip.clone()],
            predecessors: vec![],
            tree: store(&scratch.fixture.repo, &Tree::empty()).unwrap(),
            description: b"working copy\n".to_vec(),
            time: 1_700_000_000_000,
        },
    )
    .unwrap();
    let mut branches: BTreeMap<Vec<u8>, ObjectId> = current.branches().iter().cloned().collect();
    branches.insert(branch.to_vec(), tip.clone());
    let updated = View::new(wc.clone(), branches.into_iter().collect()).unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::SAVE,
        &updated,
        &[tip, wc],
        None,
    )
    .unwrap();
}

fn sync_round_trip(scratch: &mut Scratch) {
    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    scratch.export().unwrap();
}

type TestFileSpec<'a> = (&'a str, &'a [u8]);
type TestDirSpec<'a> = (&'a str, &'a [TestFileSpec<'a>]);

fn build_nested_tree(repo: &Repo, dirs: &[TestDirSpec<'_>]) -> Tree {
    let mut root_entries = Vec::new();
    for (dir_name, files) in dirs {
        let mut dir_entries = Vec::new();
        for (file_name, contents) in *files {
            let target = store_file(
                repo.store(),
                repo.config().hash,
                contents,
                &ChunkerParams::default(),
            )
            .unwrap();
            dir_entries.push(TreeEntry {
                name: file_name.as_bytes().to_vec(),
                kind: EntryKind::File,
                target,
            });
        }
        dir_entries.sort_by(|a, b| a.name.cmp(&b.name));
        let dir_id = store(repo, &Tree::new(dir_entries).unwrap()).unwrap();
        root_entries.push(TreeEntry {
            name: dir_name.as_bytes().to_vec(),
            kind: EntryKind::Directory,
            target: dir_id,
        });
    }
    root_entries.sort_by(|a, b| a.name.cmp(&b.name));
    Tree::new(root_entries).unwrap()
}

fn read_nested_tree_file(repo: &Repo, tree_id: &ObjectId, path: &[&[u8]]) -> Vec<u8> {
    let mut current = tree_id.clone();
    let (last, parents) = path.split_last().expect("non-empty path");
    for dir in parents {
        let tree: Tree = load(repo, &current).unwrap();
        let entry = tree.get(dir).expect("directory entry");
        current = entry.target.clone();
    }
    let tree: Tree = load(repo, &current).unwrap();
    let entry = tree.get(last).expect("file entry");
    pqvcs_kernel::chunk::read_file(repo.store(), &entry.target).unwrap()
}

fn git_write_tree(scratch: &Scratch) -> GitId {
    let hex_id = String::from_utf8(scratch.git(&["write-tree"]))
        .unwrap()
        .trim()
        .to_owned();
    GitId::new(ObjectFormat::Sha1, &hex::decode(hex_id).unwrap()).unwrap()
}

mod annotated_tag_recovery_tests;
mod annotated_tag_rollback_tests;
mod case_fold_tests;
mod context_tests;
mod marker_retry_tests;
mod part_1;
mod part_2;
mod part_3;
mod part_4;
mod pending_export_tests;
mod recovery_baseline_tests;
mod rescue_reuse_tests;
mod tag_demotion_tests;
#[cfg(target_os = "linux")]
mod two_barrier_export_tests;
