use super::rescue::RescueTreeImporter;
use super::*;
use crate::git::attributes::Attributes;
use crate::git::binary::test_support::{fake_git, isolate_git_env, real_git, EnvGuard};
use crate::git::convert::AttributeScratch;
use crate::git::mapping;
use pqvcs_cli_core::ops::test_support::{fixture, init, undo, view, Fixture};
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
        crate::git::colocate::colocate(&fixture.repo).unwrap();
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
    crate::git::import::import(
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
        })
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(path, legacy).unwrap();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker.before_head, None);
    assert_eq!(marker.before_head_commit, None);
    assert_eq!(marker.before_refs, None);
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

#[test]
fn index_retry_delay_override_parses_valid_values_and_falls_back() {
    assert_eq!(index_retry_delay_ms(200, None), 200);
    assert_eq!(index_retry_delay_ms(200, Some("0")), 0);
    assert_eq!(index_retry_delay_ms(200, Some("15")), 15);
    assert_eq!(index_retry_delay_ms(200, Some("")), 200);
    assert_eq!(index_retry_delay_ms(200, Some("not-a-number")), 200);
}

#[test]
fn first_export_writes_refs_head_index_operation_and_removes_marker() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();

    let head = scratch.git(&["symbolic-ref", "HEAD"]);
    assert_eq!(head, b"refs/heads/main\n");
    let main = scratch.git(&["rev-parse", "--verify", "refs/heads/main"]);
    assert_eq!(main.len(), 41, "sha-1 hex plus newline: {main:?}");
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert_eq!(scratch.export_operations(), 1);
    assert!(!marker_path(&scratch.fixture.repo).exists());
    let last = scratch.fixture.idx.ops().last().unwrap();
    assert_eq!(last.op_type, op_type::GIT_EXPORT);
    assert!(
        last.created.is_empty(),
        "an export normally creates no ord revisions"
    );
}

#[test]
fn ownership_refusal_turns_export_off_without_error_or_refs() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    let _bin_dir =
        crate::git::binary::test_support::TestDir::new_executable("sync-ownership-refusing-git");
    let fake = fake_git(
        _bin_dir.path(),
        "ownership-refusing-git",
        "#!/bin/sh\nfor arg in \"$@\"; do\n    if [ \"$arg\" = version ]; then\n        echo 'git version 2.40.0'\n        exit 0\n    fi\n    if [ \"$arg\" = rev-parse ]; then\n        echo 'fatal: detected dubious ownership' >&2\n        exit 128\n    fi\ndone\nexit 0\n",
        "@echo off\r\n:scan\r\nif \"%~1\"==\"\" exit /b 0\r\nif \"%~1\"==\"version\" (\r\n  echo git version 2.40.0\r\n  exit /b 0\r\n)\r\nif \"%~1\"==\"rev-parse\" (\r\n  >&2 echo fatal: detected dubious ownership\r\n  exit /b 128\r\n)\r\nshift\r\ngoto scan\r\n",
    );
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &fake);
    let operations = scratch.fixture.idx.ops().len();

    scratch.export().unwrap();

    assert_eq!(scratch.fixture.idx.ops().len(), operations);
    assert_eq!(scratch.main(), None);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn m7_git_publication_lost_acknowledgement_reconciles_without_a_duplicate_export() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    fault::set(|point| matches!(point, fault::Point::OperationRecorded));
    assert!(scratch.export().is_err());
    fault::clear();
    assert!(marker_path(&scratch.fixture.repo).exists());
    assert_eq!(scratch.export_operations(), 1);

    resume_export(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    assert_eq!(scratch.export_operations(), 1);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn marker_round_trips_and_rejects_unknown_keys() {
    let scratch = Scratch::new();
    let sync = ObjectId::of(
        scratch.fixture.repo.config().hash,
        &GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![],
            vec![],
        )
        .unwrap(),
    )
    .unwrap();
    let marker = Marker {
        sync: sync.clone(),
        from: None,
        before_head: Some(HeadState::Detached(
            GitId::new(ObjectFormat::Sha1, &[8; 20]).unwrap(),
        )),
        before_head_commit: Some(Some(GitId::new(ObjectFormat::Sha1, &[8; 20]).unwrap())),
        before_refs: Some(BTreeMap::from([
            (b"refs/heads/main".to_vec(), None),
            (
                b"refs/heads/topic".to_vec(),
                Some(GitId::new(ObjectFormat::Sha1, &[9; 20]).unwrap()),
            ),
        ])),
        index: Some(PendingIndex {
            stage: PendingStage::Reset,
            target: Some(ResetTarget::Commit(
                GitId::new(ObjectFormat::Sha1, &[7; 20]).unwrap(),
            )),
            sparse: vec![b"dir/file".to_vec()],
            staged: Some(GitId::new(ObjectFormat::Sha1, &[8; 20]).unwrap()),
        }),
        rescue: Some(MarkerRescue {
            revision: sync.clone(),
            staged_tree: Some(GitId::new(ObjectFormat::Sha1, &[6; 20]).unwrap()),
        }),
        exported: Some(sync),
        operation_cursor: Some(17),
    };
    write_marker(&scratch.fixture.repo, &marker).unwrap();
    let read = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(read.sync, marker.sync);
    assert_eq!(read.from, None);
    assert_eq!(read.before_head, marker.before_head);
    assert_eq!(read.before_refs, marker.before_refs);
    assert_eq!(read.index, marker.index);
    assert_eq!(read.rescue, marker.rescue);
    assert_eq!(read.exported, marker.exported);
    assert_eq!(read.operation_cursor, Some(17));

    let empty = Marker {
        index: Some(PendingIndex {
            stage: PendingStage::Reset,
            target: Some(ResetTarget::Empty),
            sparse: vec![],
            staged: None,
        }),
        exported: None,
        ..marker.clone()
    };
    write_marker(&scratch.fixture.repo, &empty).unwrap();
    let read = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(read.index, empty.index);
    assert_eq!(read.exported, None);

    let path = marker_path(&scratch.fixture.repo);
    let text = fs::read_to_string(&path).unwrap();
    let legacy: String = text
        .lines()
        .filter(|line| {
            !line.starts_with("before-head = ")
                && !line.starts_with("before-ref = ")
                && !line.starts_with("rescue-tree = ")
        })
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&path, legacy).unwrap();
    let read = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(read.before_head, None, "legacy markers still parse");
    assert_eq!(read.before_refs, None);
    assert_eq!(
        read.rescue
            .as_ref()
            .and_then(|rescue| rescue.staged_tree.as_ref()),
        None
    );
    fs::write(&path, &text).unwrap();

    let path = marker_path(&scratch.fixture.repo);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(b"surprise = no\n");
    fs::write(&path, bytes).unwrap();
    assert!(parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).is_err());
}

#[test]
fn ref_only_interference_keeps_the_exported_head_in_the_baseline() {
    let before = GitId::new(ObjectFormat::Sha1, &[1; 20]).unwrap();
    let exported = GitId::new(ObjectFormat::Sha1, &[2; 20]).unwrap();
    let topic_before = GitId::new(ObjectFormat::Sha1, &[3; 20]).unwrap();
    let topic_now = GitId::new(ObjectFormat::Sha1, &[4; 20]).unwrap();
    let topic = b"refs/heads/topic".to_vec();
    let source = GitState {
        head: HeadState::Detached(before),
        head_commit: None,
        refs: BTreeMap::from([(topic.clone(), topic_before.clone())]),
        raw_tag_oids: BTreeMap::new(),
    };
    let actual = GitState {
        head: HeadState::Detached(exported),
        head_commit: None,
        refs: BTreeMap::from([(topic.clone(), topic_now)]),
        raw_tag_oids: BTreeMap::new(),
    };
    let interference = Interference {
        refs: BTreeSet::from([topic.clone()]),
        head: false,
    };

    let logical = logical_sync_state(Some(&source), &actual, &interference);

    assert_eq!(logical.head, actual.head);
    assert_eq!(logical.refs.get(&topic), Some(&topic_before));
}

#[test]
fn head_interference_rolls_back_an_attached_head_with_its_ref() {
    let before = GitId::new(ObjectFormat::Sha1, &[1; 20]).unwrap();
    let exported = GitId::new(ObjectFormat::Sha1, &[2; 20]).unwrap();
    let main = b"refs/heads/main".to_vec();
    let source = GitState {
        head: HeadState::Attached(main.clone()),
        head_commit: None,
        refs: BTreeMap::from([(main.clone(), before.clone())]),
        raw_tag_oids: BTreeMap::new(),
    };
    let actual = GitState {
        head: HeadState::Detached(before.clone()),
        head_commit: None,
        refs: BTreeMap::from([(main.clone(), exported)]),
        raw_tag_oids: BTreeMap::new(),
    };
    let interference = Interference {
        refs: BTreeSet::new(),
        head: true,
    };

    let logical = logical_sync_state(Some(&source), &actual, &interference);

    assert_eq!(logical.head, HeadState::Attached(main.clone()));
    assert_eq!(logical.refs.get(&main), Some(&before));
}

#[test]
fn marker_parser_rejects_structurally_inconsistent_files() {
    let scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let object = ObjectId::of_encoded(repo.config().hash, b"marker object");
    let git_id = GitId::new(ObjectFormat::Sha1, &[7; 20]).unwrap();
    let marker = Marker {
        sync: object.clone(),
        from: Some(object.clone()),
        before_head: Some(HeadState::Attached(b"refs/heads/main".to_vec())),
        before_head_commit: Some(Some(git_id.clone())),
        before_refs: Some(BTreeMap::from([(
            b"refs/heads/main".to_vec(),
            Some(git_id.clone()),
        )])),
        index: Some(PendingIndex {
            stage: PendingStage::Reset,
            target: Some(ResetTarget::Commit(git_id.clone())),
            sparse: vec![b"dir/file".to_vec()],
            staged: Some(git_id.clone()),
        }),
        rescue: Some(MarkerRescue {
            revision: object,
            staged_tree: Some(git_id),
        }),
        exported: None,
        operation_cursor: None,
    };
    write_marker(repo, &marker).unwrap();
    let path = marker_path(repo);
    let valid = fs::read_to_string(&path).unwrap();

    assert_marker_rejected(repo, b"\xff", "export marker is not UTF-8");
    assert_marker_rejected(
        repo,
        format!("{valid}broken\n").as_bytes(),
        "malformed export marker line",
    );

    let duplicate_ref = format!(
        "{valid}before-ref = {} {}\n",
        hex::encode(b"refs/heads/main"),
        hex::encode([7; 20])
    );
    assert_marker_rejected(repo, duplicate_ref.as_bytes(), "repeated export marker ref");

    let without_before_head = remove_marker_line(&valid, "before-head = ");
    assert_marker_rejected(
        repo,
        without_before_head.as_bytes(),
        "export marker has before-ref without before-head",
    );

    let without_rescue = remove_marker_line(&valid, "rescue = ");
    assert_marker_rejected(
        repo,
        without_rescue.as_bytes(),
        "export marker has rescue-tree without rescue",
    );

    let without_index_pending = remove_marker_line(&valid, "index = pending");
    assert_marker_rejected(
        repo,
        without_index_pending.as_bytes(),
        "export marker has index state without pending",
    );

    let without_stage = remove_marker_line(&valid, "index-stage = ");
    assert_marker_rejected(repo, without_stage.as_bytes(), "pending index has no stage");

    let without_head = remove_marker_line(&valid, "index-head = ");
    assert_marker_rejected(
        repo,
        without_head.as_bytes(),
        "pending index reset has no head",
    );
    let capture_without_head = without_head.replace("index-stage = reset", "index-stage = capture");
    assert_marker_rejected(
        repo,
        capture_without_head.as_bytes(),
        "pending index reset has no head",
    );

    let without_sync = remove_marker_line(&valid, "sync = ");
    assert_marker_rejected(
        repo,
        without_sync.as_bytes(),
        "export marker has no sync record",
    );
    let without_from = remove_marker_line(&valid, "from = ");
    assert_marker_rejected(
        repo,
        without_from.as_bytes(),
        "export marker has no from record",
    );

    let wrong_length = valid.replacen(&hex::encode([7; 20]), "0123", 1);
    assert_marker_rejected(repo, wrong_length.as_bytes(), "export marker Git ID length");

    let empty_ref = valid.replacen(
        &format!("before-ref = {} ", hex::encode(b"refs/heads/main")),
        "before-ref =  ",
        1,
    );
    assert_marker_rejected(
        repo,
        empty_ref.as_bytes(),
        "malformed export marker ref name",
    );
}

#[test]
fn a_ref_moved_before_the_transaction_is_imported_and_the_retry_succeeds() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let raced = install_race_commits(&scratch, 1);

    scratch.export().unwrap();
    fault::clear();

    let raced = raced.lock().unwrap().clone();
    assert_eq!(raced.len(), 1);
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/main/1"]))
            .unwrap()
            .trim(),
        raced[0]
    );
    assert_ne!(scratch.main().as_deref(), Some(raced[0].as_str()));
    assert_eq!(scratch.export_operations(), 2);
}

#[test]
fn successful_ref_transaction_with_detached_head_interference_parks_and_restores() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let before_view: View = load(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap();
    let before_working_copy = before_view.working_copy.clone();

    let root = scratch.fixture.repo.root().to_path_buf();
    let detached = Arc::new(Mutex::new(String::new()));
    let seen = detached.clone();
    fault::set(move |point| {
        if *point == fault::Point::BeforeRefsTransaction && seen.lock().unwrap().is_empty() {
            let commit = detach_head_on_unbranched_commit_in(
                &root,
                "detached HEAD during successful ref transaction",
            );
            *seen.lock().unwrap() = commit;
        }
        false
    });
    scratch.export().unwrap();
    fault::clear();
    let detached = detached.lock().unwrap().clone();
    assert!(!detached.is_empty(), "the HEAD race was injected");

    let after_view: View = load(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap();
    assert_eq!(
        after_view.working_copy, before_working_copy,
        "the Repository's Working_Copy_Change must win the HEAD drift"
    );
    assert!(
        after_view.branch(b"parked:HEAD:1").is_some(),
        "the injected detached HEAD commit must be parked"
    );

    scratch.export().unwrap();
    assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/HEAD/1"]))
            .unwrap()
            .trim(),
        detached
    );
}

#[test]
fn successful_ref_transaction_detaching_at_an_abandoned_tip_parks_it() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    scratch.export().unwrap();
    let save_two = scratch
        .fixture
        .idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap()
        .op_id
        .clone();
    undo(&mut scratch.fixture, &save_two);

    let root = scratch.fixture.repo.root().to_path_buf();
    let detached = Arc::new(Mutex::new(String::new()));
    let seen = detached.clone();
    fault::set(move |point| {
        if *point == fault::Point::BeforeRefsTransaction && seen.lock().unwrap().is_empty() {
            *seen.lock().unwrap() = detach_head_in(&root);
        }
        false
    });
    scratch.export().unwrap();
    fault::clear();
    let detached = detached.lock().unwrap().clone();
    assert!(!detached.is_empty(), "the HEAD race was injected");

    let view: View = load(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap();
    assert!(
        view.branch(b"parked:HEAD:1").is_some(),
        "detaching onto the abandoned tip must preserve it as a parked HEAD commit"
    );

    scratch.export().unwrap();
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/HEAD/1"]))
            .unwrap()
            .trim(),
        detached
    );
}

#[test]
fn a_branch_deletion_survives_export_retry() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.git(&["branch", "topic"]);
    crate::git::import::import(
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

    let root = scratch.fixture.repo.root().to_path_buf();
    let moved = Arc::new(Mutex::new(String::new()));
    let seen = moved.clone();
    fault::set(move |point| {
        if *point == fault::Point::BeforeRefsTransaction && seen.lock().unwrap().is_empty() {
            let commit = commit_on_ref_in(&root, "refs/heads/topic", "topic moved during deletion");
            *seen.lock().unwrap() = commit;
        }
        false
    });
    scratch.export().unwrap();
    fault::clear();
    let raced = moved.lock().unwrap().clone();
    assert!(!raced.is_empty(), "the transaction race was injected");

    let topic = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/heads/topic"],
    );
    assert!(
        !topic.status.success(),
        "the retried export must still delete refs/heads/topic: {topic:?}"
    );
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/topic/1"]))
            .unwrap()
            .trim(),
        raced
    );
}

#[test]
fn carried_branch_deletion_is_deferred_during_cherry_pick() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.git(&["branch", "topic"]);
    crate::git::import::import(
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
    scratch.git(&["checkout", "-q", "topic"]);

    let root = scratch.fixture.repo.root().to_path_buf();
    let moved = Arc::new(Mutex::new(String::new()));
    let seen = moved.clone();
    fault::set(move |point| {
        if *point == fault::Point::BeforeRefsTransaction && seen.lock().unwrap().is_empty() {
            let commit = commit_on_ref_in(&root, "refs/heads/topic", "first cherry-pick");
            fs::write(
                root.join(".git").join("CHERRY_PICK_HEAD"),
                format!("{commit}\n"),
            )
            .unwrap();
            *seen.lock().unwrap() = commit;
        }
        false
    });
    scratch.export().unwrap();
    fault::clear();
    let raced = moved.lock().unwrap().clone();
    assert!(!raced.is_empty(), "the cherry-pick race was injected");

    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
            .unwrap()
            .trim(),
        raced,
        "the carried deletion must be deferred while the cherry-pick is in progress"
    );
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/topic/1"]))
            .unwrap()
            .trim(),
        raced
    );
}

#[test]
fn failed_export_recovery_replays_and_preserves_branch_deletions() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.git(&["branch", "topic"]);
    scratch.git(&["branch", "obsolete"]);
    crate::git::import::import(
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

    let root = scratch.fixture.repo.root().to_path_buf();
    let moves = Arc::new(Mutex::new(0usize));
    let seen = moves.clone();
    fault::set(move |point| {
        if *point != fault::Point::BeforeRefsTransaction {
            return false;
        }
        let mut moves = seen.lock().unwrap();
        if *moves < 4 {
            let message = format!("topic busy {}", *moves);
            commit_on_ref_in(&root, "refs/heads/topic", &message);
            *moves = moves.saturating_add(1);
        }
        false
    });
    let error = scratch.export().unwrap_err();
    fault::clear();
    assert!(matches!(error, CliError::GitBusy), "{error:?}");
    assert_eq!(*moves.lock().unwrap(), 4);
    assert!(marker_path(&scratch.fixture.repo).exists());

    scratch.resume().unwrap();
    let obsolete = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/heads/obsolete"],
    );
    assert!(
        !obsolete.status.success(),
        "recovery must replay the unmoved deletion after retry exhaustion: {obsolete:?}"
    );

    let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
    scratch.fixture.idx = idx;
    scratch.export().unwrap();
    for git_ref in ["refs/heads/obsolete", "refs/heads/topic"] {
        let present = real_git(
            scratch.fixture.repo.root(),
            &["rev-parse", "--verify", "-q", git_ref],
        );
        assert!(
            !present.status.success(),
            "pending deletion intent must survive retry exhaustion for {git_ref}: {present:?}"
        );
    }
    assert!(
        real_git(
            scratch.fixture.repo.root(),
            &["rev-parse", "--verify", "-q", "refs/ord/parked/topic/1"],
        )
        .status
        .success(),
        "the interfered topic commits remain preserved on their parked ref"
    );
}

#[test]
fn recovery_after_operation_recorded_keeps_a_recreated_deleted_branch() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.git(&["branch", "topic"]);
    let original_tip = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
        .unwrap()
        .trim()
        .to_owned();
    crate::git::import::import(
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

    fault::set(|point| matches!(point, fault::Point::OperationRecorded));
    assert!(scratch.export().is_err());
    fault::clear();
    let deleted = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/heads/topic"],
    );
    assert!(
        !deleted.status.success(),
        "the interrupted export should already have deleted topic: {deleted:?}"
    );
    scratch.git(&["update-ref", "refs/heads/topic", &original_tip]);

    scratch.resume().unwrap();

    let topic = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/heads/topic"],
    );
    assert!(
        topic.status.success(),
        "recovery must not delete a branch Git recreated after the export operation: {topic:?}"
    );
    assert_eq!(
        String::from_utf8(topic.stdout).unwrap().trim(),
        original_tip
    );
}

#[test]
fn recovery_appends_a_repeated_ref_only_export_record() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let topic_tip = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/main"]))
        .unwrap()
        .trim()
        .to_owned();

    scratch.git(&["branch", "topic"]);
    import_and_undo(&mut scratch);
    scratch.export().unwrap();
    let exports_after_first_delete = scratch.export_operations();

    scratch.git(&["update-ref", "refs/heads/topic", &topic_tip]);
    import_and_undo(&mut scratch);
    fault::set(|point| matches!(point, fault::Point::IndexDone));
    assert!(scratch.export().is_err());
    fault::clear();
    assert!(marker_path(&scratch.fixture.repo).exists());
    assert_eq!(scratch.export_operations(), exports_after_first_delete);

    scratch.resume().unwrap();

    assert_eq!(
        scratch.export_operations(),
        exports_after_first_delete.saturating_add(1),
        "recovery must append the repeated export even when an older export names the same state"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_after_operation_recorded_advances_a_branch_between_pending_index_retries() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    fault::set(|point| matches!(point, fault::Point::OperationRecorded));
    assert!(scratch.export().is_err());
    fault::clear();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert!(marker.index.is_some(), "the locked index stays pending");
    assert!(marker.exported.is_none());
    assert_eq!(scratch.export_operations(), 2);

    scratch.git(&["branch", "topic"]);
    commit_on_ref(
        &scratch,
        "refs/heads/topic",
        "topic first pending recovery edit",
    );
    scratch.resume().unwrap();
    assert!(marker_path(&scratch.fixture.repo).exists());

    let second = commit_on_ref(
        &scratch,
        "refs/heads/topic",
        "topic second pending recovery edit",
    );
    fs::remove_file(&lock).unwrap();
    scratch.resume().unwrap();
    let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
    scratch.fixture.idx = idx;
    scratch.export().unwrap();

    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
            .unwrap()
            .trim(),
        second,
        "recovery must advance the branch it already imported, not roll it back"
    );
    let parked = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/ord/parked/topic/1"],
    );
    assert!(
        !parked.status.success(),
        "the repeated recovery must not park the branch's next Git tip: {parked:?}"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_after_operation_recorded_imports_interference_exactly_once() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let root = scratch.fixture.repo.root().to_path_buf();
    let moved = Arc::new(Mutex::new(String::new()));
    let seen = moved.clone();
    fault::set(move |point| match point {
        fault::Point::IndexDone => {
            if seen.lock().unwrap().is_empty() {
                let commit =
                    commit_on_ref_in(&root, "refs/heads/main", "interference after transaction");
                *seen.lock().unwrap() = commit;
            }
            false
        }
        fault::Point::OperationRecorded => true,
        _ => false,
    });
    assert!(scratch.export().is_err());
    fault::clear();
    let raced = moved.lock().unwrap().clone();
    assert!(!raced.is_empty(), "the interference commit was injected");

    scratch.resume().unwrap();
    let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
    scratch.fixture.idx = idx;
    scratch.export().unwrap();

    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/main/1"]))
            .unwrap()
            .trim(),
        raced
    );
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    let parked = view
        .branches()
        .iter()
        .filter(|(name, _)| name.starts_with(b"parked:main:"))
        .count();
    assert_eq!(
        parked, 1,
        "recovery must park the interference exactly once"
    );
}

#[test]
fn recovery_uses_observed_values_for_refs_outside_the_transaction() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    scratch.git(&["branch", "topic"]);
    crate::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();

    let root = scratch.fixture.repo.root().to_path_buf();
    let moved = Arc::new(Mutex::new(String::new()));
    let seen = moved.clone();
    fault::set(move |point| match point {
        fault::Point::IndexDone => {
            if seen.lock().unwrap().is_empty() {
                let commit = commit_on_ref_in(
                    &root,
                    "refs/heads/topic",
                    "topic interference outside the transaction",
                );
                *seen.lock().unwrap() = commit;
            }
            false
        }
        fault::Point::OperationRecorded => true,
        _ => false,
    });
    assert!(scratch.export().is_err());
    fault::clear();
    let raced = moved.lock().unwrap().clone();
    assert!(!raced.is_empty(), "the interference commit was injected");

    scratch.resume().unwrap();
    let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
    scratch.fixture.idx = idx;
    scratch.export().unwrap();

    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
            .unwrap()
            .trim(),
        raced,
        "a Git-only move outside the transaction must be imported, not treated as drift"
    );
    let parked = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/ord/parked/topic/1"],
    );
    assert!(
        !parked.status.success(),
        "the untouched Repository branch must not park the Git-only move: {parked:?}"
    );
}

#[test]
fn repeated_ref_moves_retry_three_imports_then_report_git_busy() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let exports_before = scratch.export_operations();
    let sync_before = scratch.fixture.idx.git_syncs().last().cloned();
    scratch.save_empty(2);
    let raced = install_race_commits(&scratch, usize::MAX);

    let error = scratch.export().unwrap_err();
    fault::clear();

    assert!(matches!(error, CliError::GitBusy), "{error:?}");
    let raced = raced.lock().unwrap().clone();
    assert_eq!(
        raced.len(),
        4,
        "the first failure plus three re-imported replans are attempted"
    );
    assert_eq!(scratch.main().as_deref(), raced.last().map(String::as_str));
    assert_eq!(
        scratch.export_operations(),
        exports_before,
        "no export Operation is recorded for the failed transaction"
    );
    assert_eq!(
        scratch.fixture.idx.git_syncs().last(),
        sync_before.as_ref(),
        "retry exhaustion must keep the original Sync_Point ID"
    );
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    assert!(
        view.branches()
            .iter()
            .any(|(name, _)| name == b"parked:main:3"),
        "the last successful re-import still parks the Git-side commit"
    );
}

#[test]
fn recovery_keeps_a_git_reset_made_after_the_export_was_recorded() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let before = scratch.main().unwrap();
    scratch.save_empty(2);
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    scratch.export().unwrap();
    fs::remove_file(&lock).unwrap();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert!(
        marker.exported.is_some(),
        "index work is pending after the export"
    );
    assert_ne!(scratch.main().as_ref(), Some(&before));
    assert_eq!(scratch.export_operations(), 2);

    scratch.git(&["reset", "-q", "--hard", &before]);
    scratch.resume().unwrap();
    assert_eq!(scratch.main().as_ref(), Some(&before));
    assert_eq!(scratch.export_operations(), 2);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn restaging_after_a_pending_reset_is_rescued_before_the_retry() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let lock = scratch.git_dir().join("index.lock");
    let hook_lock = lock.clone();
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            fs::write(&hook_lock, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    fs::remove_file(&lock).unwrap();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let pending = marker.index.unwrap();
    assert_eq!(pending.stage, PendingStage::Reset);
    assert!(pending.staged.is_some());
    let rescues = rescue_operations(&scratch).len();

    fs::write(scratch.fixture.repo.root().join("staged.txt"), b"staged\n").unwrap();
    scratch.git(&["add", "staged.txt"]);
    scratch.resume().unwrap();

    let rescued = rescue_operations(&scratch);
    assert_eq!(rescued.len(), rescues + 1, "the new staging is rescued");
    let change: Change = load(&scratch.fixture.repo, rescued.last().unwrap()).unwrap();
    let tree: Tree = load(&scratch.fixture.repo, &change.tree).unwrap();
    assert!(tree.get(b"staged.txt").is_some());
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_waits_for_a_merge_started_after_an_interrupted_export() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let before = scratch.main().unwrap();
    scratch.save_empty(2);
    fault::set(|point| matches!(point, fault::Point::MarkerWritten));
    let interrupted = scratch.export();
    fault::clear();
    assert!(interrupted.is_err());
    let merge_head = scratch.git_dir().join("MERGE_HEAD");
    fs::write(&merge_head, format!("{before}\n")).unwrap();

    scratch.resume().unwrap();
    assert_eq!(scratch.main().as_ref(), Some(&before));
    assert!(marker_path(&scratch.fixture.repo).exists());
    scratch.export().unwrap();
    assert_eq!(
        scratch.main().as_ref(),
        Some(&before),
        "a fresh export also leaves the merging branch alone"
    );

    fs::remove_file(&merge_head).unwrap();
    scratch.resume().unwrap();
    scratch.export().unwrap();
    assert_ne!(scratch.main().as_ref(), Some(&before));
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn pending_empty_reset_leaves_another_unborn_branch_alone() {
    let mut scratch = Scratch::new();
    let save = scratch.save_file(1, b"notes.txt", b"notes\n");
    scratch.export().unwrap();
    undo(&mut scratch.fixture, &save);
    let lock = scratch.git_dir().join("index.lock");
    let hook_lock = lock.clone();
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            fs::write(&hook_lock, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    fs::remove_file(&lock).unwrap();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker.index.unwrap().target, Some(ResetTarget::Empty));

    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
    scratch.resume().unwrap();
    assert_eq!(scratch.git(&["ls-files"]), b"notes.txt\n");
}

#[test]
fn index_reset_skipped_during_a_bisect_is_retried_afterwards() {
    let mut scratch = Scratch::new();
    scratch.save_file(1, b"a.txt", b"one\n");
    scratch.export().unwrap();
    scratch.save_file(2, b"a.txt", b"two\n");
    fault::set(|point| matches!(point, fault::Point::RefsWritten));
    let interrupted = scratch.export();
    fault::clear();
    assert!(interrupted.is_err());
    let bisect = scratch.git_dir().join("BISECT_LOG");
    fs::write(&bisect, b"").unwrap();

    scratch.resume().unwrap();
    scratch.export().unwrap();
    let head_tree = scratch.git(&["rev-parse", "HEAD^{tree}"]);
    assert_ne!(
        scratch.git(&["write-tree"]),
        head_tree,
        "the index waits for the bisect"
    );

    fs::remove_file(&bisect).unwrap();
    scratch.resume().unwrap();
    assert_eq!(scratch.git(&["write-tree"]), head_tree);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn restaging_during_a_deferred_reset_is_rescued_again() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let root = scratch.fixture.repo.root().to_path_buf();
    fs::write(root.join("first.txt"), b"first\n").unwrap();
    scratch.git(&["add", "first.txt"]);
    let bisect = scratch.git_dir().join("BISECT_LOG");
    let hook_bisect = bisect.clone();
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            fs::write(&hook_bisect, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    assert!(marker_path(&scratch.fixture.repo).exists());
    fs::remove_file(&bisect).unwrap();

    fs::write(root.join("second.txt"), b"second\n").unwrap();
    scratch.git(&["add", "second.txt"]);
    scratch.resume().unwrap();

    let rescued = rescue_operations(&scratch);
    let change: Change = load(&scratch.fixture.repo, rescued.last().unwrap()).unwrap();
    let tree: Tree = load(&scratch.fixture.repo, &change.tree).unwrap();
    assert!(
        tree.get(b"second.txt").is_some(),
        "the new staging is rescued"
    );
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_after_refs_written_replays_the_pending_head_move() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
    interrupt_export_at(&mut scratch, fault::Point::RefsWritten);
    let expected = planned_main_commit(&scratch);
    let expected_hex = format!("{}\n", hex::encode(expected.bytes()));
    assert_eq!(
        scratch.git(&["rev-parse", "refs/heads/main"]),
        expected_hex.as_bytes(),
        "the ref transaction committed before the crash"
    );
    assert_eq!(
        scratch.git(&["symbolic-ref", "HEAD"]),
        b"refs/heads/other\n"
    );

    scratch.resume().unwrap();

    assert_main_head_at(&scratch, &expected);
    assert_eq!(scratch.export_operations(), 1);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_after_head_written_can_replay_a_head_reset_to_its_observed_state() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
    interrupt_export_at(&mut scratch, fault::Point::HeadWritten);
    let expected = planned_main_commit(&scratch);
    assert_main_head_at(&scratch, &expected);

    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
    scratch.resume().unwrap();

    assert_main_head_at(&scratch, &expected);
    assert_eq!(scratch.export_operations(), 1);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_rescues_an_index_restaged_after_the_rescue_was_recorded() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    let path = scratch.fixture.repo.root().join("staged.txt");
    fs::write(&path, b"first").unwrap();
    scratch.git(&["add", "staged.txt"]);
    interrupt_export_at(&mut scratch, fault::Point::RescueRecorded);
    let first = rescue_operations(&scratch);
    assert_eq!(first.len(), 1);
    assert_eq!(rescued_file(&scratch, &first[0], b"staged.txt"), b"first");

    fs::write(&path, b"second").unwrap();
    scratch.git(&["add", "staged.txt"]);
    scratch.resume().unwrap();

    let rescues = rescue_operations(&scratch);
    assert_eq!(rescues.len(), 2, "the restaged tree needs its own rescue");
    assert_eq!(rescues[0], first[0]);
    assert_eq!(
        rescued_file(&scratch, &rescues[1], b"staged.txt"),
        b"second"
    );
    assert_eq!(scratch.git(&["ls-files"]), b"", "index reset to HEAD");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_reuses_the_rescue_when_the_index_is_unchanged() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    fs::write(scratch.fixture.repo.root().join("staged.txt"), b"first").unwrap();
    scratch.git(&["add", "staged.txt"]);
    interrupt_export_at(&mut scratch, fault::Point::RescueRecorded);
    let first = rescue_operations(&scratch);
    scratch.resume().unwrap();
    assert_eq!(rescue_operations(&scratch), first);
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn first_export_recovery_finishes_an_untouched_transaction() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker.from, None);
    assert_eq!(
        marker.before_head,
        Some(HeadState::Unborn(b"refs/heads/main".to_vec()))
    );
    assert_eq!(
        marker.before_refs,
        Some(BTreeMap::from([(b"refs/heads/main".to_vec(), None)]))
    );

    scratch.resume().unwrap();
    assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
    scratch.git(&["rev-parse", "--verify", "refs/heads/main"]);
    assert_eq!(scratch.export_operations(), 1);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn a_corrupt_marker_stops_resume_before_refs_are_touched() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let before = scratch.main().unwrap();
    scratch.save_empty(2);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    let path = marker_path(&scratch.fixture.repo);
    let mut marker = fs::read_to_string(&path).unwrap();
    marker.push_str("broken\n");
    fs::write(&path, marker).unwrap();

    let result = scratch.resume();

    assert!(
        matches!(
            result,
            Err(CliError::GitData("malformed export marker line"))
        ),
        "corrupt marker did not fail resume: {result:?}"
    );
    assert_eq!(scratch.main().as_deref(), Some(before.as_str()));
    assert!(path.exists());
}

#[test]
fn legacy_first_export_recovery_replays_refs_without_a_previous_sync() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    make_marker_legacy(&scratch);
    let expected = planned_main_commit(&scratch);

    scratch.resume().unwrap();

    assert_main_head_at(&scratch, &expected);
    assert_eq!(scratch.export_operations(), 1);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn legacy_recovery_replays_a_ref_still_at_the_previous_sync_point() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let before = scratch.main().unwrap();
    scratch.save_empty(2);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    make_marker_legacy(&scratch);
    let expected = planned_main_commit(&scratch);

    scratch.resume().unwrap();

    assert_ne!(scratch.main().as_deref(), Some(before.as_str()));
    assert_main_head_at(&scratch, &expected);
    assert_eq!(scratch.export_operations(), 2);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn legacy_recovery_keeps_a_ref_git_moved() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    make_marker_legacy(&scratch);
    scratch.git(&["commit", "-q", "--allow-empty", "-m", "made in Git"]);
    let moved = scratch.main().unwrap();

    scratch.resume().unwrap();

    assert_eq!(
        scratch.main().as_deref(),
        Some(moved.as_str()),
        "a legacy recovery must not overwrite a ref moved in Git"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn first_export_recovery_keeps_a_branch_git_created() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    scratch.git(&["commit", "-q", "--allow-empty", "-m", "made in Git"]);
    let git_main = scratch.git(&["rev-parse", "refs/heads/main"]);

    scratch.resume().unwrap();
    assert_eq!(scratch.git(&["rev-parse", "refs/heads/main"]), git_main);
    assert_eq!(scratch.export_operations(), 1);
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    assert!(
        view.branches()
            .iter()
            .any(|(name, _)| name == b"parked:main:1"),
        "the Git-side branch is imported as a parked branch"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn legacy_first_export_recovery_imports_a_branch_git_created() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    make_marker_legacy(&scratch);
    scratch.git(&["commit", "-q", "--allow-empty", "-m", "made in Git"]);
    scratch.git(&["branch", "topic"]);
    scratch.git(&["update-ref", "-d", "refs/heads/main"]);
    let git_topic = scratch.git(&["rev-parse", "refs/heads/topic"]);

    scratch.resume().unwrap();

    assert_eq!(scratch.git(&["rev-parse", "refs/heads/topic"]), git_topic);
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    assert!(
        view.branches().iter().any(|(name, _)| name == b"topic"),
        "a legacy recovery must import a Git-side branch outside the export transaction"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_leaves_head_off_a_branch_git_created() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(
        marker.before_head,
        Some(HeadState::Unborn(b"refs/heads/other".to_vec()))
    );
    scratch.git(&["commit", "-q", "--allow-empty", "-m", "made in Git"]);
    let git_commit = scratch.git(&["rev-parse", "refs/heads/other"]);
    let git_commit = String::from_utf8(git_commit).unwrap();
    scratch.git(&["update-ref", "refs/heads/main", git_commit.trim()]);
    scratch.git(&["update-ref", "-d", "refs/heads/other"]);

    scratch.resume().unwrap();
    assert_eq!(
        scratch.git(&["symbolic-ref", "HEAD"]),
        b"refs/heads/other\n"
    );
    assert_eq!(
        scratch.git(&["rev-parse", "refs/heads/main"]),
        git_commit.as_bytes()
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn first_export_recovery_keeps_a_head_git_moved() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/topic"]);

    scratch.resume().unwrap();
    assert_eq!(
        scratch.git(&["symbolic-ref", "HEAD"]),
        b"refs/heads/topic\n"
    );
    scratch.git(&["rev-parse", "--verify", "refs/heads/main"]);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn index_reset_retries_when_lock_releases_within_backoff() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);

    let lock = scratch.git_dir().join("index.lock");
    let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook_fired = std::sync::Arc::clone(&fired);
    let hook_lock = lock.clone();
    let release_lock = lock.clone();
    let mut waits = 0usize;
    let _wait_guard = IndexRetryWaitGuard::new(move |_| {
        waits += 1;
        if waits == 2 {
            let _ = fs::remove_file(&release_lock);
        }
    });
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured)
            && !hook_fired.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            fs::write(&hook_lock, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    assert!(!marker_path(&scratch.fixture.repo).exists());
    assert_eq!(scratch.git(&["diff", "--cached", "--name-only"]), b"");
}

#[test]
fn staging_completed_after_capture_is_rescued_before_reset() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let rescues_before = rescue_operations(&scratch).len();

    let root = scratch.fixture.repo.root().to_path_buf();
    let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook_fired = std::sync::Arc::clone(&fired);
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured)
            && !hook_fired.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            fs::write(root.join("late-staged.txt"), b"staged after capture\n").unwrap();
            let out = real_git(&root, &["add", "late-staged.txt"]);
            assert!(out.status.success(), "git add: {out:?}");
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();

    let rescued = rescue_operations(&scratch);
    assert_eq!(
        rescued.len(),
        rescues_before + 1,
        "staging completed between capture and reset must be rescued"
    );
    let change: Change = load(&scratch.fixture.repo, rescued.last().unwrap()).unwrap();
    let tree: Tree = load(&scratch.fixture.repo, &change.tree).unwrap();
    assert!(tree.get(b"late-staged.txt").is_some());
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn constant_restaging_exhausts_export_retries_and_is_rescued_on_resume() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let root = scratch.fixture.repo.root().to_path_buf();
    let hook_root = root.clone();
    let generation = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hook_generation = std::sync::Arc::clone(&generation);
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            let next = hook_generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            restage_changing_file(&hook_root, next);
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();

    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let pending = marker
        .index
        .expect("constant restaging leaves a pending reset");
    assert_eq!(pending.stage, PendingStage::Reset);
    assert!(pending.staged.is_some());
    assert!(marker.exported.is_some());
    let final_generation = generation.load(std::sync::atomic::Ordering::SeqCst);
    assert!(final_generation > 5, "the retry loop was not exercised");

    scratch.resume().unwrap();

    let rescued = rescue_operations(&scratch);
    assert_eq!(
        rescued_file(&scratch, rescued.last().unwrap(), b"changing.txt"),
        format!("generation {final_generation}\n").into_bytes(),
        "resume must rescue the latest staged tree before resetting"
    );
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn constant_restaging_exhausts_resume_retries_and_is_rescued_later() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let lock = scratch.git_dir().join("index.lock");
    let hook_lock = lock.clone();
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            fs::write(&hook_lock, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    fs::remove_file(&lock).unwrap();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker.index.unwrap().stage, PendingStage::Reset);

    let root = scratch.fixture.repo.root().to_path_buf();
    let hook_root = root.clone();
    let generation = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hook_generation = std::sync::Arc::clone(&generation);
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            let next = hook_generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            restage_changing_file(&hook_root, next);
        }
        false
    });
    scratch.resume().unwrap();
    fault::clear();

    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let pending = marker
        .index
        .expect("constant restaging leaves the reset pending");
    assert_eq!(pending.stage, PendingStage::Reset);
    assert!(pending.staged.is_some());
    let final_generation = generation.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        final_generation > 5,
        "the resume retry loop was not exercised"
    );

    scratch.resume().unwrap();

    let rescued = rescue_operations(&scratch);
    assert_eq!(
        rescued_file(&scratch, rescued.last().unwrap(), b"changing.txt"),
        format!("generation {final_generation}\n").into_bytes(),
        "the later resume must rescue the latest staged tree before resetting"
    );
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_rehydrates_pruned_commits_before_replaying_refs() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let planned: GitSyncRecord = load(&scratch.fixture.repo, &marker.sync).unwrap();
    let expected_tip = planned
        .refs()
        .iter()
        .find(|(name, _)| name == b"refs/heads/main")
        .map(|(_, id)| id.clone())
        .expect("planned main target");

    scratch.git(&["gc", "--prune=now", "-q"]);
    let expected_hex = hex::encode(expected_tip.bytes());
    let check_missing = real_git(
        scratch.fixture.repo.root(),
        &["cat-file", "-e", &expected_hex],
    );
    assert!(
        !check_missing.status.success(),
        "git gc --prune=now should prune the unreferenced tip"
    );

    scratch.resume().unwrap();
    assert!(!marker_path(&scratch.fixture.repo).exists());
    assert_eq!(
        scratch.main().as_deref(),
        Some(expected_hex.as_str()),
        "recovery rehydrated the pruned commit and updated refs/heads/main"
    );
}

#[test]
fn index_retry_does_not_overwrite_newer_git_checkout() {
    let mut scratch = Scratch::new();
    scratch.save_file(1, b"main.txt", b"main v1\n");
    scratch.export().unwrap();

    scratch.git(&["checkout", "-q", "-b", "other"]);
    fs::write(scratch.fixture.repo.root().join("other.txt"), b"other\n").unwrap();
    scratch.git(&["add", "other.txt"]);
    scratch.git(&["commit", "-q", "-m", "other branch commit"]);
    scratch.git(&["checkout", "-q", "main"]);

    scratch.save_file(2, b"main.txt", b"main v2\n");
    let root = scratch.fixture.repo.root().to_path_buf();
    let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook_fired = std::sync::Arc::clone(&fired);
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured)
            && !hook_fired.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let out = real_git(&root, &["checkout", "-q", "other"]);
            assert!(out.status.success(), "git checkout: {out:?}");
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();

    assert_eq!(
        scratch.git(&["symbolic-ref", "HEAD"]),
        b"refs/heads/other\n"
    );
    assert_eq!(
        scratch.git(&["diff", "--cached", "--name-only"]),
        b"",
        "index retry must not stage the old export target onto the newly checked-out branch"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_after_ref_write_before_barrier_flushes_planned_refs_and_deletions() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let initial_main = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/main"])).unwrap();
    let initial_main = initial_main.trim().to_string();

    // Seed a branch to be deleted (`gone/old`) alongside a surviving sibling
    // (`gone/sibling`, keeping `refs/heads/gone` present) and a branch that
    // Git will move independently during the crash window (`keep/moved`).
    scratch.git(&["update-ref", "refs/heads/gone/old", &initial_main]);
    scratch.git(&["update-ref", "refs/heads/gone/sibling", &initial_main]);
    scratch.git(&["update-ref", "refs/heads/keep/moved", &initial_main]);
    crate::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();

    // Build a View that creates `topic/new`, deletes `gone/old`, and keeps
    // `main`, `gone/sibling`, and `keep/moved`.
    let old_view_id = scratch.fixture.idx.current_view().unwrap().clone();
    let old_view = View::decode(&scratch.fixture.repo.store().get(&old_view_id).unwrap()).unwrap();
    let main_tip = old_view
        .branches()
        .iter()
        .find(|(name, _)| name == b"main")
        .expect("main branch")
        .1
        .clone();
    let wc = old_view.working_copy.clone();
    let new_view = View::new(
        wc.clone(),
        vec![
            (b"gone/sibling".to_vec(), main_tip.clone()),
            (b"keep/moved".to_vec(), main_tip.clone()),
            (b"main".to_vec(), main_tip.clone()),
            (b"topic/new".to_vec(), main_tip.clone()),
        ],
    )
    .unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::SAVE,
        &new_view,
        &[main_tip, wc],
        None,
    )
    .unwrap();

    // Fail after `git update-ref` commits, before `flush_transaction_dirs`.
    interrupt_export_at(&mut scratch, fault::Point::BeforeRefsBarrier);
    assert_eq!(
        scratch.git(&["rev-parse", "refs/heads/topic/new"]),
        format!("{initial_main}\n").as_bytes(),
        "topic/new should already be committed in Git before the barrier fault"
    );
    let gone_check = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "refs/heads/gone/old"],
    );
    assert!(
        !gone_check.status.success(),
        "gone/old should already be deleted in Git before the barrier fault"
    );

    // Move `keep/moved` independently in Git while export is interrupted.
    let moved_commit = String::from_utf8(scratch.git(&[
        "commit-tree",
        &format!("{initial_main}^{{tree}}"),
        "-p",
        &initial_main,
        "-m",
        "independent git move",
    ]))
    .unwrap();
    let moved_commit = moved_commit.trim().to_string();
    scratch.git(&["update-ref", "refs/heads/keep/moved", &moved_commit]);

    pqvcs_cli_core::repo::dir_flush_log::take();
    scratch.resume().unwrap();
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();

    let git_dir = Git::find(scratch.fixture.repo.root())
        .unwrap()
        .git_dir()
        .to_path_buf();
    let marker_dir_flush = flushed
        .iter()
        .rposition(|dir| *dir == scratch.fixture.repo.dir().join("git"))
        .expect("marker removal must flush .ord/git");
    for expected in [
        git_dir.clone(),
        git_dir.join("refs"),
        git_dir.join("refs/heads"),
        git_dir.join("refs/heads/gone"),
        git_dir.join("refs/heads/topic"),
    ] {
        let pos = flushed.iter().position(|dir| *dir == expected);
        assert!(
            pos.is_some_and(|pos| pos < marker_dir_flush),
            "{expected:?} was not flushed before marker removal on recovery: {flushed:?}"
        );
    }
    assert_eq!(
        scratch.git(&["rev-parse", "refs/heads/keep/moved"]),
        format!("{moved_commit}\n").as_bytes(),
        "recovery must not overwrite a ref that moved independently in Git"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_after_head_write_before_barrier_flushes_git_dir() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let initial_main = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/main"])).unwrap();
    let initial_main = initial_main.trim().to_string();

    // Detach HEAD at the exact same commit so the next export changes ONLY
    // HEAD (no ref updates, no index rewrite). That ensures `.git` is
    // flushed solely because of the HEAD recovery barrier.
    scratch.git(&["checkout", "-q", "--detach", &initial_main]);
    crate::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();

    // Fail after `update_head` writes `.git/HEAD`, before its barrier.
    interrupt_export_at(&mut scratch, fault::Point::BeforeHeadBarrier);
    assert_eq!(
        scratch.git(&["symbolic-ref", "HEAD"]),
        b"refs/heads/main\n",
        "HEAD should already be updated before the barrier fault"
    );

    pqvcs_cli_core::repo::dir_flush_log::take();
    scratch.resume().unwrap();
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();

    let git_dir = Git::find(scratch.fixture.repo.root())
        .unwrap()
        .git_dir()
        .to_path_buf();
    assert!(
        !flushed.contains(&git_dir.join("refs")),
        "HEAD-only recovery should not rely on ref barriers: {flushed:?}"
    );
    let marker_dir_flush = flushed
        .iter()
        .rposition(|dir| *dir == scratch.fixture.repo.dir().join("git"))
        .expect("marker removal must flush .ord/git");
    let head_dir_flush = flushed.iter().position(|dir| *dir == git_dir);
    assert!(
        head_dir_flush.is_some_and(|pos| pos < marker_dir_flush),
        "{git_dir:?} was not flushed for HEAD before marker removal: {flushed:?}"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn parse_marker_rejects_oversized_and_non_regular_files() {
    let f = pqvcs_cli_core::ops::test_support::fixture();
    fs::create_dir_all(f.repo.dir().join("git")).unwrap();
    let path = marker_path(&f.repo);

    // Oversized export-pending marker fails closed.
    fs::File::create(&path)
        .unwrap()
        .set_len(MAX_EXPORT_MARKER_BYTES + 1)
        .unwrap();
    assert!(matches!(
        parse_marker(&f.repo, pqvcs_kernel::git::ObjectFormat::Sha1),
        Err(CliError::GitData(_))
    ));
    fs::remove_file(&path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // FIFO does not block and fails closed.
        crate::mkfifo_for_test(&path, "0600");
        assert!(matches!(
            parse_marker(&f.repo, pqvcs_kernel::git::ObjectFormat::Sha1),
            Err(CliError::GitData(_))
        ));
        fs::remove_file(&path).unwrap();

        // Symlink to /dev/null fails closed.
        symlink("/dev/null", &path).unwrap();
        assert!(matches!(
            parse_marker(&f.repo, pqvcs_kernel::git::ObjectFormat::Sha1),
            Err(CliError::GitData(_))
        ));
        fs::remove_file(&path).unwrap();
    }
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
        sync,
        from: None,
        before_head: None,
        before_head_commit: None,
        before_refs: None,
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
    crate::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    scratch.export().unwrap();
}

#[test]
fn sync_parks_foo_and_foo_slash_1_without_directory_file_collision_in_both_orders() {
    for (order, first_branch, second_branch) in [
        ("foo then foo/1", "foo", "foo/1"),
        ("foo/1 then foo", "foo/1", "foo"),
    ] {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();

        let mut parked_commits = BTreeMap::new();
        for (step, branch) in [(2u8, first_branch), (3u8, second_branch)] {
            scratch.git(&["checkout", "-qb", branch, "main"]);
            sync_round_trip(&mut scratch);

            // Diverge the branch in both ord and Git so sync parks the Git commit.
            save_branch_tip(&mut scratch, branch.as_bytes(), step);
            let message = format!("git drift on {branch} ({order})");
            scratch.git(&["commit", "--allow-empty", "-qm", &message]);
            let drifted = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
                .unwrap()
                .trim()
                .to_owned();
            parked_commits.insert(branch, drifted);

            sync_round_trip(&mut scratch);

            // Delete the head branch before creating the colliding sibling branch.
            scratch.git(&["checkout", "-q", "main"]);
            scratch.git(&["branch", "-D", branch]);
            sync_round_trip(&mut scratch);
        }

        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/foo/1"]))
                .unwrap()
                .trim(),
            parked_commits["foo"],
            "wrong parked ref for foo ({order})"
        );
        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/foo%2F1/1"]))
                .unwrap()
                .trim(),
            parked_commits["foo/1"],
            "wrong parked ref for foo/1 ({order})"
        );
    }
}

#[test]
fn rescue_tree_importer_stages_in_batch_and_ensure_rescue_flushes_before_marker() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    fs::create_dir_all(root.join("nested")).unwrap();
    fs::write(root.join("nested/staged.txt"), b"staged rescue content\n").unwrap();
    scratch.git(&["add", "nested/staged.txt"]);
    let tree_hex = String::from_utf8(scratch.git(&["write-tree"])).unwrap();
    let staged_tree = GitId::new(
        pqvcs_kernel::git::ObjectFormat::Sha1,
        &hex::decode(tree_hex.trim()).unwrap(),
    )
    .unwrap();

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git).unwrap();
    let attrs =
        Attributes::from_git_tree(&scratch.fixture.repo, &mut reader, &staged_tree, &cfg).unwrap();

    // RescueTreeImporter stages objects in &batch without publishing before finish().
    let batch = scratch.fixture.repo.store().batch();
    let changed_attr_dirs = std::collections::HashSet::new();
    let mut tree_cache = crate::git::import::ParsedGitTreeCache::default();
    let staged_id = {
        let mut importer = RescueTreeImporter {
            repo: &scratch.fixture.repo,
            store: &batch,
            git: &git,
            cfg: &cfg,
            attrs: &attrs,
            parent_attrs: None,
            changed_attr_dirs: &changed_attr_dirs,
            reader: &mut reader,
            tree_cache: &mut tree_cache,
            scratch: AttributeScratch::new(&scratch.fixture.repo, &cfg),
            warnings: Vec::new(),
        };
        importer.tree(&staged_tree, b"", None, None).unwrap()
    };
    assert!(batch.contains(&staged_id).unwrap());
    assert!(
        !scratch.fixture.repo.store().contains(&staged_id).unwrap(),
        "staged rescue tree must not be visible before finish()"
    );
    drop(batch);

    // End-to-end ensure_rescue commits the batch before writing marker and op.
    let sync_id = store(
        &scratch.fixture.repo,
        &GitSyncRecord::new(
            cfg.object_format,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut marker = empty_marker(sync_id);
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        None,
        &mut marker,
    )
    .unwrap();

    let rescue = marker.rescue.expect("marker should record rescue");
    assert!(scratch
        .fixture
        .repo
        .store()
        .contains(&rescue.revision)
        .unwrap());
    assert!(marker_path(&scratch.fixture.repo).exists());
    assert!(scratch.fixture.idx.creator(&rescue.revision).is_some());
}

#[test]
fn aborted_rescue_leaves_zero_stray_temp_files_and_untouched_marker_and_oplog() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    let valid_blob = String::from_utf8(git_with_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"valid-staged-rescue-file\n",
    ))
    .unwrap();
    // Put a valid file before a missing blob so RescueTreeImporter stages
    // the valid file's blob into &batch and then returns CliError::GitData.
    let missing_blob = "1111111111111111111111111111111111111111";
    let bad_tree_input = format!(
        "100644 blob {}\ta.txt\n100644 blob {}\tz.txt\n",
        valid_blob.trim(),
        missing_blob
    );
    let bad_tree_hex = String::from_utf8(git_with_stdin(
        &root,
        &["mktree", "--missing"],
        bad_tree_input.as_bytes(),
    ))
    .unwrap();
    let bad_staged_tree = GitId::new(
        pqvcs_kernel::git::ObjectFormat::Sha1,
        &hex::decode(bad_tree_hex.trim()).unwrap(),
    )
    .unwrap();

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let sync_id = store(
        &scratch.fixture.repo,
        &GitSyncRecord::new(
            cfg.object_format,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut marker = empty_marker(sync_id);

    let objects_dir = scratch.fixture.repo.dir().join("objects");
    let before_objects = collect_object_files(&objects_dir);
    let before_ops = scratch.fixture.idx.ops().len();
    assert!(!marker_path(&scratch.fixture.repo).exists());

    let err = ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &bad_staged_tree,
        None,
        &mut marker,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::GitData(_)));

    let after_objects = collect_object_files(&objects_dir);
    assert_eq!(
        after_objects, before_objects,
        "aborted batched rescue must not leave published objects or temp files"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
    assert_eq!(scratch.fixture.idx.ops().len(), before_ops);
}

#[test]
fn sync_skips_legacy_unencoded_parked_ref_slot_without_deleting_it() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let initial = scratch.main().unwrap();

    // Pre-existing legacy unencoded parked ref under refs/ord/parked/foo/1/1.
    scratch.git(&["update-ref", "refs/ord/parked/foo/1/1", &initial]);
    scratch.git(&["checkout", "-qb", "foo", "main"]);
    sync_round_trip(&mut scratch);

    save_branch_tip(&mut scratch, b"foo", 2);
    scratch.git(&["commit", "--allow-empty", "-qm", "git drift on foo"]);
    let drifted = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();

    sync_round_trip(&mut scratch);

    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/foo/1/1"]))
            .unwrap()
            .trim(),
        initial,
        "legacy unencoded parked ref must be preserved"
    );
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/foo/2"]))
            .unwrap()
            .trim(),
        drifted,
        "foo should skip colliding slot 1 and park at slot 2"
    );
}

#[cfg(unix)]
#[test]
fn steady_state_export_skips_index_cat_file_and_update_index_refresh() {
    let mut scratch = Scratch::new();
    fs::write(scratch.fixture.repo.root().join("a.txt"), b"one\n").unwrap();
    scratch.save_file(1, b"a.txt", b"one\n");
    scratch.export().unwrap();

    let log_path = scratch.fixture.repo.dir().join("steady-spawns.log");
    let real_git_path = crate::git::binary::find_on_path().unwrap();
    let _bin_dir = crate::git::binary::test_support::TestDir::new_executable("sync-steady-log");
    let wrapper = crate::git::binary::test_support::fake_git(
        _bin_dir.path(),
        "git-steady-log",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            crate::git::binary::test_support::shell_quote(&log_path),
            crate::git::binary::test_support::shell_quote(&real_git_path),
        ),
        "",
    );
    scratch._env.set("ORD_GIT", &wrapper);
    // Warm config/version cache for wrapper executable.
    fs::write(scratch.fixture.repo.root().join("a.txt"), b"two\n").unwrap();
    scratch.save_file(2, b"a.txt", b"two\n");
    scratch.export().unwrap();
    fs::write(&log_path, b"").unwrap();

    // Steady-state export with single-file edit.
    fs::write(scratch.fixture.repo.root().join("a.txt"), b"three\n").unwrap();
    scratch.save_file(3, b"a.txt", b"three\n");
    scratch.export().unwrap();

    let spawns: Vec<String> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    let update_index_spawns = spawns.iter().filter(|l| l.contains("update-index")).count();
    let cat_file_spawns = spawns.iter().filter(|l| l.contains("cat-file")).count();
    assert_eq!(
        update_index_spawns, 0,
        "steady-state DIRC v2/v3 export should skip git update-index: {spawns:?}"
    );
    assert!(
        cat_file_spawns <= 1,
        "perform_index_update must not spawn cat-file --batch when commits are recorded: {spawns:?}"
    );
    let status = scratch.git(&["status", "--porcelain"]);
    assert!(
        status.is_empty(),
        "working tree should be clean after steady-state export, got: {}",
        String::from_utf8_lossy(&status)
    );
}

#[test]
fn foreign_staged_index_entry_is_skipped_with_warning_and_export_completes() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    scratch.save_empty(1);
    scratch.export().unwrap();

    fs::write(root.join("staged.txt"), b"keep me\n").unwrap();
    scratch.git(&["add", "staged.txt"]);
    let blob = String::from_utf8(scratch.git(&["hash-object", "-w", "staged.txt"]))
        .unwrap()
        .trim()
        .to_owned();
    // Stage an HFS repository alias path that ord cannot represent alongside a normal file.
    let alias_cacheinfo = format!("100644,{blob},.git\u{200c}");
    scratch.git(&["update-index", "--add", "--cacheinfo", &alias_cacheinfo]);

    // Also verify RescueTreeImporter directly records a warning for both invalid names
    // and unsupported modes without returning CliError::GitData.
    let staged_tree_hex = String::from_utf8(scratch.git(&["write-tree"]))
        .unwrap()
        .trim()
        .to_owned();
    let staged_tree =
        GitId::new(ObjectFormat::Sha1, &hex::decode(&staged_tree_hex).unwrap()).unwrap();
    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git).unwrap();
    let attrs =
        Attributes::from_git_tree(&scratch.fixture.repo, &mut reader, &staged_tree, &cfg).unwrap();
    let changed_attr_dirs = std::collections::HashSet::new();
    let mut tree_cache = crate::git::import::ParsedGitTreeCache::default();
    let mut importer = RescueTreeImporter {
        repo: &scratch.fixture.repo,
        store: scratch.fixture.repo.store(),
        git: &git,
        cfg: &cfg,
        attrs: &attrs,
        parent_attrs: None,
        changed_attr_dirs: &changed_attr_dirs,
        reader: &mut reader,
        tree_cache: &mut tree_cache,
        scratch: AttributeScratch::new(&scratch.fixture.repo, &cfg),
        warnings: Vec::new(),
    };
    let direct_tree = importer.tree(&staged_tree, b"", None, None).unwrap();
    assert_eq!(
        importer.warnings.len(),
        1,
        "expected one warning for the skipped foreign path: {:?}",
        importer.warnings
    );
    assert!(importer.warnings[0].contains("ord cannot represent"));
    let direct_loaded: Tree = load(&scratch.fixture.repo, &direct_tree).unwrap();
    assert!(direct_loaded.get(b"staged.txt").is_some());
    assert!(direct_loaded.get(".git\u{200c}".as_bytes()).is_none());

    // Now run the full export path (mirroring `ord save`) and verify the export marker
    // is cleared, the representable file is rescued, and subsequent resume/status works.
    scratch.save_empty(2);
    scratch.export().unwrap();
    assert!(
        !marker_exists(&scratch.fixture.repo),
        "export marker must not be stranded after rescuing a foreign index entry"
    );
    let rescues = rescue_operations(&scratch);
    assert_eq!(rescues.len(), 1);
    assert_eq!(
        rescued_file(&scratch, &rescues[0], b"staged.txt"),
        b"keep me\n"
    );
    let rescued_change: Change = load(&scratch.fixture.repo, &rescues[0]).unwrap();
    let rescued_tree: Tree = load(&scratch.fixture.repo, &rescued_change.tree).unwrap();
    assert!(rescued_tree.get(".git\u{200c}".as_bytes()).is_none());

    // A subsequent resume (as run at the start of `ord status`) succeeds cleanly.
    scratch.resume().unwrap();
    assert!(!marker_exists(&scratch.fixture.repo));
}

#[test]
fn index_rescue_smudges_using_staged_gitattributes_instead_of_working_tree() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    // Working tree starts with `.gitattributes` disabling text conversion and no `ident`.
    let working_attrs = b"*.txt -text\n";
    fs::write(root.join(".gitattributes"), working_attrs).unwrap();
    scratch.git(&["add", ".gitattributes"]);
    scratch.save_file(1, b".gitattributes", working_attrs);
    scratch.export().unwrap();

    // Stage a modified `.gitattributes` in `.git/index` enabling CRLF smudging and `ident`,
    // while keeping the working tree's `.gitattributes` unchanged.
    let staged_attrs = b"line.txt text eol=crlf\nnotes.txt ident\n";
    let hash_stdin = |bytes: &[u8]| -> String {
        let mut child = std::process::Command::new("git")
            .current_dir(&root)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let staged_attrs_blob = hash_stdin(staged_attrs);
    let line_blob = hash_stdin(b"one\ntwo\n");
    let notes_blob = hash_stdin(b"$Id$\n");
    scratch.git(&[
        "update-index",
        "--cacheinfo",
        &format!("100644,{staged_attrs_blob},.gitattributes"),
    ]);
    scratch.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("100644,{line_blob},line.txt"),
    ]);
    scratch.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("100644,{notes_blob},notes.txt"),
    ]);

    // Advance ord without changing working-tree `.gitattributes`, triggering index rescue.
    scratch.save_file(2, b".gitattributes", working_attrs);
    scratch.export().unwrap();

    let rescues = rescue_operations(&scratch);
    assert_eq!(rescues.len(), 1, "staged index must be rescued");
    assert_eq!(
        rescued_file(&scratch, &rescues[0], b"line.txt"),
        b"one\r\ntwo\r\n",
        "rescued line.txt must be smudged with staged eol=crlf attributes"
    );
    assert_eq!(
        rescued_file(&scratch, &rescues[0], b"notes.txt"),
        format!("$Id: {notes_blob} $\n").into_bytes(),
        "rescued notes.txt must be smudged with staged ident attributes via AttributeScratch"
    );
}

#[test]
fn head_matches_plan_detects_concurrent_head_changes_without_scanning_unrelated_branches() {
    let mut scratch = Scratch::new();
    scratch.save_file(1, b"a.txt", b"one\n");
    scratch.export().unwrap();
    let main_tip = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/main"])).unwrap();
    let main_tip_id =
        pqvcs_kernel::git::GitId::new(ObjectFormat::Sha1, &hex::decode(main_tip.trim()).unwrap())
            .unwrap();
    scratch.git(&["branch", "other", main_tip.trim()]);
    scratch.git(&["branch", "unrelated", main_tip.trim()]);

    let git = Git::find(scratch.fixture.repo.root()).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let planned_main = HeadState::Attached(b"refs/heads/main".to_vec());

    // Matching attached HEAD.
    assert!(
        head_matches_plan(&git, &cfg, &planned_main, Some(&main_tip_id)).unwrap(),
        "attached main at expected tip must match"
    );

    // Concurrent branch-tip change on main.
    let moved_commit = String::from_utf8(scratch.git(&[
        "commit-tree",
        &format!("{}^{{tree}}", main_tip.trim()),
        "-p",
        main_tip.trim(),
        "-m",
        "concurrent move",
    ]))
    .unwrap();
    let moved_hex = moved_commit.trim();
    scratch.git(&["update-ref", "refs/heads/main", moved_hex]);
    assert!(
        !head_matches_plan(&git, &cfg, &planned_main, Some(&main_tip_id)).unwrap(),
        "branch tip movement must be detected"
    );

    // Concurrent detachment to a different commit.
    scratch.git(&["checkout", "-q", "--detach", moved_hex]);
    assert!(
        !head_matches_plan(&git, &cfg, &planned_main, Some(&main_tip_id)).unwrap(),
        "detachment to another commit must be detected"
    );

    // Concurrent attachment to a different branch at a different commit.
    scratch.git(&["update-ref", "refs/heads/other", moved_hex]);
    scratch.git(&["checkout", "-q", "other"]);
    assert!(
        !head_matches_plan(&git, &cfg, &planned_main, Some(&main_tip_id)).unwrap(),
        "attachment to another branch at different tip must be detected"
    );

    // Unborn branch target mismatch when HEAD moves to another unborn branch.
    let planned_unborn = HeadState::Unborn(b"refs/heads/unborn-a".to_vec());
    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/unborn-a"]);
    assert!(
        head_matches_plan(&git, &cfg, &planned_unborn, None).unwrap(),
        "matching unborn HEAD must match"
    );
    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/unborn-b"]);
    assert!(
        !head_matches_plan(&git, &cfg, &planned_unborn, None).unwrap(),
        "different unborn HEAD must not match"
    );

    // On Unix, also verify zero full `for-each-ref` scans occur on Files and Reftable.
    #[cfg(unix)]
    {
        scratch.git(&["symbolic-ref", "HEAD", "refs/heads/main"]);
        let real_exe = git.exe().display().to_string();
        let log_path = scratch.fixture.repo.dir().join("head-check-calls.log");
        let unix_script = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{}\"\n\
             exec \"{}\" \"$@\"\n",
            log_path.display(),
            real_exe
        );
        let _bin_dir =
            crate::git::binary::test_support::TestDir::new_executable("sync-head-check-wrap");
        let wrapper = fake_git(
            _bin_dir.path(),
            "git-head-check-wrap",
            &unix_script,
            "@echo off\r\n",
        );
        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &wrapper);
        let wrapped = Git::find(scratch.fixture.repo.root()).unwrap();
        let _ = fs::write(&log_path, "");
        let moved_id =
            pqvcs_kernel::git::GitId::new(ObjectFormat::Sha1, &hex::decode(moved_hex).unwrap())
                .unwrap();
        assert!(head_matches_plan(&wrapped, &cfg, &planned_main, Some(&moved_id)).unwrap());
        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.trim().is_empty(),
            "Files backend loose HEAD check should spawn zero git subprocesses, got:\n{logged}"
        );
    }
}

#[test]
fn filter_updates_defers_all_branch_refs_during_git_operation_even_when_detached() {
    let old_id = GitId::new(pqvcs_kernel::git::ObjectFormat::Sha1, &[0x11; 20]).unwrap();
    let new_id = GitId::new(pqvcs_kernel::git::ObjectFormat::Sha1, &[0x22; 20]).unwrap();
    let make_update = |name: &[u8]| RefUpdate {
        name: name.to_vec(),
        old: Some(old_id.clone()),
        new: Some(new_id.clone()),
    };

    // Detached HEAD during a rebase: every refs/heads/* update is deferred.
    let planned = vec![
        make_update(b"refs/heads/main"),
        make_update(b"refs/heads/topic"),
        make_update(b"refs/tags/v1"),
    ];
    let (kept, deferred) = filter_updates(planned, Some("rebase"), None);
    assert!(deferred);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].name, b"refs/tags/v1");

    // Attached HEAD during a merge: both the attached branch and other
    // refs/heads/* branches are deferred.
    let planned = vec![
        make_update(b"refs/heads/main"),
        make_update(b"refs/heads/topic"),
    ];
    let (kept, deferred) = filter_updates(planned, Some("merge"), Some(b"refs/heads/topic"));
    assert!(deferred);
    assert!(kept.is_empty());

    // No active Git operation: all updates are kept and deferred is false.
    let planned = vec![
        make_update(b"refs/heads/main"),
        make_update(b"refs/heads/topic"),
    ];
    let (kept, deferred) = filter_updates(planned, None, None);
    assert!(!deferred);
    assert_eq!(kept.len(), 2);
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

#[test]
fn rescue_reuses_unchanged_parent_subtrees_with_minimal_cat_file_reads() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();

    // Build an 8-directory, 40-file repository and export it as an Origin::Exported commit.
    let mut dir_names = Vec::new();
    for d in 0..8 {
        dir_names.push(format!("dir{d}"));
    }
    let file_specs: Vec<(String, Vec<u8>)> = (0..5)
        .map(|f| {
            (
                format!("file{f}.txt"),
                format!("initial content {f}\n").into_bytes(),
            )
        })
        .collect();
    let dir_refs: Vec<(&str, Vec<TestFileSpec<'_>>)> = dir_names
        .iter()
        .map(|d| {
            let files: Vec<TestFileSpec<'_>> = file_specs
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
                .collect();
            (d.as_str(), files)
        })
        .collect();
    let dir_slices: Vec<TestDirSpec<'_>> = dir_refs
        .iter()
        .map(|(d, files)| (*d, files.as_slice()))
        .collect();

    for (d, files) in &dir_slices {
        fs::create_dir_all(root.join(d)).unwrap();
        for (name, bytes) in *files {
            fs::write(root.join(d).join(name), bytes).unwrap();
        }
    }
    let tree = build_nested_tree(&scratch.fixture.repo, &dir_slices);
    scratch.save_tree(10, &tree);
    scratch.export().unwrap();

    // Stage a single-file edit in dir0/file0.txt while leaving dir1..dir7 untouched.
    fs::write(root.join("dir0/file0.txt"), b"staged single-file edit\n").unwrap();
    scratch.git(&["add", "dir0/file0.txt"]);
    let staged_tree = git_write_tree(&scratch);

    // Save a different change so export triggers staged index rescue.
    scratch.save_empty(20);
    let _ = crate::git::objects::take_cat_file_read_counts();
    scratch.export().unwrap();
    let (tree_reads, blob_reads) = crate::git::objects::take_cat_file_read_counts();

    // Only root (staged + base) and dir0 (staged + base) should be read over CatFile,
    // and only the single modified blob dir0/file0.txt should be read.
    assert!(
        tree_reads <= 4,
        "expected at most 4 CatFile tree reads for single-file rescue across 8 dirs, got {tree_reads}"
    );
    assert_eq!(
        blob_reads, 1,
        "expected exactly 1 CatFile blob read for single-file rescue, got {blob_reads}"
    );

    let rescues = rescue_operations(&scratch);
    assert_eq!(rescues.len(), 1);
    let rescued_change: Change = load(&scratch.fixture.repo, &rescues[0]).unwrap();
    assert_eq!(
        read_nested_tree_file(
            &scratch.fixture.repo,
            &rescued_change.tree,
            &[b"dir0", b"file0.txt"]
        ),
        b"staged single-file edit\n"
    );
    assert_eq!(
        read_nested_tree_file(
            &scratch.fixture.repo,
            &rescued_change.tree,
            &[b"dir7", b"file4.txt"]
        ),
        b"initial content 4\n"
    );

    // Compare against a full unbased rescue of the same staged_tree: the resulting
    // Ordinality Tree ObjectId must be byte-for-byte identical.
    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let sync_id = store(
        &scratch.fixture.repo,
        &GitSyncRecord::new(
            cfg.object_format,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut full_marker = empty_marker(sync_id);
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        None,
        &mut full_marker,
    )
    .unwrap();
    let full_rev = full_marker.rescue.expect("unbased rescue").revision;
    let full_change: Change = load(&scratch.fixture.repo, &full_rev).unwrap();
    assert_eq!(
        rescued_change.tree, full_change.tree,
        "reused-subtree rescue must produce the exact same Tree as full unbased rescue"
    );
}

#[test]
fn rescue_handles_gitattributes_edits_in_root_and_nested_directories() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    scratch.git(&["config", "core.autocrlf", "false"]);

    let dirs: &[TestDirSpec<'_>] = &[
        (
            "dir_a",
            &[("a.txt", b"alpha\nline2\n"), ("keep.bin", b"raw\nbytes\n")],
        ),
        ("dir_b", &[("b.txt", b"beta\nline2\n")]),
    ];
    for (d, files) in dirs {
        fs::create_dir_all(root.join(d)).unwrap();
        for (name, bytes) in *files {
            fs::write(root.join(d).join(name), bytes).unwrap();
        }
    }
    let tree = build_nested_tree(&scratch.fixture.repo, dirs);
    scratch.save_tree(10, &tree);
    scratch.export().unwrap();

    // Case 1: nested dir_a/.gitattributes edit should re-smudge dir_a/a.txt to CRLF
    // while reusing dir_a/keep.bin and the untouched sibling dir_b.
    fs::write(root.join("dir_a/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    scratch.git(&["add", "dir_a/.gitattributes"]);
    let nested_staged_tree = git_write_tree(&scratch);

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mapping = crate::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let head_hex = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    let head_commit_id = GitId::new(ObjectFormat::Sha1, &hex::decode(head_hex).unwrap()).unwrap();
    let empty_sync = GitSyncRecord::new(
        cfg.object_format,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let base_pair = recorded_rescue_base(
        &scratch.fixture.repo,
        &mapping,
        &empty_sync,
        true,
        &head_commit_id,
    )
    .unwrap()
    .expect("exported HEAD should provide a rescue base");

    let sync_id = store(&scratch.fixture.repo, &empty_sync).unwrap();
    let mut nested_marker = empty_marker(sync_id.clone());
    let _ = crate::git::objects::take_cat_file_read_counts();
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &nested_staged_tree,
        Some((&base_pair.0, &base_pair.1)),
        &mut nested_marker,
    )
    .unwrap();
    let (nested_tree_reads, nested_blob_reads) = crate::git::objects::take_cat_file_read_counts();
    assert!(
        nested_tree_reads <= 4,
        "dir_b should be pruned on nested .gitattributes edit, got {nested_tree_reads} tree reads"
    );
    // Only dir_a/.gitattributes (probed + converted) and dir_a/a.txt should be read;
    // dir_a/keep.bin and dir_b/b.txt are reused without reading blobs.
    assert!(
        nested_blob_reads <= 3,
        "unaffected files should be reused on nested .gitattributes edit, got {nested_blob_reads} blob reads"
    );
    let nested_rev = nested_marker.rescue.expect("nested rescue").revision;
    let nested_change: Change = load(&scratch.fixture.repo, &nested_rev).unwrap();
    assert_eq!(
        read_nested_tree_file(
            &scratch.fixture.repo,
            &nested_change.tree,
            &[b"dir_a", b"a.txt"]
        ),
        b"alpha\r\nline2\r\n"
    );
    assert_eq!(
        read_nested_tree_file(
            &scratch.fixture.repo,
            &nested_change.tree,
            &[b"dir_b", b"b.txt"]
        ),
        b"beta\nline2\n"
    );

    // Case 2: root .gitattributes edit should re-smudge both dir_a/a.txt and dir_b/b.txt.
    scratch.git(&["rm", "-qf", "dir_a/.gitattributes"]);
    fs::write(root.join(".gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    scratch.git(&["add", ".gitattributes"]);
    let root_staged_tree = git_write_tree(&scratch);

    let mut root_marker = empty_marker(sync_id.clone());
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &root_staged_tree,
        Some((&base_pair.0, &base_pair.1)),
        &mut root_marker,
    )
    .unwrap();
    let root_rev = root_marker.rescue.expect("root attrs rescue").revision;
    let root_change: Change = load(&scratch.fixture.repo, &root_rev).unwrap();

    let mut unbased_marker = empty_marker(sync_id);
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &root_staged_tree,
        None,
        &mut unbased_marker,
    )
    .unwrap();
    let unbased_rev = unbased_marker.rescue.expect("unbased root rescue").revision;
    let unbased_change: Change = load(&scratch.fixture.repo, &unbased_rev).unwrap();
    assert_eq!(root_change.tree, unbased_change.tree);
    assert_eq!(
        read_nested_tree_file(
            &scratch.fixture.repo,
            &root_change.tree,
            &[b"dir_a", b"a.txt"]
        ),
        b"alpha\r\nline2\r\n"
    );
    assert_eq!(
        read_nested_tree_file(
            &scratch.fixture.repo,
            &root_change.tree,
            &[b"dir_b", b"b.txt"]
        ),
        b"beta\r\nline2\r\n"
    );
}

#[test]
fn rescue_falls_back_to_unpruned_probe_for_delegated_filter_attributes() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();

    let dirs: &[TestDirSpec<'_>] = &[
        (
            "sub",
            &[(".gitattributes", b"*.txt ident\n"), ("id.txt", b"$Id$\n")],
        ),
        ("other", &[("x.txt", b"before\n")]),
    ];
    for (d, files) in dirs {
        fs::create_dir_all(root.join(d)).unwrap();
        for (name, bytes) in *files {
            fs::write(root.join(d).join(name), bytes).unwrap();
        }
    }
    let tree = build_nested_tree(&scratch.fixture.repo, dirs);
    scratch.save_tree(10, &tree);
    scratch.export().unwrap();

    // Stage a change only in other/x.txt so sub/ is unchanged and initially pruned;
    // parent_attrs has `ident` (delegated), which must trigger the unpruned probe fallback.
    fs::write(root.join("other/x.txt"), b"after\n").unwrap();
    scratch.git(&["add", "other/x.txt"]);
    let staged_tree = git_write_tree(&scratch);

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mapping = crate::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let head_hex = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    let head_commit_id = GitId::new(ObjectFormat::Sha1, &hex::decode(head_hex).unwrap()).unwrap();
    let empty_sync = GitSyncRecord::new(
        cfg.object_format,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let base_pair = recorded_rescue_base(
        &scratch.fixture.repo,
        &mapping,
        &empty_sync,
        true,
        &head_commit_id,
    )
    .unwrap()
    .expect("exported HEAD should provide a rescue base");

    let sync_id = store(&scratch.fixture.repo, &empty_sync).unwrap();
    let mut based_marker = empty_marker(sync_id.clone());
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        Some((&base_pair.0, &base_pair.1)),
        &mut based_marker,
    )
    .unwrap();
    let based_rev = based_marker
        .rescue
        .expect("based delegated rescue")
        .revision;
    let based_change: Change = load(&scratch.fixture.repo, &based_rev).unwrap();

    let mut unbased_marker = empty_marker(sync_id);
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        None,
        &mut unbased_marker,
    )
    .unwrap();
    let unbased_rev = unbased_marker
        .rescue
        .expect("unbased delegated rescue")
        .revision;
    let unbased_change: Change = load(&scratch.fixture.repo, &unbased_rev).unwrap();

    assert_eq!(based_change.tree, unbased_change.tree);
    let expanded = read_nested_tree_file(
        &scratch.fixture.repo,
        &based_change.tree,
        &[b"sub", b"id.txt"],
    );
    let expanded_str = String::from_utf8(expanded).unwrap();
    assert!(
        expanded_str.starts_with("$Id: ") && expanded_str.ends_with(" $\n"),
        "expected delegated ident expansion in rescued tree, got: {expanded_str:?}"
    );
}

#[test]
fn rescue_disables_base_reuse_for_observed_or_foreign_commits_and_skips_hfs_attr_dirs() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    scratch.save_empty(1);
    scratch.export().unwrap();

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let empty_sync = GitSyncRecord::new(
        cfg.object_format,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();

    // 1. Replacement refs (allow_recorded == false) disable base reuse.
    let exported_hex = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    let exported_id = GitId::new(ObjectFormat::Sha1, &hex::decode(exported_hex).unwrap()).unwrap();
    let mapping = crate::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    assert!(recorded_rescue_base(
        &scratch.fixture.repo,
        &mapping,
        &empty_sync,
        true,
        &exported_id
    )
    .unwrap()
    .is_some());
    assert!(
        recorded_rescue_base(
            &scratch.fixture.repo,
            &mapping,
            &empty_sync,
            false,
            &exported_id
        )
        .unwrap()
        .is_none(),
        "replacement refs must disable base reuse"
    );

    // 2. Origin::Observed commits disable base reuse (to avoid skipping HFS-alias warnings).
    scratch.git(&["commit", "--allow-empty", "-qm", "observed git commit"]);
    let observed_hex = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    let observed_id = GitId::new(ObjectFormat::Sha1, &hex::decode(observed_hex).unwrap()).unwrap();
    crate::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    let mapping_after =
        crate::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    assert!(
        recorded_rescue_base(
            &scratch.fixture.repo,
            &mapping_after,
            &empty_sync,
            true,
            &observed_id,
        )
        .unwrap()
        .is_none(),
        "Origin::Observed commit must disable rescue base reuse"
    );

    // 3. Staged HFS-alias directory containing a .gitattributes file is skipped by probe and importer.
    let attr_blob = String::from_utf8(git_with_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"* text eol=crlf\n",
    ))
    .unwrap()
    .trim()
    .to_owned();
    let file_blob = String::from_utf8(git_with_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"normal\n",
    ))
    .unwrap()
    .trim()
    .to_owned();
    let hfs_dir_tree = String::from_utf8(git_with_stdin(
        &root,
        &["mktree"],
        format!("100644 blob {attr_blob}\t.gitattributes\n").as_bytes(),
    ))
    .unwrap()
    .trim()
    .to_owned();
    let staged_hex = String::from_utf8(git_with_stdin(
        &root,
        &["mktree"],
        format!("040000 tree {hfs_dir_tree}\t.git\u{200c}\n100644 blob {file_blob}\tok.txt\n")
            .as_bytes(),
    ))
    .unwrap()
    .trim()
    .to_owned();
    let staged_tree = GitId::new(ObjectFormat::Sha1, &hex::decode(staged_hex).unwrap()).unwrap();

    let sync_id = store(&scratch.fixture.repo, &empty_sync).unwrap();
    let mut marker = empty_marker(sync_id);
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        None,
        &mut marker,
    )
    .unwrap();
    let rescued_rev = marker.rescue.expect("hfs rescue").revision;
    let rescued_change: Change = load(&scratch.fixture.repo, &rescued_rev).unwrap();
    let rescued_tree: Tree = load(&scratch.fixture.repo, &rescued_change.tree).unwrap();
    assert!(rescued_tree.get(".git\u{200c}".as_bytes()).is_none());
    assert_eq!(
        rescued_file(&scratch, &rescued_rev, b"ok.txt"),
        b"normal\n",
        ".gitattributes inside skipped HFS-alias directory must not affect normal files"
    );
}

#[test]
fn rescue_unborn_and_unmapped_fallback_reads_each_git_tree_at_most_once() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();

    // Unborn repository with 5 subdirectories (1 root + 5 subdirs = 6 Git trees).
    for d in 0..5 {
        let dir = root.join(format!("d{d}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("f.txt"), format!("unborn {d}\n")).unwrap();
        scratch.git(&["add", &format!("d{d}/f.txt")]);
    }
    let staged_tree = git_write_tree(&scratch);

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let empty_sync = GitSyncRecord::new(
        cfg.object_format,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();

    // Unmapped commit ID returns None from recorded_rescue_base.
    let unmapped = GitId::new(ObjectFormat::Sha1, &[0xAB; 20]).unwrap();
    let mapping = crate::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    assert!(recorded_rescue_base(
        &scratch.fixture.repo,
        &mapping,
        &empty_sync,
        true,
        &unmapped
    )
    .unwrap()
    .is_none());

    let sync_id = store(&scratch.fixture.repo, &empty_sync).unwrap();
    let mut marker = empty_marker(sync_id);
    let _ = crate::git::objects::take_cat_file_read_counts();
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        None,
        &mut marker,
    )
    .unwrap();
    let (tree_reads, blob_reads) = crate::git::objects::take_cat_file_read_counts();
    assert_eq!(
        tree_reads, 6,
        "fallback rescue with ParsedGitTreeCache must read each of the 6 Git trees once, got {tree_reads}"
    );
    assert_eq!(blob_reads, 5);
}

#[test]
fn clean_atomic_export_with_context_skips_config_reload_skip_worktree_and_ref_rescan() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();

    let root = scratch.fixture.repo.root().to_path_buf();
    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mapping = crate::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let observed =
        refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(&mapping)).unwrap();
    let wc_state = WcState::load(&scratch.fixture.repo).unwrap();
    let bridge_marked = index::bridge_marked(&scratch.fixture.repo).unwrap();

    let mut ctx = BridgeContext::default();
    ctx.set_git(git);
    ctx.set_config(cfg);
    ctx.set_git_state(observed);
    ctx.set_wc_state(wc_state);
    ctx.set_bridge_marked(bridge_marked);

    scratch.save_empty(2);

    config::reset_find_and_read_count();
    index::reset_read_marked_count();
    refs::reset_read_state_count();
    refs::reset_files_state_scan_count();
    pqvcs_cli_core::wc::state::reset_load_count();

    export_with_context(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &mapping,
        Some(&mut ctx),
    )
    .unwrap();

    assert_eq!(
        config::find_and_read_count(),
        0,
        "export_once must reuse cached Git and GitConfig from BridgeContext"
    );
    assert_eq!(
        index::read_marked_count(),
        0,
        "export_once must reuse cached bridge_marked and skip read_marked when mark/unmark are empty"
    );
    assert_eq!(
        refs::read_state_count(),
        0,
        "clean atomic export must derive post-export GitState without calling read_state_with_mapping"
    );
    assert_eq!(
        refs::files_state_scan_count(),
        0,
        "clean atomic export must perform zero full files ref scans"
    );
    assert_eq!(
        pqvcs_cli_core::wc::state::load_count(),
        0,
        "export_once must reuse cached WcState from BridgeContext"
    );

    let updated_mapping =
        crate::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let sync = updated_mapping.sync_point().expect("sync point recorded");
    assert_eq!(sync.head, HeadState::Attached(b"refs/heads/main".to_vec()));
    let main_hex = scratch.main().expect("refs/heads/main exists");
    let recorded_main = sync
        .refs()
        .iter()
        .find(|(name, _)| name == b"refs/heads/main")
        .map(|(_, id)| hex::encode(id.bytes()));
    assert_eq!(recorded_main.as_deref(), Some(main_hex.as_str()));
}

#[test]
fn clean_atomic_export_with_context_skips_post_export_ref_rescan_on_reftable() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    // Re-initialize .git with the reftable ref backend if supported by Git.
    fs::remove_dir_all(root.join(".git")).unwrap();
    let init = real_git(
        &root,
        &["init", "--ref-format=reftable", "-q", "-b", "main"],
    );
    if !init.status.success() {
        return;
    }
    scratch.git(&["config", "user.name", "Test"]);
    scratch.git(&["config", "user.email", "test@example.com"]);
    let _ = fs::remove_file(scratch.fixture.repo.dir().join("git").join("config-cache"));

    scratch.save_empty(1);
    scratch.export().unwrap();

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    assert!(matches!(cfg.ref_storage, config::RefStorage::Reftable));
    let mapping = crate::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let observed =
        refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(&mapping)).unwrap();
    let wc_state = WcState::load(&scratch.fixture.repo).unwrap();
    let bridge_marked = index::bridge_marked(&scratch.fixture.repo).unwrap();

    let mut ctx = BridgeContext::default();
    ctx.set_git(git);
    ctx.set_config(cfg);
    ctx.set_git_state(observed);
    ctx.set_wc_state(wc_state);
    ctx.set_bridge_marked(bridge_marked);

    scratch.save_empty(2);

    config::reset_find_and_read_count();
    index::reset_read_marked_count();
    refs::reset_read_state_count();

    export_with_context(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &mapping,
        Some(&mut ctx),
    )
    .unwrap();

    assert_eq!(config::find_and_read_count(), 0);
    assert_eq!(index::read_marked_count(), 0);
    assert_eq!(
        refs::read_state_count(),
        0,
        "clean atomic export on reftable backend must perform zero post-export read_state_with_mapping scans"
    );
    let updated_mapping =
        crate::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let sync = updated_mapping.sync_point().expect("sync point recorded");
    let main_hex = scratch.main().expect("refs/heads/main exists");
    let recorded_main = sync
        .refs()
        .iter()
        .find(|(name, _)| name == b"refs/heads/main")
        .map(|(_, id)| hex::encode(id.bytes()));
    assert_eq!(recorded_main.as_deref(), Some(main_hex.as_str()));
}

#[test]
fn split_transaction_and_atomic_head_drift_fall_back_to_read_state_with_mapping() {
    // 1. Split transaction (`fault::split_refs_and_head`) falls back to read_state_with_mapping.
    {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let root = scratch.fixture.repo.root().to_path_buf();
        let git = Git::find(&root).unwrap();
        let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
        let mapping =
            crate::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
        let observed =
            refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(&mapping)).unwrap();
        let mut ctx = BridgeContext::default();
        ctx.set_git(git);
        ctx.set_config(cfg);
        ctx.set_git_state(observed);
        scratch.save_empty(2);

        fault::set(|_| false);
        refs::reset_read_state_count();
        export_with_context(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            &mapping,
            Some(&mut ctx),
        )
        .unwrap();
        fault::clear();
        assert_eq!(
            refs::read_state_count(),
            1,
            "split transaction must fall back to read_state_with_mapping"
        );
    }

    // 2. Concurrent detached HEAD drift without fault::split_refs_and_head is still
    //    detected via the single HEAD check and parks the detached commit.
    {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let root = scratch.fixture.repo.root().to_path_buf();
        let git = Git::find(&root).unwrap();
        let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
        let mapping =
            crate::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
        let observed =
            refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(&mapping)).unwrap();
        let mut ctx = BridgeContext::default();
        ctx.set_git(git);
        ctx.set_config(cfg);
        ctx.set_git_state(observed);
        scratch.save_empty(2);

        let detached = detach_head_on_unbranched_commit_in(&root, "concurrent detached HEAD");
        refs::reset_read_state_count();
        export_with_context(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            &mapping,
            Some(&mut ctx),
        )
        .unwrap();
        assert!(
            refs::read_state_count() >= 1,
            "HEAD drift detected on atomic path must fall back to read_state_with_mapping"
        );
        let view: View = load(
            &scratch.fixture.repo,
            scratch.fixture.idx.current_view().unwrap(),
        )
        .unwrap();
        assert!(
            view.branch(b"parked:HEAD:1").is_some(),
            "concurrent detached HEAD commit must be parked"
        );
        scratch.export().unwrap();
        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/HEAD/1"]))
                .unwrap()
                .trim(),
            detached
        );
    }
}
