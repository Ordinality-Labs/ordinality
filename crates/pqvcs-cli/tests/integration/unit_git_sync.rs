//! Public-API `git::sync` unit tests relocated from `src/git/sync.rs`.

use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::error::CliError;
use pqvcs_cli::git::binary::Git;
use pqvcs_cli::git::sync::{export, resume_export};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::state::WcState;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::common::lib_fixture::{
    fixture, init, isolate_git_env, real_git, undo, view, EnvGuard, Fixture,
};

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    let bytes = repo.store().get(id)?;
    T::decode(&bytes).map_err(|e| CliError::Kernel(pqvcs_kernel::KernelError::Decode(e)))
}

fn store<T: Canonical>(repo: &Repo, value: &T) -> Result<ObjectId, CliError> {
    let bytes = value.encode()?;
    Ok(repo.store().put(&bytes)?)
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
        #[cfg(debug_assertions)]
        env.set(pqvcs_cli::git::sync::INDEX_RETRY_DELAY_ENV, "0");
        init(&mut fixture);
        let root = fixture.repo.root();
        let out = real_git(root, &["init", "--template=", "-qb", "main"]);
        assert!(out.status.success(), "git init: {out:?}");
        pqvcs_cli_test_support::common::git::append_git_config_at(
            root,
            "\n[user]\n\tname = Sync Test\n\temail = sync@ord.invalid\n[core]\n\tautocrlf = false\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n",
        );
        Git::find(root).unwrap();
        pqvcs_cli::git::colocate::colocate(&fixture.repo).unwrap();
        Self { fixture, _env: env }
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
            self.fixture.device,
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
            self.fixture.device,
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
        let mapping = pqvcs_cli::git::mapping::load(&self.fixture.repo, &self.fixture.idx).unwrap();
        export(
            &self.fixture.repo,
            &mut self.fixture.idx,
            self.fixture.device,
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

fn commit_on_ref(scratch: &Scratch, git_ref: &str, message: &str) -> String {
    commit_on_ref_in(scratch.fixture.repo.root(), git_ref, message)
}

fn rescued_file(scratch: &Scratch, revision: &ObjectId, name: &[u8]) -> Vec<u8> {
    let repo = &scratch.fixture.repo;
    let change: Change = load(repo, revision).unwrap();
    let tree: Tree = load(repo, &change.tree).unwrap();
    let entry = tree.get(name).expect("rescued path");
    pqvcs_kernel::chunk::read_file(repo.store(), &entry.target).unwrap()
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

#[test]
fn repeated_export_with_no_changes_records_nothing() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let operations = scratch.fixture.idx.ops().len();
    scratch.export().unwrap();
    assert_eq!(scratch.fixture.idx.ops().len(), operations);
    assert_eq!(scratch.export_operations(), 1);
}

#[test]
fn a_git_move_before_planning_is_reimported_not_overwritten() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let raced = commit_on_ref(&scratch, "refs/heads/main", "git moved before planning");

    scratch.export().unwrap();

    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/main/1"]))
            .unwrap()
            .trim(),
        raced
    );
    assert_ne!(scratch.main().as_deref(), Some(raced.as_str()));
}

#[test]
fn a_no_write_retry_publishes_an_adopted_branch() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();

    scratch.git(&["branch", "topic"]);
    scratch.export().unwrap();
    scratch.git(&["update-ref", "-d", "refs/heads/topic"]);
    pqvcs_cli::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        scratch.fixture.device,
    )
    .unwrap();
    scratch.export().unwrap();

    let topic = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/heads/topic"],
    );
    assert!(
        !topic.status.success(),
        "a branch adopted by a no-write retry must stay deleted after its later Git deletion: {topic:?}"
    );
}

#[test]
fn repeated_recovery_uses_the_latest_interference_baseline() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    scratch.export().unwrap();
    scratch.git(&["branch", "topic"]);
    let first = commit_on_ref(&scratch, "refs/heads/topic", "topic first recovery edit");
    scratch.resume().unwrap();
    let second = commit_on_ref(&scratch, "refs/heads/topic", "topic second recovery edit");
    scratch.resume().unwrap();
    assert_ne!(first, second);

    fs::remove_file(&lock).unwrap();
    let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
    scratch.fixture.idx = idx;
    scratch.resume().unwrap();
    let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
    scratch.fixture.idx = idx;
    scratch.export().unwrap();

    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
            .unwrap()
            .trim(),
        second,
        "recovery must not roll the Git-only branch back to the first reconciled edit"
    );
}

#[test]
fn staged_tree_matching_replaced_head_original_tree_is_rescued() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    fs::write(root.join("original.txt"), b"original\n").unwrap();
    scratch.git(&["add", "original.txt"]);
    scratch.save_file(1, b"original.txt", b"original\n");
    scratch.export().unwrap();
    assert_eq!(rescue_operations(&scratch).len(), 0);
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap().trim().to_owned();
    let head = text(scratch.git(&["rev-parse", "HEAD"]));
    let original_tree = text(scratch.git(&["rev-parse", "HEAD^{tree}"]));

    fs::write(root.join("replacement.txt"), b"replacement\n").unwrap();
    scratch.git(&["add", "replacement.txt"]);
    let replacement_tree = text(scratch.git(&["write-tree"]));
    let replacement = text(scratch.git(&["commit-tree", &replacement_tree, "-m", "replacement"]));
    assert_ne!(replacement, head);
    scratch.git(&["replace", &head, &replacement]);
    scratch.git(&["read-tree", &original_tree]);
    assert_eq!(text(scratch.git(&["write-tree"])), original_tree);

    scratch.save_empty(2);
    scratch.export().unwrap();

    let rescues = rescue_operations(&scratch);
    assert_eq!(
        rescues.len(),
        1,
        "staged work differing from the replacement-visible HEAD must be rescued"
    );
    assert_eq!(
        rescued_file(&scratch, &rescues[0], b"original.txt"),
        b"original\n"
    );
    assert_eq!(scratch.git(&["ls-files"]), b"");
}

#[test]
fn replaced_staged_tree_and_blob_keep_the_raw_staged_file_in_the_rescue() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    let attributes = b"notes.txt ident\n";
    fs::write(root.join(".gitattributes"), attributes).unwrap();
    scratch.git(&["add", ".gitattributes"]);
    scratch.save_file(1, b".gitattributes", attributes);
    scratch.export().unwrap();
    assert_eq!(scratch.git(&["ls-files"]), b".gitattributes\n");
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap().trim().to_owned();
    let base_tree = text(scratch.git(&["rev-parse", "HEAD^{tree}"]));

    fs::write(root.join("notes.txt"), b"$Id$\n").unwrap();
    scratch.git(&["add", "notes.txt"]);
    let notes_blob = text(scratch.git(&["hash-object", "notes.txt"]));
    let staged_tree = text(scratch.git(&["write-tree"]));
    assert_ne!(staged_tree, base_tree);
    fs::write(root.join("poison.txt"), b"poison\n").unwrap();
    let poison = text(scratch.git(&["hash-object", "-w", "poison.txt"]));
    fs::remove_file(root.join("poison.txt")).unwrap();
    scratch.git(&["replace", &notes_blob, &poison]);
    scratch.git(&["replace", &staged_tree, &base_tree]);
    fs::remove_file(root.join("notes.txt")).unwrap();

    scratch.save_file(2, b".gitattributes", attributes);
    scratch.export().unwrap();

    let rescues = rescue_operations(&scratch);
    assert_eq!(rescues.len(), 1, "the raw staged tree must be rescued");
    assert_eq!(
        rescued_file(&scratch, &rescues[0], b"notes.txt"),
        format!("$Id: {notes_blob} $\n").into_bytes()
    );
    assert_eq!(scratch.git(&["ls-files"]), b".gitattributes\n");
}

#[test]
fn undo_of_the_first_save_leaves_the_index_empty() {
    let mut scratch = Scratch::new();
    let save = scratch.save_file(1, b"notes.txt", b"notes\n");
    scratch.export().unwrap();
    assert_eq!(scratch.git(&["ls-files"]), b"notes.txt\n");

    undo(&mut scratch.fixture, &save);
    scratch.export().unwrap();
    assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
    assert_eq!(scratch.main(), None);
    assert_eq!(scratch.git(&["ls-files"]), b"");
}

#[test]
fn finish_clears_skip_worktree_when_pending_path_recovers_without_view_change() {
    let mut scratch = Scratch::new();
    pqvcs_cli::git::colocate::colocate(&scratch.fixture.repo).unwrap();
    fs::write(scratch.fixture.repo.root().join("a.txt"), b"hello\n").unwrap();
    let file_id = store_file(
        scratch.fixture.repo.store(),
        scratch.fixture.repo.config().hash,
        b"hello\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let tree = Tree::new(vec![pqvcs_kernel::history::TreeEntry {
        name: b"a.txt".to_vec(),
        kind: pqvcs_kernel::history::EntryKind::File,
        target: file_id.clone(),
    }])
    .unwrap();
    scratch.save_tree(1, &tree);

    let entry = pqvcs_cli::wc::state::Entry {
        kind: pqvcs_kernel::history::EntryKind::File,
        target: file_id.clone(),
    };
    let mut wc_state = WcState::new(1);
    wc_state.records.insert(
        b"a.txt".to_vec(),
        pqvcs_cli::wc::state::WcRecord {
            state: pqvcs_cli::wc::state::PathState::Pending {
                wanted: Some(entry.clone()),
                disk: file_id,
                reason: b"locked".to_vec(),
            },
            size: 6,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    wc_state.save(&scratch.fixture.repo).unwrap();

    pqvcs_cli::commands::finish(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        scratch.fixture.device,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(scratch.git(&["ls-files", "-v", "a.txt"])).unwrap(),
        "S a.txt\n"
    );

    let mut recovered = WcState::new(2);
    recovered.records.insert(
        b"a.txt".to_vec(),
        pqvcs_cli::wc::state::WcRecord {
            state: pqvcs_cli::wc::state::PathState::Normal(entry),
            size: 6,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    recovered.save(&scratch.fixture.repo).unwrap();

    pqvcs_cli::commands::finish(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        scratch.fixture.device,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(scratch.git(&["ls-files", "-v", "a.txt"])).unwrap(),
        "H a.txt\n",
        "finish must clear skip-worktree when pending path becomes normal without a View change"
    );
}
