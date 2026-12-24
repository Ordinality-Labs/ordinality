use crate::support::{git_hex, load, store, MAIN_REF};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::export::{export, ExportReport, ExportedCommit};
use pqvcs_cli_git::git::objects::{
    commit_body, parse_tree, tree_body, CatFile, GitTreeEntry, LooseWriter, NewCommit,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    parse_commit_body, ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use std::fs;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::history::{ChangeId, Conflict, ConflictOrigin, ConflictSide};

use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init, Fixture};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use pqvcs_cli_git::git::mapping;

const FORMAT: ObjectFormat = ObjectFormat::Sha1;

struct Scratch {
    fixture: Fixture,
    git: Git,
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
        let git = Git::find(root).unwrap();
        let scratch = Self {
            fixture,
            git,
            _env: env,
        };
        scratch.git(&["config", "user.name", "Export Test"]);
        scratch.git(&["config", "user.email", "export@ord.invalid"]);
        scratch.git(&["config", "core.autocrlf", "false"]);
        scratch.git(&["config", "core.filemode", "false"]);
        scratch
    }

    fn git(&self, args: &[&str]) -> Vec<u8> {
        let out = real_git(self.fixture.repo.root(), args);
        assert!(out.status.success(), "git {args:?}: {out:?}");
        out.stdout
    }

    fn writer(&self) -> LooseWriter {
        LooseWriter::new(self.git.git_dir().join("objects"), FORMAT)
    }

    fn remove_object(&self, git: &GitId) {
        let hex = git_hex(git);
        let (dir, name) = hex.split_at(2);
        fs::remove_file(self.git.git_dir().join("objects").join(dir).join(name)).unwrap();
    }

    fn plan(&mut self) -> ExportReport {
        let f = &mut self.fixture;
        let mapping = mapping::load(&f.repo, &f.idx).unwrap();
        let len = f.idx.ops().len();
        let report = export(&f.repo, &mut f.idx, &f.device, &mapping, &self.git).unwrap();
        assert_eq!(
            f.idx.ops().len(),
            len,
            "object export recorded an Operation"
        );
        report
    }

    fn record_sync(&mut self, kind: u64, view: &View, sync: &GitSyncRecord) {
        let f = &mut self.fixture;
        let sync = store(&f.repo, sync).unwrap();
        record(&f.repo, &mut f.idx, &f.device, kind, view, &[sync], None).unwrap();
    }

    fn revision(&self, tag: u8, tree: &ObjectId, parents: &[ObjectId]) -> ObjectId {
        store(
            &self.fixture.repo,
            &Change {
                id: ChangeId([tag; 16]),
                parents: parents.to_vec(),
                predecessors: vec![],
                tree: tree.clone(),
                description: format!("revision {tag}\n").into_bytes(),
                time: 1_700_000_000_987,
            },
        )
        .unwrap()
    }

    fn save(&mut self, tip: &ObjectId, branches: &[(&[u8], &ObjectId)]) -> View {
        let empty = store(&self.fixture.repo, &Tree::empty()).unwrap();
        let wc = self.revision(99, &empty, std::slice::from_ref(tip));
        let branches = branches
            .iter()
            .map(|(name, id)| (name.to_vec(), (*id).clone()))
            .collect();
        let view = View::new(wc.clone(), branches).unwrap();
        let f = &mut self.fixture;
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &view,
            &[tip.clone(), wc],
            None,
        )
        .unwrap();
        view
    }

    fn remember_export(&mut self, view: &View, report: &ExportReport) {
        let mut refs = Vec::new();
        for update in &report.updates {
            let git = update.new.as_ref().unwrap();
            let name = std::str::from_utf8(&update.name).unwrap();
            self.git(&["update-ref", name, &git_hex(git)]);
            refs.push((update.name.clone(), git.clone()));
        }
        let sync = GitSyncRecord::new(
            FORMAT,
            report.head.clone().unwrap(),
            refs,
            report
                .commits
                .iter()
                .map(|item| item.record.clone())
                .collect(),
            vec![],
        )
        .unwrap();
        self.record_sync(op_type::GIT_EXPORT, view, &sync);
    }

    fn record_of(&self, commit: &ExportedCommit) -> GitCommitRecord {
        load(&self.fixture.repo, &commit.record).unwrap()
    }

    fn tree_of(&self, id: &GitId) -> Vec<GitTreeEntry> {
        let mut reader = CatFile::start(&self.git).unwrap();
        let (kind, body) = reader.read(id).unwrap().unwrap();
        assert_eq!(kind, GitObjectType::Tree);
        parse_tree(FORMAT, &body).unwrap()
    }

    fn raw(&self, kind: &str, id: &GitId) -> Vec<u8> {
        self.git(&["cat-file", kind, &git_hex(id)])
    }
}

fn entry(name: &[u8], kind: EntryKind, target: ObjectId) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind,
        target,
    }
}

fn blob(repo: &Repo, bytes: &[u8]) -> ObjectId {
    store_file(
        repo.store(),
        repo.config().hash,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn tree(repo: &Repo, entries: Vec<TreeEntry>) -> ObjectId {
    store(repo, &Tree::new(entries).unwrap()).unwrap()
}

fn get<'a>(entries: &'a [GitTreeEntry], name: &[u8]) -> &'a GitTreeEntry {
    entries.iter().find(|entry| entry.name == name).unwrap()
}

#[test]
fn writes_parent_first_with_git_modes_and_reuses_unchanged_directory() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let raw = blob(repo, b"raw\r\n");
    let attrs = blob(repo, b"regular text\nexecutable text\n");
    let subdir = tree(repo, vec![entry(b"raw", EntryKind::File, raw)]);
    let parent_tree = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, attrs.clone()),
            entry(b"dir", EntryKind::Directory, subdir.clone()),
        ],
    );
    let parent = scratch.revision(1, &parent_tree, &[]);
    let second_parent = scratch.revision(2, &parent_tree, &[]);
    let conflict = store(
        repo,
        &Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::entry(EntryKind::File, blob(repo, b"mine\r\n")),
            base: ConflictSide::entry(EntryKind::File, blob(repo, b"base\n")),
            other: ConflictSide::absent(),
        },
    )
    .unwrap();
    let link = GitId::new(FORMAT, &[7; 20]).unwrap();
    let module = store(repo, &GitLink { id: link.clone() }).unwrap();
    let tip_tree = tree(
        repo,
        vec![
            entry(b"dir", EntryKind::Directory, subdir),
            entry(b".gitattributes", EntryKind::File, attrs),
            entry(b"regular", EntryKind::File, blob(repo, b"one\r\ntwo\r\n")),
            entry(
                b"executable",
                EntryKind::Executable,
                blob(repo, b"#!script\r\n"),
            ),
            entry(b"link", EntryKind::Symlink, blob(repo, b"regular")),
            entry(b"conflicted", EntryKind::Conflict, conflict),
            entry(b"module", EntryKind::Submodule, module),
        ],
    );
    let tip = scratch.revision(3, &tip_tree, &[parent.clone(), second_parent.clone()]);
    scratch.save(&tip, &[(b"main", &tip)]);
    let report = scratch.plan();
    assert!(report.warnings.is_empty());
    assert!(report.observed.refs.is_empty());
    assert_eq!(report.observed.head, HeadState::Unborn(MAIN_REF.to_vec()));
    assert_eq!(report.head, Some(HeadState::Attached(MAIN_REF.to_vec())));
    assert!(!scratch.git.git_dir().join("index").exists());
    assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
    assert!(scratch.git(&["for-each-ref"]).is_empty());
    assert_eq!(
        report
            .commits
            .iter()
            .map(|item| &item.revision)
            .collect::<Vec<_>>(),
        vec![&parent, &second_parent, &tip]
    );
    let parent_record = scratch.record_of(&report.commits[0]);
    let parent_body = parse_commit_body(FORMAT, &parent_record.body).unwrap();
    let tip_record = scratch.record_of(&report.commits[2]);
    let body = parse_commit_body(FORMAT, &tip_record.body).unwrap();
    assert_eq!(tip_record.origin, Origin::Exported);
    assert_eq!(
        body.parents,
        vec![report.commits[0].git.clone(), report.commits[1].git.clone()]
    );
    assert_eq!(
        body.author,
        b"Export Test <export@ord.invalid> 1700000000 +0000"
    );
    assert_eq!(body.committer, body.author);
    assert_eq!(body.ord_change, Some(ChangeId([3; 16])));
    assert_eq!(body.message, b"revision 3\n");
    let expected = [
        (b"regular".as_slice(), 0o100644, b"one\ntwo\n".as_slice()),
        (b"executable", 0o100755, b"#!script\n"),
        (b"link", 0o120000, b"regular"),
        (b"conflicted", 0o100644, b"<<<<<<< current\nmine\r\n||||||| after agent run\nbase\n=======\n>>>>>>> before agent run\n"),
    ];
    let entries = scratch.tree_of(&body.tree);
    for (name, mode, bytes) in expected {
        let entry = get(&entries, name);
        assert_eq!(entry.mode, mode);
        assert_eq!(scratch.raw("blob", &entry.id), bytes);
    }
    let directory = get(&entries, b"dir");
    assert_eq!(directory.mode, 0o040000);
    assert_eq!(
        directory.id,
        get(&scratch.tree_of(&parent_body.tree), b"dir").id
    );
    let nested = scratch.tree_of(&directory.id);
    assert_eq!(scratch.raw("blob", &get(&nested, b"raw").id), b"raw\r\n");
    let module = get(&entries, b"module");
    assert_eq!((module.mode, &module.id), (0o160000, &link));
    assert_eq!(scratch.raw("commit", &tip_record.id), tip_record.body);
    let all = scratch.git(&[
        "cat-file",
        "--batch-all-objects",
        "--batch-check=%(objectname)",
    ]);
    for id in std::str::from_utf8(&all).unwrap().lines() {
        scratch.git(&["cat-file", "-p", id]);
    }
    scratch.git(&["update-ref", "refs/heads/main", &git_hex(&tip_record.id)]);
    assert!(scratch.git(&["fsck", "--strict"]).is_empty());
}

#[test]
fn restores_a_pruned_commit_then_rewrites_it_when_clean_changes_the_tree() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let root = tree(
        repo,
        vec![entry(b"file", EntryKind::File, blob(repo, b"raw\r\n"))],
    );
    let tip = scratch.revision(1, &root, &[]);
    let view = scratch.save(&tip, &[(b"main", &tip)]);
    let first = scratch.plan();
    scratch.remember_export(&view, &first);
    let old = scratch.record_of(&first.commits[0]);
    let parsed = parse_commit_body(FORMAT, &old.body).unwrap();
    let empty = scratch.plan();
    assert!(empty.commits.is_empty() && empty.updates.is_empty() && empty.warnings.is_empty());
    assert!(empty.head.is_none());

    scratch.remove_object(&old.id);
    scratch.remove_object(&get(&scratch.tree_of(&parsed.tree), b"file").id);
    scratch.remove_object(&parsed.tree);
    let restored = scratch.plan();
    assert_eq!(restored.commits.len(), 1);
    assert_eq!(restored.commits[0].revision, tip);
    assert_eq!(scratch.record_of(&restored.commits[0]), old);
    assert_eq!(scratch.raw("commit", &old.id), old.body);
    assert!(restored.updates.is_empty() && restored.head.is_none());
    assert!(scratch.git(&["fsck", "--strict"]).is_empty());

    scratch.remove_object(&old.id);
    scratch.git(&["config", "core.autocrlf", "true"]);
    scratch.git(&["config", "user.name", "Not the original author"]);
    let rebuilt = scratch.plan();
    assert_eq!(rebuilt.commits.len(), 1);
    let new = scratch.record_of(&rebuilt.commits[0]);
    assert_ne!(new.id, old.id);
    let new_body = parse_commit_body(FORMAT, &new.body).unwrap();
    assert_eq!(new_body.author, parsed.author);
    assert_eq!(new_body.committer, parsed.committer);
    assert_eq!(new_body.ord_change, parsed.ord_change);
    assert_eq!(new_body.message, parsed.message);
    assert_eq!(
        scratch.raw("blob", &get(&scratch.tree_of(&new_body.tree), b"file").id),
        b"raw\n"
    );
    assert_eq!(rebuilt.updates[0].old.as_ref(), Some(&old.id));
    assert_eq!(rebuilt.updates[0].new.as_ref(), Some(&new.id));
}

#[test]
fn foreign_entries_survive_until_shadowed_and_missing_ones_block_dependent_refs() {
    let mut scratch = Scratch::new();
    let old_wc = init_view(&scratch);
    let empty = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
    let parent = scratch.revision(1, &empty, &[]);
    let writer = scratch.writer();
    let payload = writer
        .write(GitObjectType::Blob, b"hidden content\n")
        .unwrap();
    let dir = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[GitTreeEntry {
                mode: 0o100644,
                name: b"keep".to_vec(),
                id: payload.clone(),
            }])
            .unwrap(),
        )
        .unwrap();
    let root = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[GitTreeEntry {
                mode: 0o040000,
                name: b"foreign".to_vec(),
                id: dir.clone(),
            }])
            .unwrap(),
        )
        .unwrap();
    writer.flush().unwrap();
    let foreign = ForeignEntry {
        path: b"foreign/keep".to_vec(),
        mode: 0o100644,
        id: payload.clone(),
    };
    observe(
        &mut scratch,
        &old_wc,
        &parent,
        root,
        vec![],
        vec![foreign.clone()],
    );
    let tip = scratch.revision(2, &empty, std::slice::from_ref(&parent));
    let repo = &scratch.fixture.repo;
    let replacement = tree(
        repo,
        vec![entry(
            b"foreign",
            EntryKind::File,
            blob(repo, b"replacement"),
        )],
    );
    let child = scratch.revision(3, &replacement, std::slice::from_ref(&tip));
    let independent = scratch.revision(4, &empty, &[]);
    scratch.save(
        &child,
        &[(b"main", &child), (b"parked:other/topic:2", &independent)],
    );
    let report = scratch.plan();
    assert_eq!(report.commits.len(), 3);
    let inherited = scratch.record_of(&report.commits[0]);
    assert_eq!(inherited.foreign_entries(), std::slice::from_ref(&foreign));
    let body = parse_commit_body(FORMAT, &inherited.body).unwrap();
    assert_eq!(get(&scratch.tree_of(&body.tree), b"foreign").id, dir);
    assert!(scratch
        .record_of(&report.commits[1])
        .foreign_entries()
        .is_empty());

    scratch.remove_object(&payload);
    let blocked = scratch.plan();
    assert_eq!(blocked.commits.len(), 1);
    assert_eq!(blocked.commits[0].revision, independent);
    assert!(blocked.head.is_none());
    assert_eq!(blocked.updates.len(), 1);
    assert_eq!(blocked.updates[0].name, b"refs/ord/parked/other%2Ftopic/2");
    assert!(blocked
        .warnings
        .iter()
        .any(|msg| msg.contains("refs/heads/main") && msg.contains("foreign/keep")));
}

fn init_view(scratch: &Scratch) -> View {
    let f = &scratch.fixture;
    load(&f.repo, f.idx.current_view().unwrap()).unwrap()
}

fn observe(
    scratch: &mut Scratch,
    view: &View,
    revision: &ObjectId,
    tree: GitId,
    boundary_parents: Vec<GitId>,
    foreign: Vec<ForeignEntry>,
) -> GitId {
    let change: Change = load(&scratch.fixture.repo, revision).unwrap();
    let body = commit_body(&NewCommit {
        tree,
        parents: boundary_parents.clone(),
        name: b"Original".to_vec(),
        email: b"original@ord.invalid".to_vec(),
        time_ms: 1000,
        change_id: change.id,
        message: b"observed\n".to_vec(),
        ord_signer: None,
        ord_agent_run: None,
    })
    .unwrap();
    let writer = scratch.writer();
    let git = writer.write(GitObjectType::Commit, &body).unwrap();
    writer.flush().unwrap();
    let record = GitCommitRecord::with_boundary_parents(
        git.clone(),
        body,
        revision.clone(),
        Origin::Observed,
        foreign,
        boundary_parents,
    )
    .unwrap();
    let record = store(&scratch.fixture.repo, &record).unwrap();
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Unborn(MAIN_REF.to_vec()),
        vec![],
        vec![record],
        vec![revision.clone()],
    )
    .unwrap();
    scratch.record_sync(op_type::GIT_IMPORT, view, &sync);
    git
}

#[test]
fn missing_boundary_commit_leaves_ref_at_observed_value() {
    let mut scratch = Scratch::new();
    let empty = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
    let revision = scratch.revision(1, &empty, &[]);
    let writer = scratch.writer();
    let root = writer.write(GitObjectType::Tree, b"").unwrap();
    writer.flush().unwrap();
    let boundary = GitId::new(FORMAT, &[9; 20]).unwrap();
    let view = init_view(&scratch);
    let old = observe(
        &mut scratch,
        &view,
        &revision,
        root,
        vec![boundary.clone()],
        vec![],
    );
    scratch.save(&revision, &[(b"main", &revision)]);
    fs::write(
        scratch.git.git_dir().join("refs/heads/main"),
        format!("{}\n", git_hex(&old)),
    )
    .unwrap();
    scratch.remove_object(&old);
    let report = scratch.plan();
    assert!(report.commits.is_empty() && report.updates.is_empty() && report.head.is_none());
    assert_eq!(report.observed.refs.get(MAIN_REF), Some(&old));
    assert!(report
        .warnings
        .iter()
        .any(|msg| msg.contains("boundary commit") && msg.contains(&git_hex(&boundary))));
}

#[test]
fn plans_only_explicit_ref_deletions_and_prefers_the_sync_head() {
    let mut scratch = Scratch::new();
    let empty = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
    let tip = scratch.revision(1, &empty, &[]);
    let view = scratch.save(&tip, &[(b"main", &tip), (b"topic", &tip), (b"gone", &tip)]);
    let mut first = scratch.plan();
    first.head = Some(HeadState::Attached(b"refs/heads/topic".to_vec()));
    scratch.remember_export(&view, &first);
    let git = &first.commits[0].git;
    scratch.git(&["update-ref", "refs/heads/git-only", &git_hex(git)]);
    scratch.save(&tip, &[(b"main", &tip), (b"topic", &tip)]);
    let planned = scratch.plan();
    assert!(planned.commits.is_empty());
    assert_eq!(
        planned.head,
        Some(HeadState::Attached(b"refs/heads/topic".to_vec()))
    );
    assert_eq!(planned.updates.len(), 1);
    assert_eq!(planned.updates[0].name, b"refs/heads/gone");
    assert_eq!(planned.updates[0].old.as_ref(), Some(git));
    assert_eq!(planned.updates[0].new, None);
}

#[test]
fn catch_up_export_converts_each_revision_under_its_own_attributes() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_owned();
    let ord_dir = scratch.fixture.repo.dir().to_owned();
    let utf16: Vec<u8> = "hi\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
    // The checkout holds the later save's rules, plus a deeper file that
    // turns the encoding off, in the work tree and the index.
    fs::write(root.join(".gitattributes"), b"").unwrap();
    fs::create_dir(root.join("sub")).unwrap();
    fs::write(
        root.join("sub/.gitattributes"),
        b"*.txt -working-tree-encoding\n",
    )
    .unwrap();
    scratch.git(&["add", ".gitattributes", "sub/.gitattributes"]);
    fs::create_dir(scratch.git.git_dir().join("info")).unwrap();
    fs::write(
        scratch.git.git_dir().join("info/attributes"),
        b"*.dat working-tree-encoding=UTF-16LE\n",
    )
    .unwrap();
    fs::write(
        ord_dir.join("global-attributes"),
        b"*.glob working-tree-encoding=UTF-16LE\n",
    )
    .unwrap();
    let relative = ord_dir
        .strip_prefix(&root)
        .unwrap()
        .join("global-attributes");
    scratch.git(&["config", "core.attributesFile", relative.to_str().unwrap()]);

    let repo = &scratch.fixture.repo;
    let encoded = blob(repo, &utf16);
    let sub = tree(
        repo,
        vec![entry(b"b.txt", EntryKind::File, encoded.clone())],
    );
    let rules = b"*.txt working-tree-encoding=UTF-16LE\n";
    let first_tree = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, blob(repo, rules)),
            entry(b"a.dat", EntryKind::File, encoded.clone()),
            entry(b"a.glob", EntryKind::File, encoded.clone()),
            entry(b"notes.txt", EntryKind::File, encoded.clone()),
            entry(b"sub", EntryKind::Directory, sub),
        ],
    );
    let second_tree = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, blob(repo, b"")),
            entry(b"notes.txt", EntryKind::File, encoded),
        ],
    );
    let first = scratch.revision(1, &first_tree, &[]);
    let second = scratch.revision(2, &second_tree, std::slice::from_ref(&first));
    scratch.save(&second, &[(b"main", &second)]);
    let report = scratch.plan();
    assert!(report.warnings.is_empty());
    assert_eq!(report.commits.len(), 2);
    assert_eq!(report.commits[0].revision, first);

    let tree_of = |commit: &ExportedCommit| {
        let record = scratch.record_of(commit);
        let tree = parse_commit_body(FORMAT, &record.body).unwrap().tree;
        scratch.tree_of(&tree)
    };
    let entries = tree_of(&report.commits[0]);
    for name in [b"notes.txt".as_slice(), b"a.dat", b"a.glob"] {
        assert_eq!(scratch.raw("blob", &get(&entries, name).id), b"hi\n");
    }
    let nested = scratch.tree_of(&get(&entries, b"sub").id);
    assert_eq!(scratch.raw("blob", &get(&nested, b"b.txt").id), b"hi\n");
    let entries = tree_of(&report.commits[1]);
    assert_eq!(scratch.raw("blob", &get(&entries, b"notes.txt").id), utf16);
    assert!(!ord_dir.join("git/attributes").exists());
    assert_eq!(
        scratch.git(&["ls-files"]),
        b".gitattributes\nsub/.gitattributes\n"
    );
}

#[test]
fn delegated_clean_filters_run_from_the_checkout() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_owned();
    fs::create_dir(root.join("tools")).unwrap();
    fs::write(root.join("tools/upper.sh"), b"tr a-z A-Z\n").unwrap();
    scratch.git(&["config", "filter.upper.clean", "sh tools/upper.sh"]);
    scratch.git(&["config", "filter.upper.required", "true"]);
    scratch.git(&["config", "--add", "filter.off.clean", "sh tools/upper.sh"]);
    scratch.git(&["config", "--add", "filter.off.clean", ""]);
    let repo = &scratch.fixture.repo;
    let rules = blob(repo, b"*.up filter=upper\n*.off filter=off\n");
    let text = blob(repo, b"hi\n");
    let root_tree = tree(
        repo,
        vec![
            entry(b".gitattributes", EntryKind::File, rules),
            entry(b"a.off", EntryKind::File, text.clone()),
            entry(b"a.up", EntryKind::File, text),
        ],
    );
    let revision = scratch.revision(1, &root_tree, &[]);
    scratch.save(&revision, &[(b"main", &revision)]);
    let report = scratch.plan();
    assert!(report.warnings.is_empty());
    let record = scratch.record_of(&report.commits[0]);
    let tree = parse_commit_body(FORMAT, &record.body).unwrap().tree;
    let entries = scratch.tree_of(&tree);
    assert_eq!(scratch.raw("blob", &get(&entries, b"a.up").id), b"HI\n");
    assert_eq!(scratch.raw("blob", &get(&entries, b"a.off").id), b"hi\n");
}

#[cfg(unix)]
#[test]
fn export_reuses_unchanged_filtered_parent_blobs_and_batches_clean() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_owned();
    fs::create_dir(root.join("tools")).unwrap();
    fs::write(root.join("tools/upper.sh"), b"tr a-z A-Z\n").unwrap();
    scratch.git(&["config", "filter.upper.clean", "sh tools/upper.sh"]);
    scratch.git(&["config", "filter.upper.required", "true"]);

    let log_path = scratch.fixture.repo.dir().join("export-git.log");
    let _wrapper_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("export-wrapper-bin");
    let real_git_path = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let wrapper = crate::support::fake_git(
        _wrapper_dir.path(),
        "git",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            crate::support::shell_quote(&log_path),
            crate::support::shell_quote(&real_git_path),
        ),
        "",
    );
    scratch._env.set("ORD_GIT", &wrapper);
    scratch.git = Git::find(&root).unwrap();

    let utf16le: Vec<u8> = "hi\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let rules = b"*.id ident\n*.enc working-tree-encoding=UTF-16LE\n*.up filter=upper\n";
    let repo = &scratch.fixture.repo;

    // Commit 1: 11 ident files + 1 encoded + 1 filtered file -> 1 batched hash-object --stdin-paths call.
    let mut entries_v1 = vec![
        entry(b".gitattributes", EntryKind::File, blob(repo, rules)),
        entry(b"doc.enc", EntryKind::File, blob(repo, &utf16le)),
        entry(b"doc.up", EntryKind::File, blob(repo, b"hello\n")),
    ];
    let mut ident_blobs = Vec::new();
    for i in 0..11 {
        let b = blob(
            repo,
            format!("file {i} $Id: 0000000000000000000000000000000000000000 $\n").as_bytes(),
        );
        ident_blobs.push(b.clone());
        entries_v1.push(entry(format!("f_{i:02}.id").as_bytes(), EntryKind::File, b));
    }
    let tree1 = tree(repo, entries_v1);
    let rev1 = scratch.revision(1, &tree1, &[]);
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    assert!(report1.warnings.is_empty());
    scratch.remember_export(&view1, &report1);

    let rec1 = scratch.record_of(&report1.commits[0]);
    let git_entries1 = scratch.tree_of(&parse_commit_body(FORMAT, &rec1.body).unwrap().tree);
    assert_eq!(
        scratch.raw("blob", &get(&git_entries1, b"doc.enc").id),
        b"hi\n"
    );
    assert_eq!(
        scratch.raw("blob", &get(&git_entries1, b"doc.up").id),
        b"HELLO\n"
    );
    assert_eq!(
        scratch.raw("blob", &get(&git_entries1, b"f_00.id").id),
        b"file 0 $Id$\n"
    );

    let log1 = fs::read_to_string(&log_path).unwrap();
    let batch_clean_1 = log1
        .lines()
        .filter(|line| line.contains("hash-object -w --stdin-paths"))
        .count();
    let single_clean_1 = log1
        .lines()
        .filter(|line| line.contains("hash-object -w --stdin "))
        .count();
    let scratch_config_1 = log1
        .lines()
        .filter(|line| line.contains("config -z --list") && !line.contains("--show-origin"))
        .count();
    assert_eq!(
        batch_clean_1, 1,
        "expected 1 batched hash-object call\n{log1}"
    );
    assert_eq!(
        single_clean_1, 0,
        "expected 0 single hash-object calls\n{log1}"
    );
    assert_eq!(
        scratch_config_1, 0,
        "expected 0 AttributeScratch config -z --list calls\n{log1}"
    );

    // Commit 2: edit 1 of the 11 ident files; 10 ident + doc.enc + doc.up are unchanged.
    fs::write(&log_path, b"").unwrap();
    let repo = &scratch.fixture.repo;
    let mut entries_v2 = vec![
        entry(b".gitattributes", EntryKind::File, blob(repo, rules)),
        entry(b"doc.enc", EntryKind::File, blob(repo, &utf16le)),
        entry(b"doc.up", EntryKind::File, blob(repo, b"hello\n")),
    ];
    for (i, orig_blob) in ident_blobs.iter().enumerate() {
        let b = if i == 0 {
            blob(
                repo,
                b"edited 0 $Id: 1111111111111111111111111111111111111111 $\n",
            )
        } else {
            orig_blob.clone()
        };
        entries_v2.push(entry(format!("f_{i:02}.id").as_bytes(), EntryKind::File, b));
    }
    let tree2 = tree(repo, entries_v2);
    let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"main", &rev2)]);
    let report2 = scratch.plan();
    assert!(report2.warnings.is_empty());

    let rec2 = scratch.record_of(&report2.commits[0]);
    let git_entries2 = scratch.tree_of(&parse_commit_body(FORMAT, &rec2.body).unwrap().tree);
    assert_eq!(
        scratch.raw("blob", &get(&git_entries2, b"f_00.id").id),
        b"edited 0 $Id$\n"
    );
    // All 10 unchanged ident siblings, doc.enc, and doc.up reused their parent blobs.
    for i in 1..11 {
        let name = format!("f_{i:02}.id");
        assert_eq!(
            get(&git_entries2, name.as_bytes()).id,
            get(&git_entries1, name.as_bytes()).id
        );
    }
    assert_eq!(
        get(&git_entries2, b"doc.enc").id,
        get(&git_entries1, b"doc.enc").id
    );
    assert_eq!(
        get(&git_entries2, b"doc.up").id,
        get(&git_entries1, b"doc.up").id
    );

    let log2 = fs::read_to_string(&log_path).unwrap();
    let hash_object_calls_2 = log2
        .lines()
        .filter(|line| line.contains("hash-object"))
        .count();
    assert_eq!(
        hash_object_calls_2, 1,
        "expected exactly 1 hash-object call for 1-file edit\n{log2}"
    );
}

#[test]
fn export_never_writes_or_deletes_remote_tracking_refs() {
    let mut scratch = Scratch::new();
    let t1 = tree(
        &scratch.fixture.repo,
        vec![entry(
            b"a.txt",
            EntryKind::File,
            blob(&scratch.fixture.repo, b"one\n"),
        )],
    );
    let rev1 = scratch.revision(1, &t1, &[]);
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);

    // Simulate a remote-tracking ref present in Git and in the sync record.
    let main_git = scratch.record_of(&report1.commits[0]).id;
    let remote_ref = b"refs/remotes/origin/main".to_vec();
    let hex_id = hex::encode(main_git.bytes());
    scratch.git(&["update-ref", "refs/remotes/origin/main", &hex_id]);
    let sync_with_remote = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![
            (b"refs/heads/main".to_vec(), main_git.clone()),
            (remote_ref.clone(), main_git.clone()),
        ],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let sync_id = scratch
        .fixture
        .repo
        .store()
        .put(&sync_with_remote.encode().unwrap())
        .unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::GIT_IMPORT,
        &view1,
        &[sync_id],
        None,
    )
    .unwrap();

    // Create a new local commit on main and plan export.
    let t2 = tree(
        &scratch.fixture.repo,
        vec![entry(
            b"a.txt",
            EntryKind::File,
            blob(&scratch.fixture.repo, b"two\n"),
        )],
    );
    let rev2 = scratch.revision(2, &t2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"main", &rev2)]);
    let report2 = scratch.plan();

    // Export plan must NEVER contain any ref update or deletion under refs/remotes/.
    assert!(
        report2
            .updates
            .iter()
            .all(|u| !u.name.starts_with(b"refs/remotes/")),
        "export unexpectedly targeted a remote-tracking ref: {:?}",
        report2.updates
    );
}
