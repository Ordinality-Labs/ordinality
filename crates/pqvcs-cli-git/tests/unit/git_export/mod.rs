use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::attributes::AttributesLoader;
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{self, RefStorage};
use pqvcs_cli_git::git::convert::{self, AttributeScratch, FilterReusePolicy, FilterState};
use pqvcs_cli_git::git::export::format::git_hex;
use pqvcs_cli_git::git::export::rehydrate::rehydrate_commits;
use pqvcs_cli_git::git::objects::{
    commit_body, loose_object_exists, parse_tree, tree_body, CatFile, GitTreeEntry, LooseWriter,
    NewCommit,
};
use pqvcs_cli_git::git::refs::GitState;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    parse_commit_body, ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use std::fs;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::history::{ChangeId, Conflict, ConflictOrigin, ConflictSide};

use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init, Fixture};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use pqvcs_cli_git::git::export::{
    export, export_with_config, load, plan_refs, store, take_export_git_tree_reads, BuildError,
    ExportReport, ExportedCommit, Exporter, Objects, TreeBuilder, MAIN_REF,
};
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
        let scratch = Self {
            git: Git::find(root).unwrap(),
            fixture,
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
            report
                .head
                .clone()
                .unwrap_or_else(|| report.observed.head.clone()),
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

fn loose_object_count(git: &Git) -> usize {
    let objects = git.git_dir().join("objects");
    let mut count = 0;
    for entry in fs::read_dir(&objects).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
            count += fs::read_dir(entry.path()).unwrap().count();
        }
    }
    count
}

fn collect_object_files(objects_dir: &std::path::Path) -> BTreeSet<std::path::PathBuf> {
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

fn with_tree_builder<R>(
    scratch: &Scratch,
    f: impl FnOnce(&mut TreeBuilder<'_, '_>, &ObjectId) -> R,
) -> R {
    let repo = &scratch.fixture.repo;
    let cfg = config::read(&scratch.git, repo).unwrap();
    let empty = tree(repo, vec![]);
    let mut attrs_loader = AttributesLoader::new(repo, &cfg);
    let attrs = attrs_loader.load(repo, &empty).unwrap();
    let mut scratch_attr = AttributeScratch::new(repo, &cfg);
    let mut objects = Objects {
        repo,
        store: repo.store(),
        tree_cache: pqvcs_cli_core::wc::tree::TreeCache::new(repo.store()),
        git: &scratch.git,
        cfg: &cfg,
        writer: scratch.writer(),
        reader: None,
        checker: None,
        verified_types: HashMap::new(),
    };
    let driver_fingerprints = convert::compute_driver_fingerprints(repo.root(), &cfg);
    let current_snapshot = convert::snapshot_for_attrs(&attrs, &driver_fingerprints);
    let filter_policy = FilterReusePolicy::new(&cfg, &current_snapshot, None);
    let mut budget_cache = HashMap::new();
    let mut builder = TreeBuilder::new(
        &mut objects,
        &mut attrs_loader,
        &mut budget_cache,
        &attrs,
        None,
        &filter_policy,
        &mut scratch_attr,
        &[],
    );
    f(&mut builder, &empty)
}

mod case_fold_parity_tests;
mod case_fold_tests;
mod part_1;
mod part_2;
mod part_3;
mod reuse_tests;
mod unchanged_ref_tests;
