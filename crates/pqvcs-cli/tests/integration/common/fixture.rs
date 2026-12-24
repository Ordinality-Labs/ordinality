//! Shared repository-history fixture and Operation_Log frame helpers.
//!
//! Builds repositories through the library, and reads and rewrites their
//! Operation_Log frames. Shared across the CLI integration targets (`cli_verify`,
//! `prop_verify`, `prop_git_drift`, `prop_git_no_panic`, `prop_git_verify`)
//! and `backend_integration` (`backend_verify`).

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use pqvcs_cli::commands::verify::verify_repo;
use pqvcs_cli::keys::{delegation_path, device_signer, Signer, SignerProvider};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_cli::CliError;
use pqvcs_kernel::chunk::{read_file, ChunkerParams, CHUNKER_ID};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry, View,
};
use pqvcs_kernel::object::{Blob, Chunk, FileManifest};
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use super::{join, key_store, shared_keys, OrdHarness};

static CACHED_DEFAULT_SIGNER: LazyLock<Signer> =
    LazyLock::new(|| Signer::Device(KeyPair::generate(Profile::Default).unwrap()));
static CACHED_STRICT_SIGNER: LazyLock<Signer> =
    LazyLock::new(|| Signer::Device(KeyPair::generate(Profile::Strict).unwrap()));
static CACHED_OTHER_DEFAULT_SIGNER: LazyLock<Signer> =
    LazyLock::new(|| Signer::Device(KeyPair::generate(Profile::Default).unwrap()));
static CACHED_OTHER_STRICT_SIGNER: LazyLock<Signer> =
    LazyLock::new(|| Signer::Device(KeyPair::generate(Profile::Strict).unwrap()));
static SHARED_ORD_SIGNER: LazyLock<Signer> = LazyLock::new(|| {
    let alg = default_composite_algorithm();
    let (secret, _) = key_store(shared_keys())
        .load_or_create(device_entry_name(alg), Profile::Default)
        .unwrap();
    Signer::Device(secret.key_pair().unwrap())
});

fn cached_signer(profile: Profile) -> &'static Signer {
    match profile {
        Profile::Default => &CACHED_DEFAULT_SIGNER,
        Profile::Strict => &CACHED_STRICT_SIGNER,
    }
}

fn cached_other_signer(profile: Profile) -> &'static Signer {
    match profile {
        Profile::Default => &CACHED_OTHER_DEFAULT_SIGNER,
        Profile::Strict => &CACHED_OTHER_STRICT_SIGNER,
    }
}

/// Either a process-wide cached [`Signer`] or an owned [`Signer`] for tests
/// that need to move or take ownership of the key.
pub(crate) enum HistSigner {
    Shared(&'static Signer),
    Owned(Box<Signer>),
}

impl Deref for HistSigner {
    type Target = Signer;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Shared(signer) => signer,
            Self::Owned(signer) => signer,
        }
    }
}

impl From<Signer> for HistSigner {
    fn from(signer: Signer) -> Self {
        Self::Owned(Box::new(signer))
    }
}

impl SignerProvider for HistSigner {
    fn resolve(&self) -> Result<&Signer, CliError> {
        Ok(self)
    }
}

/// What a snapshot puts in its Tree.
#[derive(Debug, Clone)]
pub(crate) enum Item {
    /// A small file stored as a blob.
    File(Vec<u8>),
    /// A file stored as a manifest of these chunks.
    Large(Vec<Vec<u8>>),
    Manifest {
        total_length: u64,
        chunks: Vec<(ObjectId, u64)>,
    },
    /// A directory holding these files.
    Dir(Vec<(Vec<u8>, Vec<u8>)>),
    /// A conflict between these two contents.
    Conflict(Vec<u8>, Vec<u8>),
    /// A target of a kind this build can't read (E11).
    Unknown(Vec<u8>),
    /// An already stored object, as a file entry.
    Target(ObjectId),
}

/// A repository being built, with its open index and Device_Key.
pub(crate) struct Hist {
    pub(crate) root: PathBuf,
    pub(crate) repo: Option<Repo>,
    pub(crate) idx: Option<OpIndex>,
    pub(crate) device: HistSigner,
    pub(crate) profile: Profile,
}

impl Hist {
    /// `Repo::init` in `root` (which must exist) using a cached per-profile
    /// Device_Key; nothing recorded yet.
    pub(crate) fn new(root: &Path, hash: HashAlgorithm, profile: Profile) -> Self {
        Self::new_with_hist_signer(
            root,
            hash,
            profile,
            HistSigner::Shared(cached_signer(profile)),
        )
    }

    /// `Repo::init` in `root` (which must exist) with a caller-supplied
    /// Device_Key; nothing recorded yet.
    pub(crate) fn new_with_signer(
        root: &Path,
        hash: HashAlgorithm,
        profile: Profile,
        device: Signer,
    ) -> Self {
        Self::new_with_hist_signer(root, hash, profile, HistSigner::from(device))
    }

    fn new_with_hist_signer(
        root: &Path,
        hash: HashAlgorithm,
        profile: Profile,
        device: HistSigner,
    ) -> Self {
        let repo = Repo::init(root, hash, profile).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        Self {
            root: root.to_path_buf(),
            repo: Some(repo),
            idx: Some(idx),
            device,
            profile,
        }
    }

    /// Consumes the fixture and returns its Device_Key for reuse across cases.
    pub(crate) fn into_signer(self) -> Signer {
        match self.device {
            HistSigner::Owned(signer) => *signer,
            HistSigner::Shared(_) => panic!("into_signer requires an owned signer"),
        }
    }

    /// `Repo::init` in `ord.work()` using `ord`'s device key store, so
    /// subsequent `ord` subprocesses share the same device identity.
    pub(crate) fn for_ord(ord: &OrdHarness) -> Self {
        Self::with_ord(ord, HashAlgorithm::Sha384, Profile::Default)
    }

    /// [`Hist::for_ord`] with explicit hash algorithm and profile.
    pub(crate) fn with_ord(ord: &OrdHarness, hash: HashAlgorithm, profile: Profile) -> Self {
        let repo = Repo::init(&ord.work(), hash, profile).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let keys = KeyStore::file(ord.key_dir());
        let device = HistSigner::from(device_signer(&repo, &keys, &mut Vec::new()).unwrap());
        Self {
            root: ord.work(),
            repo: Some(repo),
            idx: Some(idx),
            device,
            profile,
        }
    }

    /// Opens an existing repository in `ord.work()` under a write lock with
    /// `ord`'s device key.
    pub(crate) fn open_ord(ord: &OrdHarness) -> Self {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let profile = repo.config().profile;
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let keys = KeyStore::file(ord.key_dir());
        let device = HistSigner::from(device_signer(&repo, &keys, &mut Vec::new()).unwrap());
        Self {
            root: ord.work(),
            repo: Some(repo),
            idx: Some(idx),
            device,
            profile,
        }
    }

    pub(crate) fn repo(&self) -> &Repo {
        self.repo.as_ref().unwrap()
    }

    pub(crate) fn idx(&self) -> &OpIndex {
        self.idx.as_ref().unwrap()
    }

    pub(crate) fn ord(&self) -> PathBuf {
        self.root.join(".ord")
    }

    pub(crate) fn alg(&self) -> HashAlgorithm {
        self.repo().config().hash
    }

    /// Lets go of the lock and the open log, so another process or a
    /// copy can use the repository.
    pub(crate) fn close(&mut self) {
        self.idx = None;
        self.repo = None;
    }

    pub(crate) fn put(&self, obj: &impl Canonical) -> ObjectId {
        self.repo().store().put(&obj.encode().unwrap()).unwrap()
    }

    /// Writes bytes of an unknown kind straight into the store, as a later
    /// version would; `put` refuses them.
    pub(crate) fn put_unknown(&self, content: &[u8]) -> ObjectId {
        let mut bytes = b"pqvcs/sealed/v1\0".to_vec();
        bytes.extend_from_slice(content);
        let id = ObjectId::of_encoded(self.alg(), &bytes);
        let path = self.repo().store().object_path(&id);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &bytes).unwrap();
        id
    }

    pub(crate) fn blob(&self, content: &[u8]) -> ObjectId {
        self.put(&Blob {
            content: content.to_vec(),
        })
    }

    pub(crate) fn chunk(&self, content: &[u8]) -> ObjectId {
        self.put(&Chunk {
            content: content.to_vec(),
        })
    }

    /// Stores a Tree of `items` and everything it names.
    pub(crate) fn tree(&self, items: &[(Vec<u8>, Item)]) -> ObjectId {
        let mut entries = Vec::new();
        for (name, item) in items {
            let (kind, target) = match item {
                Item::File(c) => (EntryKind::File, self.blob(c)),
                Item::Large(chunks) => {
                    let ids = chunks
                        .iter()
                        .map(|c| {
                            let id = self.put(&Chunk { content: c.clone() });
                            (id, c.len() as u64)
                        })
                        .collect::<Vec<_>>();
                    let total = ids.iter().map(|(_, n)| n).sum();
                    let manifest = FileManifest {
                        chunker_id: CHUNKER_ID.to_owned(),
                        params: ChunkerParams::default(),
                        total_length: total,
                        chunks: ids,
                    };
                    (EntryKind::Executable, self.put(&manifest))
                }
                Item::Manifest {
                    total_length,
                    chunks,
                } => {
                    let manifest = FileManifest {
                        chunker_id: CHUNKER_ID.to_owned(),
                        params: ChunkerParams::default(),
                        total_length: *total_length,
                        chunks: chunks.clone(),
                    };
                    (EntryKind::Executable, self.put(&manifest))
                }
                Item::Dir(files) => {
                    let sub = files
                        .iter()
                        .map(|(n, c)| (n.clone(), Item::File(c.clone())))
                        .collect::<Vec<_>>();
                    (EntryKind::Directory, self.tree(&sub))
                }
                Item::Conflict(a, b) => {
                    let c = Conflict {
                        origin: ConflictOrigin::UndoRun,
                        base: ConflictSide::absent(),
                        current: ConflictSide::entry(EntryKind::File, self.blob(a)),
                        other: ConflictSide::entry(EntryKind::File, self.blob(b)),
                    };
                    (EntryKind::Conflict, self.put(&c))
                }
                Item::Unknown(c) => (EntryKind::File, self.put_unknown(c)),
                Item::Target(target) => (EntryKind::File, target.clone()),
            };
            entries.push(TreeEntry {
                name: name.clone(),
                kind,
                target,
            });
        }
        self.put(&Tree::new(entries).unwrap())
    }

    pub(crate) fn get<T: Canonical>(&self, id: &ObjectId) -> T {
        T::decode(&self.repo().store().get(id).unwrap()).unwrap()
    }

    /// The current View.
    pub(crate) fn view(&self) -> View {
        let id = self.idx().current_view().unwrap().clone();
        self.get(&id)
    }

    fn with_wc(view: &View, wc: ObjectId) -> View {
        View::new(wc, view.branches().to_vec()).unwrap()
    }

    pub(crate) fn record(
        &mut self,
        signer: Option<&Signer>,
        t: u64,
        view: &View,
        created: &[ObjectId],
        second: Option<&ObjectId>,
    ) -> Result<ObjectId, CliError> {
        let signer = signer.unwrap_or(&self.device);
        let repo = self.repo.as_ref().unwrap();
        record(
            repo,
            self.idx.as_mut().unwrap(),
            signer,
            t,
            view,
            created,
            second,
        )
    }

    /// The init Operation, as `ord init` records it: a Change with no
    /// parents, the empty Tree and an empty description.
    pub(crate) fn init(&mut self) -> ObjectId {
        let tree = self.tree(&[]);
        let rev = self.put(&Change {
            id: ChangeId::random().unwrap(),
            parents: vec![],
            predecessors: vec![],
            tree,
            description: vec![],
            time: 0,
        });
        let view = View::new(rev.clone(), vec![]).unwrap();
        self.record(None, op_type::INIT, &view, &[rev], None)
            .unwrap()
    }

    /// Records the init Operation and captures the initial working-copy state,
    /// matching `ord init --no-git` in-process.
    pub(crate) fn init_wc(&mut self) -> ObjectId {
        let op = self.init();
        let repo = self.repo.as_ref().unwrap();
        let idx = self.idx.as_mut().unwrap();
        scan::snapshot_with(repo, idx, &self.device, &[]).unwrap();
        op
    }

    /// Scans the working copy, records a snapshot if changed, and saves the
    /// current working-copy change with `message`, matching `ord save -m`
    /// in-process (without Git export).
    pub(crate) fn save_worktree(&mut self, message: &str) -> ObjectId {
        {
            let repo = self.repo.as_ref().unwrap();
            let idx = self.idx.as_mut().unwrap();
            scan::snapshot_with(repo, idx, &self.device, &[]).unwrap();
        }
        let view = self.view();
        let current: Change = self.get(&view.working_copy);
        let tree = current.tree.clone();
        let described = self.put(&Change {
            predecessors: vec![view.working_copy.clone()],
            description: message.as_bytes().to_vec(),
            ..current
        });
        let next = self.put(&Change {
            id: ChangeId::random().unwrap(),
            parents: vec![described.clone()],
            predecessors: vec![],
            tree,
            description: vec![],
            time: 0,
        });
        let mut branches = view.branches().to_vec();
        branches.retain(|(name, _)| name.as_slice() != b"main");
        branches.push((b"main".to_vec(), described.clone()));
        let next_view = View::new(next.clone(), branches).unwrap();
        self.record(None, op_type::SAVE, &next_view, &[described, next], None)
            .unwrap()
    }

    /// A new Revision of the Working_Copy_Change with a Tree of `items`.
    fn amend(&self, items: &[(Vec<u8>, Item)]) -> (View, ObjectId) {
        let view = self.view();
        let current: Change = self.get(&view.working_copy);
        let rev = self.put(&Change {
            predecessors: vec![view.working_copy.clone()],
            tree: self.tree(items),
            time: SystemClock.now(),
            ..current
        });
        (Self::with_wc(&view, rev.clone()), rev)
    }

    /// A snapshot (or, with `t`, a restore) giving the Tree of `items`.
    pub(crate) fn snapshot_as(
        &mut self,
        signer: Option<&Signer>,
        t: u64,
        items: &[(Vec<u8>, Item)],
    ) -> ObjectId {
        let (view, rev) = self.amend(items);
        self.record(signer, t, &view, &[rev], None).unwrap()
    }

    pub(crate) fn snapshot(&mut self, items: &[(Vec<u8>, Item)]) -> ObjectId {
        self.snapshot_as(None, op_type::SNAPSHOT, items)
    }

    /// A save: the described Revision and a new Working_Copy_Change.
    pub(crate) fn save(&mut self, message: &[u8]) -> ObjectId {
        let view = self.view();
        let current: Change = self.get(&view.working_copy);
        let tree = current.tree.clone();
        let described = self.put(&Change {
            predecessors: vec![view.working_copy.clone()],
            description: message.to_vec(),
            ..current
        });
        let next = self.put(&Change {
            id: ChangeId::random().unwrap(),
            parents: vec![described.clone()],
            predecessors: vec![],
            tree,
            description: vec![],
            time: 0,
        });
        let view = View::new(next.clone(), vec![(b"main".to_vec(), described.clone())]).unwrap();
        self.record(None, op_type::SAVE, &view, &[described, next], None)
            .unwrap()
    }

    /// A plain undo of the current undo target, if there is one.
    pub(crate) fn undo(&mut self) -> Option<ObjectId> {
        let target = self.idx().undo_target()?.op_id.clone();
        Some(self.undo_op(&target))
    }

    /// An undo naming `target` (a redo when `target` is an undo).
    pub(crate) fn undo_op(&mut self, target: &ObjectId) -> ObjectId {
        let before = self
            .idx()
            .by_id(target)
            .unwrap()
            .input_view
            .clone()
            .unwrap();
        let view: View = self.get(&before);
        self.record(None, op_type::UNDO, &view, &[], Some(target))
            .unwrap()
    }

    /// A rescue: the View unchanged and a Rescue_Revision of `content`.
    pub(crate) fn rescue(&mut self, content: &[u8]) -> ObjectId {
        let view = self.view();
        let tree = self.tree(&[(b"rescued".to_vec(), Item::File(content.to_vec()))]);
        let rev = self.put(&Change {
            id: ChangeId::random().unwrap(),
            parents: vec![view.working_copy.clone()],
            predecessors: vec![],
            tree,
            description: b"rescued".to_vec(),
            time: 0,
        });
        self.record(None, op_type::RESCUE, &view, &[rev], None)
            .unwrap()
    }

    /// A git import or export Operation naming this sync record.
    pub(crate) fn git_sync(&mut self, t: u64, sync: &GitSyncRecord) -> ObjectId {
        let view = self.view();
        let sync_id = self.put(sync);
        self.record(None, t, &view, &[sync_id], None).unwrap()
    }

    /// An Agent signer for a new run, with its Delegation written to
    /// `.ord/runs/<run>/delegation`, valid from an hour ago for `hours`.
    pub(crate) fn agent(&self, run: [u8; 16], hours: u64) -> Signer {
        let key = KeyPair::generate(self.profile).unwrap();
        let now = SystemClock.now();
        let record = DelegationRecord {
            delegator: self.device.key().key_id(),
            agent_public_key: key.public().clone(),
            workload: b"local:test".to_vec(),
            agent_run: run.to_vec(),
            scopes: vec![DelegationScope {
                repository: self.repo().config().repository.to_vec(),
                patterns: vec![b"**".to_vec()],
                actions: vec![ActionType::Land],
            }],
            not_before: now - 3_600_000,
            expiry: now - 3_600_000 + hours * 3_600_000,
        };
        let delegation = SignedRecord::sign(&record, self.device.key(), self.profile).unwrap();
        let path = delegation_path(self.repo(), &run);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            StoredRecord::from_signed(&delegation).encode().unwrap(),
        )
        .unwrap();
        let delegation_id = delegation.entry_id(self.alg());
        Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        }
    }

    /// The run start Operation, signed by `agent`.
    pub(crate) fn run_start(&mut self, agent: &Signer) -> ObjectId {
        let view = self.view();
        self.record(Some(agent), op_type::RUN_START, &view, &[], None)
            .unwrap()
    }

    pub(crate) fn run_end(&mut self, agent: &Signer) -> ObjectId {
        let view = self.view();
        self.record(Some(agent), op_type::RUN_END, &view, &[], None)
            .unwrap()
    }

    /// A Device-signed run closed Operation for the run started at `start`.
    pub(crate) fn run_closed(&mut self, start: &ObjectId) -> ObjectId {
        let view = self.view();
        self.record(None, op_type::RUN_CLOSED, &view, &[], Some(start))
            .unwrap()
    }

    /// Appends a hand-made Operation signed by `signer` (the Device_Key
    /// when `None`), bypassing `record`'s checks.
    pub(crate) fn append_raw(
        &mut self,
        signer: Option<&Signer>,
        rec: &pqvcs_kernel::record::LocalOperationRecord,
    ) {
        self.idx = None;
        let key = signer.unwrap_or(&self.device).key();
        let signed = SignedRecord::sign(rec, key, self.profile).unwrap();
        let (mut log, _) = pqvcs_kernel::log::OpLogFile::open(self.ord().join("oplog")).unwrap();
        log.append(&StoredRecord::from_signed(&signed)).unwrap();
        drop(log);
        self.idx = Some(OpIndex::open(self.repo()).unwrap().0);
    }

    /// `ord verify`'s result on the repository as it is now.
    pub(crate) fn verify(&self) -> Result<pqvcs_cli::commands::verify::Summary, CliError> {
        match &self.repo {
            Some(repo) => verify_repo(repo),
            None => verify_at(&self.root),
        }
    }
}

/// `ord verify`'s result for the repository at `root`, opened read-only.
pub(crate) fn verify_at(root: &Path) -> Result<pqvcs_cli::commands::verify::Summary, CliError> {
    let repo = Repo::open(root, LockMode::Read).unwrap();
    verify_repo(&repo)
}

/// The bodies of the Operation_Log's frames.
pub(crate) fn frames(oplog: &Path) -> Vec<Vec<u8>> {
    let bytes = fs::read(oplog).unwrap();
    let mut out = Vec::new();
    let mut rest = &bytes[..];
    while !rest.is_empty() {
        let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        out.push(rest[4..4 + len].to_vec());
        rest = &rest[4 + len + 4..];
    }
    out
}

/// Writes `bodies` as an Operation_Log: length, body and CRC32C each.
pub(crate) fn write_frames(oplog: &Path, bodies: &[Vec<u8>]) {
    let mut out = Vec::new();
    for body in bodies {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(&crc32c(body).to_be_bytes());
    }
    fs::write(oplog, out).unwrap();
}

/// CRC-32C (Castagnoli), bit by bit: an independent copy for the tests.
fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Copies a directory tree.
pub(crate) fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// Copies a directory tree, hardlinking immutable object files inside
/// `.ord/objects` and `.git/objects` (falling back to `fs::copy` if hardlinking
/// fails, e.g. across filesystems or link-count limits) while copying all other
/// files normally.
pub(crate) fn copy_dir_linking_objects(from: &Path, to: &Path) {
    let parent_is_repo_meta = from
        .file_name()
        .is_some_and(|name| name == ".ord" || name == ".git");
    let link_files = from.file_name().is_some_and(|name| name == "objects")
        && from
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == ".ord" || name == ".git");
    copy_dir_linking_objects_inner(from, to, parent_is_repo_meta, link_files);
}

fn copy_dir_linking_objects_inner(
    from: &Path,
    to: &Path,
    parent_is_repo_meta: bool,
    link_files: bool,
) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let src = entry.path();
        let target = to.join(&name);
        if entry.file_type().unwrap().is_dir() {
            let next_link = link_files || (parent_is_repo_meta && name == "objects");
            let next_meta = !next_link && (name == ".ord" || name == ".git");
            copy_dir_linking_objects_inner(&src, &target, next_meta, next_link);
        } else if link_files {
            if fs::hard_link(&src, &target).is_err() {
                fs::copy(&src, &target).unwrap();
            }
        } else {
            fs::copy(&src, &target).unwrap();
        }
    }
}

/// Map of `/`-separated working-copy file paths to their raw bytes.
pub(crate) type FileState = BTreeMap<Vec<u8>, Vec<u8>>;

/// Which metadata directories [`disk_files`] skips when walking a working copy.
#[derive(Clone, Copy, Debug)]
pub(crate) enum DiskSkip {
    /// Skip `.ord` at the working-copy root only.
    RootSor,
    /// Skip `.ord` and `.git` at the working-copy root.
    RootSorAndGit,
    /// Skip `.ord` and `.git` at any depth.
    AnySorAndGit,
}

impl DiskSkip {
    fn should_skip(self, prefix: &[u8], name: &[u8]) -> bool {
        match self {
            Self::RootSor => prefix.is_empty() && name == b".ord",
            Self::RootSorAndGit => prefix.is_empty() && matches!(name, b".ord" | b".git"),
            Self::AnySorAndGit => matches!(name, b".ord" | b".git"),
        }
    }
}

/// Recursively reads all files under `root` into a [`FileState`], applying
/// `skip` to metadata directories.
pub(crate) fn disk_files(root: &Path, skip: DiskSkip) -> FileState {
    let mut out = FileState::new();
    collect_disk(root, b"", skip, &mut out);
    out
}

fn collect_disk(dir: &Path, prefix: &[u8], skip: DiskSkip, out: &mut FileState) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let os_name = entry.file_name();
        let name = os_name.to_str().unwrap().as_bytes();
        if skip.should_skip(prefix, name) {
            continue;
        }
        let path = join(prefix, name);
        let file_type = entry.file_type().unwrap();
        if file_type.is_dir() {
            collect_disk(&entry.path(), &path, skip, out);
        } else if file_type.is_file() {
            out.insert(path, fs::read(entry.path()).unwrap());
        } else {
            panic!("unexpected non-file entry in the generated working copy: {entry:?}");
        }
    }
}

/// Decodes `view_id`'s working-copy tree (including `UndoRun` conflicts) using
/// caller-provided constructors for file/directory conflict sides, conflicts,
/// and the resulting tree type.
pub(crate) fn tree_in_view<S, C, T>(
    repo: &Repo,
    view_id: &ObjectId,
    make_file: fn(Vec<u8>) -> S,
    make_dir: fn(FileState) -> S,
    make_conflict: fn(Option<S>, Option<S>, Option<S>) -> C,
    make_tree: fn(FileState, BTreeMap<Vec<u8>, C>) -> T,
) -> T {
    let view = View::decode(&repo.store().get(view_id).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    let mut files = FileState::new();
    let mut conflicts = BTreeMap::new();
    flatten_view_tree(
        repo,
        &change.tree,
        b"",
        make_file,
        make_dir,
        make_conflict,
        &mut files,
        &mut conflicts,
    );
    make_tree(files, conflicts)
}

#[allow(clippy::too_many_arguments)]
fn flatten_view_tree<S, C>(
    repo: &Repo,
    tree_id: &ObjectId,
    prefix: &[u8],
    make_file: fn(Vec<u8>) -> S,
    make_dir: fn(FileState) -> S,
    make_conflict: fn(Option<S>, Option<S>, Option<S>) -> C,
    files: &mut FileState,
    conflicts: &mut BTreeMap<Vec<u8>, C>,
) {
    let tree = Tree::decode(&repo.store().get(tree_id).unwrap()).unwrap();
    assert!(prefix.is_empty() || !tree.entries().is_empty());
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        match entry.kind {
            EntryKind::Directory => flatten_view_tree(
                repo,
                &entry.target,
                &path,
                make_file,
                make_dir,
                make_conflict,
                files,
                conflicts,
            ),
            EntryKind::File => {
                files.insert(path, read_file(repo.store(), &entry.target).unwrap());
            }
            EntryKind::Conflict => {
                let conflict = Conflict::decode(&repo.store().get(&entry.target).unwrap()).unwrap();
                assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
                conflicts.insert(
                    path,
                    make_conflict(
                        read_side(repo, &conflict.base, make_file, make_dir, make_conflict),
                        read_side(repo, &conflict.current, make_file, make_dir, make_conflict),
                        read_side(repo, &conflict.other, make_file, make_dir, make_conflict),
                    ),
                );
            }
            other => panic!("the generated trees contain no {other:?} entries"),
        }
    }
}

/// Decodes one [`ConflictSide`] into a file or directory side value.
pub(crate) fn read_side<S, C>(
    repo: &Repo,
    side: &ConflictSide,
    make_file: fn(Vec<u8>) -> S,
    make_dir: fn(FileState) -> S,
    make_conflict: fn(Option<S>, Option<S>, Option<S>) -> C,
) -> Option<S> {
    match (side.kind, &side.target) {
        (None, None) => None,
        (Some(EntryKind::File), Some(target)) => {
            Some(make_file(read_file(repo.store(), target).unwrap()))
        }
        (Some(EntryKind::Directory), Some(target)) => {
            let mut files = FileState::new();
            let mut conflicts = BTreeMap::new();
            flatten_view_tree(
                repo,
                target,
                b"",
                make_file,
                make_dir,
                make_conflict,
                &mut files,
                &mut conflicts,
            );
            assert!(conflicts.is_empty());
            assert!(!files.is_empty());
            Some(make_dir(files))
        }
        _ => panic!("unexpected conflict side: {side:?}"),
    }
}

/// Snapshot of `.ord`'s persisted store state (`oplog`, `wc-state`, and `objects/`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OrdStoreSnapshot {
    pub(crate) oplog: Vec<u8>,
    pub(crate) wc_state: Option<Vec<u8>>,
    pub(crate) objects: BTreeMap<PathBuf, Vec<u8>>,
}

fn collect_dir_bytes(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_dir_bytes(root, &path, out);
        } else {
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            out.insert(rel, fs::read(&path).unwrap());
        }
    }
}

/// Reads `.ord/oplog`, `.ord/wc-state`, and every file under `.ord/objects`.
pub(crate) fn ord_store_snapshot(ord: &OrdHarness) -> OrdStoreSnapshot {
    let ord_dir = ord.work().join(".ord");
    let oplog = fs::read(ord_dir.join("oplog")).unwrap();
    let wc_state = fs::read(ord_dir.join("wc-state")).ok();
    let mut objects = BTreeMap::new();
    let objects_dir = ord_dir.join("objects");
    collect_dir_bytes(&objects_dir, &objects_dir, &mut objects);
    OrdStoreSnapshot {
        oplog,
        wc_state,
        objects,
    }
}

/// Who signs an Operation in a [`Built`] repository fixture.
#[derive(Clone, Copy)]
pub(crate) enum By {
    /// This test's Device_Key.
    You,
    /// Another device's key.
    Other,
    /// The agent run at this index of [`Built::agents`].
    Agent(usize),
}

/// A repository in the test's working directory, open for building history
/// directly through the library.
pub(crate) struct Built {
    pub(crate) ord: OrdHarness,
    pub(crate) repo: Repo,
    pub(crate) idx: OpIndex,
    pub(crate) you: HistSigner,
    pub(crate) other: HistSigner,
    pub(crate) agents: Vec<Signer>,
}

const BUILT_ALG: HashAlgorithm = HashAlgorithm::Sha384;

impl Built {
    /// A repository with `profile`; the Device_Key is stored in the key
    /// directory only when `store_key` is set. Uses [`OrdHarness::shared`]
    /// when `store_key` is true and `profile` is [`Profile::Default`].
    pub(crate) fn new(name: &str, profile: Profile, store_key: bool) -> Self {
        if store_key && profile == Profile::Default {
            let ord = OrdHarness::shared(name);
            let repo = Repo::init(&ord.work(), BUILT_ALG, profile).unwrap();
            let (idx, _) = OpIndex::open(&repo).unwrap();
            let other = HistSigner::Shared(cached_other_signer(profile));
            return Self {
                ord,
                repo,
                idx,
                you: HistSigner::Shared(&SHARED_ORD_SIGNER),
                other,
                agents: Vec::new(),
            };
        }
        Self::new_isolated(name, profile, store_key)
    }

    /// Like [`Built::new`], but always allocates an isolated [`OrdHarness::new`]
    /// key directory (required for tests that mutate labels or trust entries in
    /// `PQVCS_KEY_DIR`).
    pub(crate) fn new_isolated(name: &str, profile: Profile, store_key: bool) -> Self {
        let ord = OrdHarness::new(name);
        let you = if store_key {
            let alg = default_composite_algorithm();
            let (secret, _) = key_store(&ord)
                .load_or_create(device_entry_name(alg), profile)
                .unwrap();
            HistSigner::from(Signer::Device(secret.key_pair().unwrap()))
        } else {
            HistSigner::Shared(cached_signer(profile))
        };
        let repo = Repo::init(&ord.work(), BUILT_ALG, profile).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let other = HistSigner::Shared(cached_other_signer(profile));
        Self {
            ord,
            repo,
            idx,
            you,
            other,
            agents: Vec::new(),
        }
    }

    /// A repository with [`Profile::Default`] and its Device_Key persisted in
    /// the key directory.
    pub(crate) fn new_default(name: &str) -> Self {
        Self::new(name, Profile::Default, true)
    }

    /// An agent run `run` of workload `workload`, with its Delegation file
    /// where `ord` reads it.
    pub(crate) fn agent(&mut self, run: [u8; 16], workload: &[u8]) -> By {
        let key = KeyPair::generate(self.repo.config().profile).unwrap();
        let now = SystemClock.now();
        let delegation = SignedRecord::sign(
            &DelegationRecord {
                delegator: self.you.key().key_id(),
                agent_public_key: key.public().clone(),
                workload: workload.to_vec(),
                agent_run: run.to_vec(),
                scopes: vec![DelegationScope {
                    repository: self.repo.config().repository.to_vec(),
                    patterns: vec![b"**".to_vec()],
                    actions: vec![ActionType::Land],
                }],
                not_before: now.saturating_sub(1_000),
                expiry: now.saturating_add(3_600_000),
            },
            self.you.key(),
            self.repo.config().profile,
        )
        .unwrap();
        let path = delegation_path(&self.repo, &run);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            StoredRecord::from_signed(&delegation).encode().unwrap(),
        )
        .unwrap();
        let delegation_id = delegation.entry_id(BUILT_ALG);
        self.agents.push(Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        });
        By::Agent(self.agents.len() - 1)
    }

    pub(crate) fn put<T: Canonical>(&self, object: &T) -> ObjectId {
        self.repo.store().put(&object.encode().unwrap()).unwrap()
    }

    pub(crate) fn blob(&self, bytes: &[u8]) -> ObjectId {
        self.put(&Blob {
            content: bytes.to_vec(),
        })
    }

    /// A stored Tree of `(name, kind, target)` entries.
    pub(crate) fn tree(&self, entries: &[(&[u8], EntryKind, &ObjectId)]) -> ObjectId {
        let entries = entries
            .iter()
            .map(|(name, kind, target)| TreeEntry {
                name: name.to_vec(),
                kind: *kind,
                target: (*target).clone(),
            })
            .collect();
        self.put(&Tree::new(entries).unwrap())
    }

    /// A stored Revision with arbitrary parents.
    pub(crate) fn change_with_parents(
        &self,
        id: ChangeId,
        parents: &[&ObjectId],
        tree: &ObjectId,
        description: &[u8],
        time: u64,
    ) -> ObjectId {
        self.put(&Change {
            id,
            parents: parents.iter().map(|p| (*p).clone()).collect(),
            predecessors: vec![],
            tree: tree.clone(),
            description: description.to_vec(),
            time,
        })
    }

    /// A stored Revision with an optional single parent.
    pub(crate) fn change(
        &self,
        id: ChangeId,
        parent: Option<&ObjectId>,
        tree: &ObjectId,
        description: &[u8],
        time: u64,
    ) -> ObjectId {
        self.put(&Change {
            id,
            parents: parent.into_iter().cloned().collect(),
            predecessors: vec![],
            tree: tree.clone(),
            description: description.to_vec(),
            time,
        })
    }

    /// The View of the last Operation, unchanged.
    pub(crate) fn same_view(&self) -> View {
        let id = self.idx.current_view().unwrap();
        View::decode(&self.repo.store().get(id).unwrap()).unwrap()
    }

    /// Records an Operation whose Working_Copy_Change is `wc` and whose only
    /// created object is `wc`.
    pub(crate) fn record_wc(&mut self, by: By, kind: u64, wc: &ObjectId) -> ObjectId {
        self.record(by, kind, wc, std::slice::from_ref(wc), None)
    }

    /// Records an Operation whose Working_Copy_Change is `wc`.
    pub(crate) fn record(
        &mut self,
        by: By,
        t: u64,
        wc: &ObjectId,
        created: &[ObjectId],
        second: Option<&ObjectId>,
    ) -> ObjectId {
        let view = View::new(wc.clone(), vec![]).unwrap();
        self.record_view(by, t, &view, created, second)
    }

    pub(crate) fn record_view(
        &mut self,
        by: By,
        t: u64,
        view: &View,
        created: &[ObjectId],
        second: Option<&ObjectId>,
    ) -> ObjectId {
        let signer: &Signer = match by {
            By::You => &self.you,
            By::Other => &self.other,
            By::Agent(i) => &self.agents[i],
        };
        record(&self.repo, &mut self.idx, signer, t, view, created, second).unwrap()
    }

    pub(crate) fn you_prefix(&self) -> String {
        hex::encode(self.you.key().key_id().as_bytes())[..12].to_owned()
    }

    pub(crate) fn other_prefix(&self) -> String {
        hex::encode(self.other.key().key_id().as_bytes())[..12].to_owned()
    }

    /// Releases the repository lock (dropping `OpIndex` before `Repo`) and
    /// returns the environment.
    pub(crate) fn finish(self) -> OrdHarness {
        let Self { ord, repo, idx, .. } = self;
        drop(idx);
        drop(repo);
        ord
    }
}
