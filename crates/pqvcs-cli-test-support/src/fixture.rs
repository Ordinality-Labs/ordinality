//! Shared repository-history fixture and Operation_Log frame helpers.
//!
//! Builds repositories through the library, and reads and rewrites their
//! Operation_Log frames. Shared across the CLI integration targets (`cli_verify`,
//! `prop_verify`, `prop_git_drift`, `prop_git_no_panic`, `prop_git_verify`)
//! and `backend_integration` (`backend_verify`).

use std::collections::BTreeMap;
use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, OnceLock};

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

use super::git::RepoTemplate;
use super::{join, key_store, shared_keys, OrdHarness};

static HIST_TEMPLATES: [OnceLock<RepoTemplate>; 4] = [
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
];

fn hist_template(hash: HashAlgorithm, profile: Profile) -> &'static RepoTemplate {
    let slot = match (hash, profile) {
        (HashAlgorithm::Sha384, Profile::Default) => 0,
        (HashAlgorithm::Sha384, Profile::Strict) => 1,
        (HashAlgorithm::Sha512, Profile::Default) => 2,
        (HashAlgorithm::Sha512, Profile::Strict) => 3,
    };
    HIST_TEMPLATES[slot].get_or_init(|| {
        RepoTemplate::new("hist-template", |ord| {
            Repo::init(&ord.work(), hash, profile).unwrap();
        })
    })
}

static CACHED_DEFAULT_SIGNER: LazyLock<Signer> =
    LazyLock::new(|| Signer::Device(KeyPair::generate(Profile::Default).unwrap()));
static CACHED_STRICT_SIGNER: LazyLock<Signer> =
    LazyLock::new(|| Signer::Device(KeyPair::generate(Profile::Strict).unwrap()));
static CACHED_OTHER_DEFAULT_SIGNER: LazyLock<Signer> =
    LazyLock::new(|| Signer::Device(KeyPair::generate(Profile::Default).unwrap()));
static CACHED_OTHER_STRICT_SIGNER: LazyLock<Signer> =
    LazyLock::new(|| Signer::Device(KeyPair::generate(Profile::Strict).unwrap()));
pub(crate) static SHARED_ORD_SIGNER: LazyLock<Signer> = LazyLock::new(|| {
    let alg = default_composite_algorithm();
    let (secret, _) = key_store(shared_keys())
        .load_or_create(device_entry_name(alg), Profile::Default)
        .unwrap();
    Signer::Device(secret.key_pair().unwrap())
});

pub(crate) fn cached_signer(profile: Profile) -> &'static Signer {
    match profile {
        Profile::Default => &CACHED_DEFAULT_SIGNER,
        Profile::Strict => &CACHED_STRICT_SIGNER,
    }
}

pub(crate) fn cached_other_signer(profile: Profile) -> &'static Signer {
    match profile {
        Profile::Default => &CACHED_OTHER_DEFAULT_SIGNER,
        Profile::Strict => &CACHED_OTHER_STRICT_SIGNER,
    }
}

/// Either a process-wide cached [`Signer`] or an owned [`Signer`] for tests
/// that need to move or take ownership of the key.
pub enum HistSigner {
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
pub enum Item {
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
pub struct Hist {
    pub root: PathBuf,
    pub repo: Option<Repo>,
    pub idx: Option<OpIndex>,
    pub device: HistSigner,
    pub profile: Profile,
}

impl Hist {
    /// `Repo::init` in `root` (which must exist) using a cached per-profile
    /// Device_Key; nothing recorded yet.
    pub fn new(root: &Path, hash: HashAlgorithm, profile: Profile) -> Self {
        Self::new_with_hist_signer(
            root,
            hash,
            profile,
            HistSigner::Shared(cached_signer(profile)),
        )
    }

    /// `Repo::init` in `root` (which must exist) with a caller-supplied
    /// Device_Key; nothing recorded yet.
    pub fn new_with_signer(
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
        let template = hist_template(hash, profile);
        copy_dir_linking_objects(&template.ord().work().join(".ord"), &root.join(".ord"));
        let repo = Repo::open(root, LockMode::Write).unwrap();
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
    pub fn into_signer(self) -> Signer {
        match self.device {
            HistSigner::Owned(signer) => *signer,
            HistSigner::Shared(_) => panic!("into_signer requires an owned signer"),
        }
    }

    /// `Repo::init` in `ord.work()` using `ord`'s device key store, so
    /// subsequent `ord` subprocesses share the same device identity.
    pub fn for_ord(ord: &OrdHarness) -> Self {
        Self::with_ord(ord, HashAlgorithm::Sha384, Profile::Default)
    }

    /// [`Hist::for_ord`] with explicit hash algorithm and profile.
    pub fn with_ord(ord: &OrdHarness, hash: HashAlgorithm, profile: Profile) -> Self {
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
    pub fn open_ord(ord: &OrdHarness) -> Self {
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

    pub fn repo(&self) -> &Repo {
        self.repo.as_ref().unwrap()
    }

    pub fn idx(&self) -> &OpIndex {
        self.idx.as_ref().unwrap()
    }

    pub fn ord(&self) -> PathBuf {
        self.root.join(".ord")
    }

    pub fn alg(&self) -> HashAlgorithm {
        self.repo().config().hash
    }

    /// Lets go of the lock and the open log, so another process or a
    /// copy can use the repository.
    pub fn close(&mut self) {
        self.idx = None;
        self.repo = None;
    }

    fn put_in(store: &impl ObjectStore, obj: &impl Canonical) -> ObjectId {
        store.put(&obj.encode().unwrap()).unwrap()
    }

    pub fn put(&self, obj: &impl Canonical) -> ObjectId {
        Self::put_in(self.repo().store(), obj)
    }

    /// Writes bytes of an unknown kind straight into the store, as a later
    /// version would; `put` refuses them.
    pub fn put_unknown(&self, content: &[u8]) -> ObjectId {
        let mut bytes = b"pqvcs/sealed/v1\0".to_vec();
        bytes.extend_from_slice(content);
        let id = ObjectId::of_encoded(self.alg(), &bytes);
        let path = self.repo().store().object_path(&id);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &bytes).unwrap();
        id
    }

    pub fn blob(&self, content: &[u8]) -> ObjectId {
        self.put(&Blob {
            content: content.to_vec(),
        })
    }

    pub fn chunk(&self, content: &[u8]) -> ObjectId {
        self.put(&Chunk {
            content: content.to_vec(),
        })
    }

    fn tree_in(&self, store: &impl ObjectStore, items: &[(Vec<u8>, Item)]) -> ObjectId {
        let mut entries = Vec::new();
        for (name, item) in items {
            let (kind, target) = match item {
                Item::File(c) => (
                    EntryKind::File,
                    Self::put_in(store, &Blob { content: c.clone() }),
                ),
                Item::Large(chunks) => {
                    let ids = chunks
                        .iter()
                        .map(|c| {
                            let id = Self::put_in(store, &Chunk { content: c.clone() });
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
                    (EntryKind::Executable, Self::put_in(store, &manifest))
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
                    (EntryKind::Executable, Self::put_in(store, &manifest))
                }
                Item::Dir(files) => {
                    let sub = files
                        .iter()
                        .map(|(n, c)| (n.clone(), Item::File(c.clone())))
                        .collect::<Vec<_>>();
                    (EntryKind::Directory, self.tree_in(store, &sub))
                }
                Item::Conflict(a, b) => {
                    let current = Self::put_in(store, &Blob { content: a.clone() });
                    let other = Self::put_in(store, &Blob { content: b.clone() });
                    let c = Conflict {
                        origin: ConflictOrigin::UndoRun,
                        base: ConflictSide::absent(),
                        current: ConflictSide::entry(EntryKind::File, current),
                        other: ConflictSide::entry(EntryKind::File, other),
                    };
                    (EntryKind::Conflict, Self::put_in(store, &c))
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
        Self::put_in(store, &Tree::new(entries).unwrap())
    }

    /// Stores a Tree of `items` and everything it names.
    pub fn tree(&self, items: &[(Vec<u8>, Item)]) -> ObjectId {
        self.repo()
            .with_store_batch(|batch| Ok(self.tree_in(batch, items)))
            .unwrap()
    }

    pub fn get<T: Canonical>(&self, id: &ObjectId) -> T {
        T::decode(&self.repo().store().get(id).unwrap()).unwrap()
    }

    /// The current View.
    pub fn view(&self) -> View {
        let id = self.idx().current_view().unwrap().clone();
        self.get(&id)
    }

    fn with_wc(view: &View, wc: ObjectId) -> View {
        View::new(wc, view.branches().to_vec()).unwrap()
    }

    pub fn record(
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
    pub fn init(&mut self) -> ObjectId {
        let rev = self
            .repo()
            .with_store_batch(|batch| {
                let tree = self.tree_in(batch, &[]);
                Ok(Self::put_in(
                    batch,
                    &Change {
                        id: ChangeId::random().unwrap(),
                        parents: vec![],
                        predecessors: vec![],
                        tree,
                        description: vec![],
                        time: 0,
                    },
                ))
            })
            .unwrap();
        let view = View::new(rev.clone(), vec![]).unwrap();
        self.record(None, op_type::INIT, &view, &[rev], None)
            .unwrap()
    }

    /// Records the init Operation and captures the initial working-copy state,
    /// matching `ord init --no-git` in-process.
    pub fn init_wc(&mut self) -> ObjectId {
        let op = self.init();
        let repo = self.repo.as_ref().unwrap();
        let idx = self.idx.as_mut().unwrap();
        scan::snapshot_with(repo, idx, &self.device, &[]).unwrap();
        op
    }

    /// Scans the working copy, records a snapshot if changed, and saves the
    /// current working-copy change with `message`, matching `ord save -m`
    /// in-process (without Git export).
    pub fn save_worktree(&mut self, message: &str) -> ObjectId {
        {
            let repo = self.repo.as_ref().unwrap();
            let idx = self.idx.as_mut().unwrap();
            scan::snapshot_with(repo, idx, &self.device, &[]).unwrap();
        }
        let view = self.view();
        let current: Change = self.get(&view.working_copy);
        let tree = current.tree.clone();
        let (described, next) = self
            .repo()
            .with_store_batch(|batch| {
                let described = Self::put_in(
                    batch,
                    &Change {
                        predecessors: vec![view.working_copy.clone()],
                        description: message.as_bytes().to_vec(),
                        ..current
                    },
                );
                let next = Self::put_in(
                    batch,
                    &Change {
                        id: ChangeId::random().unwrap(),
                        parents: vec![described.clone()],
                        predecessors: vec![],
                        tree,
                        description: vec![],
                        time: 0,
                    },
                );
                Ok((described, next))
            })
            .unwrap();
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
        let rev = self
            .repo()
            .with_store_batch(|batch| {
                let tree = self.tree_in(batch, items);
                Ok(Self::put_in(
                    batch,
                    &Change {
                        predecessors: vec![view.working_copy.clone()],
                        tree,
                        time: SystemClock.now(),
                        ..current
                    },
                ))
            })
            .unwrap();
        (Self::with_wc(&view, rev.clone()), rev)
    }

    /// A snapshot (or, with `t`, a restore) giving the Tree of `items`.
    pub fn snapshot_as(
        &mut self,
        signer: Option<&Signer>,
        t: u64,
        items: &[(Vec<u8>, Item)],
    ) -> ObjectId {
        let (view, rev) = self.amend(items);
        self.record(signer, t, &view, &[rev], None).unwrap()
    }

    pub fn snapshot(&mut self, items: &[(Vec<u8>, Item)]) -> ObjectId {
        self.snapshot_as(None, op_type::SNAPSHOT, items)
    }

    /// A save: the described Revision and a new Working_Copy_Change.
    pub fn save(&mut self, message: &[u8]) -> ObjectId {
        let view = self.view();
        let current: Change = self.get(&view.working_copy);
        let tree = current.tree.clone();
        let (described, next) = self
            .repo()
            .with_store_batch(|batch| {
                let described = Self::put_in(
                    batch,
                    &Change {
                        predecessors: vec![view.working_copy.clone()],
                        description: message.to_vec(),
                        ..current
                    },
                );
                let next = Self::put_in(
                    batch,
                    &Change {
                        id: ChangeId::random().unwrap(),
                        parents: vec![described.clone()],
                        predecessors: vec![],
                        tree,
                        description: vec![],
                        time: 0,
                    },
                );
                Ok((described, next))
            })
            .unwrap();
        let view = View::new(next.clone(), vec![(b"main".to_vec(), described.clone())]).unwrap();
        self.record(None, op_type::SAVE, &view, &[described, next], None)
            .unwrap()
    }

    /// A plain undo of the current undo target, if there is one.
    pub fn undo(&mut self) -> Option<ObjectId> {
        let target = self.idx().undo_target()?.op_id.clone();
        Some(self.undo_op(&target))
    }

    /// An undo naming `target` (a redo when `target` is an undo).
    pub fn undo_op(&mut self, target: &ObjectId) -> ObjectId {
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
    pub fn rescue(&mut self, content: &[u8]) -> ObjectId {
        let view = self.view();
        let rev = self
            .repo()
            .with_store_batch(|batch| {
                let tree = self.tree_in(
                    batch,
                    &[(b"rescued".to_vec(), Item::File(content.to_vec()))],
                );
                Ok(Self::put_in(
                    batch,
                    &Change {
                        id: ChangeId::random().unwrap(),
                        parents: vec![view.working_copy.clone()],
                        predecessors: vec![],
                        tree,
                        description: b"rescued".to_vec(),
                        time: 0,
                    },
                ))
            })
            .unwrap();
        self.record(None, op_type::RESCUE, &view, &[rev], None)
            .unwrap()
    }

    /// A git import or export Operation naming this sync record.
    pub fn git_sync(&mut self, t: u64, sync: &GitSyncRecord) -> ObjectId {
        let view = self.view();
        let sync_id = self.put(sync);
        self.record(None, t, &view, &[sync_id], None).unwrap()
    }

    /// An Agent signer for a new run, with its Delegation written to
    /// `.ord/runs/<run>/delegation`, valid from an hour ago for `hours`.
    pub fn agent(&self, run: [u8; 16], hours: u64) -> Signer {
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
    pub fn run_start(&mut self, agent: &Signer) -> ObjectId {
        let view = self.view();
        self.record(Some(agent), op_type::RUN_START, &view, &[], None)
            .unwrap()
    }

    pub fn run_end(&mut self, agent: &Signer) -> ObjectId {
        let view = self.view();
        self.record(Some(agent), op_type::RUN_END, &view, &[], None)
            .unwrap()
    }

    /// A Device-signed run closed Operation for the run started at `start`.
    pub fn run_closed(&mut self, start: &ObjectId) -> ObjectId {
        let view = self.view();
        self.record(None, op_type::RUN_CLOSED, &view, &[], Some(start))
            .unwrap()
    }

    /// Appends a hand-made Operation signed by `signer` (the Device_Key
    /// when `None`), bypassing `record`'s checks.
    pub fn append_raw(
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
    pub fn verify(&self) -> Result<pqvcs_cli::commands::verify::Summary, CliError> {
        match &self.repo {
            Some(repo) => verify_repo(repo),
            None => verify_at(&self.root),
        }
    }
}

/// `ord verify`'s result for the repository at `root`, opened read-only.
pub fn verify_at(root: &Path) -> Result<pqvcs_cli::commands::verify::Summary, CliError> {
    let repo = Repo::open(root, LockMode::Read).unwrap();
    verify_repo(&repo)
}

/// The bodies of the Operation_Log's frames.
pub fn frames(oplog: &Path) -> Vec<Vec<u8>> {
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
pub fn write_frames(oplog: &Path, bodies: &[Vec<u8>]) {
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
pub fn copy_dir(from: &Path, to: &Path) {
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
pub fn copy_dir_linking_objects(from: &Path, to: &Path) {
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
            make_writable(&target);
        }
    }
}

fn make_writable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode();
            if mode & 0o200 == 0 {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o200));
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
        }
    }
}

/// Map of `/`-separated working-copy file paths to their raw bytes.
pub type FileState = BTreeMap<Vec<u8>, Vec<u8>>;

/// Which metadata directories [`disk_files`] skips when walking a working copy.
#[derive(Clone, Copy, Debug)]
pub enum DiskSkip {
    /// Skip `.ord` at the working-copy root only.
    RootOrd,
    /// Skip `.ord` and `.git` at the working-copy root.
    RootOrdAndGit,
    /// Skip `.ord` and `.git` at any depth.
    AnyOrdAndGit,
}

impl DiskSkip {
    fn should_skip(self, prefix: &[u8], name: &[u8]) -> bool {
        match self {
            Self::RootOrd => prefix.is_empty() && name == b".ord",
            Self::RootOrdAndGit => prefix.is_empty() && matches!(name, b".ord" | b".git"),
            Self::AnyOrdAndGit => matches!(name, b".ord" | b".git"),
        }
    }
}

/// Recursively reads all files under `root` into a [`FileState`], applying
/// `skip` to metadata directories.
pub fn disk_files(root: &Path, skip: DiskSkip) -> FileState {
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
pub fn tree_in_view<S, C, T>(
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
fn read_side<S, C>(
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
pub struct OrdStoreSnapshot {
    pub oplog: Vec<u8>,
    pub wc_state: Option<Vec<u8>>,
    pub objects: BTreeMap<PathBuf, Vec<u8>>,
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
pub fn ord_store_snapshot(ord: &OrdHarness) -> OrdStoreSnapshot {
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

pub use crate::fixture_built::{Built, By};
