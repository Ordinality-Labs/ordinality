//! Shared repository-history fixture and Operation_Log frame helpers.
//!
//! Builds repositories through the library, and reads and rewrites their
//! Operation_Log frames. Shared across `cli_integration` (`cli_verify`,
//! `prop_verify`, `prop_git_drift`, `prop_git_no_panic`, `prop_git_verify`)
//! and `backend_integration` (`backend_verify`).

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::commands::verify::verify_repo;
use pqvcs_cli::keys::{delegation_path, device_signer, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_cli::CliError;
use pqvcs_keystore::KeyStore;

use super::Sor;
use pqvcs_kernel::chunk::{ChunkerParams, CHUNKER_ID};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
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
    pub(crate) device: Signer,
    pub(crate) profile: Profile,
}

impl Hist {
    /// `Repo::init` in `root` (which must exist) and a new Device_Key;
    /// nothing recorded yet.
    pub(crate) fn new(root: &Path, hash: HashAlgorithm, profile: Profile) -> Self {
        let repo = Repo::init(root, hash, profile).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        Self {
            root: root.to_path_buf(),
            repo: Some(repo),
            idx: Some(idx),
            device: Signer::Device(KeyPair::generate(profile).unwrap()),
            profile,
        }
    }

    /// `Repo::init` in `sor.work()` using `sor`'s device key store, so
    /// subsequent `ord` subprocesses share the same device identity.
    pub(crate) fn for_sor(sor: &Sor) -> Self {
        Self::with_sor(sor, HashAlgorithm::Sha384, Profile::Default)
    }

    /// [`Hist::for_sor`] with explicit hash algorithm and profile.
    pub(crate) fn with_sor(sor: &Sor, hash: HashAlgorithm, profile: Profile) -> Self {
        let repo = Repo::init(&sor.work(), hash, profile).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let keys = KeyStore::file(sor.key_dir());
        let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
        Self {
            root: sor.work(),
            repo: Some(repo),
            idx: Some(idx),
            device,
            profile,
        }
    }

    /// Opens an existing repository in `sor.work()` under a write lock with
    /// `sor`'s device key.
    pub(crate) fn open_sor(sor: &Sor) -> Self {
        let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
        let profile = repo.config().profile;
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let keys = KeyStore::file(sor.key_dir());
        let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
        Self {
            root: sor.work(),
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

    pub(crate) fn sor(&self) -> PathBuf {
        self.root.join(".sor")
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

    fn record(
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
    /// `.sor/runs/<run>/delegation`, valid from an hour ago for `hours`.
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
        let (mut log, _) = pqvcs_kernel::log::OpLogFile::open(self.sor().join("oplog")).unwrap();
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
