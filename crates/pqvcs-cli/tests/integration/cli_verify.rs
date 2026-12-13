//! `ord verify` examples (Requirement 16): a fresh repository verifies; a
//! removed object, a changed signer file and a swapped Operation order each
//! fail at the right position; agent runs, run closed Operations, unknown
//! object kinds and a torn tail behave as design.md's "CLI: verify" says.
//!
//! `ord init` and Snapshot are other tasks, so repositories are built through
//! the library ([`fixture::Hist`]): `Repo::init`, a generated Device_Key and
//! `ops::record`, storing the objects first as the commands will.

use std::fs;
use std::path::Path;

use pqvcs_cli::commands::verify::{render, SignerKind, Summary};
use pqvcs_cli::keys::{delegation_path, signer_path, Signer};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::CliError;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::{
    op_type, LocalOperationRecord, PublicKeyFile, SignedRecord, StoredRecord,
};

use crate::common::{Sor, TestDir};
use fixture::{frames, verify_at, write_frames, Hist, Item};

/// Builds repositories through the library, and reads and rewrites their
/// Operation_Log frames. Shared with `prop_verify.rs`.
pub(crate) mod fixture {
    use std::fs;
    use std::path::{Path, PathBuf};

    use pqvcs_cli::commands::verify::verify_repo;
    use pqvcs_cli::keys::{delegation_path, Signer};
    use pqvcs_cli::ops::{record, OpIndex};
    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_cli::CliError;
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
            let view =
                View::new(next.clone(), vec![(b"main".to_vec(), described.clone())]).unwrap();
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
            let (mut log, _) =
                pqvcs_kernel::log::OpLogFile::open(self.sor().join("oplog")).unwrap();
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
}

/// The failure position and reason, or a panic if verify passed or failed otherwise.
fn failure(r: Result<Summary, CliError>) -> (u64, String) {
    match r {
        Err(CliError::Verify { position, reason }) => (position, reason),
        other => panic!("expected a verify failure, got {other:?}"),
    }
}

fn file(name: &str, content: &[u8]) -> (Vec<u8>, Item) {
    (name.as_bytes().to_vec(), Item::File(content.to_vec()))
}

/// init, a snapshot, a save and another snapshot.
fn small_history(root: &Path) -> Hist {
    let mut h = Hist::new(root, HashAlgorithm::Sha384, Profile::Default);
    h.init();
    h.snapshot(&[file("a.txt", b"one")]);
    h.save(b"first");
    h.snapshot(&[file("a.txt", b"one"), file("b.txt", b"two")]);
    h
}

#[test]
fn a_fresh_repository_verifies_and_sor_verify_lists_the_device_key() {
    let sor = Sor::new("verify-fresh");
    let mut h = Hist::new(&sor.work(), HashAlgorithm::Sha384, Profile::Default);
    h.init();
    h.snapshot(&[file("hello.txt", b"hi")]);
    let s = h.verify().unwrap();
    assert_eq!(s.operations, 2);
    assert_eq!(s.signers.len(), 1);
    assert_eq!(s.signers[0].key_id, h.device.key().key_id());
    assert_eq!(s.signers[0].kind, SignerKind::Device);
    // Two Views, two Changes, two Trees (empty and one entry) and a blob.
    assert_eq!(s.objects, 7);
    assert_eq!(s.not_decoded, 0);
    let key_hex = hex::encode(h.device.key().key_id().as_bytes());
    assert_eq!(
        render(&s),
        format!("verified 2 operations by 1 signers; 7 objects\n  {key_hex} device\n")
    );
    h.close();

    let out = sor.run(["verify"]);
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert_eq!(stdout, render(&s));
    // A subdirectory finds the same repository.
    let sub = sor.work().join("sub");
    fs::create_dir(&sub).unwrap();
    let out = sor.command_in(&sub, ["verify"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn an_empty_operation_log_fails_at_zero() {
    let dir = TestDir::new("verify-empty");
    let h = Hist::new(dir.path(), HashAlgorithm::Sha512, Profile::Strict);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 0);
    assert!(reason.contains("no init operation"), "{reason}");
}

#[test]
fn every_kind_of_tree_entry_is_walked_and_unknown_kinds_are_counted() {
    let dir = TestDir::new("verify-kinds");
    let mut h = Hist::new(dir.path(), HashAlgorithm::Sha512, Profile::Default);
    h.init();
    h.snapshot(&[
        file("a", b"small"),
        (
            b"big".to_vec(),
            Item::Large(vec![b"c1".to_vec(), b"c2".to_vec()]),
        ),
        (
            b"d".to_vec(),
            Item::Dir(vec![(b"x".to_vec(), b"in dir".to_vec())]),
        ),
        (
            b"k".to_vec(),
            Item::Conflict(b"mine".to_vec(), b"theirs".to_vec()),
        ),
        (b"sealed".to_vec(), Item::Unknown(b"later".to_vec())),
    ]);
    h.rescue(b"rescued bytes");
    let s = h.verify().unwrap();
    assert_eq!(s.operations, 3);
    assert_eq!(s.not_decoded, 1);
    assert!(render(&s).contains("1 objects of unknown kinds checked for their hash only\n"));

    // A Rescue_Revision's objects are reachable too: removing its blob fails
    // the rescue Operation.
    let blob = pqvcs_kernel::object::Blob {
        content: b"rescued bytes".to_vec(),
    };
    let id = ObjectId::of(h.alg(), &blob).unwrap();
    fs::remove_file(h.repo().store().object_path(&id)).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 2);
    assert!(reason.starts_with("missing object"), "{reason}");

    // An unknown kind is still checked for its hash.
    fs::write(h.repo().store().object_path(&id), blob.encode().unwrap()).unwrap();
    h.verify().unwrap();
    let unknown = h.put_unknown(b"later");
    let path = h.repo().store().object_path(&unknown);
    let mut bytes = fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&path, bytes).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 1);
    assert!(reason.ends_with("doesn't hash to its ID"), "{reason}");
}

#[test]
fn a_removed_object_fails_at_the_first_operation_that_reaches_it() {
    let sor = Sor::new("verify-removed");
    let mut h = small_history(&sor.work());
    // b.txt's blob first appears in operation 3.
    let blob = pqvcs_kernel::object::Blob {
        content: b"two".to_vec(),
    };
    let id = ObjectId::of(h.alg(), &blob).unwrap();
    fs::remove_file(h.repo().store().object_path(&id)).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 3);
    assert_eq!(reason, format!("missing object {}", id.render()));
    h.close();

    let out = sor.run(["verify"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.starts_with("ord: verification failed at operation 3: missing object"),
        "{stderr}"
    );
    assert!(out.stdout.is_empty());
}

#[test]
fn a_changed_object_fails_where_it_is_first_reached() {
    let dir = TestDir::new("verify-changed-object");
    let h = small_history(dir.path());
    // a.txt's blob is first named by operation 1 and again by 2 and 3.
    let id = ObjectId::of(
        h.alg(),
        &pqvcs_kernel::object::Blob {
            content: b"one".to_vec(),
        },
    )
    .unwrap();
    let path = h.repo().store().object_path(&id);
    let mut bytes = fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 0x20;
    fs::write(&path, bytes).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 1);
    assert!(reason.contains("doesn't hash to its ID"), "{reason}");
}

fn manifest_failure(prepare: impl FnOnce(&Hist) -> (u64, Vec<(ObjectId, u64)>)) -> (u64, String) {
    let dir = TestDir::new("verify-manifest");
    let mut h = Hist::new(dir.path(), HashAlgorithm::Sha384, Profile::Default);
    h.init();
    let (total_length, chunks) = prepare(&h);
    h.snapshot(&[(
        b"big".to_vec(),
        Item::Manifest {
            total_length,
            chunks,
        },
    )]);
    failure(h.verify())
}

#[test]
fn manifest_chunks_are_checked_as_chunks_of_their_declared_lengths() {
    let (position, reason) = manifest_failure(|h| {
        let blob = h.blob(b"data");
        (4, vec![(blob, 4)])
    });
    assert_eq!(position, 1);
    assert!(reason.contains("not a chunk"), "{reason}");

    let (position, reason) = manifest_failure(|h| {
        let chunk = h.chunk(b"data");
        (4, vec![(chunk, 5)])
    });
    assert_eq!(position, 1);
    assert!(reason.contains("length"), "{reason}");

    let (position, reason) = manifest_failure(|h| {
        let chunk = h.chunk(b"data");
        (5, vec![(chunk, 4)])
    });
    assert_eq!(position, 1);
    assert!(reason.contains("add up"), "{reason}");

    let (position, reason) = manifest_failure(|h| {
        let chunk = h.chunk(b"data");
        (9, vec![(chunk.clone(), 5), (chunk, 4)])
    });
    assert_eq!(position, 1);
    assert!(reason.contains("length"), "{reason}");
}

#[test]
fn a_changed_signer_file_fails_at_the_signers_first_operation() {
    let sor = Sor::new("verify-signer");
    let mut h = small_history(&sor.work());
    let path = signer_path(h.repo(), &h.device.key().key_id());
    let good = fs::read(&path).unwrap();

    // Another valid key under this Key_ID's name.
    let other = KeyPair::generate(Profile::Default).unwrap();
    let other_file = PublicKeyFile {
        key: other.public().clone(),
    };
    fs::write(&path, other_file.encode().unwrap()).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 0);
    assert!(
        reason.ends_with("holds a key with another Key_ID"),
        "{reason}"
    );

    // Bytes that don't decode.
    fs::write(&path, &good[..good.len() - 1]).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 0);
    assert!(reason.contains("doesn't decode"), "{reason}");

    // No file at all.
    fs::remove_file(&path).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 0);
    assert!(reason.starts_with("no signer file for key"), "{reason}");

    fs::write(&path, &good).unwrap();
    h.verify().unwrap();
    h.close();
    let out = sor.run(["verify"]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn a_stray_signer_file_fails_after_the_last_operation() {
    let dir = TestDir::new("verify-stray");
    let h = small_history(dir.path());
    fs::write(h.sor().join("signers").join("not-a-key"), b"x").unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 4);
    assert!(reason.contains("not a Key_ID"), "{reason}");
}

#[test]
fn an_unused_valid_signer_file_is_fine() {
    // A crash between writing the signer file and appending the Operation
    // leaves exactly this.
    let dir = TestDir::new("verify-unused");
    let h = small_history(dir.path());
    let other = KeyPair::generate(Profile::Default).unwrap();
    fs::write(
        signer_path(h.repo(), &other.key_id()),
        PublicKeyFile {
            key: other.public().clone(),
        }
        .encode()
        .unwrap(),
    )
    .unwrap();
    assert_eq!(h.verify().unwrap().signers.len(), 1);
}

#[test]
fn swapped_operations_fail_at_the_earlier_position() {
    let sor = Sor::new("verify-swap");
    let mut h = small_history(&sor.work());
    h.close();
    let oplog = h.sor().join("oplog");
    let mut bodies = frames(&oplog);
    bodies.swap(1, 2);
    write_frames(&oplog, &bodies);
    let (position, reason) = failure(verify_at(&h.root));
    assert_eq!(position, 1);
    assert!(reason.contains("previous-operation hash"), "{reason}");

    let out = sor.run(["verify"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.starts_with("ord: verification failed at operation 1: "),
        "{stderr}"
    );

    // Init moved away from the front fails at 0.
    bodies.swap(1, 2);
    bodies.swap(0, 3);
    write_frames(&oplog, &bodies);
    assert_eq!(failure(verify_at(&h.root)).0, 0);
}

#[test]
fn a_removed_operation_fails_where_it_was() {
    let dir = TestDir::new("verify-remove-op");
    let mut h = small_history(dir.path());
    h.close();
    let oplog = h.sor().join("oplog");
    let mut bodies = frames(&oplog);
    bodies.remove(2);
    write_frames(&oplog, &bodies);
    assert_eq!(failure(verify_at(&h.root)).0, 2);
}

#[test]
fn a_changed_payload_byte_fails_at_that_operation_and_a_new_signature_passes() {
    let dir = TestDir::new("verify-payload");
    let mut h = small_history(dir.path());
    h.close();
    let oplog = h.sor().join("oplog");
    let good = frames(&oplog);
    let mut bodies = good.clone();
    let mut stored = StoredRecord::decode(&bodies[2]).unwrap();
    // The client time is the payload's last 8 bytes.
    let n = stored.payload.len();
    stored.payload[n - 1] ^= 1;
    bodies[2] = stored.encode().unwrap();
    write_frames(&oplog, &bodies);
    let (position, reason) = failure(verify_at(&h.root));
    assert_eq!(position, 2);
    assert!(
        reason.starts_with("the signature doesn't verify"),
        "{reason}"
    );

    // A different valid signature over the same payload still passes (E1).
    let mut bodies = good.clone();
    let stored = StoredRecord::decode(&bodies[2]).unwrap();
    let signed = stored.to_signed::<LocalOperationRecord>().unwrap();
    let again = SignedRecord::sign(
        &signed.decode_record().unwrap(),
        h.device.key(),
        Profile::Default,
    )
    .unwrap();
    assert_eq!(again.payload, signed.payload);
    assert_ne!(again.signature, signed.signature);
    bodies[2] = StoredRecord::from_signed(&again).encode().unwrap();
    write_frames(&oplog, &bodies);
    verify_at(&h.root).unwrap();
}

#[test]
fn a_torn_tail_is_a_warning_not_a_failure() {
    let dir = TestDir::new("verify-tail");
    let mut h = small_history(dir.path());
    h.close();
    let oplog = h.sor().join("oplog");
    let mut bytes = fs::read(&oplog).unwrap();
    bytes.extend_from_slice(&[0, 0, 1, 0, 7, 7]);
    fs::write(&oplog, bytes).unwrap();
    let before = fs::read(&oplog).unwrap();
    let s = verify_at(&h.root).unwrap();
    assert_eq!(s.operations, 4);
    assert_eq!(s.report.unrecovered_tail_bytes, 6);
    assert_eq!(fs::read(&oplog).unwrap(), before);
    assert_eq!(
        fs::read_dir(h.sor())
            .unwrap()
            .filter(|e| e
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("oplog.discarded-"))
            .count(),
        0
    );
    let warning = pqvcs_cli::commands::verify::tail_warning(&s.report).unwrap();
    assert!(warning.contains("6 bytes"), "{warning}");
}

#[test]
fn a_damaged_middle_frame_fails_at_its_position() {
    let dir = TestDir::new("verify-frame");
    let mut h = small_history(dir.path());
    h.close();
    let oplog = h.sor().join("oplog");
    let mut bodies = frames(&oplog);
    bodies[1] = b"not a stored record".to_vec();
    write_frames(&oplog, &bodies);
    let (position, reason) = failure(verify_at(&h.root));
    assert_eq!(position, 1);
    assert!(reason.contains("damaged"), "{reason}");
}

#[test]
fn first_frame_damage_is_not_masked_by_an_unused_signer_entry() {
    let dir = TestDir::new("verify-frame-signer-io");
    let mut h = small_history(dir.path());
    h.close();
    let oplog = h.sor().join("oplog");
    let mut bodies = frames(&oplog);
    bodies[0] = b"not a stored record".to_vec();
    write_frames(&oplog, &bodies);
    let mut unused = h.device.key().key_id().0;
    unused[0] ^= 1;
    fs::create_dir(h.sor().join("signers").join(hex::encode(unused))).unwrap();
    let (position, reason) = failure(verify_at(&h.root));
    assert_eq!(position, 0);
    assert!(reason.contains("damaged"), "{reason}");
}

#[test]
fn later_log_damage_does_not_mask_an_earlier_failure() {
    let dir = TestDir::new("verify-earliest");
    let mut h = small_history(dir.path());
    h.snapshot(&[file("c.txt", b"three")]);
    let first_revision = h.idx().ops()[0].created[0].clone();
    let missing = h.repo().store().object_path(&first_revision);
    h.close();
    fs::remove_file(missing).unwrap();
    let oplog = h.sor().join("oplog");
    let mut bodies = frames(&oplog);
    bodies[3] = b"not a stored record".to_vec();
    write_frames(&oplog, &bodies);
    let (position, reason) = failure(verify_at(&h.root));
    assert_eq!(position, 0);
    assert!(reason.starts_with("missing object"), "{reason}");
}

#[test]
fn agent_runs_verify_and_list_the_agent_signer() {
    let dir = TestDir::new("verify-agent");
    let mut h = small_history(dir.path());
    let agent = h.agent([9; 16], 8);
    h.run_start(&agent);
    h.snapshot_as(
        Some(&agent),
        op_type::SNAPSHOT,
        &[file("agent.txt", b"by agent")],
    );
    h.save(b"device inside the run");
    h.run_end(&agent);
    // A second run whose wrapper died, closed by the device.
    let dead = h.agent([10; 16], 2);
    let start = h.run_start(&dead);
    h.run_closed(&start);
    let s = h.verify().unwrap();
    assert_eq!(s.operations, 10);
    let kinds: Vec<_> = s.signers.iter().map(|s| s.kind.clone()).collect();
    assert_eq!(
        kinds,
        [
            SignerKind::Device,
            SignerKind::Agent { run: vec![9; 16] },
            SignerKind::Agent { run: vec![10; 16] },
        ]
    );
    assert!(render(&s).contains(&format!(
        "  {} agent run {}\n",
        hex::encode(agent.key().key_id().as_bytes()),
        "09".repeat(16)
    )));
}

#[test]
fn a_tampered_delegation_fails_at_the_run_start() {
    let dir = TestDir::new("verify-delegation");
    let mut h = small_history(dir.path());
    let agent = h.agent([9; 16], 8);
    h.run_start(&agent);
    h.snapshot_as(Some(&agent), op_type::SNAPSHOT, &[file("x", b"y")]);
    h.run_end(&agent);
    let path = delegation_path(h.repo(), &[9; 16]);
    let good = fs::read(&path).unwrap();
    let mut bad = good.clone();
    let n = bad.len();
    bad[n - 10] ^= 1;
    fs::write(&path, &bad).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 4);
    assert!(reason.contains("delegation"), "{reason}");

    fs::remove_file(&path).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 4);
    assert!(reason.contains("no delegation file"), "{reason}");

    // A Delegation of another run in this run's place.
    let other = h.agent([11; 16], 8);
    drop(other);
    fs::copy(delegation_path(h.repo(), &[11; 16]), &path).unwrap();
    let (position, _) = failure(h.verify());
    assert_eq!(position, 4);

    fs::write(&path, &good).unwrap();
    h.verify().unwrap();
}

#[test]
fn an_agent_operation_outside_its_window_fails_there() {
    let dir = TestDir::new("verify-window");
    let mut h = small_history(dir.path());
    let agent = h.agent([9; 16], 2);
    h.run_start(&agent);
    // Hand-made: the next agent Operation dated two hours ahead.
    let view = h.idx().current_view().unwrap().clone();
    let Signer::Agent {
        key,
        delegation_id,
        run,
        ..
    } = &agent
    else {
        unreachable!()
    };
    let rec = LocalOperationRecord {
        operation_type: op_type::RUN_END,
        repository: h.repo().config().repository.to_vec(),
        signer: key.key_id(),
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run.to_vec()),
        previous: h.idx().head(&key.key_id()).unwrap().to_vec(),
        inputs: vec![view.clone()],
        outputs: vec![view],
        client_time: pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock)
            + 2 * 3_600_000,
    };
    h.append_raw(Some(&agent), &rec);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 5);
    assert!(
        reason.contains("outside its delegation's window"),
        "{reason}"
    );
}

#[test]
fn a_delegation_signed_by_an_agent_key_fails_at_its_run_start() {
    use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope};
    let dir = TestDir::new("verify-subagent");
    let mut h = small_history(dir.path());
    let agent = h.agent([9; 16], 8);
    h.run_start(&agent);
    // The agent, holding its own key, delegates to a key of its own making.
    let sub = KeyPair::generate(Profile::Default).unwrap();
    let now = pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock);
    let record = DelegationRecord {
        delegator: agent.key().key_id(),
        agent_public_key: sub.public().clone(),
        workload: b"local:sub".to_vec(),
        agent_run: vec![12; 16],
        scopes: vec![DelegationScope {
            repository: h.repo().config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now - 1000,
        expiry: now + 3_600_000,
    };
    let delegation = SignedRecord::sign(&record, agent.key(), Profile::Default).unwrap();
    let path = delegation_path(h.repo(), &[12; 16]);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        StoredRecord::from_signed(&delegation).encode().unwrap(),
    )
    .unwrap();
    let delegation_id = delegation.entry_id(h.alg());
    let sub = Signer::Agent {
        key: sub,
        delegation,
        delegation_id,
        run: [12; 16],
    };
    h.run_start(&sub);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 5);
    assert!(reason.contains("from an agent key"), "{reason}");
}

#[test]
fn a_later_forged_agent_claim_by_the_device_key_fails_at_itself() {
    let dir = TestDir::new("verify-forged-role");
    let mut h = small_history(dir.path());
    let agent = h.agent([9; 16], 8);
    h.run_start(&agent);
    h.run_end(&agent);
    h.verify().unwrap();
    let Signer::Agent { delegation_id, .. } = &agent else {
        unreachable!()
    };
    // Claims the device key as signer, with the run's agent fields, but is
    // signed by the agent key: the device never signed it.
    let device = h.device.key().key_id();
    let view = h.idx().current_view().unwrap().clone();
    let rec = LocalOperationRecord {
        operation_type: op_type::RUN_END,
        repository: h.repo().config().repository.to_vec(),
        signer: device,
        delegation: Some(delegation_id.clone()),
        agent_run: Some(vec![9; 16]),
        previous: h.idx().head(&device).unwrap().to_vec(),
        inputs: vec![view.clone()],
        outputs: vec![view],
        client_time: 0,
    };
    h.append_raw(Some(&agent), &rec);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 6, "{reason}");
    assert!(!reason.contains("from an agent key"), "{reason}");
}

#[test]
fn a_run_end_after_the_run_was_closed_fails_at_the_end() {
    let dir = TestDir::new("verify-closed");
    let mut h = small_history(dir.path());
    let agent = h.agent([9; 16], 8);
    let start = h.run_start(&agent);
    h.run_closed(&start);
    h.verify().unwrap();
    h.run_end(&agent);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 6);
    assert!(reason.contains("isn't open"), "{reason}");
}

#[test]
fn an_undo_naming_no_earlier_operation_fails_there() {
    let dir = TestDir::new("verify-undo");
    let mut h = small_history(dir.path());
    let target = h.idx().undo_target().unwrap().op_id.clone();
    h.undo_op(&target);
    h.verify().unwrap();
    let key = h.device.key().key_id();
    let view = h.idx().current_view().unwrap().clone();
    let rec = LocalOperationRecord {
        operation_type: op_type::UNDO,
        repository: h.repo().config().repository.to_vec(),
        signer: key,
        delegation: None,
        agent_run: None,
        previous: h.idx().head(&key).unwrap().to_vec(),
        inputs: vec![view.clone(), ObjectId::of_encoded(h.alg(), b"nothing")],
        outputs: vec![view],
        client_time: 0,
    };
    h.append_raw(None, &rec);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 5);
    assert!(reason.contains("names no earlier operation"), "{reason}");
}

#[test]
fn a_view_chain_break_fails_at_the_operation_that_breaks_it() {
    let dir = TestDir::new("verify-view-chain");
    let mut h = small_history(dir.path());
    let key = h.device.key().key_id();
    // Inputs that name the init View instead of the current one.
    let first_view = h.idx().ops()[0].output_view.clone();
    let rec = LocalOperationRecord {
        operation_type: op_type::RESCUE,
        repository: h.repo().config().repository.to_vec(),
        signer: key,
        delegation: None,
        agent_run: None,
        previous: h.idx().head(&key).unwrap().to_vec(),
        inputs: vec![first_view.clone()],
        outputs: vec![first_view, h.idx().ops()[1].created[0].clone()],
        client_time: 0,
    };
    h.append_raw(None, &rec);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 4);
    assert!(reason.contains("input view"), "{reason}");
}

#[test]
fn a_clean_read_only_repository_verifies() {
    let dir = TestDir::new("verify-read-only-files");
    let mut h = small_history(dir.path());
    h.close();
    let _restore = readonly_files(&h.sor());
    let s = verify_at(&h.root).unwrap();
    assert_eq!(s.operations, 4);
}

struct WritableAgain(Vec<(std::path::PathBuf, fs::Permissions)>);

impl Drop for WritableAgain {
    fn drop(&mut self) {
        for (path, permissions) in &self.0 {
            let _ = fs::set_permissions(path, permissions.clone());
        }
    }
}

fn readonly_files(dir: &Path) -> WritableAgain {
    let paths: Vec<_> = listing(dir)
        .into_iter()
        .map(|(path, _)| {
            let permissions = fs::metadata(&path).unwrap().permissions();
            (path, permissions)
        })
        .collect();
    for (path, _) in &paths {
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(path, permissions).unwrap();
    }
    WritableAgain(paths)
}

#[test]
fn sor_verify_takes_only_the_read_lock_and_writes_nothing() {
    let sor = Sor::new("verify-readonly");
    let mut h = small_history(&sor.work());
    h.close();
    let before = listing(&h.sor());
    // Two readers at once: a held read lock doesn't stop `ord verify`.
    let held = Repo::open(&h.root, LockMode::Read).unwrap();
    let out = sor.run(["verify"]);
    assert_eq!(out.status.code(), Some(0));
    drop(held);
    assert_eq!(listing(&h.sor()), before);
}

/// Every path under `dir` with its bytes.
fn listing(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                stack.push(e.path());
            } else {
                out.push((e.path(), fs::read(e.path()).unwrap()));
            }
        }
    }
    out.sort();
    out
}
