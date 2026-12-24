//! Direct library-built repository fixture ([`Built`] and [`By`]).

#![allow(dead_code)]

use std::fs;

use pqvcs_cli_core::keys::{delegation_path, Signer};
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::{
    ActionType, DelegationRecord, DelegationScope, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::device_entry_name;

use super::{cached_other_signer, cached_signer, HistSigner, SHARED_ORD_SIGNER};
use crate::common::{key_store, OrdHarness};

/// Who signs an Operation in a [`Built`] repository fixture.
#[derive(Clone, Copy)]
pub enum By {
    /// This test's Device_Key.
    You,
    /// Another device's key.
    Other,
    /// The agent run at this index of [`Built::agents`].
    Agent(usize),
}

/// A repository in the test's working directory, open for building history
/// directly through the library.
pub struct Built {
    pub ord: OrdHarness,
    pub repo: Repo,
    pub idx: OpIndex,
    pub you: HistSigner,
    pub other: HistSigner,
    pub agents: Vec<Signer>,
}

const BUILT_ALG: HashAlgorithm = HashAlgorithm::Sha384;

impl Built {
    /// A repository with `profile`; the Device_Key is stored in the key
    /// directory only when `store_key` is set. Uses [`OrdHarness::shared`]
    /// when `store_key` is true and `profile` is [`Profile::Default`].
    pub fn new(name: &str, profile: Profile, store_key: bool) -> Self {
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
    pub fn new_isolated(name: &str, profile: Profile, store_key: bool) -> Self {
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
    pub fn new_default(name: &str) -> Self {
        Self::new(name, Profile::Default, true)
    }

    /// An agent run `run` of workload `workload`, with its Delegation file
    /// where `ord` reads it.
    pub fn agent(&mut self, run: [u8; 16], workload: &[u8]) -> By {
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

    pub fn put<T: Canonical>(&self, object: &T) -> ObjectId {
        self.repo.store().put(&object.encode().unwrap()).unwrap()
    }

    pub fn blob(&self, bytes: &[u8]) -> ObjectId {
        self.put(&Blob {
            content: bytes.to_vec(),
        })
    }

    /// A stored Tree of `(name, kind, target)` entries.
    pub fn tree(&self, entries: &[(&[u8], EntryKind, &ObjectId)]) -> ObjectId {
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
    pub fn change_with_parents(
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
    pub fn change(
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
    pub fn same_view(&self) -> View {
        let id = self.idx.current_view().unwrap();
        View::decode(&self.repo.store().get(id).unwrap()).unwrap()
    }

    /// Records an Operation whose Working_Copy_Change is `wc` and whose only
    /// created object is `wc`.
    pub fn record_wc(&mut self, by: By, kind: u64, wc: &ObjectId) -> ObjectId {
        self.record(by, kind, wc, std::slice::from_ref(wc), None)
    }

    /// Records an Operation whose Working_Copy_Change is `wc`.
    pub fn record(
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

    pub fn record_view(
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

    pub fn you_prefix(&self) -> String {
        hex::encode(self.you.key().key_id().as_bytes())[..12].to_owned()
    }

    pub fn other_prefix(&self) -> String {
        hex::encode(self.other.key().key_id().as_bytes())[..12].to_owned()
    }

    /// Releases the repository lock (dropping `OpIndex` before `Repo`) and
    /// returns the environment.
    pub fn finish(self) -> OrdHarness {
        let Self { ord, repo, idx, .. } = self;
        drop(idx);
        drop(repo);
        ord
    }
}
