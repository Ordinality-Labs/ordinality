//! Trust-store and device-key helpers for [`super::Listing`].

use std::cell::{Cell, OnceCell};
use std::collections::HashMap;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::FsStore;

use super::super::sig_verify::{OpSigVerifier, RevisionTrustAndSig};
use super::{Listing, MappingReaderState};
use crate::error::CliError;
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::Repo;
use crate::term::Presentation;
use crate::trust::TrustStore;

impl<'a> Listing<'a, FsStore> {
    /// Opens a plain listing using only the repository-local trust store,
    /// avoiding any global key-store lookup or warning in CI environments.
    pub(crate) fn open_local_trust(repo: &'a Repo, idx: &'a OpIndex) -> Result<Self, CliError> {
        let trust = TrustStore::load_merged(Some(repo), None)?;
        Ok(Self {
            repo,
            store: repo.store(),
            idx,
            find_you: Cell::new(None),
            you: OnceCell::from(None),
            trust: OnceCell::from(trust),
            sig_verifier: OpSigVerifier::default(),
            details: HashMap::new(),
            workloads: HashMap::new(),
            git_mapping_reader: MappingReaderState::Unprobed,
            git_mapping: None,
            git_sync_records: HashMap::new(),
            git_sync_revision_maps: HashMap::new(),
            observed_identities: HashMap::new(),
            git_sync_positions: None,
            git_operations: HashMap::new(),
            git_object_cache: HashMap::new(),
            presentation: Presentation::plain(),
            now_ms: SystemClock.now(),
        })
    }
}

impl<S: ObjectStore> Listing<'_, S> {
    /// This computer's Device_Key, resolved lazily on first access.
    pub(crate) fn you(&self) -> Option<&KeyId> {
        self.you
            .get_or_init(|| self.find_you.take().and_then(|find| find(self.repo)))
            .as_ref()
    }

    /// The merged `TrustStore` loaded for this listing, initialized lazily on
    /// first access.
    pub(crate) fn trust(&self) -> &TrustStore {
        self.trust
            .get_or_init(|| TrustStore::load_merged_or_warn(self.repo))
    }

    /// Evaluates trust and optional cryptographic signature status for
    /// `creator`, lazily loading the trust store on first call.
    pub(super) fn evaluate_trust_and_sig(
        &mut self,
        creator: Option<&IndexedOp>,
        show_signature: bool,
    ) -> RevisionTrustAndSig {
        let trust = self
            .trust
            .get_or_init(|| TrustStore::load_merged_or_warn(self.repo));
        self.sig_verifier
            .evaluate(self.repo, self.idx, trust, creator, show_signature)
    }
}
