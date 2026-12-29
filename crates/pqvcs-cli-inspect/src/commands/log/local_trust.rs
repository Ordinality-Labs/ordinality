//! Local-trust-only constructor for [`super::Listing`].

use std::collections::HashMap;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel_store::FsStore;

use super::super::sig_verify::OpSigVerifier;
use super::{Listing, MappingReaderState};
use crate::error::CliError;
use crate::ops::OpIndex;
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
            you: None,
            trust,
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
