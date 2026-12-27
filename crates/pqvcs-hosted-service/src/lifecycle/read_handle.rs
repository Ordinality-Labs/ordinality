//! Shared read-only handle for concurrent export downloads and audit-chain
//! snapshots backed by an incrementally updated [`HostedArchiveReadState`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use pqvcs_hosted_store::HostedStateStore;
use pqvcs_server_hosted_ops::hosted_operations::AuditChain;
use pqvcs_server_hosted_runtime::hosted_archive::{
    ExportArtifact, ExportReceipt, HostedArchiveReadState, HostedArchiveStore,
};
use pqvcs_server_hosted_runtime::hosted_exit::TrustedServiceTime;
use pqvcs_server_hosted_runtime::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_wire::hosted_enrollment::HostedScope;

use crate::lifecycle::{trusted_interval, LifecycleError};
use crate::lifecycle_journal::{
    advance_trusted_time_shared, hydrate_service_from_store, CachedTimeHighWater,
};

pub(crate) type PublishedArchiveService = Arc<RwLock<Option<(u64, HostedArchiveReadState)>>>;

/// Shared read-only handle for concurrent [`crate::LifecycleWorker`] export
/// downloads and audit-chain snapshots without acquiring the mutation mutex.
#[derive(Clone)]
pub struct LifecycleReadHandle<S> {
    pub(crate) store: S,
    pub(crate) subject: Vec<u8>,
    pub(crate) published_service: PublishedArchiveService,
    pub(crate) published_time: Arc<RwLock<Option<CachedTimeHighWater>>>,
    pub(crate) time_commit_lock: Arc<Mutex<()>>,
    pub(crate) published_audit_chains: Arc<RwLock<BTreeMap<[u8; 48], AuditChain>>>,
}

impl<S> LifecycleReadHandle<S>
where
    S: HostedStateStore + HostedArchiveStore + Clone,
{
    /// Returns a snapshot of the latest published lifecycle audit chains.
    pub fn audit_chains(&self) -> BTreeMap<[u8; 48], AuditChain> {
        self.published_audit_chains
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Downloads a frozen export using the published read-state projection and
    /// a cloned store handle (sharing `PgHostedStore`'s internal connection
    /// pool) without blocking on in-flight lifecycle mutations or holding the
    /// read lock across storage I/O.
    pub fn download_export_checked(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        export_request_id: &HostedRequestId,
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        let interval = trusted_interval(time)?;
        let mut store = self.store.clone();
        advance_trusted_time_shared(
            &mut store,
            &self.published_time,
            &self.time_commit_lock,
            interval,
        )?;
        let auth_outcome = self.authorize_or_hydrate_export_download(
            caller,
            scope,
            export_request_id,
            interval.end_ms(),
            scope_service,
            &mut store,
        )?;
        Ok(match auth_outcome {
            HostOutcome::Accepted(receipt) | HostOutcome::InertRetry(receipt) => {
                HostedArchiveReadState::load_verified_export_artifact(scope, receipt, &mut store)
            }
            HostOutcome::DenyScope => HostOutcome::DenyScope,
            HostOutcome::Incomplete => HostOutcome::Incomplete,
            HostOutcome::RetentionExpired => HostOutcome::RetentionExpired,
            HostOutcome::Conflict => HostOutcome::Conflict,
            HostOutcome::Indeterminate => HostOutcome::Indeterminate,
            HostOutcome::Unavailable => HostOutcome::Unavailable,
        })
    }

    fn authorize_or_hydrate_export_download(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        export_request_id: &HostedRequestId,
        now_ms: u64,
        scope_service: &HostedScopeService,
        store: &mut S,
    ) -> Result<HostOutcome<ExportReceipt>, LifecycleError> {
        if let Ok(guard) = self.published_service.read()
            && let Some((_, read_state)) = guard.as_ref()
        {
            return Ok(read_state.authorize_export_download(
                caller,
                scope,
                export_request_id,
                now_ms,
                scope_service,
            ));
        }
        let hydrated = hydrate_service_from_store(store, &self.subject)?;
        let revision = hydrated.revision;
        let projection = HostedArchiveReadState::from_service(&hydrated.service);
        match self.published_service.write() {
            Ok(mut guard) => {
                let should_install = guard
                    .as_ref()
                    .is_none_or(|(current_rev, _)| *current_rev < revision);
                if should_install {
                    *guard = Some((revision, projection));
                }
                let (_, active) = guard.as_ref().expect("published read state installed");
                Ok(active.authorize_export_download(
                    caller,
                    scope,
                    export_request_id,
                    now_ms,
                    scope_service,
                ))
            }
            Err(_) => Ok(projection.authorize_export_download(
                caller,
                scope,
                export_request_id,
                now_ms,
                scope_service,
            )),
        }
    }
}
