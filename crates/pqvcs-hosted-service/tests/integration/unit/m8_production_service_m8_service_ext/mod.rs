use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::{Arc, Mutex};

use pqvcs_hosted_net::{
    HostedRequest, HostedResponse, HostedScope as WireScope, PeerRole, ServiceHandler,
    TransportError,
};
use pqvcs_hosted_service::admission::{
    ControlCredential, FixtureControlDomain, ScopedServiceAdmission, SignedRevisionInputs,
};
use pqvcs_hosted_service::daemon_backup::{
    BackupCustodyCoverageCustodian, BackupCustodyDaemon, BackupCustodyReceiptVerifier,
    BackupCustodyService,
};
use pqvcs_hosted_service::ingress::{
    IngressContextProvider, IngressError, PayloadScopeError, PayloadScopeExtractor,
    ProductionDispatcher,
};
use pqvcs_hosted_service::m8_production_service::*;
use pqvcs_hosted_service::operations::ServiceOperationsAdapter;
use pqvcs_hosted_service::operators::{IndependentOperatorBinding, IndependentOperatorBindings};
use pqvcs_hosted_service::recovery::RecoveryCoordinator;
use pqvcs_hosted_service::{
    hosted_scope_digest, ControlPlaneOperationsAudit, ControlPlaneService, ARCHIVE_STATE_SUBJECT,
};
use pqvcs_hosted_store::custody::CustodyOperatorSeparation;
use pqvcs_hosted_store::recovery::{
    RecoveryKeyCustody, RecoveryStore, SafetyFloorAuthenticator, SafetyFloors, SealedJournalEntry,
};
use pqvcs_hosted_store::transaction::ImmutableWriteReceipt;
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, FencedTransactionStore, OperationIntent,
    TransactionCoordinator, TransactionCoverage,
};
use pqvcs_hosted_store::{HostedAuditReplay, HostedStateStore};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{put_b, put_u64};
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_ops::hosted_incident::{IncidentRole, OnCallSchedule, OnCallSlot};
use pqvcs_server_ops::hosted_operations::{
    AuditAction, AuditAtomicCommitter, AuditChain, AuditCommitReceipt, AuditEvent, AuditOutcome,
    HostedOperationsError, OperationsSink, ScopedMutationFact,
};
use pqvcs_server_proofs::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, HostedRepositoryIdentity, HostedScope as CoreScope,
};
use serde_json::json;

fn stub_write_no_replace(
    _path: &StoragePath,
    bytes: &[u8],
) -> Result<ImmutableWriteReceipt, StorageFailure> {
    Ok(ImmutableWriteReceipt {
        digest: sha384(bytes),
        generation: 1,
        fence: FenceToken::new(1),
        existed: false,
    })
}

fn stub_delete_no_replace(
    _path: &StoragePath,
    _generation: u64,
    _fence: FenceToken,
) -> Result<(), StorageFailure> {
    Ok(())
}

mod gate_tests;
mod part_1;
