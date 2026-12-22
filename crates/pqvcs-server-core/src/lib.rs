//! `pqvcs-server-core`: sans-I/O typed core interfaces for the M4 server.
//!
//! The crate contains no filesystem, network, database, serialization-framework,
//! async-runtime or wall-clock dependency. It models fixed-width identities,
//! validated log configuration, bounded storage effects, deterministic logical
//! scheduling, idempotent signing boundaries, a replayable core reducer and the
//! orthogonal verifier status dimensions.
//!
//! Associative state is deliberately `BTreeMap`/`BTreeSet` based so iteration
//! order is deterministic and does not depend on hash seeds.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::wildcard_imports
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub use pqvcs_server_admission::cli_parity;
pub use pqvcs_server_admission::closure_checkpoint;
pub use pqvcs_server_admission::delivery_predicate;
pub use pqvcs_server_admission::group_install;
pub use pqvcs_server_admission::history_checker;
pub use pqvcs_server_admission::idempotent_status;
pub use pqvcs_server_admission::landing_status_routing;
pub use pqvcs_server_admission::measurement_checkpoint;
pub use pqvcs_server_admission::object_transfer;
pub use pqvcs_server_admission::pause_recovery;
pub use pqvcs_server_admission::protected_admission;
pub use pqvcs_server_admission::real_crash_matrix;
pub use pqvcs_server_admission::real_os_fault_runner;
pub use pqvcs_server_admission::real_process_recorder;
pub use pqvcs_server_admission::sealed_install;
pub use pqvcs_server_admission::sealed_recovery;
pub use pqvcs_server_admission::status_mapping;
pub use pqvcs_server_admission::trace_oracle;
pub use pqvcs_server_admission::windows_history_matrix;
pub use pqvcs_server_concealment::concealment_acl;
pub use pqvcs_server_error::error;
pub use pqvcs_server_foundation::config;
pub use pqvcs_server_foundation::id;
pub use pqvcs_server_foundation::rec_codec;
pub use pqvcs_server_foundation::seams;
pub use pqvcs_server_foundation::storage;
pub use pqvcs_server_foundation::time;
pub use pqvcs_server_foundation::wire;
pub use pqvcs_server_governance::carry_forward;
pub use pqvcs_server_governance::client_freshness;
pub use pqvcs_server_governance::closed_run_admission;
pub use pqvcs_server_governance::conflict_resolution;
pub use pqvcs_server_governance::detector_engine;
pub use pqvcs_server_governance::detector_promotion;
pub use pqvcs_server_governance::detector_provider_adapter;
pub use pqvcs_server_governance::differential_harness;
pub use pqvcs_server_governance::earliest_error;
pub use pqvcs_server_governance::enrollment_notices;
pub use pqvcs_server_governance::evidence_operations_checkpoint;
pub use pqvcs_server_governance::hold_lifecycle;
pub use pqvcs_server_governance::intent_binding;
pub use pqvcs_server_governance::legacy_fence;
pub use pqvcs_server_governance::local_agent_environment;
pub use pqvcs_server_governance::machine;
pub use pqvcs_server_governance::merge_record;
pub use pqvcs_server_governance::merge_resolution;
pub use pqvcs_server_governance::observed_run_recorder;
pub use pqvcs_server_governance::personal_recovery;
pub use pqvcs_server_governance::preseal;
pub use pqvcs_server_governance::quarantine_triggers;
pub use pqvcs_server_governance::request_auth;
pub use pqvcs_server_governance::request_index;
pub use pqvcs_server_governance::review_admission;
pub use pqvcs_server_governance::run_terminal;
pub use pqvcs_server_governance::signed_rule_loader;
pub use pqvcs_server_governance::tier2_replay;
pub use pqvcs_server_hosted::artifact_export;
pub use pqvcs_server_hosted::artifact_ingest;
pub use pqvcs_server_hosted::artifact_warm;
pub use pqvcs_server_hosted::client_land_sync;
pub use pqvcs_server_hosted::closure_backup;
pub use pqvcs_server_hosted::conditional_strict_adapter;
pub use pqvcs_server_hosted::default_root_signer;
pub use pqvcs_server_hosted::enrollment_pins;
pub use pqvcs_server_hosted::export_parity;
pub use pqvcs_server_hosted::git_closure_privacy;
pub use pqvcs_server_hosted::hosted_archive;
pub use pqvcs_server_hosted::hosted_exit;
pub use pqvcs_server_hosted::hosted_review;
pub use pqvcs_server_hosted::hosted_scope;
pub use pqvcs_server_hosted::http_export;
pub use pqvcs_server_hosted::monitor_f3;
pub use pqvcs_server_hosted::operations_guide;
pub use pqvcs_server_hosted::physical_disposal;
pub use pqvcs_server_hosted::prepare;
pub use pqvcs_server_hosted::release_closure;
pub use pqvcs_server_hosted::release_monotonicity;
pub use pqvcs_server_hosted::root_operation_recovery;
pub use pqvcs_server_hosted::stop_observation;
pub use pqvcs_server_hosted::stop_priority;
pub use pqvcs_server_hosted::strict_readiness;
pub use pqvcs_server_hosted::tombstones;
pub use pqvcs_server_identity::action_v2;
pub use pqvcs_server_identity::agentrun;
pub use pqvcs_server_identity::agentrun_boundary;
pub use pqvcs_server_identity::approval_basis;
pub use pqvcs_server_identity::approval_v2;
pub use pqvcs_server_identity::authority_event;
pub use pqvcs_server_identity::certificate_lifecycle;
pub use pqvcs_server_identity::checkpoint_v2;
pub use pqvcs_server_identity::delegation_revocation;
pub use pqvcs_server_identity::delegation_v2;
pub use pqvcs_server_identity::e5_attachment;
pub use pqvcs_server_identity::endorsement;
pub use pqvcs_server_identity::epoch_zero_policy;
pub use pqvcs_server_identity::hard_authorization;
pub use pqvcs_server_identity::http_request;
pub use pqvcs_server_identity::identity_replay;
pub use pqvcs_server_identity::identity_v2;
pub use pqvcs_server_identity::lineage_stop;
pub use pqvcs_server_identity::logkeycert_v2;
pub use pqvcs_server_identity::metadata_admission;
pub use pqvcs_server_identity::recovery_authorization;
pub use pqvcs_server_identity::recovery_claim;
pub use pqvcs_server_identity::repo_binding;
pub use pqvcs_server_identity::root_activation_replay;
pub use pqvcs_server_identity::root_transition;
pub use pqvcs_server_identity::rootdigest_v2;
pub use pqvcs_server_identity::run_delegation_guard;
pub use pqvcs_server_identity::sign;
pub use pqvcs_server_identity::strict_cert_fixtures;
pub use pqvcs_server_identity::strict_hss_l1;
pub use pqvcs_server_identity::verify;
pub use pqvcs_server_ops::bound_time;
pub use pqvcs_server_ops::cas;
pub use pqvcs_server_ops::check_stmt;
pub use pqvcs_server_ops::ci_coordinator;
pub use pqvcs_server_ops::ci_retries;
pub use pqvcs_server_ops::conditional_companion;
pub use pqvcs_server_ops::dag_bases;
pub use pqvcs_server_ops::envelope_v2;
pub use pqvcs_server_ops::evidence_manifest;
pub use pqvcs_server_ops::fork_evidence;
pub use pqvcs_server_ops::group_boundary;
pub use pqvcs_server_ops::history_horizon;
pub use pqvcs_server_ops::hold_approval;
pub use pqvcs_server_ops::hold_subject;
pub use pqvcs_server_ops::hosted_incident;
pub use pqvcs_server_ops::hosted_operations;
pub use pqvcs_server_ops::hosted_terms;
pub use pqvcs_server_ops::intent;
pub use pqvcs_server_ops::land_receipt;
pub use pqvcs_server_ops::legal_hold;
pub use pqvcs_server_ops::legal_hold_order;
pub use pqvcs_server_ops::locator;
pub use pqvcs_server_ops::log_bootstrap;
pub use pqvcs_server_ops::m8_cutover;
pub use pqvcs_server_ops::merge;
pub use pqvcs_server_ops::merge_conflict;
pub use pqvcs_server_ops::monitor_state;
pub use pqvcs_server_ops::operations_automation;
pub use pqvcs_server_ops::persistence_checkpoint;
pub use pqvcs_server_ops::policy_receipt;
pub use pqvcs_server_ops::profile_promotion;
pub use pqvcs_server_ops::protected_admission_checkpoint;
pub use pqvcs_server_ops::protected_proof;
pub use pqvcs_server_ops::quota;
pub use pqvcs_server_ops::redacted;
pub use pqvcs_server_ops::redaction;
pub use pqvcs_server_ops::release_manifest;
pub use pqvcs_server_ops::reserved;
pub use pqvcs_server_ops::reserved_checkpoint;
pub use pqvcs_server_ops::reserved_hash;
pub use pqvcs_server_ops::reserved_work;
pub use pqvcs_server_ops::review_verdict;
pub use pqvcs_server_ops::rule_manifest;
pub use pqvcs_server_ops::scan_evidence;
pub use pqvcs_server_ops::scan_input;
pub use pqvcs_server_ops::scheduler;
pub use pqvcs_server_ops::strict_witness;
pub use pqvcs_server_ops::transport_negotiation;
pub use pqvcs_server_ops::trusted_workflow;
pub use pqvcs_server_ops::unpublished_work;
pub use pqvcs_server_proofs::bootstrap_validator;
pub use pqvcs_server_proofs::bounded_proof_harness;
pub use pqvcs_server_proofs::change_proof;
pub use pqvcs_server_proofs::cold_trust;
pub use pqvcs_server_proofs::durable_acceptance;
pub use pqvcs_server_proofs::external_pin;
pub use pqvcs_server_proofs::floor_custody;
pub use pqvcs_server_proofs::genesis_container;
pub use pqvcs_server_proofs::hosted_witness;
pub use pqvcs_server_proofs::intake_fence;
pub use pqvcs_server_proofs::issuance_seal;
pub use pqvcs_server_proofs::manifest_subject_replay;
pub use pqvcs_server_proofs::marker_verifier;
pub use pqvcs_server_proofs::merkle_projection;
pub use pqvcs_server_proofs::native_role_paths;
pub use pqvcs_server_proofs::note_time;
pub use pqvcs_server_proofs::object_role_closure;
pub use pqvcs_server_proofs::offline_bundle;
pub use pqvcs_server_proofs::projected_carrier;
pub use pqvcs_server_proofs::proof_checkpoints;
pub use pqvcs_server_proofs::proof_composition;
pub use pqvcs_server_proofs::proof_preimage;
pub use pqvcs_server_proofs::proof_serving;
pub use pqvcs_server_proofs::publication_pair;
pub use pqvcs_server_proofs::publication_roles;
pub use pqvcs_server_proofs::regional_status_proof;
pub use pqvcs_server_proofs::strict_heads;
pub use pqvcs_server_proofs::suffix_preimages;
pub use pqvcs_server_proofs::witness_intake_reconciliation;
pub use pqvcs_server_proofs::witness_quorum;
pub use pqvcs_server_proofs::witness_quorum_v2;
pub use pqvcs_server_qualification::conformance_index;
pub use pqvcs_server_qualification::contract_vector_checkpoint;
pub use pqvcs_server_qualification::decoder_corpus;
pub use pqvcs_server_qualification::e5_test_inventory;
pub use pqvcs_server_qualification::evidence_gate;
pub use pqvcs_server_qualification::feature_qualification;
pub use pqvcs_server_qualification::final_unresolved_register;
pub use pqvcs_server_qualification::independent_acceptance;
pub use pqvcs_server_qualification::m4_experiment2;
pub use pqvcs_server_qualification::m5_handoff;
pub use pqvcs_server_qualification::public_release_gate;
pub use pqvcs_server_qualification::storage_performance;
pub use pqvcs_server_qualification::verifier_admission_checkpoint;
pub use pqvcs_wire::capsule;
pub use pqvcs_wire::hosted_enrollment;
pub use pqvcs_wire::hosted_policy;
pub use pqvcs_wire::policy;
pub use pqvcs_wire::roster_transition;
pub use pqvcs_wire::signer_roster;
#[cfg(test)]
mod m8_wire;

pub use approval_basis::{
    evaluate_approval_basis, AccountApprovalBasis, ApprovalAssurance, ApprovalBasisError,
    ApprovalBasisErrorKind, ApprovalBasisInput, ApprovalBasisReport, AssuranceEvidence,
    AssuranceLevel, AssuranceSatisfaction, DecisionBasis, EvidenceBinding,
};
pub use carry_forward::{
    replay_carry_forward, CarryForwardError, CarryForwardInput, ReplayedCandidate,
};
pub use cas::{
    CasError, CasLimits, CasNonce, CasReference, CasStore, ObjectHasher, CAS_NONCE_LEN,
    DEFAULT_CAS_MAX_OBJECT_BYTES, DEFAULT_CAS_READ_CHUNK_BYTES,
};
pub use certificate_lifecycle::{
    typed_key_ids, CertPartition, CertificateAdmission, CertificateLifecycle,
    CompositeCertificateVerifier, ExternalVerificationRefusal, LifecycleError, LifecycleEvidence,
    LifecycleSignatureVerifier, LifecycleTransitionResult, QConflict, RootPin, RootQLedger,
    SignatureVerificationRefusal, SignerDirectory, SignerRecord, StrictMlDsaVerifier,
    UsageExpectation, VerifiedUsage,
};
pub use closed_run_admission::{
    ClosedRunAdmission, ClosedRunAdmissionError, ClosedRunAdmissionErrorKind,
    ClosedRunAdmissionInput, ClosedRunAgentFacts, ClosedRunConsumptionKey,
    ClosedRunConsumptionPlan, ClosedRunConsumptionRecord, ClosedRunKeyRole,
    ClosedRunNonConsumption, ClosedRunTransition, RunAttemptDisposition, RunTerminalScope,
    RUN_ALREADY_CONSUMED_HTTP_STATUS, RUN_ALREADY_CONSUMED_STATE_ERROR, SIGNED_BY_DEVICE_FOR_AGENT,
};
pub use closure_backup::{
    decode_backup_bundle, encode_backup_bundle, verify_backup_closure, BackupHead,
    BackupInstallOutcome, BackupInstallReport, BackupPaths, BoundaryMark, ClosureBackupError,
    ClosureBackupStore, ClosureVerificationInput, CommittedPin, ReceiptSignatureVerifier,
    RedactionFence, RestoreHead, RestoreOutcome, RestoreReport, VerifiedBackup,
    VerifiedCommittedFacts, BACKUP_HEAD_TAG, BACKUP_TAG, MAX_BACKUP_BUNDLE_BYTES,
    MAX_BACKUP_HEAD_BYTES, RESTORE_HEAD_TAG,
};
pub use conditional_strict_adapter::{
    strict_hss_root_key_id, CkmHssBackend, CkmHssDispatchError, CkmHssSignRequest,
    CkmHssSignResponse, ConditionalStrictAdapter, Pkcs11CkmHssParameters, StrictAdapterError,
    PKCS11_CKM_HSS, PKCS11_HSS_PARAMETER_LEVELS,
};
pub use config::{
    AuthorityEra, ConfigInsertion, ExternalLogPin, LogConfig, LogConfigBook, LogKind, Profile,
    ProfileSet, ValidatedLogConfig,
};
pub use conflict_resolution::{
    authorize_resolution, classify_conflict_list, remote_conflicts_from_merge, retain_conflict,
    retain_conflicts, retain_merge_conflicts, AcceptanceWindow, AuthorizeResolutionInput,
    AuthorizedResolution, ConflictResolutionError, ConflictResolutionErrorKind,
    DelegationScopeFacts, HumanKeyFacts, HumanResolverFacts, RemoteConflictShape,
    RemoteConflictSidecar, ResolutionPrestate, ResolverFacts, RetainedConflict,
    ScopedAgentResolverFacts, SidecarReason,
};
pub use dag_bases::{
    compare_entry_ids, maximal_common_bases, DagBaseError, DagBaseErrorKind, DagLimits, DagLookup,
    DEFAULT_MAX_DAG_EDGE_TRAVERSALS, DEFAULT_MAX_DAG_NODES,
};
pub use default_root_signer::{
    composite_message, composite_root_key_id, verify_interim_composite_signature,
    ApprovedCompositeRootKey, CompositeVerifyError, DefaultCompositeCertificateVerifier,
    DefaultRootSigner, COMPOSITE_ECDSA_P384_PUBLIC_KEY_LEN, COMPOSITE_LABEL,
    COMPOSITE_MLDSA87_PUBLIC_KEY_LEN, COMPOSITE_MLDSA87_SIGNATURE_LEN, COMPOSITE_PREFIX,
    COMPOSITE_PUBLIC_KEY_LEN, MAX_COMPOSITE_ECDSA_DER_LEN,
};
pub use delivery_predicate::{
    project_delivery, DeliveryAttempt, DeliveryAttemptKey, DeliveryCompletion, DeliveryInput,
    DeliveryPredicate, DeliveryPredicateError, DeliveryReadKind, DeliveryVisibility,
    PublicDeliveryDto, StoredDeliveryPromise, VerifiedFinalityCursor,
};
pub use earliest_error::{
    scan_framed_prefix, CertifiedPrefix, CheckOutcome, DiagnosticBudget, DiagnosticCheck,
    DiagnosticMode, DiagnosticOracle, DiagnosticStatus, DiagnosticUsage, EvidenceAnchor,
    ExactError, ExactErrorKind, ExactPrefixVerifier, FailurePosition, FrameDiagnostics,
    FramedPrefixInput, LocalCheck, LocalCheckKind, NoDiagnosticChecks, PinnedFrameBoundary,
    PrefixFailure, PrefixReport, ScanEnd, VerifierFailure, MAX_NATIVE_FRAME_BODY_BYTES,
    NATIVE_A_FIRST_FRAME_OFFSET,
};
pub use enrollment_notices::{
    build_enrollment_notice, evaluate_enrollment_wait, verify_enrollment_notice,
    EnrollmentControlEvent, EnrollmentControlKind, EnrollmentEvent, EnrollmentNoticeChallenge,
    EnrollmentNoticeError, EnrollmentNoticeInput, EnrollmentNoticePins, EnrollmentNoticeScope,
    EnrollmentNoticeSubmission, EnrollmentWaitInput, EnrollmentWaitReport, EnrollmentWaitStatus,
    NoticeDecision, VerifiedEnrollmentNotice, VerifiedNoticeSignature,
};
pub use enrollment_pins::{
    enrollment_pop_input, evaluate_first_land, publish_pins, EnrollmentKeyFacts,
    EnrollmentPinError, EnrollmentPins, EnrollmentRoster, FirstLandProof, FirstLandScope,
    PinAdvance, PinAssurance, PinPublicationState, PopRefusal, PopVerifier, VerifiedHead,
    POP_CONTEXT, TAG as ENROLLMENT_PINS_TAG,
};
pub use error::{
    BackendError, BackendErrorKind, ConflictKind, DomainError, ErrorClass, RefusalReason,
    SignFailure, StorageFailure,
};
pub use floor_custody::{
    deny_entry_digest, validate_exact_prefix, verify_signed_floor, verify_signed_floor_read,
    FloorCompletionPlan, FloorCustodian, FloorCustodyError, FloorOperatorPin, FloorQuorum,
    FloorRecovery, FloorRecoveryInput, FloorRecoveryOutcome, FloorSignatureVerifier,
    FloorStorageFs, PreparedFloorExtension, RecoveredFloor, SignedFloor, MAX_FLOOR_CHAIN_ENTRIES,
};
pub use git_closure_privacy::{
    admit_git_closure_privacy, GitBodyMode, GitClosureAdmission, GitClosureObject,
    GitClosureObjectKind, GitClosurePrivacyError, GitClosurePrivacyErrorKind,
    GitClosurePrivacyInput, RegionalPrivacyFacts,
};
pub use hosted_terms::{
    admit_payload, evaluate_external_admission, AdmittedPayload, ExternalAdmission,
    ExternalAdmissionContext, ExternalAdmissionError, ExternalApprovalV1, ExternalTermsV1,
    G1Signature, G2Disposition, RolloutAuthority, TenantConsent, EXTERNAL_APPROVAL_SCHEMA_VERSION,
    EXTERNAL_APPROVAL_TAG, EXTERNAL_TERMS_SCHEMA_VERSION, EXTERNAL_TERMS_TAG, MAX_SIGNER_ID_BYTES,
    MAX_TERMS_FIELD_BYTES, MAX_TERMS_LIST_ITEMS,
};
pub use http_export::{
    authorize_http_export, stream_http_export, HttpExportAuthorizationInput, HttpExportEntitlement,
    HttpExportError, HttpExportEvidence, HttpExportPermit, HttpExportReceipt, HttpExportScope,
    HttpExportSelector, HttpExportSource, HTTP_EXPORT_METHOD, HTTP_EXPORT_ROUTE,
    MAX_HTTP_EXPORT_BODY_BYTES,
};
pub use id::{
    AuthorityDomainId, Digest48, GenesisPin, LogId, OperationId, RepoLogId, SignRequestId,
    AUTHORITY_DOMAIN_ID_LEN, DIGEST48_LEN, GENESIS_PIN_LEN, LOG_ID_LEN, REPO_LOG_ID_LEN,
    SIGN_REQUEST_ID_LEN,
};
pub use idempotent_status::{
    IdempotentStatusError, IdempotentStatusIndex, IdempotentStatusLimits, IdempotentStatusOutcome,
    InstalledGroupPin, InstalledGroupPinVerifier, StoredStatusOutcome,
    DEFAULT_IDEMPOTENT_STATUS_MAX_RESPONSE_BYTES,
    IDEMPOTENT_STATUS_TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS,
};
pub use intake_fence::{
    signing_role, verify_causal_disposition, verify_floor_read_response, verify_inclusion,
    verify_intake_quorum, verify_intake_response, verify_ticket, CausalState, DenyEntry,
    DenyPackage, DispositionDictionary, DispositionEntry, DispositionError, FloorChallenge,
    FloorPins, FloorReadResponse, FloorStatement, InclusionProof, IntakeChallenge, IntakeLeaf,
    IntakeResponse, MonitorPins, MonitorTicket, QuorumStatus, Signed, SigningRole, TicketKey,
    VerifyError, FLOOR_CONTEXT, FLOOR_READ_CONTEXT, INTAKE_CONTEXT, TICKET_CONTEXT,
};
pub use intent_binding::{
    guard_closed_agent_land_with_intent, verify_intent_binding, IntentBinding, IntentBindingError,
    IntentBindingInput, IntentBoundGuardVerdict, IntentEvidenceInput, IntentPolicyRequirement,
};
pub use legacy_fence::{
    classify_legacy_v1_format, crc32c, decode_action, decode_approval, decode_delegation,
    decode_envelope, decode_identity, decode_stored_entry, delegation_covers,
    is_legacy_local_workload, legacy_component_key_ids, legacy_key_id, legacy_key_state,
    legacy_key_state_at, legacy_pattern_matches, scan_frames, successful_legacy_status,
    validate_migration, validate_shared_workload_id, verify_historical_chain, LegacyActionV1,
    LegacyApprovalV1, LegacyChainReport, LegacyDelegationV1, LegacyEnvelope, LegacyFailureKind,
    LegacyFence, LegacyFenceError, LegacyFrame, LegacyFrameScan, LegacyIdentityKind,
    LegacyIdentityV1, LegacyKeyState, LegacyLogKind, LegacyStoredEntry, LegacyTail, LegacyTypedKey,
    LegacyV1Format, MigrationFacts, ACTION_V1_TAG, APPROVAL_V1_TAG, ARTIFACTSIGFILE_V1_TAG,
    ARTIFACTSIG_V1_TAG, CHECKPOINT_V1_TAG, DELEGATION_V1_TAG, ENVELOPE_V1_TAG, IDENTITY_V1_TAG,
    LEGACY_MAX_DELEGATION_MS, LOCAL_OP_V1_TAG, LOCAL_WORKLOAD_PREFIX, LOGKEYCERT_V1_TAG,
    ROOTDIGEST_V1_TAG, STORED_ENTRY_V1_TAG,
};
pub use lineage_stop::{
    InstalledStop, LineageStatus, LineageStops, StopEdgeId, StopError, StopLineage, StopPlan,
    StopRequest,
};
pub use local_agent_environment::{
    construct_agent_environment, AgentEnvironment, AgentFile, AgentRunMaterial, EnvironmentError,
    EnvironmentErrorKind, EnvironmentVariable, GitAutoCrlf, GitConfigSetting, GitEol,
    LaunchEssentials, LaunchMode, LaunchRequest, PassThroughRequest, Platform, AGENT_KEY_PREFIX,
    AGENT_KEY_VAR, AGENT_RUN_VAR, ENVIRONMENT_ASSURANCE_CODE, MAX_AGENT_KEY_BYTES,
    MAX_ENV_PATH_BYTES, MAX_EXECUTABLE_DIRS, MAX_LOCALE_BYTES, MAX_PASS_THROUGH_REQUESTS,
};
pub use machine::{BoundedEffects, Core, CoreEvent, CoreLimits, Effect, EffectOutcome, LandBegin};
pub use manifest_subject_replay::{
    replay_subject, ArtifactPromotionFacts, LandReplay, ReplayedSubject, SubjectReplayError,
    SubjectReplayErrorKind, SubjectReplayInput, SubjectSignatureFacts, ARTIFACTSUBJECT_TAG,
};
pub use marker_verifier::{
    verify_marker_evidence, MarkerEvidence, MarkerExternalFacts, MarkerVerifierError,
    MarkerVerifierErrorKind, MarkerVerifierInput, MarkerVerifierPins, OriginalCommitmentEvidence,
    VerifiedMarkerEvidence, WitnessedPayload,
};
pub use merge::{
    merge3, merge_base_set, merge_mode_for_path, BaseSnapshot, MergeConflictReason,
    MergeConflictSet, MergeError, MergeErrorKind, MergeInput, MergeLimits, MergeOutcome,
    MergedEntry, MergedTree, PathMergeConflict, PolicyMergeMode, TreeEntry, TreeObjectMode,
    TreeSnapshot, MAX_MERGE_PATH_BYTES, MAX_MERGE_PATH_SEGMENT_BYTES, MAX_OBJECT_DIGEST_BYTES,
    MERGE_ENGINE_ID, MERGE_ENGINE_VERSION,
};
pub use merkle_projection::{
    decode_projection_packages, encode_projected_record, encode_projection_packages,
    materialize_projection, merkle_root_from_leaf_hashes, rebuild_verified_tiles, LeafCut,
    MerkleTile, ProjectedRecord, ProjectionError, ProjectionHead, ProjectionInput,
    ProjectionInstaller, ProjectionPaths, ProjectionPublishMode, ProjectionPublishOutcome,
    ProjectionPublishReport, RebuiltMerkle, TileReference, MAX_PROJECTION_HEAD_BYTES,
    MAX_REBUILD_LEAVES, MERKLE_TILE_HASHES,
};
pub use native_role_paths::{
    encode_signed_native_head, verify_native_role_paths, CheckpointUsageVerifier,
    HistoricalExtensionNeed, HistoricalHeadNeed, HistoricalInclusionNeed, HistoricalPathNeed,
    LandPathFacts, NativeConsistencyPath, NativeHeadItem, NativeHeadRole,
    NativeHeadSignatureVerifier, NativeInclusionPath, NativeProofBody, NativeProofItem,
    NativeProofKind, NativeProofRole, NativeRolePins, RolePathError, RolePathErrorKind,
    RolePathInput, SubjectPathFacts, TrustedNativeHead, VerifiedNativeHead,
    VerifiedNativeRolePaths, HEAD_SECTION, MAX_PROOF_NODES, PROOF_SECTION,
};
pub use note_time::{
    decode_item as decode_note_time_item, encode_item as encode_note_time_item,
    parse_publication_note, verify_note_time, FreshnessNeed, IntakeEvidence,
    MonitorSignatureVerifier, NoteSignatureVerifier, NoteTimeError, NoteTimeInput,
    ParsedPublicationNote, PublicationCoverageVerifier, PublicationNoteItem, PublicationNoteRole,
    Section8Item, StopEvidenceNeed, StopRequestVerifier, TicketEvidence, TicketPath, TimeBinding,
    TimeMaterial, TransitionNoteItem, TransitionNoteNeed, VerifiedNoteTime,
    VerifiedPublicationNote, VerifiedTimeMaterial, VerifiedTransitionNote,
    MAX_CONSISTENCY_PROOF_NODES, MAX_STOP_PACKAGES, MAX_TREE_PROOF_NODES, NOTE_TIME_SECTION,
    TRANSITION_STAGE_COVERAGE, TRANSITION_STAGE_PREDECESSOR_CUT, VARIANT_COVERING_NOTE,
    VARIANT_INTAKE_EVIDENCE, VARIANT_PRIOR_NOTE, VARIANT_RESERVED_ROSTER_TRANSITION,
    VARIANT_ROSTER, VARIANT_TIME_MATERIAL, VARIANT_TRANSITION_NOTE,
};
pub use object_role_closure::{
    verify_object_role_closure, MarkerProofFacts, MarkerSignatureVerifier, ObjectClosureError,
    ObjectClosureErrorKind, ObjectClosureInput, ObjectClosurePins, VerifiedObject,
    VerifiedObjectClosure, VerifiedObjectRole, OBJECT_SECTION,
};
pub use observed_run_recorder::{
    InterruptedObservation, InterruptionCause, ObservationClose, ObservationProvenance,
    ObservationReceipt, ObservedBoundary, ObservedOperation, ObservedRunRecorder, RecorderConfig,
    RecorderError, RecorderErrorKind, RecorderFinish, RecorderState, MATCHES_DEVICE_BOUNDARY,
    OBSERVATION_INTERRUPTED,
};
pub use personal_recovery::{
    build_personal_recovery, PersonalRecoveryChallenge, PersonalRecoveryError,
    PersonalRecoveryInput, PersonalRecoveryPins, PersonalRecoverySubmission,
    RecoveryChallengeInput,
};
pub use physical_disposal::{
    CopyAcknowledgementSigner, CopyDisposalReport, CopyDisposalRequest, ObjectFenceHold,
    PhysicalDisposalError, PhysicalDisposalFs, PhysicalDisposalJournal, PhysicalDisposalStore,
    MAX_COPY_ACK_BYTES, MAX_PHYSICAL_DISPOSAL_ATTEMPTS, MAX_PHYSICAL_DISPOSAL_JOURNAL_BYTES,
    MAX_PHYSICAL_DISPOSAL_RECORDS, PHYSICAL_DISPOSAL_JOURNAL_TAG,
};
pub use prepare::{
    ConditionalCasInputs, HeadPosition, IfMatch, PreconditionDimension, PrepareError, PrepareInput,
    PrepareLimits, PreparePrestate, PrepareScheduler, PreparedCandidate, QuotaCondition,
    UsageCondition, DEFAULT_PREPARE_MAX_CANDIDATE_BYTES, DEFAULT_PREPARE_MAX_DEPENDENT_LINEAGES,
    MAX_HEAD_ENTRY_BYTES, PRECONDITION_FAILED_HTTP_STATUS,
};
pub use preseal::{
    verify_stored_record, PreparedPreseal, PresealBinding, PresealError, PresealInput,
    PresealIssuer, PresealOutcome, PresealPayload, PresealRecheck, PresealSigner, StoredPreseal,
    MAX_PRESEAL_ALGORITHM_BYTES, MAX_PRESEAL_RECORD_BYTES, MAX_PRESEAL_ROOT_BYTES,
    PRESEAL_RECORD_TAG,
};
pub use proof_composition::{
    compose_proof, ProofCompletion, ProofComposition, ProofCompositionError,
    ProofCompositionErrorKind, ProofCompositionInput, ProofCompositionObservations,
    ProofCompositionRequirements, ProofDependency, ProofSection, ProofSubjectPin,
    ValidatedProofSection,
};
pub use proof_serving::{
    CheckpointSignature, CheckpointSignatureSource, ConflictingSignedNotes, ObservedNoteComparison,
    PriorPublicationNotePin, ProofServingEntitlement, ProofServingError, ProofServingServer,
    PublicationProofRequest, PublicationProofResponse, ServedPublicationNote,
};
pub use protected_admission::{
    admit_protected_write, LiveWriteAdmissionEvidence, ObservedStopEvidence,
    ProtectedAdmissionError, ProtectedAdmissionInput, ProtectedAdmissionPins,
    ProtectedAdmissionReport,
};
pub use publication_pair::{
    PublicationCadence, PublicationCause, PublicationClockPins, PublicationCut, PublicationHead,
    PublicationHeadRecovery, PublicationLeafRecovery, PublicationOutcome, PublicationPairError,
    PublicationPairInput, PublicationPairPublisher, PublicationPaths, PublicationPins,
    PublicationRecoveryReport, PublicationRecoveryStatus, PublicationReport,
    PublicationReservationStage, PublicationReservedRecovery, DEFAULT_COVERAGE_DELTA_MS,
    MAX_FRONTIER_HASHES, MAX_PUBLICATION_HEAD_BYTES, MAX_PUBLICATION_LEAF_BYTES,
    MAX_PUBLICATION_STATE_BYTES,
};
pub use publication_roles::{
    verify_publication_roles, AuthorizedPublicationLog, NamedExtensionNeed, NamedLeafNeed,
    PublicationConsistency, PublicationLeafItem, PublicationPath, PublicationProofBody,
    PublicationProofItem, PublicationProofRole, PublicationRoleError, PublicationRoleErrorKind,
    PublicationRoleInput, VerifiedPublicationLeaf, VerifiedPublicationRoles,
    MAX_PUBLICATION_LEAVES, MAX_PUBLICATION_PROOF_NODES, PUBLICATION_DIGEST_BYTES,
    PUBLICATION_PROOF_SECTION, PUBLICATION_SUFFIX_SECTION,
};
pub use quarantine_triggers::{
    evaluate_quarantine_triggers, DetectorEvidence, DetectorReport, InlineBypassKind,
    QuarantineError, QuarantineInput, QuarantineReport, ScanReport, ScanStatus, TriggerError,
    TriggerErrorKind,
};
pub use quota::{
    derive_closure_accounting, BudgetDimension, BudgetExceeded, ByteLimits, CasObjectMeasurement,
    ClosureAccounting, GroupCharge, ProofIoCharge, QuotaAbort, QuotaCommit, QuotaDenial,
    QuotaError, QuotaGenerationDimension, QuotaGenerations, QuotaLedger, QuotaLimits,
    QuotaResource, QuotaScope, QuotaUsage, RecoveryReport, Reservation, ReservationId,
    ReservationStatus, ReservationTotals, RetainedBytes, RetentionVerification, ScopedUsage,
    LEDGER_READ_CHUNK_BYTES, MAX_ENCODED_OBJECT_BYTES, MAX_LEDGER_EVENTS, MAX_LEDGER_EVENT_BYTES,
};
pub use real_os_fault_runner::{
    evaluate_real_os_fault_run, RealOsArtifactObservation, RealOsCanonicalVersion,
    RealOsCrashOracleReport, RealOsFaultError, RealOsFaultErrorKind, RealOsFaultRunInput,
    RealOsFenceEvidence, RealOsReadOnlyEvidence, RealOsRecoveredObject, RealOsRecoveryView,
    RealOsWriteStage, MAX_REAL_OS_CANONICAL_VERSIONS, REAL_OS_FAULT_RUNNER_SCHEMA,
};
pub use request_auth::{
    ChallengeBinding, IssuedChallenge, RequestAuth, RequestAuthError, RequestAuthInput,
    RequestSignatureVerifier, SessionBinding, REQUEST_AUTH_INTERNAL_STATUS,
    REQUEST_AUTH_TOKEN_PAYLOAD_MISMATCH_STATUS, REQUEST_AUTH_UNAUTHORIZED_STATUS,
    REQUEST_AUTH_UNAVAILABLE_STATUS, SESSION_BINDING_LEN,
};
pub use request_index::{
    RequestIndex, RequestIndexLimits, RequestIndexOutcome, RequestIntent, RequestScope,
    RequestToken, StoredRequest, DEFAULT_REQUEST_INDEX_MAX_INTENT_BYTES,
    DEFAULT_REQUEST_INDEX_MAX_PAYLOAD_BYTES, REQUEST_SCOPE_ID_LEN, REQUEST_TOKEN_LEN,
    TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS,
};
pub use reserved::{
    capsule_kind, refuse_reserved, CapsuleKind, ReservedFamily, ReservedRefusal,
    ReservedRefusalKind,
};
pub use review_admission::{
    ReviewAdmission, ReviewAdmissionError, ReviewAdmissionInput, ReviewAdmissionOutcome,
    ReviewCarryRelation, ReviewEffect, ReviewEvaluation, ReviewEvaluationInput,
    ReviewEvaluationStatus, ReviewJournalEntry, VerifiedReview,
};
pub use run_delegation_guard::{
    guard_closed_agent_land, path_pattern_matches, valid_guard_path, DeviceKeyFacts, GuardFailure,
    GuardFailureKind, GuardInput, GuardVerdict, RequiredEvidenceState, RequiredPolicyEvidence,
    ResultDelta, ResultDeltaEntry, ResultDeltaKind, ResultObjectKind, RevocationEvidence,
    RunOpEvidence, TerminalEvidence, GRANT_ALLOW, GRANT_HARD_DENY, OP_RESCUE, OP_RESTORE,
    OP_RUN_START, OP_SAVE, OP_SNAPSHOT, OP_UNDO, OP_UNDO_RUN, PURPOSE_LAND_BIT,
};
pub use run_terminal::{
    bind_run_terminal, transition_run_terminal, RunCloseReason, RunOutcome, RunTerminalAdmission,
    RunTerminalAdmissionError, RunTerminalAdmissionInput, RunTerminalBinding,
    RunTerminalBindingError, RunTerminalBindingErrorKind, RunTerminalBindingInput,
    SignedRunTerminalOutcome, TerminalOutcomeProvenance, TerminalSignerFacts,
};
pub use scheduler::{
    ScheduledTask, ScheduledTaskId, ScheduledTaskKind, Scheduler, SchedulerLimits, SchedulerSeed,
    SeededScheduler, DEFAULT_MAX_PENDING_TASKS,
};
pub use sealed_install::{
    install_fenced_sealed, GroupInstallLane, LandSealInput, QuotaCommitLane, SealedInstallError,
    SealedInstallInput, SealedInstallKind, SealedInstallLanes, SealedInstallReport, StopFenceLane,
    UsageCommitLane,
};
pub use seams::{
    ensure_adapter_profile, AdapterKind, AdapterPolicyError, AdapterProfile, Clock, ClockError,
    Entropy, EntropyError, OutboundMessage, SeamAdapter, Seams, SignerSeams, Ticket, Transport,
    TransportCompletion, TransportError, MAX_OUTBOUND_MESSAGE_BYTES,
};
pub use sign::{
    CheckpointStatement, CompositeRootSecret, HssL1RootSecret, IdempotentLogSigner,
    IdempotentRootSigner, LandReceipt, LogSigner, LogSignerBackend, ProvisionedCompositeRootSecret,
    Remaining, RootKeyType, RootSigner, RootSignerBackend, RootSignerV2, SignPurpose, TypedRootKey,
    VerifiedPackage, VerifiedPackageParts, COMPOSITE_ROOT_SECRET_LEN, MAX_HSS_L1_SECRET_LEN,
    MAX_SIGNATURE_BYTES, MAX_VERIFICATION_KEY_BYTES, MIN_HSS_L1_SECRET_LEN,
};
pub use stop_observation::{
    ExactCutRequest, IndependentStopObservation, IntakeResponseReceipt, ObservedStopInput,
    StopObservationError, StopObservationLimits, StopObservationPaths, StopObservationPin,
    StopObservationSignFailure, StopObservationSigner, StopObservationVerifier, StopTicketReceipt,
    DEFAULT_MAX_OUTSTANDING_PER_ACCOUNT, DEFAULT_MAX_OUTSTANDING_PER_DOMAIN, MAX_LIVE_NONCES,
    MAX_OBSERVED_STOP_PACKAGES, MAX_OBSERVED_STOP_PAYLOAD_BYTES, MAX_OBSERVED_TICKET_BYTES,
};
pub use stop_priority::{
    OrdinaryInstallFence, StopIntakeReceipt, StopIntakeStatus, StopPriorityError,
    StopPriorityIntake, StopPriorityRequest, VerifiedStopFloor,
};
pub use storage::{
    BoundedStorageFs, FenceToken, PublishMode, PublishReceipt, StorageBounds, StorageFs,
    StorageObjectMetadata, StoragePath, DEFAULT_MAX_OBJECT_BYTES, MAX_STORAGE_PATH_BYTES,
    MAX_STORAGE_SEGMENTS, MAX_STORAGE_SEGMENT_BYTES,
};
pub use strict_cert_fixtures::{
    decode_certificate_fixture, decode_vector, primary_certificate_fixture,
    replay_certificate_fixture, strict_package_bytes, verify_strict_certificate_package,
    DecodedStrictHssVector, StrictCertFixtureError, StrictCertFixtureProvenance,
    StrictCertificateFixture, StrictHssQOracle, StrictHssVector, VerifiedStrictCertificate,
    CERTIFICATE_PAYLOAD_LEN, FINAL_Q, FIRST_Q, PACKAGE_INDEX_OFFSET, PACKAGE_LEN,
    PACKAGE_ROOT_ALGORITHM_OFFSET, PACKAGE_SIGNATURE_OFFSET, STRICT_CERT_FIXTURE_PROVENANCE,
    VECTOR_Q0, VECTOR_Q32767, VECTOR_REPLAY_Q0,
};
pub use strict_heads::{
    verify_strict_heads, StrictHeadError, StrictHeadErrorKind, StrictHeadNeed, StrictHeadsInput,
    StrictWitnessSignatureVerifier, VerifiedStrictHead, VerifiedStrictHeads, VerifiedStrictWitness,
    STRICT_HEAD_SECTION,
};
pub use strict_hss_l1::{
    verify_hss_l1, verify_hss_l1_decoded, HssL1Error, HssL1ErrorKind, HssL1PublicKey,
    HssL1Signature, StrictHssL1Verifier, HSS_L1_LEAVES, HSS_L1_LEVELS, HSS_L1_LMOTS_TYPE_OFFSET,
    HSS_L1_NSPK, HSS_L1_PUBLIC_KEY_LEN, HSS_L1_PUBLIC_KEY_LMS_TYPE_OFFSET, HSS_L1_SIGNATURE_LEN,
    HSS_L1_SIGNATURE_LMS_TYPE_OFFSET, LMOTS_SHA256_N32_W8_TYPE, LMS_SHA256_M32_H15_TYPE,
};
pub use strict_readiness::{
    admit_strict_production_signing, open_strict_root_operation_recovery,
    verify_strict_public_chain, StrictHsmMechanism, StrictProductionEvidence,
    StrictProductionPermit, StrictProductionQualification, StrictProductionQualificationVerifier,
    StrictQualificationApproval, StrictReadinessError, StrictSigningPath,
    VerifiedStrictPublicChain,
};
pub use suffix_preimages::{
    verify_history, AuthorizationContext, HistoryAuthorization, HistoryError, HistoryErrorKind,
    HistoryInput, PolicySnapshot, ReceiptPrefix, ReplayStart, VerifiedHistory, WarmStart,
    MAX_SUFFIX_EVENTS,
};
pub use tier2_replay::{
    replay_merge, ReplayError, ReplayErrorKind, ReplayLookup, ReplayPosition,
    ResolutionBudgetExceeded, ResolutionEvidence, ResolutionObject, ResolutionObjectBudget,
    ResultTreeHash, Tier2ReplayInput, Tier2ReplaySuccess, TrustedReplayContext,
};
pub use time::TimeIntervalMs;
pub use tombstones::{
    ReplayedTombstone, RetentionEvidence, SyncedTombstone, TombstoneAccessOperation,
    TombstoneAppendReport, TombstoneError, TombstoneObjectState, TombstonePin, TombstoneReplay,
    TombstoneReplayPins, TombstoneStatus, TombstoneStore, MAX_TOMBSTONE_ENTRIES,
    MAX_TOMBSTONE_LOG_BYTES, TOMBSTONE_LOG_TAG,
};
pub use unpublished_work::{
    FiniteHistoryUsage, FiniteResource, HeadroomCharge, HorizonStatus, LaneResource, ObligationId,
    ObligationInput, ObligationKind, ResolutionOutcome, UnpublishedRecoveryReport,
    UnpublishedWorkError, UnpublishedWorkLedger, UnpublishedWorkLimits, WorkCharge, WorkLane,
    WorkReservation, WorkResolution, HARD_MAX_COLD_BUNDLE_BYTES, HARD_MAX_JOURNAL_EVENTS,
    HARD_MAX_MONITOR_TICKETS_ACCOUNT, HARD_MAX_MONITOR_TICKETS_DOMAIN,
    HARD_MAX_MONITOR_TICKET_BYTES, HARD_MAX_ORDINARY_GROUP_BYTES, HARD_MAX_ORDINARY_GROUP_FRAMES,
    HARD_MAX_SAFETY_BYTES, HARD_MAX_SAFETY_FRAMES, HARD_MAX_UNPUBLISHED_ORDINARY_BYTES,
    HARD_MAX_UNPUBLISHED_ORDINARY_FRAMES, HISTORY_HARD_PERCENT, HISTORY_WARNING_PERCENT,
    ORDINARY_INHIBIT_PERCENT,
};
pub use verify::{
    AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound, OrderStatus,
    RedactionStatus, SignedTimeTier, StrictWitnessStatus, TimeTier, TimeTierDeclaration,
    VerificationInput, VerifierFlag, VerifierStatus, WitnessQuorumStatus,
};

pub use concealment_acl::{
    evaluate_concealment_acl, ConcealedPrincipal, ConcealedScope, ConcealmentAclError,
    ConcealmentAclErrorKind, ConcealmentAclInput, ConcealmentKeyRoster, ScopePermit,
    ScopedExistenceCache, CONCEALMENT_ACL_CONCEALED_STATUS, CONCEALMENT_ACL_INVALID_POLICY_STATUS,
    CONCEALMENT_ACL_MALFORMED_STATUS, CONCEALMENT_ACL_STORAGE_STATUS,
    DEFAULT_CONCEALMENT_CACHE_ENTRIES, MAX_CONCEALED_TARGET_BYTES,
};

pub use monitor_f3::{
    F3Ack, F3Alert, F3AlertStatus, F3ClearanceReport, F3ForkReport, F3ObservationReport,
    F3RecoveryVerifier, F3SignatureVerifier, IndependentMonitorF3, KeyUseObservation,
    MonitorF3Error, MonitorF3Paths, MonitorF3Pin, ObservedKey, F3_ACK_CONTEXT, MAX_F3_ALERTS,
    MAX_F3_CLEARANCE_BYTES, MAX_F3_EVIDENCE_BYTES,
};

pub use object_transfer::{
    object_target_path, ObjectTransfer, ObjectTransferError, ObjectTransferReceipt,
    ObjectTransferRequest, SliceStream, TransferByteSink, TransferByteStream, TransferCapability,
    TransferId, TransferLimits, TransferReservation, TransferResourceDimension,
    TransferStreamError, TreeClosureBudget, VecSink, DEFAULT_MAX_CONCURRENT_TRANSFERS,
    DEFAULT_MAX_TRANSFER_MEMORY_BYTES, DEFAULT_TRANSFER_CHUNK_BYTES, MAX_TRANSFER_CONTROL_BYTES,
    MAX_TRANSFER_OBJECT_BYTES, MAX_TREE_EXPANDED_PATH_BYTES, MAX_TREE_PATH_COMPONENTS,
    MAX_TREE_VISITED_ENTRIES, TRANSFER_CAPABILITY_ALL, TRANSFER_CAPABILITY_DOWNLOAD,
    TRANSFER_CAPABILITY_TREE_CLOSURE, TRANSFER_CAPABILITY_UPLOAD,
};

pub use witness_quorum::{
    WitnessQuorumError, WitnessQuorumInput, WitnessQuorumOutcome, WitnessQuorumPaths,
    WitnessQuorumPins, WitnessQuorumPublisher, WitnessQuorumReport, WitnessQuorumResponse,
    WitnessQuorumVerifiers, WitnessStrictHead,
};
