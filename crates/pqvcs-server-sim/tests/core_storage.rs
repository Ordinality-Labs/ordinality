mod common;

use common::{digest, validated_config};
use pqvcs_server_core::{
    AuthorityEra, BoundedEffects, BoundedStorageFs, Core, CoreEvent, CoreLimits, DomainError,
    Effect, EffectOutcome, FenceToken, LandBegin, LogSigner, OperationId, PublishMode,
    PublishReceipt, RefusalReason, Remaining, SignRequestId, StorageBounds, StorageFailure,
    StorageFs, StoragePath,
};
use pqvcs_server_sim::{SimLogSigner, SimStorageFs};

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn limits() -> CoreLimits {
    CoreLimits::new(1024, 8, 40).expect("limits")
}

fn configured_core() -> (Core, OperationId, SignRequestId) {
    let mut core = Core::new(limits());
    let mut effects = BoundedEffects::new(8).expect("effects");
    core.step(CoreEvent::ConfigureLog(validated_config(150)), &mut effects)
        .expect("configure");
    (
        core,
        OperationId::new(1).expect("operation"),
        SignRequestId::from_u64(150),
    )
}

fn begin(core: &mut Core, operation: OperationId, request_id: SignRequestId) -> BoundedEffects {
    let mut effects = BoundedEffects::new(8).expect("effects");
    core.step(
        CoreEvent::BeginLand(LandBegin {
            operation,
            request_id,
            repo_log_id: common::repo_log_id(150),
            authority_era: AuthorityEra::GENESIS,
            entry_index: 0,
            entry_id: digest(151),
            envelope_hash: digest(152),
            entry_bytes: b"stored entry".to_vec(),
        }),
        &mut effects,
    )
    .expect("begin");
    effects
}

#[test]
fn storage_positive_sim_create_read_compare_publish_and_sync_are_deterministic() {
    let file = path("objects/entry");
    let mut sim = SimStorageFs::new();
    sim.create_exclusive(&file, b"abcdef").expect("create");
    assert_eq!(
        sim.create_exclusive(&file, b"again"),
        Err(StorageFailure::AlreadyExists)
    );

    let mut buf = [0u8; 3];
    assert_eq!(sim.read_at(&file, 2, &mut buf).expect("read"), 3);
    assert_eq!(&buf, b"cde");
    assert_eq!(
        sim.read_at(&file, 7, &mut buf),
        Err(StorageFailure::OutOfRange)
    );

    assert_eq!(
        sim.publish(
            &file,
            b"replacement",
            PublishMode::ReplaceExpected {
                generation: 1,
                fence: FenceToken::new(0),
            },
        ),
        Err(StorageFailure::GenerationMismatch {
            expected: 1,
            actual: 0
        })
    );
    assert_eq!(
        sim.publish(
            &file,
            b"replacement",
            PublishMode::ReplaceExpected {
                generation: 0,
                fence: FenceToken::new(9),
            },
        ),
        Err(StorageFailure::FenceMismatch {
            expected: 9,
            actual: 0
        })
    );
    let receipt = sim
        .publish(
            &file,
            b"replacement",
            PublishMode::ReplaceExpected {
                generation: 0,
                fence: FenceToken::new(0),
            },
        )
        .expect("compare publish");
    assert_eq!(receipt.generation, 1);
    assert_eq!(sim.file_bytes(&file), Some(b"replacement".as_slice()));

    let dir = path("objects");
    sim.sync_dir(&dir).expect("sync");
    assert!(sim.dir_was_synced(&dir));
}

#[test]
fn storage_mutant_bounded_wrapper_refuses_oversize_before_backend_dispatch() {
    let file = path("object");
    let sim = SimStorageFs::new();
    let mut bounded = BoundedStorageFs::new(sim, StorageBounds::new(2, 3, 1024).expect("bounds"));
    assert_eq!(
        bounded.create_exclusive(&file, b"1234"),
        Err(StorageFailure::BoundsExceeded)
    );
    assert_eq!(bounded.inner().counts().create_exclusive, 0);

    let mut buf = [0u8; 3];
    assert_eq!(
        bounded.read_at(&file, 0, &mut buf),
        Err(StorageFailure::BoundsExceeded)
    );
    assert_eq!(bounded.inner().counts().read_at, 0);
}

#[test]
fn storage_mutant_traversal_absolute_and_root_file_paths_are_rejected() {
    assert!(StoragePath::parse(b"/absolute").is_err());
    assert!(StoragePath::parse(b"../escape").is_err());
    assert!(StoragePath::parse(b"safe/../escape").is_err());
    assert!(StoragePath::parse(b"back\\slash").is_err());
    assert!(StoragePath::parse(b"double//slash").is_err());

    let mut sim = SimStorageFs::new();
    assert_eq!(
        sim.create_exclusive(&StoragePath::root(), b"x"),
        Err(StorageFailure::InvalidPath)
    );
}

#[test]
fn core_positive_store_sign_publish_sync_land_workflow_completes() {
    let (mut core, operation, request_id) = configured_core();
    let effects = begin(&mut core, operation, request_id);
    assert_eq!(core.active_operation(), Some(operation));
    assert_eq!(effects.len(), 2);

    let mut step_effects = BoundedEffects::new(8).expect("step effects");
    core.step(
        CoreEvent::EffectCompleted {
            operation,
            outcome: EffectOutcome::StorageCreated,
        },
        &mut step_effects,
    )
    .expect("storage created");
    let sign_effect = step_effects.take().into_iter().next().expect("sign effect");
    let Effect::SignLandReceipt { receipt, .. } = sign_effect else {
        panic!("expected land receipt signing effect");
    };

    let mut signer = SimLogSigner::new(b"core-log-key", Remaining::Unlimited).expect("signer");
    let package = signer
        .sign_land_receipt(request_id, receipt)
        .expect("simulated receipt signature");
    core.step(
        CoreEvent::EffectCompleted {
            operation,
            outcome: EffectOutcome::LandReceiptSigned(package),
        },
        &mut step_effects,
    )
    .expect("signed");
    assert!(matches!(
        step_effects.as_slice().first(),
        Some(Effect::StoragePublish {
            mode: PublishMode::NoReplace,
            ..
        })
    ));
    step_effects.take();

    core.step(
        CoreEvent::EffectCompleted {
            operation,
            outcome: EffectOutcome::Published(PublishReceipt {
                generation: 0,
                fence: FenceToken::new(0),
            }),
        },
        &mut step_effects,
    )
    .expect("published");
    assert!(matches!(
        step_effects.as_slice().first(),
        Some(Effect::StorageSyncDir { .. })
    ));
    core.step(
        CoreEvent::EffectCompleted {
            operation,
            outcome: EffectOutcome::DirSynced,
        },
        &mut step_effects,
    )
    .expect("synced");
    assert_eq!(core.active_operation(), None);
    assert_eq!(core.terminal_outcome(operation), Some("succeeded"));
}

#[test]
fn core_mutant_second_land_is_explicit_busy() {
    let (mut core, operation, request_id) = configured_core();
    let _effects = begin(&mut core, operation, request_id);
    let mut effects = BoundedEffects::new(8).expect("effects");
    assert_eq!(
        core.step(
            CoreEvent::BeginLand(LandBegin {
                operation: OperationId::new(2).expect("operation"),
                request_id: SignRequestId::from_u64(151),
                repo_log_id: common::repo_log_id(150),
                authority_era: AuthorityEra::GENESIS,
                entry_index: 1,
                entry_id: digest(153),
                envelope_hash: digest(154),
                entry_bytes: b"other".to_vec(),
            }),
            &mut effects,
        ),
        Err(DomainError::Busy)
    );
}

#[test]
fn core_mutant_cancelled_completion_is_explicit_cancelled() {
    let (mut core, operation, request_id) = configured_core();
    let _effects = begin(&mut core, operation, request_id);
    let mut effects = BoundedEffects::new(8).expect("effects");
    core.step(CoreEvent::Cancel { operation }, &mut effects)
        .expect("cancel request accepted");
    assert_eq!(
        core.step(
            CoreEvent::EffectCompleted {
                operation,
                outcome: EffectOutcome::StorageCreated,
            },
            &mut effects,
        ),
        Err(DomainError::Cancelled)
    );
}

#[test]
fn core_mutant_deadline_is_explicit_timeout_and_completion_stays_timeout() {
    let (mut core, operation, request_id) = configured_core();
    let _effects = begin(&mut core, operation, request_id);
    let mut effects = BoundedEffects::new(8).expect("effects");
    assert_eq!(
        core.step(CoreEvent::Tick { now_ms: 40 }, &mut effects),
        Err(DomainError::Timeout)
    );
    assert_eq!(
        core.step(
            CoreEvent::EffectCompleted {
                operation,
                outcome: EffectOutcome::StorageCreated,
            },
            &mut effects,
        ),
        Err(DomainError::Timeout)
    );
}

#[test]
fn core_mutant_effect_batch_overflow_is_atomic_and_prevents_dispatch() {
    let mut core = Core::new(limits());
    let mut configure_effects = BoundedEffects::new(1).expect("effects");
    core.step(
        CoreEvent::ConfigureLog(validated_config(150)),
        &mut configure_effects,
    )
    .expect("configure");
    let mut tiny = BoundedEffects::new(1).expect("tiny effects");
    assert_eq!(
        core.step(
            CoreEvent::BeginLand(LandBegin {
                operation: OperationId::new(9).expect("operation"),
                request_id: SignRequestId::from_u64(159),
                repo_log_id: common::repo_log_id(150),
                authority_era: AuthorityEra::GENESIS,
                entry_index: 0,
                entry_id: digest(155),
                envelope_hash: digest(156),
                entry_bytes: b"entry".to_vec(),
            }),
            &mut tiny,
        ),
        Err(DomainError::refused(RefusalReason::BoundExceeded))
    );
    assert!(tiny.is_empty());
    assert_eq!(core.active_operation(), None);
}

#[test]
fn core_mutant_unknown_or_wrong_log_binding_is_refused_before_effects() {
    let mut core = Core::new(limits());
    let mut effects = BoundedEffects::new(8).expect("effects");
    assert_eq!(
        core.step(
            CoreEvent::BeginLand(LandBegin {
                operation: OperationId::new(3).expect("operation"),
                request_id: SignRequestId::from_u64(160),
                repo_log_id: common::repo_log_id(199),
                authority_era: AuthorityEra::GENESIS,
                entry_index: 0,
                entry_id: digest(157),
                envelope_hash: digest(158),
                entry_bytes: b"entry".to_vec(),
            }),
            &mut effects,
        ),
        Err(DomainError::refused(RefusalReason::UnknownLog))
    );
    assert!(effects.is_empty());
}
