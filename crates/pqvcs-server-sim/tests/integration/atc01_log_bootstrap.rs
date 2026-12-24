use pqvcs_server_foundation::storage::StorageFs;
use pqvcs_server_foundation::wire::WireErrorKind;
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::group_boundary::{Hwm, StorageRole, Tuple};
use pqvcs_server_ops::log_bootstrap::{
    empty_hwm_bytes, header_bytes, LogActivation, LogBootstrap, LogBootstrapError,
    LogBootstrapNonce, LogBootstrapPaths, OpenedLog,
};
use pqvcs_server_sim::SimFs;

fn domain(byte: u8) -> [u8; 16] {
    [byte; 16]
}

fn paths(domain_byte: u8) -> LogBootstrapPaths {
    let mut nonce = [0; LogBootstrapNonce::LEN];
    getrandom::fill(&mut nonce).expect("generate unique bootstrap nonce");
    LogBootstrapPaths::authority(domain(domain_byte), LogBootstrapNonce::from_array(nonce))
        .expect("valid bootstrap paths")
}

fn bootstrap(fs: SimFs, paths: LogBootstrapPaths, role: StorageRole) -> LogBootstrap<SimFs> {
    LogBootstrap::new(fs, paths, role, NativeHash::Sha384)
}

fn expect_header_scope_mismatch(error: LogBootstrapError) {
    match error {
        LogBootstrapError::Header(error) => {
            assert_eq!(error.kind, WireErrorKind::ScopeMismatch);
            assert_eq!(error.field, "storageRole");
        }
        other => panic!("expected cross-role header refusal, got {other:?}"),
    }
}

fn expect_header_truncated(error: LogBootstrapError) {
    match error {
        LogBootstrapError::Header(error) => {
            assert_eq!(
                (error.kind, error.offset, error.field),
                (WireErrorKind::Truncated, 0, "header")
            );
        }
        other => panic!("expected truncated header refusal, got {other:?}"),
    }
}

#[test]
fn atc01_positive_installs_empty_header_and_hwm_without_authority() {
    let paths = paths(7);
    let mut boot = bootstrap(SimFs::new(), paths.clone(), StorageRole::A);
    let outcome = boot.install_empty().expect("install empty log");
    assert!(outcome.staging_created);
    assert!(!outcome.staging_reused);
    assert!(outcome.journal_created);
    assert!(outcome.hwm_created);

    assert_eq!(
        boot.storage().volatile_bytes(paths.journal()),
        Some(header_bytes(StorageRole::A))
    );
    assert_eq!(
        boot.storage().volatile_bytes(paths.hwm()),
        Some(
            empty_hwm_bytes(StorageRole::A, NativeHash::Sha384)
                .expect("hwm")
                .as_slice()
        )
    );
    assert!(boot.storage().dir_was_synced(&paths.journal().parent()));
    assert!(boot.storage().dir_was_synced(&paths.hwm().parent()));
    assert!(boot.storage().dir_was_synced(&paths.staging().parent()));

    match boot
        .open(LogActivation::NewInitialization)
        .expect("open new")
    {
        OpenedLog::EmptyNewInitialization(tuple) => {
            assert_eq!(tuple.count, 0);
            assert_eq!(tuple.end, 16);
        }
        other => panic!("expected empty new initialization, got {other:?}"),
    }
    assert_eq!(
        boot.open(LogActivation::Active),
        Err(LogBootstrapError::ActiveHeaderOnly)
    );
}

#[test]
fn atc01_staging_cannot_alias_either_installed_path() {
    let normal = paths(6);
    let directory = normal.journal().parent();
    for installed in [normal.journal(), normal.hwm()] {
        let error = LogBootstrapPaths::new(&directory, installed)
            .expect_err("staging alias must be rejected");
        assert_eq!(error.code(), "ERR_INVALID_STORAGE_PATH");
    }
}

#[test]
fn atc01_orphaned_empty_hwm_does_not_publish_journal() {
    let paths = paths(16);
    let canonical_hwm = empty_hwm_bytes(StorageRole::A, NativeHash::Sha384).expect("empty hwm");
    let mut fs = SimFs::new();
    fs.create_exclusive(paths.hwm(), &canonical_hwm)
        .expect("seed orphaned canonical empty hwm");

    let mut boot = bootstrap(fs, paths.clone(), StorageRole::A);
    assert_eq!(
        boot.install_empty(),
        Err(LogBootstrapError::InstalledConflict)
    );
    assert_eq!(boot.storage().volatile_bytes(paths.journal()), None);
    assert_eq!(
        boot.storage().volatile_bytes(paths.hwm()),
        Some(canonical_hwm.as_slice())
    );
}

#[test]
fn atc01_unsigned_staging_is_never_served_and_exact_retry_recovers() {
    let paths = paths(8);
    let mut fs = SimFs::new();
    fs.create_exclusive(paths.staging(), header_bytes(StorageRole::A))
        .expect("seed exact unsigned staging");
    fs.sync_dir(&paths.staging().parent())
        .expect("sync staging");

    let mut boot = bootstrap(fs, paths.clone(), StorageRole::A);
    assert_eq!(
        boot.open(LogActivation::NewInitialization),
        Err(LogBootstrapError::MissingJournal),
        "unsigned staging must not be opened as the journal"
    );
    let outcome = boot.install_empty().expect("exact retry recovers staging");
    assert!(!outcome.staging_created);
    assert!(outcome.staging_reused);
    assert!(outcome.journal_created);
    assert!(outcome.hwm_created);
    assert_eq!(
        boot.storage().volatile_bytes(paths.journal()),
        Some(header_bytes(StorageRole::A))
    );
}

#[test]
fn atc01_zero_length_unsigned_staging_is_abandoned_not_served() {
    let bad_paths = paths(9);
    let mut fs = SimFs::new();
    fs.create_exclusive(bad_paths.staging(), b"")
        .expect("seed zero-length unsigned staging");

    let mut bad = bootstrap(fs, bad_paths.clone(), StorageRole::A);
    assert_eq!(
        bad.open(LogActivation::NewInitialization),
        Err(LogBootstrapError::MissingJournal)
    );
    assert_eq!(bad.install_empty(), Err(LogBootstrapError::StagingConflict));
    assert_eq!(bad.storage().volatile_bytes(bad_paths.journal()), None);
    let fs = bad.into_storage();

    let fresh_paths = paths(9);
    let mut fresh = bootstrap(fs, fresh_paths, StorageRole::A);
    fresh
        .install_empty()
        .expect("fresh nonce recreates uncommitted initialization");
    assert_eq!(
        fresh.storage().volatile_bytes(bad_paths.staging()),
        Some(b"".as_slice()),
        "the abandoned zero-length attempt remains unreferenced and unserved"
    );
    assert!(matches!(
        fresh.open(LogActivation::NewInitialization),
        Ok(OpenedLog::EmptyNewInitialization(_))
    ));
}

#[test]
fn atc01_cross_role_restart_is_rejected_without_rewriting() {
    let paths_a = paths(10);
    let mut install_a = bootstrap(SimFs::new(), paths_a.clone(), StorageRole::A);
    install_a.install_empty().expect("install native-A");
    let journal_before = install_a
        .storage()
        .volatile_bytes(paths_a.journal())
        .expect("journal")
        .to_vec();
    let hwm_before = install_a
        .storage()
        .volatile_bytes(paths_a.hwm())
        .expect("hwm")
        .to_vec();
    let fs = install_a.into_storage();

    let paths_b = paths(10);
    let mut wrong = bootstrap(fs, paths_b, StorageRole::B);
    expect_header_scope_mismatch(
        wrong
            .open(LogActivation::NewInitialization)
            .expect_err("cross-role open must fail"),
    );
    expect_header_scope_mismatch(
        wrong
            .install_empty()
            .expect_err("cross-role restart must fail"),
    );
    assert_eq!(
        wrong.storage().volatile_bytes(paths_a.journal()),
        Some(journal_before.as_slice())
    );
    assert_eq!(
        wrong.storage().volatile_bytes(paths_a.hwm()),
        Some(hwm_before.as_slice())
    );
}

#[test]
fn atc01_zero_installed_journal_is_truncated_and_never_repaired() {
    let paths = paths(11);
    let mut fs = SimFs::new();
    fs.create_exclusive(paths.journal(), b"")
        .expect("seed zero installed journal");
    fs.create_exclusive(
        paths.hwm(),
        &empty_hwm_bytes(StorageRole::A, NativeHash::Sha384).expect("hwm"),
    )
    .expect("seed empty hwm");

    let mut boot = bootstrap(fs, paths.clone(), StorageRole::A);
    expect_header_truncated(
        boot.open(LogActivation::NewInitialization)
            .expect_err("zero installed journal must fail"),
    );
    expect_header_truncated(
        boot.install_empty()
            .expect_err("zero installed winner must not be repaired"),
    );
    assert_eq!(
        boot.storage().volatile_bytes(paths.journal()),
        Some(b"".as_slice())
    );
}

#[test]
fn atc01_frame_and_hwm_presence_mismatches_fail_closed() {
    let empty_hwm = empty_hwm_bytes(StorageRole::A, NativeHash::Sha384).expect("empty hwm");
    let mut framed = header_bytes(StorageRole::A).to_vec();
    framed.push(0);
    let mismatch_paths = paths(12);
    let mut fs = SimFs::new();
    fs.create_exclusive(mismatch_paths.journal(), &framed)
        .expect("seed framed journal");
    fs.create_exclusive(mismatch_paths.hwm(), &empty_hwm)
        .expect("seed empty hwm");
    let mut boot = bootstrap(fs, mismatch_paths, StorageRole::A);
    assert_eq!(
        boot.open(LogActivation::NewInitialization),
        Err(LogBootstrapError::InconsistentHwm)
    );

    let nonempty_hwm = Hwm {
        tuple: Tuple {
            count: 1,
            end: 24,
            root: vec![1; 48],
        },
    }
    .encode(StorageRole::A, NativeHash::Sha384)
    .expect("nonempty hwm");
    let nonempty_paths = paths(13);
    let mut fs = SimFs::new();
    fs.create_exclusive(nonempty_paths.journal(), header_bytes(StorageRole::A))
        .expect("seed header-only journal");
    fs.create_exclusive(nonempty_paths.hwm(), &nonempty_hwm)
        .expect("seed nonempty hwm");
    let mut boot = bootstrap(fs, nonempty_paths, StorageRole::A);
    assert_eq!(
        boot.open(LogActivation::NewInitialization),
        Err(LogBootstrapError::InconsistentHwm)
    );
}

fn install_with_moved_simfs(fs: &mut SimFs, paths: &LogBootstrapPaths) {
    let owned = std::mem::take(fs);
    let mut boot = bootstrap(owned, paths.clone(), StorageRole::A);
    boot.install_empty().expect("initial install completes");
    *fs = boot.into_storage();
}

#[test]
fn atc01_crash_matrix_exact_retry_converges_without_serving_staging() {
    let paths = paths(14);
    let seed = SimFs::new();
    let runs =
        SimFs::enumerate_distinct_crash_plans(&seed, |fs| install_with_moved_simfs(fs, &paths))
            .expect("enumerate distinct install crash states");
    assert!(runs.len() >= 2);

    let mut saw_pre_commit = false;
    let mut saw_post_commit = false;
    for run in runs {
        let fs = run.into_fs();
        if fs.durable_bytes(paths.hwm()).is_some() {
            saw_post_commit = true;
        } else {
            saw_pre_commit = true;
        }
        let mut recovery = bootstrap(fs, paths.clone(), StorageRole::A);
        recovery
            .install_empty()
            .expect("exact retry converges after every crash point");
        match recovery
            .open(LogActivation::NewInitialization)
            .expect("post-recovery open")
        {
            OpenedLog::EmptyNewInitialization(tuple) => {
                assert_eq!(tuple.count, 0);
                assert_eq!(tuple.end, 16);
            }
            other => panic!("expected empty new initialization, got {other:?}"),
        }
        assert_eq!(
            recovery.storage().volatile_bytes(paths.journal()),
            Some(header_bytes(StorageRole::A))
        );
        assert_eq!(
            recovery.storage().volatile_bytes(paths.hwm()),
            Some(
                empty_hwm_bytes(StorageRole::A, NativeHash::Sha384)
                    .expect("hwm")
                    .as_slice()
            )
        );
        assert_ne!(paths.journal(), paths.staging());
    }
    assert!(
        saw_pre_commit && saw_post_commit,
        "distinct crash matrix must cover both pre-commit and post-commit states"
    );
}

#[test]
fn atc01_positive_native_b_installs_17_byte_header_and_empty_hwm() {
    let paths = paths(15);
    let mut boot = bootstrap(SimFs::new(), paths.clone(), StorageRole::B);
    boot.install_empty().expect("install native-B empty log");
    assert_eq!(
        boot.storage().volatile_bytes(paths.journal()),
        Some(header_bytes(StorageRole::B))
    );
    let hwm = empty_hwm_bytes(StorageRole::B, NativeHash::Sha384).expect("hwm");
    assert_eq!(hwm.len(), 72);
    assert_eq!(hwm[68..], 0x730b_0c9au32.to_be_bytes());
    assert_eq!(
        boot.storage().volatile_bytes(paths.hwm()),
        Some(hwm.as_slice())
    );
    match boot.open(LogActivation::NewInitialization).expect("open") {
        OpenedLog::EmptyNewInitialization(tuple) => {
            assert_eq!(tuple.count, 0);
            assert_eq!(tuple.end, 17);
        }
        other => panic!("expected empty native-B initialization, got {other:?}"),
    }
}
