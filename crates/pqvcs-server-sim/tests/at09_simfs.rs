use std::collections::BTreeMap;

use pqvcs_server_core::{
    BackendError, BackendErrorKind, FenceToken, PublishMode, StorageFailure, StorageFs, StoragePath,
};
use pqvcs_server_sim::{
    CrashMode, CrashPlan, CrashPosition, SimFs, SimFsFileState, SimStorageOperation,
};

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn file_state(bytes: &[u8]) -> SimFsFileState {
    SimFsFileState {
        bytes: bytes.to_vec(),
        generation: 0,
        fence: FenceToken::new(0),
        data_durable: true,
    }
}

fn committed_snapshot(entries: &[(&str, &[u8])]) -> BTreeMap<StoragePath, SimFsFileState> {
    entries
        .iter()
        .map(|(name, bytes)| (path(name), file_state(bytes)))
        .collect()
}

fn create_publish_sync(fs: &mut SimFs) {
    fs.create_exclusive(&path("objects/tmp"), b"staged")
        .expect("create staged file");
    fs.publish(&path("objects/final"), b"published", PublishMode::NoReplace)
        .expect("publish final file");
    fs.sync_dir(&path("objects")).expect("sync parent");
}

#[test]
fn at09_positive_volatile_and_durable_views_diverge_until_parent_sync() {
    let file = path("objects/entry");
    let parent = path("objects");
    let mut fs = SimFs::new();

    fs.create_exclusive(&file, b"entry").expect("create");
    assert_eq!(fs.volatile_bytes(&file), Some(b"entry".as_slice()));
    assert!(fs.durable_file(&file).is_none());
    assert!(fs.durable_snapshot().is_empty());

    fs.sync_dir(&parent).expect("sync parent");
    let durable = fs.durable_file(&file).expect("durable file");
    assert_eq!(durable.bytes.as_slice(), b"entry");
    assert!(durable.data_durable);
    assert_eq!(fs.durable_metadata(&file), Some((0, FenceToken::new(0))));
}

#[test]
fn at09_mutant_read_never_flushes_data_or_directory_entries() {
    let file = path("objects/read-me");
    let parent = path("objects");
    let mut fs = SimFs::new();
    fs.create_exclusive(&file, b"abcdef").expect("create");
    assert!(fs.override_data_durable(&file, false));
    fs.sync_dir(&parent).expect("sync entry only");
    assert_eq!(
        fs.volatile_file(&file).map(|file| file.data_durable),
        Some(false)
    );
    let durable_before = fs.durable_snapshot();

    let mut buf = [0u8; 6];
    assert_eq!(fs.read_at(&file, 0, &mut buf).expect("read"), 6);
    assert_eq!(&buf, b"abcdef");
    assert_eq!(
        fs.volatile_file(&file).map(|file| file.data_durable),
        Some(false),
        "read must not become a hidden file-data flush"
    );
    assert_eq!(fs.durable_snapshot(), durable_before);

    fs.crash();
    let crashed = fs.volatile_file(&file).expect("synced entry survives");
    assert!(crashed.bytes.is_empty());
    assert!(crashed.data_durable);
}

#[test]
fn at10_mutant_unsynced_publish_vanishes_and_synced_publish_survives() {
    let file = path("objects/published");
    let parent = path("objects");

    let mut unsynced = SimFs::new();
    unsynced
        .publish(&file, b"published", PublishMode::NoReplace)
        .expect("publish");
    unsynced.crash();
    assert!(unsynced.volatile_snapshot().is_empty());
    assert!(unsynced.durable_snapshot().is_empty());

    let mut synced = SimFs::new();
    synced
        .publish(&file, b"published", PublishMode::NoReplace)
        .expect("publish");
    synced.sync_dir(&parent).expect("sync parent");
    synced.crash();
    assert_eq!(synced.volatile_bytes(&file), Some(b"published".as_slice()));
    assert_eq!(synced.durable_bytes(&file), Some(b"published".to_vec()));
}

#[test]
fn at10_mutant_unsynced_replace_crash_reverts_generation_fence_and_bytes() {
    let file = path("objects/mutable");
    let parent = path("objects");
    let mut fs = SimFs::new();
    fs.create_exclusive(&file, b"old").expect("create old");
    fs.sync_dir(&parent).expect("commit old");

    let receipt = fs
        .publish(
            &file,
            b"new",
            PublishMode::ReplaceExpected {
                generation: 0,
                fence: FenceToken::new(0),
            },
        )
        .expect("compare publish");
    assert_eq!(receipt.generation, 1);
    assert_eq!(receipt.fence, FenceToken::new(1));
    assert_eq!(fs.volatile_bytes(&file), Some(b"new".as_slice()));
    assert_eq!(fs.volatile_metadata(&file), Some((1, FenceToken::new(1))));
    assert_eq!(fs.durable_bytes(&file), Some(b"old".to_vec()));
    assert_eq!(fs.durable_metadata(&file), Some((0, FenceToken::new(0))));

    fs.crash();
    assert_eq!(fs.volatile_bytes(&file), Some(b"old".as_slice()));
    assert_eq!(fs.volatile_metadata(&file), Some((0, FenceToken::new(0))));
    assert_eq!(fs.volatile_snapshot(), fs.durable_snapshot());
}

#[test]
fn at11_positive_every_crash_point_of_create_publish_sync_is_enumerated() {
    let mut seed = SimFs::new();
    seed.create_exclusive(&path("seed/setup"), b"seed")
        .expect("seeded operations are outside the enumerated closure");
    let runs = seed
        .enumerate_crashes(create_publish_sync)
        .expect("crash-point enumeration");
    assert_eq!(runs.len(), 6);
    let positions = runs
        .iter()
        .map(|run| (run.plan().operation(), run.plan().position()))
        .collect::<Vec<_>>();
    assert_eq!(
        positions,
        vec![
            (1, CrashPosition::Before),
            (1, CrashPosition::After),
            (2, CrashPosition::Before),
            (2, CrashPosition::After),
            (3, CrashPosition::Before),
            (3, CrashPosition::After),
        ]
    );

    let committed =
        committed_snapshot(&[("objects/tmp", b"staged"), ("objects/final", b"published")]);
    for run in runs {
        let expect_committed =
            run.plan().operation() == 3 && run.plan().position() == CrashPosition::After;
        let expected = if expect_committed {
            committed.clone()
        } else {
            BTreeMap::new()
        };
        assert_eq!(
            run.fs().volatile_snapshot(),
            expected,
            "volatile state at {:?}",
            run.plan()
        );
        assert_eq!(
            run.fs().durable_snapshot(),
            expected,
            "durable state at {:?}",
            run.plan()
        );
    }
}

#[test]
fn at12_mutant_crash_before_sync_loses_exactly_all_uncommitted_entries() {
    let seed = SimFs::new();
    let crashed = SimFs::run_crash_plan(&seed, CrashPlan::before(3), create_publish_sync)
        .expect("crash before sync_dir");
    assert_eq!(crashed.volatile_snapshot(), BTreeMap::new());
    assert_eq!(crashed.durable_snapshot(), BTreeMap::new());

    let committed = SimFs::run_crash_plan(&seed, CrashPlan::after(3), create_publish_sync)
        .expect("crash after sync_dir");
    let expected =
        committed_snapshot(&[("objects/tmp", b"staged"), ("objects/final", b"published")]);
    assert_eq!(committed.volatile_snapshot(), expected);
    assert_eq!(committed.durable_snapshot(), expected);
}

#[test]
fn at12_mutant_refused_operations_leave_volatile_and_durable_views_unchanged() {
    let file = path("objects/stable");
    let parent = path("objects");
    let mut fs = SimFs::new();
    fs.create_exclusive(&file, b"stable").expect("create");
    fs.sync_dir(&parent).expect("sync parent");
    let volatile_before = fs.volatile_snapshot();
    let durable_before = fs.durable_snapshot();

    assert_eq!(
        fs.create_exclusive(&file, b"replacement"),
        Err(StorageFailure::AlreadyExists)
    );
    assert_eq!(
        fs.publish(
            &file,
            b"replacement",
            PublishMode::ReplaceExpected {
                generation: 9,
                fence: FenceToken::new(0),
            },
        ),
        Err(StorageFailure::GenerationMismatch {
            expected: 9,
            actual: 0,
        })
    );
    assert_eq!(
        fs.create_exclusive(&StoragePath::root(), b"invalid"),
        Err(StorageFailure::InvalidPath)
    );

    let injected = StorageFailure::Backend(BackendError::with_detail(
        BackendErrorKind::Unavailable,
        "at09 deterministic publish fault",
    ));
    fs.inject_failure(SimStorageOperation::Publish, injected);
    assert_eq!(
        fs.publish(&path("objects/other"), b"other", PublishMode::NoReplace),
        Err(injected)
    );

    assert_eq!(fs.volatile_snapshot(), volatile_before);
    assert_eq!(fs.durable_snapshot(), durable_before);
}

#[test]
fn at12_positive_torn_prefix_is_deterministic_for_synced_entry_with_unsynced_data() {
    let file = path("objects/torn");
    let parent = path("objects");
    let mut fs = SimFs::with_crash_mode(CrashMode::KeepTornPrefix(2));
    fs.create_exclusive(&file, b"abcdef").expect("create");
    assert!(fs.override_data_durable(&file, false));
    fs.sync_dir(&parent).expect("sync entry");

    fs.crash();
    assert_eq!(fs.volatile_bytes(&file), Some(b"ab".as_slice()));
    assert_eq!(fs.durable_bytes(&file), Some(b"ab".to_vec()));
    assert_eq!(
        fs.volatile_file(&file).map(|file| file.data_durable),
        Some(true)
    );
    assert_eq!(fs.volatile_metadata(&file), Some((0, FenceToken::new(0))));
}

#[test]
fn at12_mutant_crash_plan_counts_refused_calls_as_storage_operations() {
    fn create_duplicate_publish_sync(fs: &mut SimFs) {
        let temp = path("objects/tmp");
        fs.create_exclusive(&temp, b"staged").expect("create");
        assert_eq!(
            fs.create_exclusive(&temp, b"duplicate"),
            Err(StorageFailure::AlreadyExists),
            "the second call is counted even though it is refused"
        );
        fs.publish(&path("objects/final"), b"published", PublishMode::NoReplace)
            .expect("publish");
        fs.sync_dir(&path("objects")).expect("sync");
    }

    let seed = SimFs::new();
    let runs = seed
        .enumerate_crashes(create_duplicate_publish_sync)
        .expect("enumeration includes the refused operation");
    assert_eq!(runs.len(), 8);
}
