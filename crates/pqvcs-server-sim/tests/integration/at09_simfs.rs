use std::collections::BTreeMap;

use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::storage::{FenceToken, PublishMode, StorageFs, StoragePath};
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

#[test]
fn at09_positive_list_prefix_is_sorted_bounded_and_crash_counted() {
    use pqvcs_server_sim::SimStorageFs;

    let mut sim_storage = SimStorageFs::new();
    let mut sim_fs = SimFs::new();
    for name in [
        "unpublished/ledger/0000000000000002",
        "unpublished/ledger/0000000000000000",
        "unpublished/ledger/0000000000000001",
        "unpublished/ledger2/0000000000000000",
        "other/file",
    ] {
        sim_storage
            .create_exclusive(&path(name), b"v")
            .expect("create in SimStorageFs");
        sim_fs
            .create_exclusive(&path(name), b"v")
            .expect("create in SimFs");
    }

    let prefix = path("unpublished/ledger");
    let expected = vec![
        path("unpublished/ledger/0000000000000000"),
        path("unpublished/ledger/0000000000000001"),
        path("unpublished/ledger/0000000000000002"),
    ];

    // Deterministic sorted output respecting segment boundaries (excludes ledger2).
    assert_eq!(
        sim_storage.list_prefix(&prefix, 3),
        Ok(Some(expected.clone()))
    );
    assert_eq!(sim_fs.list_prefix(&prefix, 3), Ok(Some(expected)));
    assert_eq!(sim_storage.counts().list_prefix, 1);
    assert_eq!(sim_fs.counts().list_prefix, 1);

    // Root prefix returns all 5 entries in deterministic StoragePath order.
    assert_eq!(
        sim_storage
            .list_prefix(&StoragePath::root(), 5)
            .expect("root list")
            .map(|v| v.len()),
        Some(5)
    );
    assert_eq!(
        sim_fs
            .list_prefix(&StoragePath::root(), 5)
            .expect("root list")
            .map(|v| v.len()),
        Some(5)
    );

    // Exceeding max_entries returns BoundsExceeded.
    assert_eq!(
        sim_storage.list_prefix(&prefix, 2),
        Err(StorageFailure::BoundsExceeded)
    );
    assert_eq!(
        sim_fs.list_prefix(&prefix, 2),
        Err(StorageFailure::BoundsExceeded)
    );
    assert_eq!(
        sim_fs.list_prefix(&prefix, 0),
        Err(StorageFailure::BoundsExceeded)
    );
    assert_eq!(sim_fs.list_prefix(&path("missing"), 0), Ok(Some(vec![])));

    // list_prefix on SimFs reads volatile view only and never flushes durability.
    assert!(sim_fs.durable_snapshot().is_empty());

    // Fault injection works on both SimStorageFs and SimFs.
    let fault = StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable));
    sim_storage.inject_failure(SimStorageOperation::ListPrefix, fault);
    sim_fs.inject_failure(SimStorageOperation::ListPrefix, fault);
    assert_eq!(sim_storage.list_prefix(&prefix, 8), Err(fault));
    assert_eq!(sim_fs.list_prefix(&prefix, 8), Err(fault));
    sim_fs.clear_failure(SimStorageOperation::ListPrefix);

    // SimFs crash-plan enumeration counts list_prefix calls.
    let runs = sim_fs
        .enumerate_crashes(|fs| {
            let _ = fs.list_prefix(&path("unpublished/ledger"), 8);
        })
        .expect("crash-plan enumeration counts list_prefix");
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].plan(), CrashPlan::before(1));
    assert_eq!(runs[1].plan(), CrashPlan::after(1));
}

#[test]
fn at09_positive_enumerate_crash_plans_matches_run_crash_plan_with_faults_and_overrides() {
    use pqvcs_server_hosted::physical_disposal::PhysicalDisposalFs;

    let fault = StorageFailure::Backend(BackendError::with_detail(
        BackendErrorKind::Unavailable,
        "at09 equivalence fault",
    ));
    let delayed_fault = StorageFailure::Backend(BackendError::with_detail(
        BackendErrorKind::Unavailable,
        "at09 delayed equivalence fault",
    ));

    let workload = |fs: &mut SimFs| {
        let dir = path("objects");
        let a = path("objects/a");
        let b = path("objects/b");

        fs.create_exclusive(&a, b"alpha-payload").expect("create a");
        assert!(fs.override_data_durable(&a, false));
        fs.sync_dir(&dir).expect("sync a with unsynced data");

        let mut buf = [0u8; 5];
        assert_eq!(fs.read_at(&a, 0, &mut buf).expect("read a"), 5);

        let receipt = fs
            .publish(&b, b"beta-v1", PublishMode::NoReplace)
            .expect("publish b");
        assert_eq!(receipt.generation, 0);

        // Second publish hits the injected `inject_failure_after` fault.
        assert_eq!(
            fs.publish(
                &b,
                b"beta-v2",
                PublishMode::ReplaceExpected {
                    generation: receipt.generation,
                    fence: receipt.fence,
                },
            ),
            Err(delayed_fault)
        );

        // Next publish succeeds because `inject_failure_after` fired once.
        let receipt2 = fs
            .publish(
                &b,
                b"beta-v2",
                PublishMode::ReplaceExpected {
                    generation: receipt.generation,
                    fence: receipt.fence,
                },
            )
            .expect("replace b after delayed fault");
        fs.sync_dir(&dir).expect("sync updated dir");

        // Unlink hits persistent `inject_failure`, then succeeds after clearing.
        assert_eq!(
            fs.unlink_expected(&b, receipt2.generation, receipt2.fence),
            Err(fault)
        );
        fs.clear_failure(SimStorageOperation::Unlink);
        fs.unlink_expected(&b, receipt2.generation, receipt2.fence)
            .expect("unlink b");
        fs.sync_dir(&dir).expect("sync unlink");
    };

    for crash_mode in [CrashMode::DropUnsynced, CrashMode::KeepTornPrefix(4)] {
        let mut seed = SimFs::with_crash_mode(crash_mode);
        seed.create_exclusive(&path("seed/initial"), b"seed-bytes")
            .expect("seed setup");
        seed.sync_dir(&path("seed")).expect("sync seed");
        seed.inject_failure(SimStorageOperation::Unlink, fault);
        seed.inject_failure_after(SimStorageOperation::Publish, 1, delayed_fault);

        let enumerated =
            SimFs::enumerate_crash_plans(&seed, workload).expect("enumerate crash plans");
        assert!(!enumerated.is_empty());
        assert_eq!(enumerated.len() % 2, 0);

        let total_ops = u64::try_from(enumerated.len() / 2).expect("op count fits in u64");
        let mut idx = 0usize;
        for operation in 1..=total_ops {
            for position in [CrashPosition::Before, CrashPosition::After] {
                let expected_plan = match position {
                    CrashPosition::Before => CrashPlan::before(operation),
                    CrashPosition::After => CrashPlan::after(operation),
                };
                let run = &enumerated[idx];
                idx += 1;

                let single = SimFs::run_crash_plan(&seed, expected_plan, workload)
                    .expect("single run_crash_plan");

                assert_eq!(run.plan(), expected_plan);
                assert_eq!(run.fs().crash_mode(), single.crash_mode());
                assert_eq!(run.fs().crash_mode(), crash_mode);
                assert_eq!(run.fs().operation_count(), single.operation_count());
                assert_eq!(run.fs().counts(), single.counts());
                assert_eq!(run.fs().bytes_read(), single.bytes_read());
                assert_eq!(run.fs().bytes_written(), single.bytes_written());
                assert_eq!(run.fs().metadata_reads(), single.metadata_reads());
                assert_eq!(run.fs().volatile_snapshot(), single.volatile_snapshot());
                assert_eq!(run.fs().durable_snapshot(), single.durable_snapshot());
                assert_eq!(run.fs().crash_plan(), None);

                // Verify post-crash simulator state (including next_create_fences and faults_after)
                // evolves identically after crashing.
                let mut enum_post = run.fs().clone();
                let mut single_post = single.clone();
                let probe_path = path("objects/b");
                let enum_res = enum_post.publish(&probe_path, b"probe", PublishMode::NoReplace);
                let single_res = single_post.publish(&probe_path, b"probe", PublishMode::NoReplace);
                assert_eq!(enum_res, single_res);
                assert_eq!(
                    enum_post.volatile_snapshot(),
                    single_post.volatile_snapshot()
                );
            }
        }
    }
}

#[test]
fn at09_positive_enumerate_crash_plans_invokes_closure_once() {
    let seed = SimFs::new();
    let mut invocations = 0usize;
    let runs = SimFs::enumerate_crash_plans(&seed, |fs| {
        invocations += 1;
        create_publish_sync(fs);
    })
    .expect("single-pass enumeration");

    assert_eq!(invocations, 1);
    assert_eq!(runs.len(), 6);
}

#[test]
fn at09_positive_sync_dir_preserves_durable_flag_after_override_false() {
    let dir = path("objects");
    let file = path("objects/durable");
    let mut fs = SimFs::with_crash_mode(CrashMode::DropUnsynced);

    fs.create_exclusive(&file, b"persisted").expect("create");
    fs.sync_dir(&dir).expect("initial sync");
    assert_eq!(fs.durable_bytes(&file), Some(b"persisted".to_vec()));

    // Clearing data_durable on an already-durable version must not revoke durability on re-sync.
    assert!(fs.override_data_durable(&file, false));
    fs.sync_dir(&dir).expect("re-sync after override false");
    assert_eq!(
        fs.durable_file(&file).map(|state| state.data_durable),
        Some(true)
    );
    assert_eq!(fs.durable_bytes(&file), Some(b"persisted".to_vec()));

    fs.crash();
    assert_eq!(fs.volatile_bytes(&file), Some(b"persisted".as_slice()));

    // Conversely, if a version was first synced with data_durable=false, setting it true
    // and re-syncing must promote durable data_durable to true.
    let file2 = path("objects/promoted");
    fs.create_exclusive(&file2, b"promoted").expect("create2");
    assert!(fs.override_data_durable(&file2, false));
    fs.sync_dir(&dir).expect("sync2 unsynced");
    assert_eq!(
        fs.durable_file(&file2).map(|state| state.data_durable),
        Some(false)
    );
    assert_eq!(fs.durable_bytes(&file2), Some(Vec::new()));

    assert!(fs.override_data_durable(&file2, true));
    fs.sync_dir(&dir).expect("sync2 promoted");
    assert_eq!(
        fs.durable_file(&file2).map(|state| state.data_durable),
        Some(true)
    );
    assert_eq!(fs.durable_bytes(&file2), Some(b"promoted".to_vec()));
}

#[test]
fn at09_positive_enumerate_distinct_crash_plans_matches_unique_states_in_first_seen_order() {
    use pqvcs_server_hosted::physical_disposal::PhysicalDisposalFs;

    let fault = StorageFailure::Backend(BackendError::with_detail(
        BackendErrorKind::Unavailable,
        "at09 distinct fault",
    ));
    let delayed_fault = StorageFailure::Backend(BackendError::with_detail(
        BackendErrorKind::Unavailable,
        "at09 distinct delayed fault",
    ));
    let tracked_dirs = [path("seed"), path("objects"), path("other")];

    let workload = |fs: &mut SimFs| {
        let dir = path("objects");
        let a = path("objects/a");
        let b = path("objects/b");

        fs.create_exclusive(&a, b"alpha-payload").expect("create a");
        assert!(fs.override_data_durable(&a, false));
        fs.sync_dir(&dir).expect("sync a with unsynced data");

        // Read-only calls and unchanged resyncs must not create duplicate distinct captures.
        let mut buf = [0u8; 5];
        assert_eq!(fs.read_at(&a, 0, &mut buf).expect("read a"), 5);
        assert!(fs.stat(&a).is_ok());
        assert!(fs.list_prefix(&dir, 8).is_ok());
        fs.sync_dir(&dir).expect("unchanged resync");

        // Promoting data_durable and syncing mutates durable state.
        assert!(fs.override_data_durable(&a, true));
        fs.sync_dir(&dir).expect("promote a data_durable");

        // Publish with delayed fault mutates faults_after.
        let receipt = fs
            .publish(&b, b"beta-v1", PublishMode::NoReplace)
            .expect("publish b");
        assert_eq!(
            fs.publish(
                &b,
                b"beta-v2",
                PublishMode::ReplaceExpected {
                    generation: receipt.generation,
                    fence: receipt.fence,
                },
            ),
            Err(delayed_fault)
        );
        let receipt2 = fs
            .publish(
                &b,
                b"beta-v2",
                PublishMode::ReplaceExpected {
                    generation: receipt.generation,
                    fence: receipt.fence,
                },
            )
            .expect("replace b after delayed fault");
        fs.sync_dir(&dir).expect("sync b");

        // Unlink hits persistent fault, then clears fault and unlinks.
        assert_eq!(
            fs.unlink_expected(&b, receipt2.generation, receipt2.fence),
            Err(fault)
        );
        fs.clear_failure(SimStorageOperation::Unlink);
        fs.unlink_expected(&b, receipt2.generation, receipt2.fence)
            .expect("unlink b");
        fs.sync_dir(&dir).expect("sync unlink");
    };

    for crash_mode in [CrashMode::DropUnsynced, CrashMode::KeepTornPrefix(4)] {
        let mut seed = SimFs::with_crash_mode(crash_mode);
        seed.create_exclusive(&path("seed/initial"), b"seed-bytes")
            .expect("seed setup");
        seed.sync_dir(&path("seed")).expect("sync seed");
        seed.inject_failure(SimStorageOperation::Unlink, fault);
        seed.inject_failure_after(SimStorageOperation::Publish, 1, delayed_fault);

        let raw = SimFs::enumerate_crash_plans(&seed, workload).expect("raw enumeration");
        let distinct =
            SimFs::enumerate_distinct_crash_plans(&seed, workload).expect("distinct enumeration");
        let distinct_method = seed
            .enumerate_distinct_crashes(workload)
            .expect("distinct method enumeration");

        assert!(
            distinct.len() < raw.len(),
            "distinct enumeration must emit fewer runs than raw ({} vs {})",
            distinct.len(),
            raw.len()
        );
        assert_eq!(distinct.len(), distinct_method.len());
        for (a, b) in distinct.iter().zip(&distinct_method) {
            assert_eq!(a.plan(), b.plan());
            assert_eq!(a.fs().durable_snapshot(), b.fs().durable_snapshot());
            assert_eq!(a.before_positions(), b.before_positions());
            assert_eq!(a.after_positions(), b.after_positions());
        }

        let represented_total: u64 = distinct.iter().map(|run| run.represented_positions()).sum();
        assert_eq!(represented_total, raw.len() as u64);

        // Extract unique (durable_snapshot, synced_dirs) in first-seen order from raw and distinct.
        let extract_unique = |runs: &[pqvcs_server_sim::CrashRun]| {
            let mut seen = Vec::new();
            for run in runs {
                let state = (
                    run.fs().durable_snapshot(),
                    tracked_dirs
                        .iter()
                        .map(|dir| run.fs().dir_was_synced(dir))
                        .collect::<Vec<_>>(),
                );
                if !seen.contains(&state) {
                    seen.push(state);
                }
            }
            seen
        };

        let raw_unique = extract_unique(&raw);
        let distinct_unique = extract_unique(&distinct);
        assert_eq!(
            distinct_unique, raw_unique,
            "distinct enumeration must preserve exact unique (durable_snapshot, synced_dirs) set and first-seen order for {crash_mode:?}"
        );

        // Every distinct run's CrashPlan must match the raw run at the same plan in durable state,
        // synced_dirs, and post-crash fault behavior, and plans must be strictly increasing.
        let mut prev_plan: Option<CrashPlan> = None;
        for run in &distinct {
            if let Some(prev) = prev_plan {
                assert!(prev < run.plan(), "plans must be strictly increasing");
            }
            prev_plan = Some(run.plan());

            let matching_raw = raw
                .iter()
                .find(|raw_run| raw_run.plan() == run.plan())
                .expect("distinct plan must exist in raw plans");
            assert_eq!(
                run.fs().durable_snapshot(),
                matching_raw.fs().durable_snapshot()
            );
            assert_eq!(
                run.fs().volatile_snapshot(),
                matching_raw.fs().volatile_snapshot()
            );
            for dir in &tracked_dirs {
                assert_eq!(
                    run.fs().dir_was_synced(dir),
                    matching_raw.fs().dir_was_synced(dir)
                );
            }
        }
    }
}
