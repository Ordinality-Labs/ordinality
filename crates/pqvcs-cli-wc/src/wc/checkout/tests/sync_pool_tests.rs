use super::*;

#[test]
fn sync_pool_reuses_workers_and_reports_first_error() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    let f = setup();
    let r = root(&f);

    // Production handles share the process-wide pool.
    let shared_a = SyncPool::shared();
    let shared_b = SyncPool::shared();
    assert!(
        shared_a.shares_pool_with(&shared_b),
        "SyncPool::shared() must return handles to the same process-wide pool"
    );

    // Use an isolated pool for deterministic lazy-spawn and worker-count checks.
    let pool = SyncPool::new_isolated();
    let sibling = pool.share_handle();
    assert!(pool.shares_pool_with(&sibling));
    assert_eq!(pool.worker_count(), 0);

    // Single-item batch runs inline without spawning workers.
    let p0 = r.join("single.txt");
    let f0 = File::create_new(&p0).unwrap();
    pool.sync_files(vec![(0, p0, f0)]).unwrap();
    assert_eq!(pool.worker_count(), 0);
    assert_eq!(pool.dispatched_batches(), 0);

    // Small batches up to SYNC_INLINE_THRESHOLD run inline with zero workers.
    let mut inline_batch = Vec::new();
    for i in 0..super::super::sync::SYNC_INLINE_THRESHOLD {
        let p = r.join(format!("inline-{i}.txt"));
        inline_batch.push((i, p.clone(), File::create_new(&p).unwrap()));
    }
    pool.sync_files(inline_batch).unwrap();
    assert_eq!(pool.worker_count(), 0);
    assert_eq!(pool.dispatched_batches(), 0);

    // Inline error reporting still returns the lowest-index failure.
    #[cfg(unix)]
    {
        let first_bad = r.join("inline-missing-1");
        let second_bad = r.join("inline-missing-2");
        let err = pool
            .flush_dirs(vec![r.clone(), first_bad.clone(), second_bad])
            .unwrap_err();
        assert!(
            matches!(err, CliError::Io { ref path, .. } if path == &first_bad),
            "expected deterministic inline error on {first_bad:?}, got {err:?}"
        );
        assert_eq!(pool.worker_count(), 0);
        assert_eq!(pool.dispatched_batches(), 0);
    }

    // Above-threshold batch spawns only as many workers as needed.
    let medium_len = super::super::sync::SYNC_INLINE_THRESHOLD + 2;
    let mut medium = Vec::new();
    for i in 0..medium_len {
        let p = r.join(format!("medium-{i}.txt"));
        medium.push((i, p.clone(), File::create_new(&p).unwrap()));
    }
    pool.sync_files(medium).unwrap();
    assert_eq!(pool.worker_count(), medium_len);
    assert_eq!(pool.dispatched_batches(), 1);

    // Larger batch grows up to SYNC_WORKERS and subsequent batches on a sibling
    // handle reuse the same bounded workers.
    let mut large1 = Vec::new();
    for i in 0..(SYNC_WORKERS + 8) {
        let p = r.join(format!("large1-{i}.txt"));
        large1.push((i, p.clone(), File::create_new(&p).unwrap()));
    }
    pool.sync_files(large1).unwrap();
    assert_eq!(pool.worker_count(), SYNC_WORKERS);

    let mut large2 = Vec::new();
    for i in 0..(SYNC_WORKERS + 8) {
        let p = r.join(format!("large2-{i}.txt"));
        large2.push((i, p.clone(), File::create_new(&p).unwrap()));
    }
    sibling.sync_files(large2).unwrap();
    assert_eq!(pool.worker_count(), SYNC_WORKERS);
    assert_eq!(sibling.worker_count(), SYNC_WORKERS);

    // On Unix, flushing multiple nonexistent directories above the inline
    // threshold fails deterministically with the lowest-index failing path.
    #[cfg(unix)]
    {
        let first_bad = r.join("missing-dir-1");
        let second_bad = r.join("missing-dir-2");
        let mut dirs = vec![r.clone(); super::super::sync::SYNC_INLINE_THRESHOLD];
        dirs.push(first_bad.clone());
        dirs.push(second_bad);
        let err = pool.flush_dirs(dirs).unwrap_err();
        assert!(
            matches!(err, CliError::Io { ref path, .. } if path == &first_bad),
            "expected deterministic worker error on {first_bad:?}, got {err:?}"
        );
    }
}

#[test]
fn sync_pool_concurrent_callers_isolate_errors_and_complete_all_tasks() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    let f = setup();
    let r = root(&f);
    let pool = SyncPool::new_isolated();
    let batch_len = super::super::sync::SYNC_INLINE_THRESHOLD + 4;
    let threads = 8usize;
    let rounds = 4usize;

    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for tid in 0..threads {
            let handle_pool = pool.share_handle();
            let dir = r.join(format!("t{tid}"));
            fs::create_dir_all(&dir).unwrap();
            handles.push(scope.spawn(move || {
                let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
                for round in 0..rounds {
                    // Valid file sync batch must succeed even while sibling
                    // threads are hitting errors on the shared pool.
                    let mut files = Vec::with_capacity(batch_len);
                    for i in 0..batch_len {
                        let p = dir.join(format!("ok-{round}-{i}.txt"));
                        let mut file = File::create_new(&p).unwrap();
                        std::io::Write::write_all(&mut file, b"payload").unwrap();
                        files.push((i, p, file));
                    }
                    handle_pool.sync_files(files).unwrap();

                    // On Linux, also exercise sync_temp_paths with both a
                    // succeeding batch and a failing batch reporting the exact
                    // lowest-index missing temp path.
                    #[cfg(target_os = "linux")]
                    {
                        let mut ok_temps = Vec::with_capacity(batch_len);
                        for i in 0..batch_len {
                            let p = dir.join(format!("ok-{round}-{i}.txt"));
                            ok_temps.push((i, p.clone(), p));
                        }
                        handle_pool.sync_temp_paths(ok_temps).unwrap();

                        let first_bad_abs = dir.join(format!("temp-bad1-{round}.txt"));
                        let second_bad_abs = dir.join(format!("temp-bad2-{round}.txt"));
                        let mut bad_temps = Vec::with_capacity(batch_len);
                        for i in 0..(batch_len - 2) {
                            let p = dir.join(format!("ok-{round}-{i}.txt"));
                            bad_temps.push((i, p.clone(), p));
                        }
                        bad_temps.push((
                            batch_len - 2,
                            first_bad_abs.clone(),
                            dir.join(format!("missing-temp1-{round}")),
                        ));
                        bad_temps.push((
                            batch_len - 1,
                            second_bad_abs,
                            dir.join(format!("missing-temp2-{round}")),
                        ));
                        let err = handle_pool.sync_temp_paths(bad_temps).unwrap_err();
                        assert!(
                            matches!(err, CliError::Io { ref path, .. } if path == &first_bad_abs),
                            "thread {tid} round {round}: expected {first_bad_abs:?}, got {err:?}"
                        );
                    }

                    // On Unix, exercise flush_dirs with both a succeeding batch
                    // and an isolated lowest-index failure.
                    #[cfg(unix)]
                    {
                        let ok_dirs = vec![dir.clone(); batch_len];
                        handle_pool.flush_dirs(ok_dirs).unwrap();

                        let first_bad_dir = dir.join(format!("missing-dir-1-{round}"));
                        let second_bad_dir = dir.join(format!("missing-dir-2-{round}"));
                        let mut bad_dirs = vec![dir.clone(); batch_len - 2];
                        bad_dirs.push(first_bad_dir.clone());
                        bad_dirs.push(second_bad_dir);
                        let err = handle_pool.flush_dirs(bad_dirs).unwrap_err();
                        assert!(
                            matches!(err, CliError::Io { ref path, .. } if path == &first_bad_dir),
                            "thread {tid} round {round}: expected {first_bad_dir:?}, got {err:?}"
                        );
                    }
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
    });

    assert!(
        pool.worker_count() <= SYNC_WORKERS,
        "shared pool exceeded SYNC_WORKERS: {}",
        pool.worker_count()
    );
    assert!(
        pool.worker_count() > 0,
        "expected shared workers to be spawned for above-threshold batches"
    );
}

#[cfg(windows)]
#[test]
fn sync_pool_sync_files_captures_windows_metadata_for_inline_and_pooled_batches() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    let f = setup();
    let r = root(&f);
    let pool = SyncPool::new_isolated();

    // Inline batch (<= SYNC_INLINE_THRESHOLD) captures metadata keyed by batch index
    // without spawning workers.
    let inline_indices = [1usize, 4, 7];
    let mut inline_paths = Vec::new();
    let mut inline_pending = Vec::new();
    for (n, &idx) in inline_indices.iter().enumerate() {
        let p = r.join(format!("win-inline-{idx}.txt"));
        let mut file = File::create_new(&p).unwrap();
        let payload = format!("inline-payload-{n}");
        std::io::Write::write_all(&mut file, payload.as_bytes()).unwrap();
        inline_paths.push((idx, p.clone()));
        inline_pending.push((idx, p, file));
    }
    let inline_meta = pool.sync_files(inline_pending).unwrap();
    assert_eq!(pool.worker_count(), 0);
    assert_eq!(pool.dispatched_batches(), 0);
    assert_eq!(inline_meta.len(), inline_indices.len());
    for (idx, path) in &inline_paths {
        let captured = inline_meta
            .get(idx)
            .copied()
            .expect("inline sync_files must capture metadata for each batch index");
        let on_disk = pqvcs_cli_core::windows_file_info::record_metadata_for_path(path).unwrap();
        assert_eq!(captured, on_disk);
        assert!(matches!(captured.2, Some(WcFingerprint::Windows { .. })));
    }

    // Pooled batch (> SYNC_INLINE_THRESHOLD) captures metadata across worker threads
    // keyed by batch index.
    let pooled_len = super::super::sync::SYNC_INLINE_THRESHOLD + 4;
    let mut pooled_paths = Vec::with_capacity(pooled_len);
    let mut pooled_pending = Vec::with_capacity(pooled_len);
    for i in 0..pooled_len {
        let idx = i * 3 + 2;
        let p = r.join(format!("win-pooled-{idx}.txt"));
        let mut file = File::create_new(&p).unwrap();
        let payload = format!("pooled-payload-{idx}");
        std::io::Write::write_all(&mut file, payload.as_bytes()).unwrap();
        pooled_paths.push((idx, p.clone()));
        pooled_pending.push((idx, p, file));
    }
    let pooled_meta = pool.sync_files(pooled_pending).unwrap();
    assert!(pool.worker_count() > 0);
    assert_eq!(pool.dispatched_batches(), 1);
    assert_eq!(pooled_meta.len(), pooled_len);
    for (idx, path) in &pooled_paths {
        let captured = pooled_meta
            .get(idx)
            .copied()
            .expect("pooled sync_files must capture metadata for each batch index");
        let on_disk = pqvcs_cli_core::windows_file_info::record_metadata_for_path(path).unwrap();
        assert_eq!(captured, on_disk);
        assert!(matches!(captured.2, Some(WcFingerprint::Windows { .. })));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn checkout_syncfs_dir_honors_wc_sync_policy_and_preserves_hooks() {
    use std::fs::{self, File};
    use std::process::Command;

    use pqvcs_kernel::sync_policy::{ForceRealFsyncGuard, TEST_NO_FSYNC_ENV};

    use crate::wc::checkout::sync::{syncfs_dir, syncfs_hook};
    use crate::wc::sync_policy::wc_skip_os_fsync;

    const CHILD_ENV: &str = "ORD_WC_SYNCFS_POLICY_TEST_CHILD";

    if std::env::var_os(CHILD_ENV).is_some() {
        let expect_skip = cfg!(all(debug_assertions, not(feature = "fault-injection")));
        assert_eq!(
            wc_skip_os_fsync(),
            expect_skip,
            "wc_skip_os_fsync() must honor debug_assertions and fault-injection"
        );

        let dir =
            std::env::temp_dir().join(format!("pqvcs-wc-syncfs-policy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let handle = File::open(&dir).unwrap();

        syncfs_hook::reset();
        syncfs_dir(&handle).unwrap();
        assert_eq!(syncfs_hook::take_count(), 1);

        for errno in [
            rustix::io::Errno::NOSYS.raw_os_error(),
            rustix::io::Errno::PERM.raw_os_error(),
            rustix::io::Errno::IO.raw_os_error(),
        ] {
            syncfs_hook::fail_on_call_errno(0, errno);
            let err = syncfs_dir(&handle).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(errno), "errno={errno}");
            assert_eq!(syncfs_hook::take_count(), 1, "errno={errno}");
        }

        {
            let _guard = ForceRealFsyncGuard::enter();
            assert!(!wc_skip_os_fsync());
            syncfs_hook::reset();
            syncfs_dir(&handle).unwrap();
            assert_eq!(syncfs_hook::take_count(), 1);
        }
        assert_eq!(wc_skip_os_fsync(), expect_skip);

        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .arg("--exact")
        .arg("wc::checkout::tests::sync_pool_tests::checkout_syncfs_dir_honors_wc_sync_policy_and_preserves_hooks")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(TEST_NO_FSYNC_ENV, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child wc sync_policy test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
