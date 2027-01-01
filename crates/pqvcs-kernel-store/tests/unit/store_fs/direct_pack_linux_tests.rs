use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::fs::{sync_data_hook, synced, syncfs_hook};
use pqvcs_kernel_store::{pack, BatchPackConfig, FsStore};

use super::direct_pack_tests::count_pack_files_with_ext;
use super::{assert_no_temp_files, encoded_blob};
use crate::test_dir::TestDir;

#[test]
fn direct_pack_coalesces_syncfs_barriers_across_all_linux_completion_methods() {
    // 1. finish() on a 300-object promoted batch: 2 syncfs, 0 sync_data, 0 sync_dir.
    {
        let dir = TestDir::new("direct-pack-coalesce-finish");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        syncfs_hook::reset();
        sync_data_hook::reset();
        let _ = synced::take();

        let batch = store.batch_with_pack_config(BatchPackConfig::DEFAULT);
        let mut ids = Vec::with_capacity(300);
        for i in 0..300usize {
            let bytes = encoded_blob(format!("finish-300-{i:04}").as_bytes());
            ids.push((batch.put(&bytes).unwrap(), bytes));
        }
        batch.finish().unwrap();

        assert_eq!(syncfs_hook::take_count(), 2);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
        assert_eq!(store.list_loose_objects().unwrap().len(), 0);
        for (id, bytes) in &ids {
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        assert_no_temp_files(dir.path());
    }

    // 2. finish_two_phase_with_same_mount_publish() on a 300-object promoted batch: 2 syncfs, 0 sync_data, 0 sync_dir.
    {
        let dir = TestDir::new("direct-pack-coalesce-two-phase");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        syncfs_hook::reset();
        sync_data_hook::reset();
        let _ = synced::take();

        let batch = store.batch_with_pack_config(BatchPackConfig::DEFAULT);
        let mut ids = Vec::with_capacity(300);
        for i in 0..300usize {
            let bytes = encoded_blob(format!("two-phase-300-{i:04}").as_bytes());
            ids.push((batch.put(&bytes).unwrap(), bytes));
        }
        let mut phase1_called = false;
        let mut phase2_called = false;
        let used_syncfs = batch
            .finish_two_phase_with_same_mount_publish::<KernelError, _, _>(
                true,
                || {
                    phase1_called = true;
                    Ok(())
                },
                true,
                || {
                    phase2_called = true;
                    Ok(())
                },
            )
            .unwrap();

        assert!(used_syncfs);
        assert!(phase1_called);
        assert!(phase2_called);
        assert_eq!(syncfs_hook::take_count(), 2);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
        for (id, bytes) in &ids {
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        assert_no_temp_files(dir.path());
    }

    // 3. finish_phase1_with_same_mount_publish() on a 300-object promoted batch: 1 syncfs, 0 sync_data, 0 sync_dir.
    {
        let dir = TestDir::new("direct-pack-coalesce-phase1");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        syncfs_hook::reset();
        sync_data_hook::reset();
        let _ = synced::take();

        let batch = store.batch_with_pack_config(BatchPackConfig::DEFAULT);
        let mut ids = Vec::with_capacity(300);
        for i in 0..300usize {
            let bytes = encoded_blob(format!("phase1-300-{i:04}").as_bytes());
            ids.push((batch.put(&bytes).unwrap(), bytes));
        }
        let mut extra_called = false;
        let used_syncfs = batch
            .finish_phase1_with_same_mount_publish::<KernelError, _>(true, || {
                extra_called = true;
                Ok(())
            })
            .unwrap();

        assert!(used_syncfs);
        assert!(extra_called);
        assert_eq!(syncfs_hook::take_count(), 1);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
        for (id, bytes) in &ids {
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        assert_no_temp_files(dir.path());
    }

    // 4. publish_without_sync() on a 300-object promoted batch: 1 syncfs, 0 sync_data, 0 sync_dir.
    {
        let dir = TestDir::new("direct-pack-coalesce-publish-without-sync-300");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        syncfs_hook::reset();
        sync_data_hook::reset();
        let _ = synced::take();

        let batch = store.batch_with_pack_config(BatchPackConfig::DEFAULT);
        let mut ids = Vec::with_capacity(300);
        for i in 0..300usize {
            let bytes = encoded_blob(format!("pws-300-{i:04}").as_bytes());
            ids.push((batch.put(&bytes).unwrap(), bytes));
        }
        let published = batch.publish_without_sync().unwrap();
        published.mark_synced();

        assert_eq!(syncfs_hook::take_count(), 1);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
        for (id, bytes) in &ids {
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        assert_no_temp_files(dir.path());
    }

    // 5. publish_without_sync() on a 250-object loose batch: 0 syncfs, 0 sync_data, 0 sync_dir.
    {
        let dir = TestDir::new("direct-pack-coalesce-publish-without-sync-250");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        syncfs_hook::reset();
        sync_data_hook::reset();
        let _ = synced::take();

        let batch = store.batch_with_pack_config(BatchPackConfig::DEFAULT);
        for i in 0..250usize {
            let bytes = encoded_blob(format!("pws-250-{i:04}").as_bytes());
            batch.put(&bytes).unwrap();
        }
        let published = batch.publish_without_sync().unwrap();
        published.mark_synced();

        assert_eq!(syncfs_hook::take_count(), 0);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 0);
        assert_eq!(store.list_loose_objects().unwrap().len(), 250);
        assert_no_temp_files(dir.path());
    }
}

#[test]
fn direct_pack_syncfs_enosys_and_eperm_fallback_across_all_linux_completion_methods() {
    let errnos = [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ];

    for errno in errnos {
        // 1. finish() fallback on Phase 1 ENOSYS/EPERM
        {
            let dir = TestDir::new(&format!("direct-pack-fallback-finish-{errno}"));
            let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
            let batch = store.batch_with_pack_config(BatchPackConfig {
                object_threshold: 4,
                byte_threshold: 0,
            });
            let loose = encoded_blob(format!("fallback-finish-loose-{errno}").as_bytes());
            let loose_id = batch.put_loose(&loose).unwrap();
            let mut bulk = Vec::new();
            for i in 0..8usize {
                let bytes = encoded_blob(format!("fallback-finish-{errno}-{i:02}").as_bytes());
                bulk.push((batch.put(&bytes).unwrap(), bytes));
            }

            syncfs_hook::fail_on_call_errno(0, errno);
            sync_data_hook::reset();
            let _ = synced::take();

            batch.finish().unwrap();

            assert_eq!(syncfs_hook::take_count(), 1, "errno={errno}");
            // .pack + preserved loose object
            assert!(sync_data_hook::take_count() >= 2, "errno={errno}");
            let synced_dirs = synced::take();
            assert!(
                synced_dirs.contains(&store.packs_dir()),
                "packs_dir must be synced on fallback, errno={errno}"
            );
            assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
            assert_eq!(store.get(&loose_id).unwrap(), loose);
            for (id, bytes) in &bulk {
                assert_eq!(&store.get(id).unwrap(), bytes);
            }
            assert_no_temp_files(dir.path());
        }

        // 2. finish_two_phase_with_same_mount_publish() fallback on Phase 1 ENOSYS/EPERM
        {
            let dir = TestDir::new(&format!("direct-pack-fallback-two-phase-{errno}"));
            let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
            let batch = store.batch_with_pack_config(BatchPackConfig {
                object_threshold: 4,
                byte_threshold: 0,
            });
            let loose = encoded_blob(format!("fallback-tp-loose-{errno}").as_bytes());
            let loose_id = batch.put_loose(&loose).unwrap();
            let mut bulk = Vec::new();
            for i in 0..8usize {
                let bytes = encoded_blob(format!("fallback-tp-{errno}-{i:02}").as_bytes());
                bulk.push((batch.put(&bytes).unwrap(), bytes));
            }

            syncfs_hook::fail_on_call_errno(0, errno);
            sync_data_hook::reset();
            let _ = synced::take();

            let mut phase1_called = false;
            let mut phase2_called = false;
            let used_syncfs = batch
                .finish_two_phase_with_same_mount_publish::<KernelError, _, _>(
                    true,
                    || {
                        phase1_called = true;
                        Ok(())
                    },
                    true,
                    || {
                        phase2_called = true;
                        Ok(())
                    },
                )
                .unwrap();

            assert!(!used_syncfs, "errno={errno}");
            assert!(!phase1_called, "errno={errno}");
            assert!(!phase2_called, "errno={errno}");
            assert_eq!(syncfs_hook::take_count(), 1, "errno={errno}");
            assert!(sync_data_hook::take_count() >= 2, "errno={errno}");
            assert!(synced::take().contains(&store.packs_dir()));
            assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
            assert_eq!(store.get(&loose_id).unwrap(), loose);
            for (id, bytes) in &bulk {
                assert_eq!(&store.get(id).unwrap(), bytes);
            }
            assert_no_temp_files(dir.path());
        }

        // 3. finish_phase1_with_same_mount_publish() fallback on Phase 1 ENOSYS/EPERM
        {
            let dir = TestDir::new(&format!("direct-pack-fallback-phase1-{errno}"));
            let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
            let batch = store.batch_with_pack_config(BatchPackConfig {
                object_threshold: 4,
                byte_threshold: 0,
            });
            let loose = encoded_blob(format!("fallback-p1-loose-{errno}").as_bytes());
            let loose_id = batch.put_loose(&loose).unwrap();
            let mut bulk = Vec::new();
            for i in 0..8usize {
                let bytes = encoded_blob(format!("fallback-p1-{errno}-{i:02}").as_bytes());
                bulk.push((batch.put(&bytes).unwrap(), bytes));
            }

            syncfs_hook::fail_on_call_errno(0, errno);
            sync_data_hook::reset();
            let _ = synced::take();

            let mut extra_called = false;
            let used_syncfs = batch
                .finish_phase1_with_same_mount_publish::<KernelError, _>(true, || {
                    extra_called = true;
                    Ok(())
                })
                .unwrap();

            assert!(!used_syncfs, "errno={errno}");
            assert!(!extra_called, "publish_extra must not run on ENOSYS/EPERM");
            assert_eq!(syncfs_hook::take_count(), 1, "errno={errno}");
            assert!(sync_data_hook::take_count() >= 2, "errno={errno}");
            assert!(synced::take().contains(&store.packs_dir()));
            assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
            assert_eq!(store.get(&loose_id).unwrap(), loose);
            for (id, bytes) in &bulk {
                assert_eq!(&store.get(id).unwrap(), bytes);
            }
            assert_no_temp_files(dir.path());
        }

        // 4a. publish_without_sync() when Phase 1 syncfs returns ENOSYS/EPERM
        {
            let dir = TestDir::new(&format!("direct-pack-fallback-pws-p1-{errno}"));
            let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
            let batch = store.batch_with_pack_config(BatchPackConfig {
                object_threshold: 4,
                byte_threshold: 0,
            });
            let loose = encoded_blob(format!("fallback-pws-loose-{errno}").as_bytes());
            let loose_id = batch.put_loose(&loose).unwrap();
            let mut bulk = Vec::new();
            for i in 0..8usize {
                let bytes = encoded_blob(format!("fallback-pws-{errno}-{i:02}").as_bytes());
                bulk.push((batch.put(&bytes).unwrap(), bytes));
            }

            syncfs_hook::fail_on_call_errno(0, errno);
            sync_data_hook::reset();
            let _ = synced::take();

            let published = batch.publish_without_sync().unwrap();
            published.sync_targeted().unwrap();

            assert_eq!(syncfs_hook::take_count(), 1, "errno={errno}");
            assert!(sync_data_hook::take_count() >= 2, "errno={errno}");
            assert!(synced::take().contains(&store.packs_dir()));
            assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
            assert_eq!(store.get(&loose_id).unwrap(), loose);
            for (id, bytes) in &bulk {
                assert_eq!(&store.get(id).unwrap(), bytes);
            }
            assert_no_temp_files(dir.path());
        }
    }

    // 4b. publish_without_sync() Phase 1 syncfs succeeds, then caller falls back
    //     to PublishedLooseBatch::sync_targeted() -> flushes deferred .idx and packs_dir.
    {
        let dir = TestDir::new("direct-pack-fallback-pws-deferred-idx");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch_with_pack_config(BatchPackConfig {
            object_threshold: 4,
            byte_threshold: 0,
        });
        let loose = encoded_blob(b"deferred-idx-loose");
        let loose_id = batch.put_loose(&loose).unwrap();
        let mut bulk = Vec::new();
        for i in 0..8usize {
            let bytes = encoded_blob(format!("deferred-idx-{i:02}").as_bytes());
            bulk.push((batch.put(&bytes).unwrap(), bytes));
        }

        syncfs_hook::reset();
        sync_data_hook::reset();
        let _ = synced::take();

        let published = batch.publish_without_sync().unwrap();
        assert_eq!(syncfs_hook::take_count(), 1);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());

        published.sync_targeted().unwrap();
        // Both deferred .idx and preserved loose object must be synced.
        assert_eq!(sync_data_hook::take_count(), 2);
        assert!(synced::take().contains(&store.packs_dir()));
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 1);
        assert_eq!(store.get(&loose_id).unwrap(), loose);
        for (id, bytes) in &bulk {
            assert_eq!(&store.get(id).unwrap(), bytes);
        }
        assert_no_temp_files(dir.path());
    }
}

#[test]
fn direct_pack_fail_before_idx_across_all_linux_completion_methods() {
    for mode in ["publish_without_sync", "two_phase", "phase1"] {
        let dir = TestDir::new(&format!("direct-pack-fail-before-idx-{mode}"));
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch_with_pack_config(BatchPackConfig {
            object_threshold: 4,
            byte_threshold: 0,
        });
        let warrant = encoded_blob(format!("warrant-{mode}").as_bytes());
        let warrant_id = batch.put_loose(&warrant).unwrap();
        let mut bulk_ids = Vec::new();
        for i in 0..8usize {
            let bytes = encoded_blob(format!("fail-idx-{mode}-{i:02}").as_bytes());
            bulk_ids.push(batch.put(&bytes).unwrap());
        }

        pack::publish_hook::fail_before_idx();
        let mut phase1_called = false;
        let mut phase2_called = false;
        let err: KernelError = match mode {
            "publish_without_sync" => batch.publish_without_sync().unwrap_err(),
            "two_phase" => batch
                .finish_two_phase_with_same_mount_publish::<KernelError, _, _>(
                    true,
                    || {
                        phase1_called = true;
                        Ok(())
                    },
                    true,
                    || {
                        phase2_called = true;
                        Ok(())
                    },
                )
                .unwrap_err(),
            "phase1" => batch
                .finish_phase1_with_same_mount_publish::<KernelError, _>(true, || {
                    phase1_called = true;
                    Ok(())
                })
                .unwrap_err(),
            _ => unreachable!(),
        };

        assert!(matches!(err, KernelError::Io(_)), "mode={mode}");
        assert!(
            !phase1_called && !phase2_called,
            "publish_extra must not run, mode={mode}"
        );
        assert_eq!(count_pack_files_with_ext(&store, "idx"), 0, "mode={mode}");
        assert!(!store.contains(&warrant_id).unwrap(), "mode={mode}");
        for id in &bulk_ids {
            assert!(!store.contains(id).unwrap(), "mode={mode}");
        }
        assert_no_temp_files(dir.path());
    }
}
