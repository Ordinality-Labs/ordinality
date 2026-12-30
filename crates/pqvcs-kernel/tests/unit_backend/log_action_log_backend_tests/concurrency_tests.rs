use super::{
    action, clock, config, delegation, io, key, mpsc, signed, world, ActionLog, Arc, BatchBlock,
    ConcurrentActionLog, CountingStorage, FileLogStorage, KernelError, LogKind, LogStorage,
    ReleaseOnDrop, StoredEntry, TestDir, ALG, P, T0,
};
use pqvcs_kernel::encoding::Canonical;

#[test]
fn close_batch_and_metadata_reads_do_not_block_on_append_batch_sync() {
    let w = world();
    let (c, boxed_clock) = clock();
    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    // Batch 1 commits entry 0; Batch 2 blocks mid-sync while readers and
    // `close_batch` query the durable prefix.
    spy.block_batch = Some(BatchBlock {
        batch: 2,
        started: started_tx,
        release: release_rx,
    });
    let inner = ActionLog::open(spy, config(LogKind::Repo), boxed_clock).unwrap();
    let log = ConcurrentActionLog::new(inner);
    let log_key = key();

    let mut rec0 = action(w.alice.key_id(), None, &[b"src/0"]);
    rec0.client_time = 1;
    let s0 = signed(&rec0, &w.alice);
    let env0 = log
        .append(&s0.payload, &s0.signature, w.keys(), w.position())
        .unwrap();
    let pre_root = log.root().unwrap();

    let mut rec1 = action(w.alice.key_id(), None, &[b"src/1"]);
    rec1.client_time = 2;
    let s1 = signed(&rec1, &w.alice);
    let id1 = ALG.digest(&s1.payload);

    let env1 = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let s1 = &s1;
        let log_key = &log_key;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        let writer =
            scope.spawn(move || log.append(&s1.payload, &s1.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("batch 2 did not reach storage.append_batch");

        // While batch 2 is blocked inside `storage.append_batch`, all metadata
        // reads and `close_batch` must complete without blocking and observe
        // only the pre-batch durable prefix (entry 0).
        c.set(T0 + 500);
        assert_eq!(log.len().unwrap(), 1);
        assert!(!log.is_empty().unwrap());
        assert_eq!(log.index_of(&env0.entry_id).unwrap(), Some(0));
        assert_eq!(log.index_of(&id1).unwrap(), None);
        assert_eq!(log.root().unwrap(), pre_root);

        let cp = log.close_batch(log_key).unwrap();
        cp.verify(P, log_key.public()).unwrap();
        let decoded = cp.decode_record().unwrap();
        assert_eq!(decoded.tree_size, 1);
        assert_eq!(decoded.root_hash, pre_root);
        assert_eq!(decoded.time, T0 + 500);

        drop(release_guard);
        writer.join().unwrap().unwrap()
    });

    assert_eq!(env1.index, 1);
    assert_eq!(log.len().unwrap(), 2);
    assert_eq!(log.index_of(&id1).unwrap(), Some(1));
    let post_root = log.root().unwrap();
    assert_ne!(post_root, pre_root);

    let post_cp = log.close_batch(&log_key).unwrap().decode_record().unwrap();
    assert_eq!(post_cp.tree_size, 2);
    assert_eq!(post_cp.root_hash, post_root);
}

#[test]
fn failed_append_batch_preserves_read_state_and_failed_rollback_poisons_storage() {
    use std::io::{Seek, SeekFrom, Write};

    use pqvcs_kernel::log::frames::{self, AppendIo, AppendState, Frame, TailRule};

    struct FaultAppendIo {
        file: std::fs::File,
        fail_write: bool,
        fail_truncate: bool,
    }

    impl AppendIo for FaultAppendIo {
        fn seek_to(&mut self, offset: u64) -> io::Result<()> {
            self.file.seek(SeekFrom::Start(offset)).map(|_| ())
        }

        fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
            if self.fail_write {
                let partial = frame.len().min(5);
                self.file.write_all(&frame[..partial])?;
                return Err(io::Error::other("injected write failure"));
            }
            self.file.write_all(frame)
        }

        fn sync_data(&mut self) -> io::Result<()> {
            self.file.sync_data()
        }

        fn truncate(&mut self, len: u64) -> io::Result<()> {
            if self.fail_truncate {
                return Err(io::Error::other("injected rollback truncate failure"));
            }
            self.file.set_len(len)
        }
    }

    struct FaultFileStorage {
        io: FaultAppendIo,
        frames: Vec<Frame>,
        end: u64,
        append_state: AppendState,
        entries: Vec<StoredEntry>,
        fail_on_batch: std::collections::HashMap<usize, bool>,
        batch_calls: usize,
    }

    impl FaultFileStorage {
        fn open(path: &std::path::Path) -> Self {
            let opened =
                frames::open(path, TailRule::M1, |body| StoredEntry::decode(body).ok()).unwrap();
            Self {
                io: FaultAppendIo {
                    file: opened.file,
                    fail_write: false,
                    fail_truncate: false,
                },
                frames: opened.frames,
                end: opened.end,
                append_state: AppendState::default(),
                entries: opened.bodies,
                fail_on_batch: std::collections::HashMap::new(),
                batch_calls: 0,
            }
        }
    }

    impl LogStorage for FaultFileStorage {
        fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError> {
            self.append_batch(std::slice::from_ref(stored))
        }

        fn append_batch(&mut self, entries: &[StoredEntry]) -> Result<(), KernelError> {
            self.batch_calls += 1;
            if let Some(&fail_truncate) = self.fail_on_batch.get(&self.batch_calls) {
                self.io.fail_write = true;
                self.io.fail_truncate = fail_truncate;
            } else {
                self.io.fail_write = false;
                self.io.fail_truncate = false;
            }
            frames::append_batch_with(
                &mut self.io,
                &mut self.frames,
                &mut self.end,
                &mut self.append_state,
                entries,
                StoredEntry::encoded_len_hint,
                StoredEntry::encode_into,
            )?;
            self.entries.extend_from_slice(entries);
            Ok(())
        }

        fn len(&self) -> u64 {
            self.entries.len() as u64
        }

        fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
            self.entries
                .get(index as usize)
                .cloned()
                .ok_or(KernelError::InvalidParams("log index out of range"))
        }

        fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_> {
            Box::new(self.entries.iter().cloned().map(Ok))
        }
    }

    let dir = TestDir::new("concurrent-fault-rollback");
    let path = dir.path().join("log.bin");
    let mut storage = FaultFileStorage::open(&path);
    // Batch 2 fails write with successful rollback; Batch 4 fails write AND rollback.
    storage.fail_on_batch.insert(2, false);
    storage.fail_on_batch.insert(4, true);

    let w = world();
    let log_key = key();
    let inner = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    // Batch 1 succeeds.
    let mut r0 = action(w.alice.key_id(), None, &[b"src/0"]);
    r0.client_time = 1;
    let s0 = signed(&r0, &w.alice);
    let env0 = log
        .append(&s0.payload, &s0.signature, w.keys(), w.position())
        .unwrap();
    let pre_root = log.root().unwrap();

    // Batch 2 fails write; rollback succeeds -> read state stays at entry 0.
    let mut r1 = action(w.alice.key_id(), None, &[b"src/1"]);
    r1.client_time = 2;
    let s1 = signed(&r1, &w.alice);
    let id1 = ALG.digest(&s1.payload);
    assert!(matches!(
        log.append(&s1.payload, &s1.signature, w.keys(), w.position()),
        Err(KernelError::Io(_))
    ));
    assert_eq!(log.len().unwrap(), 1);
    assert_eq!(log.root().unwrap(), pre_root);
    assert_eq!(log.index_of(&env0.entry_id).unwrap(), Some(0));
    assert_eq!(log.index_of(&id1).unwrap(), None);
    let cp = log.close_batch(&log_key).unwrap().decode_record().unwrap();
    assert_eq!(cp.tree_size, 1);
    assert_eq!(cp.root_hash, pre_root);

    // Batch 3 retries r1 and succeeds.
    let env1 = log
        .append(&s1.payload, &s1.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(env1.index, 1);
    let root_after_1 = log.root().unwrap();

    // Batch 4 fails write AND rollback -> AppendRollbackUncertain, read state unchanged.
    let mut r2 = action(w.alice.key_id(), None, &[b"src/2"]);
    r2.client_time = 3;
    let s2 = signed(&r2, &w.alice);
    let id2 = ALG.digest(&s2.payload);
    assert!(matches!(
        log.append(&s2.payload, &s2.signature, w.keys(), w.position()),
        Err(KernelError::AppendRollbackUncertain { .. })
    ));
    assert_eq!(log.len().unwrap(), 2);
    assert_eq!(log.root().unwrap(), root_after_1);
    assert_eq!(log.index_of(&id2).unwrap(), None);
    let cp2 = log.close_batch(&log_key).unwrap().decode_record().unwrap();
    assert_eq!(cp2.tree_size, 2);
    assert_eq!(cp2.root_hash, root_after_1);

    // Batch 5 must be refused with AppendStateUncertain.
    let mut r3 = action(w.alice.key_id(), None, &[b"src/3"]);
    r3.client_time = 4;
    let s3 = signed(&r3, &w.alice);
    assert!(matches!(
        log.append(&s3.payload, &s3.signature, w.keys(), w.position()),
        Err(KernelError::AppendStateUncertain)
    ));
    assert_eq!(log.len().unwrap(), 2);
}

#[test]
fn concurrent_reader_serves_get_envelope_and_delegations_during_paused_sync_data() {
    use pqvcs_kernel::log::LogReader;

    struct BlockingSyncFileStorage {
        inner: FileLogStorage,
        batch_calls: usize,
        block_batch: Option<BatchBlock>,
    }

    impl LogStorage for BlockingSyncFileStorage {
        fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError> {
            self.append_batch(std::slice::from_ref(stored))
        }

        fn append_batch(&mut self, entries: &[StoredEntry]) -> Result<(), KernelError> {
            self.batch_calls += 1;
            let block = self
                .block_batch
                .as_ref()
                .filter(|b| b.batch == self.batch_calls);
            if let Some(b) = block {
                let started = b.started.clone();
                let release = &b.release;
                self.inner.append_batch_with_sync(entries, |file| {
                    let _ = started.send(());
                    let _ = release.recv();
                    file.sync_data()
                })
            } else {
                self.inner.append_batch(entries)
            }
        }

        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
            self.inner.get(index)
        }

        fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_> {
            self.inner.iter()
        }

        fn concurrent_reader(&self) -> Option<Arc<dyn LogReader>> {
            self.inner.concurrent_reader()
        }
    }

    let dir = TestDir::new("concurrent-reader-paused-sync");
    let path = dir.path().join("log.bin");
    let w = world();
    let agent1 = key();
    let agent2 = key();

    // Seed two committed delegation records on disk, then reopen so the
    // delegation cache starts completely cold.
    let del1 = signed(&delegation(&w.alice, &agent1, 10_000), &w.alice);
    let del2 = signed(&delegation(&w.alice, &agent2, 10_000), &w.alice);
    let (env0, env1) = {
        let (storage, _) = FileLogStorage::open(&path).unwrap();
        let mut seed = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
        let e0 = seed
            .append(&del1.payload, &del1.signature, w.keys(), w.position())
            .unwrap();
        let e1 = seed
            .append(&del2.payload, &del2.signature, w.keys(), w.position())
            .unwrap();
        (e0, e1)
    };

    let (reopened_file, _) = FileLogStorage::open(&path).unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let blocking_storage = BlockingSyncFileStorage {
        inner: reopened_file,
        batch_calls: 0,
        block_batch: Some(BatchBlock {
            batch: 1,
            started: started_tx,
            release: release_rx,
        }),
    };
    let inner = ActionLog::open(blocking_storage, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    // Confirm both delegations start cold.
    assert!(!log
        .read_delegation_cache()
        .unwrap()
        .contains_key(&env0.entry_id));
    assert!(!log
        .read_delegation_cache()
        .unwrap()
        .contains_key(&env1.entry_id));

    let mut direct_rec = action(w.alice.key_id(), None, &[b"src/blocking"]);
    direct_rec.client_time = 10;
    let direct_signed = signed(&direct_rec, &w.alice);

    let mut delegated_rec = action(agent1.key_id(), Some(env0.entry_id.clone()), &[b"src/del"]);
    delegated_rec.client_time = 11;
    let delegated_signed = signed(&delegated_rec, &agent1);

    let (env2, env3) = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let direct_signed = &direct_signed;
        let delegated_signed = &delegated_signed;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        // Writer 1 writes entry 2 and pauses inside `File::sync_data`.
        let writer1 = scope.spawn(move || {
            log.append(
                &direct_signed.payload,
                &direct_signed.signature,
                w.keys(),
                w.position(),
            )
        });
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("writer 1 did not reach File::sync_data");

        // 1. `get` and `envelope` return committed entries without blocking.
        let stored0 = log.get(0).unwrap();
        assert_eq!(stored0.payload, del1.payload);
        assert_eq!(log.envelope(0).unwrap(), env0);
        let stored1 = log.get(1).unwrap();
        assert_eq!(stored1.payload, del2.payload);
        assert_eq!(log.envelope(1).unwrap(), env1);

        // Uncommitted entry 2 is not yet visible even though bytes were written.
        assert!(matches!(log.get(2), Err(KernelError::InvalidParams(_))));
        assert!(matches!(
            log.envelope(2),
            Err(KernelError::InvalidParams(_))
        ));

        // 2. Cold `resolve_delegation` loads and caches `del1` while `sync_data` is paused.
        let writer2 = scope.spawn(move || {
            log.append(
                &delegated_signed.payload,
                &delegated_signed.signature,
                w.keys(),
                w.position(),
            )
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !log
            .read_delegation_cache()
            .unwrap()
            .contains_key(&env0.entry_id)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "resolve_delegation blocked on paused sync_data"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        // 3. `warm_delegations` loads `del2` while `sync_data` is still paused.
        let warmed = log.warm_delegations(w.keys(), w.position()).unwrap();
        assert_eq!(warmed, 1);
        assert!(log
            .read_delegation_cache()
            .unwrap()
            .contains_key(&env1.entry_id));

        // Release `sync_data` and verify both appends complete.
        drop(release_guard);
        let e2 = writer1.join().unwrap().unwrap();
        let e3 = writer2.join().unwrap().unwrap();
        (e2, e3)
    });

    assert_eq!(env2.index, 2);
    assert_eq!(env3.index, 3);
    assert_eq!(log.envelope(2).unwrap(), env2);
    assert_eq!(log.envelope(3).unwrap(), env3);
    assert_eq!(log.get(2).unwrap().payload, direct_signed.payload);
    assert_eq!(log.get(3).unwrap().payload, delegated_signed.payload);
}

#[test]
fn uncommitted_and_rolled_back_batch_bytes_never_visible_to_concurrent_reader() {
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};

    use pqvcs_kernel::log::frames::AppendIo;
    use pqvcs_kernel::log::LogReader;

    struct FaultSyncFileStorage {
        inner: FileLogStorage,
        path: std::path::PathBuf,
        batch_calls: usize,
        started: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }

    struct FailWriteAndTruncateIo {
        file: std::fs::File,
    }

    impl AppendIo for FailWriteAndTruncateIo {
        fn seek_to(&mut self, offset: u64) -> io::Result<()> {
            self.file.seek(SeekFrom::Start(offset)).map(|_| ())
        }

        fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
            let partial = frame.len().min(12);
            self.file.write_all(&frame[..partial])?;
            Err(io::Error::other("injected partial write failure"))
        }

        fn sync_data(&mut self) -> io::Result<()> {
            self.file.sync_data()
        }

        fn truncate(&mut self, _len: u64) -> io::Result<()> {
            Err(io::Error::other("injected rollback truncate failure"))
        }
    }

    impl LogStorage for FaultSyncFileStorage {
        fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError> {
            self.append_batch(std::slice::from_ref(stored))
        }

        fn append_batch(&mut self, entries: &[StoredEntry]) -> Result<(), KernelError> {
            self.batch_calls += 1;
            match self.batch_calls {
                // Batch 2: pause inside sync_data after bytes are written, then fail sync
                // so rollback truncates back to batch_start.
                2 => {
                    let started = self.started.clone();
                    let release = &self.release;
                    self.inner.append_batch_with_sync(entries, |_file| {
                        let _ = started.send(());
                        let _ = release.recv();
                        Err(io::Error::other("injected sync_data failure"))
                    })
                }
                // Batch 4: partial write + failed rollback leaves uncertain tail bytes on disk.
                4 => {
                    let file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&self.path)
                        .unwrap();
                    let mut io = FailWriteAndTruncateIo { file };
                    self.inner.append_batch_with_io(&mut io, entries)
                }
                _ => self.inner.append_batch(entries),
            }
        }

        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
            self.inner.get(index)
        }

        fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_> {
            self.inner.iter()
        }

        fn concurrent_reader(&self) -> Option<Arc<dyn LogReader>> {
            self.inner.concurrent_reader()
        }
    }

    let dir = TestDir::new("concurrent-reader-fault-rollback");
    let path = dir.path().join("log.bin");
    let (file_storage, _) = FileLogStorage::open(&path).unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let storage = FaultSyncFileStorage {
        inner: file_storage,
        path: path.clone(),
        batch_calls: 0,
        started: started_tx,
        release: release_rx,
    };

    let w = world();
    let inner = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    // Batch 1 commits entry 0.
    let mut r0 = action(w.alice.key_id(), None, &[b"src/0"]);
    r0.client_time = 1;
    let s0 = signed(&r0, &w.alice);
    let env0 = log
        .append(&s0.payload, &s0.signature, w.keys(), w.position())
        .unwrap();

    // Batch 2 writes bytes for entry 1, pauses in sync_data, then fails & rolls back.
    let mut r1 = action(w.alice.key_id(), None, &[b"src/1"]);
    r1.client_time = 2;
    let s1 = signed(&r1, &w.alice);
    let batch2_res = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let s1 = &s1;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        let writer =
            scope.spawn(move || log.append(&s1.payload, &s1.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("batch 2 did not reach sync_data");

        // While uncommitted bytes are on disk, concurrent reader sees entry 0 only.
        assert_eq!(log.envelope(0).unwrap(), env0);
        assert!(matches!(log.get(1), Err(KernelError::InvalidParams(_))));
        assert!(matches!(
            log.envelope(1),
            Err(KernelError::InvalidParams(_))
        ));

        drop(release_guard);
        writer.join().unwrap()
    });
    assert!(matches!(batch2_res, Err(KernelError::Io(_))));
    // Rolled-back bytes must still be invisible after failure.
    assert_eq!(log.envelope(0).unwrap(), env0);
    assert!(matches!(log.get(1), Err(KernelError::InvalidParams(_))));

    // Batch 3 retries entry 1 and succeeds.
    let env1 = log
        .append(&s1.payload, &s1.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(env1.index, 1);
    assert_eq!(log.envelope(1).unwrap(), env1);

    // Batch 4 writes partial bytes and fails rollback -> AppendRollbackUncertain.
    let mut r2 = action(w.alice.key_id(), None, &[b"src/2"]);
    r2.client_time = 3;
    let s2 = signed(&r2, &w.alice);
    assert!(matches!(
        log.append(&s2.payload, &s2.signature, w.keys(), w.position()),
        Err(KernelError::AppendRollbackUncertain { .. })
    ));
    // Uncommitted partial tail bytes must never be visible to concurrent readers.
    assert_eq!(log.envelope(0).unwrap(), env0);
    assert_eq!(log.envelope(1).unwrap(), env1);
    assert!(matches!(log.get(2), Err(KernelError::InvalidParams(_))));
    assert!(matches!(
        log.envelope(2),
        Err(KernelError::InvalidParams(_))
    ));
}

#[test]
fn concurrent_action_log_into_inner_with_file_storage_preserves_state_and_path_read() {
    let dir = TestDir::new("concurrent-file-into-inner");
    let path = dir.path().join("log.bin");
    let (file_storage, _) = FileLogStorage::open(&path).unwrap();
    let w = world();
    let inner = ActionLog::open(file_storage, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    let mut r0 = action(w.alice.key_id(), None, &[b"src/0"]);
    r0.client_time = 1;
    let s0 = signed(&r0, &w.alice);
    let env0 = log
        .append(&s0.payload, &s0.signature, w.keys(), w.position())
        .unwrap();

    let mut r1 = action(w.alice.key_id(), None, &[b"src/1"]);
    r1.client_time = 2;
    let s1 = signed(&r1, &w.alice);
    let env1 = log
        .append(&s1.payload, &s1.signature, w.keys(), w.position())
        .unwrap();

    let expected_len = log.len().unwrap();
    let expected_root = log.root().unwrap();
    assert_eq!(expected_len, 2);
    assert_eq!(log.envelope(0).unwrap(), env0);
    assert_eq!(log.envelope(1).unwrap(), env1);

    let unwrapped = log.into_inner().unwrap();
    assert_eq!(unwrapped.len(), expected_len);
    assert_eq!(unwrapped.root().unwrap(), expected_root);
    assert_eq!(unwrapped.get(0).unwrap().payload, s0.payload);
    assert_eq!(unwrapped.get(1).unwrap().payload, s1.payload);

    // Also verify the non-Unix path-based read path returns identical entries
    // and rejects out-of-range indices with InvalidParams.
    let (reopened, _) = FileLogStorage::open(&path).unwrap();
    assert_eq!(reopened.get_via_path(0).unwrap().payload, s0.payload);
    assert_eq!(reopened.get_via_path(1).unwrap().payload, s1.payload);
    assert!(matches!(
        reopened.get_via_path(2),
        Err(KernelError::InvalidParams(_))
    ));
}
