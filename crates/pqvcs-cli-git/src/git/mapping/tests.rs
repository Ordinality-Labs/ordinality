mod git_tests {
    use std::fs::{self, File};

    use pqvcs_kernel::git::{git_object_id, GitObjectType, HeadState, ObjectFormat, Origin};
    use pqvcs_kernel::history::{ChangeId, View};
    use pqvcs_kernel::record::op_type;

    use super::super::*;
    use pqvcs_cli_core::ops::record;
    use pqvcs_cli_core::ops::test_support::*;

    const FORMAT: ObjectFormat = ObjectFormat::Sha1;

    fn store_commit(
        f: &Fixture,
        revision: &ObjectId,
        message: &str,
        origin: Origin,
    ) -> (GitId, ObjectId) {
        store_commit_with_meta(f, revision, None, None, message, origin)
    }

    fn store_commit_with_meta(
        f: &Fixture,
        revision: &ObjectId,
        parent: Option<&GitId>,
        change_id: Option<ChangeId>,
        message: &str,
        origin: Origin,
    ) -> (GitId, ObjectId) {
        let mut body = String::from("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n");
        if let Some(parent) = parent {
            body.push_str(&format!("parent {}\n", hex::encode(parent.bytes())));
        }
        body.push_str(
            "author Test <test@example.invalid> 0 +0000\n\
             committer Test <test@example.invalid> 0 +0000\n",
        );
        if let Some(change_id) = change_id {
            body.push_str(&format!("ord-change {}\n", change_id.render()));
        }
        body.push_str(&format!("\n{message}\n"));
        let body = body.into_bytes();
        let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
        let revision = revision.clone();
        let commit = GitCommitRecord::new(git.clone(), body, revision, origin, vec![]).unwrap();
        let id = f.repo.store().put(&commit.encode().unwrap()).unwrap();
        (git, id)
    }

    fn record_sync(f: &mut Fixture, kind: u64, view: &View, sync: &GitSyncRecord) -> ObjectId {
        let sync = f.repo.store().put(&sync.encode().unwrap()).unwrap();
        record(&f.repo, &mut f.idx, &f.device, kind, view, &[sync], None).unwrap()
    }

    #[test]
    fn replay_keeps_old_git_ids_and_prefers_the_newest_export() {
        let mut f = fixture();
        let wc = init(&mut f);
        assert!(load(&f.repo, &f.idx).unwrap().sync_point().is_none());

        let rev = revision(&f.repo, ChangeId([1; 16]), None, b"revision");
        let imported_view = view(&wc, Some(&rev));
        let (older, older_record) = store_commit(&f, &rev, "original commit", Origin::Observed);
        let imported = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(older.clone()),
            vec![],
            vec![older_record.clone()],
            vec![rev.clone()],
        )
        .unwrap();
        let import_op = record_sync(&mut f, op_type::GIT_IMPORT, &imported_view, &imported);
        let (newer, newer_record) = store_commit(&f, &rev, "rebuilt commit", Origin::Exported);
        let exported = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(newer.clone()),
            vec![],
            vec![newer_record.clone()],
            vec![],
        )
        .unwrap();
        record_sync(&mut f, op_type::GIT_EXPORT, &imported_view, &exported);
        assert_eq!(load(&f.repo, &f.idx).unwrap().sync_point(), Some(&exported));

        let refs = vec![(b"refs/heads/main".to_vec(), newer.clone())];
        let latest = GitSyncRecord::new(
            FORMAT,
            HeadState::Attached(b"refs/heads/main".to_vec()),
            refs,
            vec![],
            vec![],
        )
        .unwrap();
        record_sync(&mut f, op_type::GIT_EXPORT, &imported_view, &latest);
        undo(&mut f, &import_op);

        let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        let mapping = load(&f.repo, &replayed).unwrap();
        assert_eq!(mapping.git_for_revision(&rev), Some(&newer));
        assert_eq!(mapping.revision_for_git(&older), Some(&rev));
        assert_eq!(mapping.revision_for_git(&newer), Some(&rev));
        assert_eq!(mapping.commit_record(&older), Some(&older_record));
        assert_eq!(mapping.commit_record(&newer), Some(&newer_record));
        assert_eq!(mapping.sync_point(), Some(&latest));
    }

    #[test]
    fn replay_rejects_one_git_id_claimed_by_two_revisions() {
        let mut f = fixture();
        let wc = init(&mut f);
        for tag in [1, 2] {
            let rev = revision(&f.repo, ChangeId([tag; 16]), None, b"revision");
            let (git, commit) = store_commit(&f, &rev, "one commit", Origin::Observed);
            let imported_view = view(&wc, Some(&rev));
            let sync = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git),
                vec![],
                vec![commit],
                vec![rev],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_IMPORT, &imported_view, &sync);
        }
        assert!(matches!(load(&f.repo, &f.idx), Err(CliError::GitData(_))));
    }

    #[test]
    fn incremental_cache_hit_and_append_replays_only_new_syncs() {
        let mut f = fixture();
        let wc = init(&mut f);

        let rev1 = revision(&f.repo, ChangeId([11; 16]), None, b"rev1");
        let (git1, rec1) = store_commit(&f, &rev1, "commit 1", Origin::Observed);
        let view1 = view(&wc, Some(&rev1));
        let sync1 = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(git1.clone()),
            vec![],
            vec![rec1.clone()],
            vec![rev1.clone()],
        )
        .unwrap();
        record_sync(&mut f, op_type::GIT_IMPORT, &view1, &sync1);

        // First load under LockMode::Write populates the cache.
        let m1 = load(&f.repo, &f.idx).unwrap();
        assert_eq!(m1.revision_for_git(&git1), Some(&rev1));
        assert_eq!(m1.sync_point(), Some(&sync1));
        let cached = read_cache(&f.repo).expect("mapping-cache should be written");
        assert_eq!(cached.sync_count, 1);

        // Second load is an exact cache hit.
        let m1_hit = load(&f.repo, &f.idx).unwrap();
        assert_eq!(m1_hit.revision_for_git(&git1), Some(&rev1));
        assert_eq!(m1_hit.commit_record(&git1), Some(&rec1));
        assert_eq!(m1_hit.sync_point(), Some(&sync1));

        // Append a second sync and verify incremental append updates the cache.
        let change2 = ChangeId([12; 16]);
        let rev2 = revision(&f.repo, change2, Some(&rev1), b"rev2");
        let (git2, rec2) = store_commit_with_meta(
            &f,
            &rev2,
            Some(&git1),
            Some(change2),
            "commit 2",
            Origin::Exported,
        );
        let sync2 = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(git2.clone()),
            vec![],
            vec![rec2.clone()],
            vec![],
        )
        .unwrap();
        record_sync(&mut f, op_type::GIT_EXPORT, &view1, &sync2);

        let m2 = load(&f.repo, &f.idx).unwrap();
        assert_eq!(m2.revision_for_git(&git1), Some(&rev1));
        assert_eq!(m2.revision_for_git(&git2), Some(&rev2));
        assert_eq!(m2.git_for_revision(&rev2), Some(&git2));
        assert_eq!(m2.sync_point(), Some(&sync2));
        let cached2 = read_cache(&f.repo).expect("updated mapping-cache");
        assert_eq!(cached2.sync_count, 2);

        // Read-only loads never create or rewrite mapping-cache.
        let path = cache_path(&f.repo);
        fs::remove_file(&path).unwrap();
        let ro_mapping = load_read_only(&f.repo, &f.idx).unwrap();
        assert_eq!(ro_mapping.revision_for_git(&git2), Some(&rev2));
        assert!(
            !path.exists(),
            "load_read_only must not write mapping-cache"
        );

        let Fixture { _dir, repo, .. } = f;
        let root = repo.root().to_path_buf();
        drop(repo);
        let ro_repo = Repo::open(&root, LockMode::Read).unwrap();
        let (ro_idx, _) = OpIndex::open_read_only(&ro_repo).unwrap();
        let ro_loaded = load(&ro_repo, &ro_idx).unwrap();
        assert_eq!(ro_loaded.revision_for_git(&git2), Some(&rev2));
        assert!(
            !path.exists(),
            "LockMode::Read must not write mapping-cache"
        );
    }

    #[test]
    fn corrupt_truncated_and_oversized_cache_falls_back_to_full_replay() {
        let mut f = fixture();
        let wc = init(&mut f);
        let rev = revision(&f.repo, ChangeId([21; 16]), None, b"rev");
        let (git, rec) = store_commit(&f, &rev, "commit", Origin::Observed);
        let v = view(&wc, Some(&rev));
        let sync = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(git.clone()),
            vec![],
            vec![rec.clone()],
            vec![rev.clone()],
        )
        .unwrap();
        record_sync(&mut f, op_type::GIT_IMPORT, &v, &sync);
        let _ = load(&f.repo, &f.idx).unwrap();
        let path = cache_path(&f.repo);
        let good = fs::read(&path).unwrap();

        // Truncated cache falls back cleanly and rewrites valid cache.
        fs::write(&path, &good[..good.len() / 2]).unwrap();
        let recovered = load(&f.repo, &f.idx).unwrap();
        assert_eq!(recovered.revision_for_git(&git), Some(&rev));
        assert_eq!(recovered.sync_point(), Some(&sync));
        assert!(read_cache(&f.repo).is_some());

        // Bit-flipped cache falls back cleanly.
        let mut flipped = good.clone();
        flipped[0] ^= 0xff;
        fs::write(&path, &flipped).unwrap();
        let recovered = load(&f.repo, &f.idx).unwrap();
        assert_eq!(recovered.revision_for_git(&git), Some(&rev));

        // Garbage cache falls back cleanly.
        fs::write(&path, b"not a mapping cache").unwrap();
        let recovered = load(&f.repo, &f.idx).unwrap();
        assert_eq!(recovered.revision_for_git(&git), Some(&rev));

        // Oversized cache is ignored via read_bounded.
        File::create(&path)
            .unwrap()
            .set_len(MAX_MAPPING_CACHE_BYTES + 1)
            .unwrap();
        let recovered = load(&f.repo, &f.idx).unwrap();
        assert_eq!(recovered.revision_for_git(&git), Some(&rev));
    }

    #[test]
    fn incremental_append_rejects_conflicting_git_commit_claim() {
        let mut f = fixture();
        let wc = init(&mut f);
        let rev1 = revision(&f.repo, ChangeId([31; 16]), None, b"rev1");
        let (git, rec1) = store_commit(&f, &rev1, "same commit", Origin::Observed);
        let v1 = view(&wc, Some(&rev1));
        let sync1 = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(git.clone()),
            vec![],
            vec![rec1],
            vec![rev1],
        )
        .unwrap();
        record_sync(&mut f, op_type::GIT_IMPORT, &v1, &sync1);
        // Warm cache with 1 sync.
        assert!(load(&f.repo, &f.idx).is_ok());
        assert_eq!(read_cache(&f.repo).unwrap().sync_count, 1);

        // Append a second sync claiming the same Git commit for a different revision.
        let rev2 = revision(&f.repo, ChangeId([32; 16]), None, b"rev2");
        let (git2, rec2) = store_commit(&f, &rev2, "same commit", Origin::Observed);
        assert_eq!(git, git2);
        let v2 = view(&wc, Some(&rev2));
        let sync2 = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(git2),
            vec![],
            vec![rec2],
            vec![rev2],
        )
        .unwrap();
        record_sync(&mut f, op_type::GIT_IMPORT, &v2, &sync2);

        assert!(matches!(load(&f.repo, &f.idx), Err(CliError::GitData(_))));
        // Cache was not updated with the conflicting sync.
        assert_eq!(read_cache(&f.repo).unwrap().sync_count, 1);
    }

    #[test]
    fn load_single_pass_visits_each_sync_and_commit_once_without_writing_cache() {
        let mut f = fixture();
        let wc = init(&mut f);
        let rev1 = revision(&f.repo, ChangeId([41; 16]), None, b"rev1");
        let (git1, rec1) = store_commit(&f, &rev1, "c1", Origin::Observed);
        let sync1 = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(git1.clone()),
            vec![],
            vec![rec1],
            vec![rev1.clone()],
        )
        .unwrap();
        let view1 = view(&wc, Some(&rev1));
        record_sync(&mut f, op_type::GIT_IMPORT, &view1, &sync1);

        let change2 = ChangeId([42; 16]);
        let rev2 = revision(&f.repo, change2, Some(&rev1), b"rev2");
        let (git2, rec2) = store_commit_with_meta(
            &f,
            &rev2,
            Some(&git1),
            Some(change2),
            "c2",
            Origin::Exported,
        );
        let sync2 = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(git2.clone()),
            vec![],
            vec![rec2],
            vec![],
        )
        .unwrap();
        record_sync(&mut f, op_type::GIT_EXPORT, &view1, &sync2);

        let mut sync_visits = 0usize;
        let mut commit_visits = 0usize;
        let mapping = load_single_pass(
            &f.repo,
            &f.idx,
            |index, prev, _sync| {
                assert_eq!(index, sync_visits);
                assert_eq!(prev.is_some(), index > 0);
                sync_visits += 1;
                Ok(())
            },
            |_sync, _commit_id, _commit| {
                commit_visits += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(sync_visits, 2);
        assert_eq!(commit_visits, 2);
        assert_eq!(mapping.revision_for_git(&git1), Some(&rev1));
        assert_eq!(mapping.revision_for_git(&git2), Some(&rev2));
        assert_eq!(mapping.sync_point(), Some(&sync2));
        assert!(
            !cache_path(&f.repo).exists(),
            "load_single_pass must be strictly read-only"
        );
    }

    #[test]
    fn replay_rejects_unmapped_non_boundary_parent_and_allows_boundary_parent() {
        let mut f = fixture();
        let wc = init(&mut f);

        let rev1 = revision(&f.repo, ChangeId([51; 16]), None, b"rev1");
        let unmapped_parent = GitId::new(FORMAT, &[0xab; 20]).unwrap();
        let (forged_git, forged_rec) = store_commit_with_meta(
            &f,
            &rev1,
            Some(&unmapped_parent),
            None,
            "forged unmapped parent",
            Origin::Observed,
        );
        let sync = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(forged_git),
            vec![],
            vec![forged_rec],
            vec![rev1.clone()],
        )
        .unwrap();
        let view1 = view(&wc, Some(&rev1));
        record_sync(&mut f, op_type::GIT_IMPORT, &view1, &sync);

        let err = load(&f.repo, &f.idx).unwrap_err();
        assert!(
            matches!(
                err,
                CliError::GitData(
                    "a Git commit record has mapped parents that do not match its revision"
                )
            ),
            "unexpected error: {err:?}"
        );

        // Recording the same unmapped parent in boundary_parents succeeds.
        let mut f2 = fixture();
        let wc2 = init(&mut f2);
        let rev2 = revision(&f2.repo, ChangeId([52; 16]), None, b"rev2");
        let body = format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
             parent {}\n\
             author Test <test@example.invalid> 0 +0000\n\
             committer Test <test@example.invalid> 0 +0000\n\n\
             boundary parent\n",
            hex::encode(unmapped_parent.bytes())
        )
        .into_bytes();
        let git2 = git_object_id(FORMAT, GitObjectType::Commit, &body);
        let commit2 = GitCommitRecord::with_boundary_parents(
            git2.clone(),
            body,
            rev2.clone(),
            Origin::Observed,
            vec![],
            vec![unmapped_parent],
        )
        .unwrap();
        let rec2 = f2.repo.store().put(&commit2.encode().unwrap()).unwrap();
        let sync2 = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(git2.clone()),
            vec![],
            vec![rec2],
            vec![rev2.clone()],
        )
        .unwrap();
        let view2 = view(&wc2, Some(&rev2));
        record_sync(&mut f2, op_type::GIT_IMPORT, &view2, &sync2);

        let mapping = load(&f2.repo, &f2.idx).unwrap();
        assert_eq!(mapping.revision_for_git(&git2), Some(&rev2));
    }
    #[test]
    fn load_read_only_with_store_skips_store_on_warm_cache_and_reads_tail_only() {
        struct CountingStore<'a, S> {
            inner: &'a S,
            reads: std::cell::Cell<usize>,
        }

        impl<S: ObjectStore> ObjectStore for CountingStore<'_, S> {
            fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
                self.inner.put(encoded)
            }

            fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
                self.reads.set(self.reads.get().saturating_add(1));
                self.inner.get(id)
            }

            fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
                self.inner.contains(id)
            }
        }

        let mut f = fixture();
        let wc = init(&mut f);
        let rev1 = revision(&f.repo, ChangeId([61; 16]), None, b"rev1");
        let (git1, rec1) = store_commit(&f, &rev1, "c1", Origin::Observed);
        let sync1 = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(git1.clone()),
            vec![],
            vec![rec1],
            vec![rev1.clone()],
        )
        .unwrap();
        let view1 = view(&wc, Some(&rev1));
        record_sync(&mut f, op_type::GIT_IMPORT, &view1, &sync1);

        // Warm cache.
        let _ = load(&f.repo, &f.idx).unwrap();
        let cache_bytes = fs::read(cache_path(&f.repo)).unwrap();

        // Warm-cache hit performs zero ObjectStore reads.
        let counted = CountingStore {
            inner: f.repo.store(),
            reads: std::cell::Cell::new(0),
        };
        let loaded = load_read_only_with_store(&f.repo, &counted, &f.idx).unwrap();
        assert_eq!(loaded.revision_for_git(&git1), Some(&rev1));
        assert_eq!(counted.reads.get(), 0);

        // Appending a second sync replays only the uncached tail without updating cache.
        let change2 = ChangeId([62; 16]);
        let rev2 = revision(&f.repo, change2, Some(&rev1), b"rev2");
        let (git2, rec2) = store_commit_with_meta(
            &f,
            &rev2,
            Some(&git1),
            Some(change2),
            "c2",
            Origin::Exported,
        );
        let sync2 = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(git2.clone()),
            vec![],
            vec![rec2],
            vec![],
        )
        .unwrap();
        record_sync(&mut f, op_type::GIT_EXPORT, &view1, &sync2);

        let counted_tail = CountingStore {
            inner: f.repo.store(),
            reads: std::cell::Cell::new(0),
        };
        let loaded_tail = load_read_only_with_store(&f.repo, &counted_tail, &f.idx).unwrap();
        assert_eq!(loaded_tail.revision_for_git(&git1), Some(&rev1));
        assert_eq!(loaded_tail.revision_for_git(&git2), Some(&rev2));
        // Only sync2, rec2, and rev2 Change should be read (3 objects, not sync1/rec1/rev1).
        assert_eq!(counted_tail.reads.get(), 3);
        assert_eq!(fs::read(cache_path(&f.repo)).unwrap(), cache_bytes);
    }

    #[test]
    fn write_cache_retries_transient_busy_errors_and_cleans_up_temp_on_failure() {
        use std::cell::Cell;
        use std::io;
        use std::rc::Rc;

        use crate::git::atomic_write::TestRenameHookGuard;

        let mut f = fixture();
        let wc = init(&mut f);
        let rev = revision(&f.repo, ChangeId([71; 16]), None, b"rev");
        let (git1, rec1) = store_commit(&f, &rev, "c1", Origin::Observed);
        let sync1 = GitSyncRecord::new(
            FORMAT,
            HeadState::Detached(git1),
            vec![],
            vec![rec1],
            vec![rev.clone()],
        )
        .unwrap();
        let view1 = view(&wc, Some(&rev));
        let sync_id = record_sync(&mut f, op_type::GIT_IMPORT, &view1, &sync1);
        let mapping = load(&f.repo, &f.idx).unwrap();
        let path = cache_path(&f.repo);
        let expected = encode_cache(&f.repo, 1, &sync_id, &mapping).unwrap();

        let attempts = Rc::new(Cell::new(0usize));
        let attempts_hook = Rc::clone(&attempts);
        let guard = TestRenameHookGuard::install(move |from, to| {
            let n = attempts_hook.get() + 1;
            attempts_hook.set(n);
            if n <= 2 {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            } else {
                fs::rename(from, to)
            }
        });
        write_cache(&f.repo, 1, &sync_id, &mapping).unwrap();
        drop(guard);
        assert_eq!(attempts.get(), 3);
        assert_eq!(fs::read(&path).unwrap(), expected);

        let guard = TestRenameHookGuard::install(|_, _| {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        });
        assert!(write_cache(&f.repo, 2, &sync_id, &mapping).is_err());
        drop(guard);
        assert_eq!(fs::read(&path).unwrap(), expected);
        let leftover: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftover.is_empty(), "leftover temp files: {leftover:?}");
    }
}
