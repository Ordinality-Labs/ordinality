//! CLI examples for offline verification of the Git bridge records.

mod tests {
    use std::fs;
    use std::sync::OnceLock;

    use pqvcs_cli::ops::OpIndex;
    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_kernel::crypto::default_composite_algorithm;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{git_object_id, GitCommitRecord, GitObjectType, GitSyncRecord, Origin};
    use pqvcs_kernel::hash::ObjectId;
    use pqvcs_kernel::history::ChangeId;
    use pqvcs_kernel::log::OpLogFile;
    use pqvcs_kernel::record::{
        op_type, LocalOperationRecord, OpCheckpointState, SignedRecord, StoredRecord,
    };
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_keystore::{device_entry_name, KeyStore};

    use pqvcs_cli_test_support::git::git;
    use pqvcs_cli_test_support::git::{
        git_text as git_ok, init_git, init_git_on_branch, RepoTemplate,
    };
    use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

    static MIXED_GIT_HISTORY: OnceLock<RepoTemplate> = OnceLock::new();

    fn mixed_git_history(name: &str) -> OrdHarness {
        MIXED_GIT_HISTORY
            .get_or_init(|| {
                RepoTemplate::cached("cli-git-verify-mixed", |ord| {
                    init_git(ord, "false");
                    pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["init"]);
                    fs::write(ord.work().join("exported.txt"), b"exported\n").unwrap();
                    pqvcs_cli_test_support::git::ok_ord_in_process(
                        ord,
                        &["save", "-m", "exported save"],
                    );
                    fs::write(ord.work().join("imported.txt"), b"imported\n").unwrap();
                    let add = git(ord, ["add", "imported.txt"]);
                    assert!(add.status.success(), "{add:?}");
                    let commit = git(ord, ["commit", "-q", "-m", "observed git commit"]);
                    assert!(commit.status.success(), "{commit:?}");
                    pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["git", "sync"]);
                })
            })
            .instantiate(name)
    }

    #[allow(clippy::disallowed_methods)]
    fn move_git_away(ord: &OrdHarness) {
        fs::rename(ord.work().join(".git"), ord.dir().join("git-away")).unwrap();
    }

    fn observed_commit(ord: &OrdHarness) -> (usize, ObjectId) {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        let records = index.read_all_records().unwrap();
        for (op, stored) in index.ops().iter().zip(&records) {
            let record = stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            let Some(sync_id) = record.outputs.get(1) else {
                continue;
            };
            let Ok(sync) = GitSyncRecord::decode(&repo.store().get(sync_id).unwrap()) else {
                continue;
            };
            for commit_id in &sync.commits {
                let commit =
                    GitCommitRecord::decode(&repo.store().get(commit_id).unwrap()).unwrap();
                if commit.origin == Origin::Observed {
                    return (op.position, commit_id.clone());
                }
            }
        }
        panic!("no observed Git commit record");
    }

    #[test]
    fn verify_passes_offline_after_git_is_removed() {
        let ord = mixed_git_history("git-verify-offline-pass");
        let online = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&online).starts_with("verified "), "{online:?}");

        move_git_away(&ord);
        let offline = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&offline).starts_with("verified "), "{offline:?}");
        assert_eq!(stdout(&online), stdout(&offline));
    }

    #[test]
    fn verify_without_git_fails_at_the_first_operation_naming_a_missing_bridge_object() {
        let ord = mixed_git_history("git-verify-missing-object");
        let (position, commit_id) = observed_commit(&ord);
        {
            let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
            let path = repo.store().object_path(&commit_id);
            assert!(path.is_file(), "{path:?}");
            fs::remove_file(path).unwrap();
        }
        move_git_away(&ord);

        let out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["verify"]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let err = stderr(&out);
        assert!(
            err.contains(&format!("verification failed at operation {position}:")),
            "{err}"
        );
        assert!(
            err.contains(&format!("missing object {}", commit_id.render())),
            "{err}"
        );
    }

    #[test]
    fn verify_passes_after_shallow_import_with_mapped_ancestor() {
        let ord = OrdHarness::shared("git-verify-shallow-mapped-ancestor");
        init_git_on_branch(&ord, "main");
        fs::write(ord.work().join("file.txt"), b"base\n").unwrap();
        git_ok(&ord, &["add", "file.txt"]);
        git_ok(&ord, &["commit", "-q", "-m", "base commit"]);
        let base_sha = git_ok(&ord, &["rev-parse", "HEAD"]);

        fs::write(ord.work().join("file.txt"), b"tip\n").unwrap();
        git_ok(&ord, &["add", "file.txt"]);
        git_ok(&ord, &["commit", "-q", "-m", "tip commit"]);
        let tip_sha = git_ok(&ord, &["rev-parse", "HEAD"]);

        // Another branch points to the shallow parent, and the tip is marked shallow.
        git_ok(&ord, &["branch", "base", &base_sha]);
        fs::write(
            ord.work().join(".git").join("shallow"),
            format!("{tip_sha}\n"),
        )
        .unwrap();

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);

        // Confirm the shallow commit's GitCommitRecord explicitly recorded `base_sha` as a boundary parent.
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        let mut found_boundary = false;
        for stored in index.read_all_records().unwrap() {
            let record = stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            let Some(sync_id) = record.outputs.get(1) else {
                continue;
            };
            let Ok(sync) = GitSyncRecord::decode(&repo.store().get(sync_id).unwrap()) else {
                continue;
            };
            for commit_id in &sync.commits {
                let commit =
                    GitCommitRecord::decode(&repo.store().get(commit_id).unwrap()).unwrap();
                if hex::encode(commit.id.bytes()) == tip_sha {
                    let boundaries: Vec<String> = commit
                        .boundary_parents()
                        .iter()
                        .map(|id| hex::encode(id.bytes()))
                        .collect();
                    assert_eq!(boundaries, vec![base_sha.clone()]);
                    found_boundary = true;
                }
            }
        }
        drop(index);
        drop(repo);
        assert!(
            found_boundary,
            "expected shallow commit record for {tip_sha}"
        );

        let online = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&online).starts_with("verified "), "{online:?}");
        move_git_away(&ord);
        let offline = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&offline).starts_with("verified "), "{offline:?}");
    }

    #[test]
    fn verify_passes_after_tips_only_reexport_and_preserves_git_commit_id() {
        let ord = OrdHarness::shared("git-verify-tips-only-reexport");
        init_git_on_branch(&ord, "main");
        fs::write(ord.work().join("file.txt"), b"base\n").unwrap();
        git_ok(&ord, &["add", "file.txt"]);
        git_ok(&ord, &["commit", "-q", "-m", "base commit"]);
        let base_sha = git_ok(&ord, &["rev-parse", "HEAD"]);

        fs::write(ord.work().join("file.txt"), b"tip\n").unwrap();
        git_ok(&ord, &["add", "file.txt"]);
        git_ok(&ord, &["commit", "-q", "-m", "tip commit"]);
        let tip_sha = git_ok(&ord, &["rev-parse", "HEAD"]);

        // Initial colocated init uses tips_only, importing only `tip_sha` with `base_sha` as a boundary parent.
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);

        // Now import an older branch pointing to `base_sha` so `base_sha` becomes mapped.
        git_ok(&ord, &["branch", "older", &base_sha]);
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);

        // Advance `main` with a new save, then prune the loose `tip_sha` commit object in Git.
        fs::write(ord.work().join("file.txt"), b"next\n").unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "next commit"]);
        let tip_obj_path = ord
            .work()
            .join(".git")
            .join("objects")
            .join(&tip_sha[..2])
            .join(&tip_sha[2..]);
        assert!(
            tip_obj_path.is_file(),
            "expected loose object at {tip_obj_path:?}"
        );
        fs::remove_file(&tip_obj_path).unwrap();

        // Undo the save so the bridge re-exports `tip_sha` with its exact original body and boundary_parents.
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["undo"]);
        let restored_sha = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        assert_eq!(
            restored_sha, tip_sha,
            "re-export must preserve original Git commit ID"
        );

        let online = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&online).starts_with("verified "), "{online:?}");
        move_git_away(&ord);
        let offline = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&offline).starts_with("verified "), "{offline:?}");
    }

    static COMPACTED_GIT_HISTORY: OnceLock<RepoTemplate> = OnceLock::new();

    fn compacted_git_history(name: &str) -> OrdHarness {
        COMPACTED_GIT_HISTORY
            .get_or_init(|| {
                RepoTemplate::cached("cli-git-verify-compacted", |ord| {
                    init_git(ord, "false");
                    pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["init"]);
                    fs::write(ord.work().join("first.txt"), b"first\n").unwrap();
                    pqvcs_cli_test_support::git::ok_ord_in_process(
                        ord,
                        &["save", "-m", "first save"],
                    );
                    fs::write(ord.work().join("second.txt"), b"second\n").unwrap();
                    pqvcs_cli_test_support::git::ok_ord_in_process(
                        ord,
                        &["save", "-m", "second save"],
                    );
                    pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["git", "sync"]);
                    fs::write(ord.work().join("third.txt"), b"third\n").unwrap();
                    pqvcs_cli_test_support::git::ok_ord_in_process(
                        ord,
                        &["save", "-m", "third save"],
                    );
                    pqvcs_cli_test_support::git::ok_ord_in_process(
                        ord,
                        &["op", "abandon", "--keep", "1"],
                    );
                })
            })
            .instantiate(name)
    }

    fn tamper_checkpoint_commit(
        ord: &OrdHarness,
        mutate: impl FnOnce(&mut GitCommitRecord),
    ) -> ObjectId {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let oplog_path = repo.dir().join("oplog");
        let (raw_log, _) = OpLogFile::open(&oplog_path).unwrap();
        let all_stored = raw_log.read_all().unwrap();
        let first_stored = all_stored.first().expect("checkpoint op");
        let mut checkpoint_rec = first_stored
            .to_signed::<LocalOperationRecord>()
            .unwrap()
            .decode_record()
            .unwrap();
        assert_eq!(checkpoint_rec.operation_type, op_type::CHECKPOINT);

        let blob_id = checkpoint_rec
            .outputs
            .get(1)
            .expect("checkpoint state blob output")
            .clone();
        let mut state =
            OpCheckpointState::decode_stored_blob(&repo.store().get(&blob_id).unwrap()).unwrap();
        assert!(
            state.git_commit_records.len() >= 2,
            "expected at least 2 checkpointed git commit records, got {}",
            state.git_commit_records.len()
        );

        let target_slot = state
            .git_commit_records
            .last_mut()
            .expect("last checkpointed commit");
        let mut commit = GitCommitRecord::decode(&repo.store().get(target_slot).unwrap()).unwrap();
        mutate(&mut commit);

        let new_commit_id = repo
            .with_store_batch(|batch| batch.put(&commit.encode().unwrap()).map_err(Into::into))
            .unwrap();
        *target_slot = new_commit_id.clone();

        let new_blob_bytes = state.to_blob().unwrap().encode().unwrap();
        let new_blob_id = repo
            .with_store_batch(|batch| batch.put(&new_blob_bytes).map_err(Into::into))
            .unwrap();
        if let Some(slot) = checkpoint_rec.outputs.get_mut(1) {
            *slot = new_blob_id;
        }

        let alg = default_composite_algorithm();
        let (secret, _) = KeyStore::file(ord.key_dir())
            .load_or_create(device_entry_name(alg), repo.config().profile)
            .unwrap();
        let key = secret.key_pair().unwrap();
        let signed = SignedRecord::sign(&checkpoint_rec, &key, repo.config().profile).unwrap();
        let new_checkpoint_stored = StoredRecord::from_signed(&signed);
        let surviving = all_stored.get(1..).unwrap_or(&[]);

        drop(raw_log);
        OpLogFile::compact_with_checkpoint(&oplog_path, &new_checkpoint_stored, surviving).unwrap();
        for cache_name in ["op-index", "git-mapping"] {
            let path = repo.dir().join(cache_name);
            if path.exists() {
                fs::remove_file(path).unwrap();
            }
        }
        new_commit_id
    }

    #[test]
    fn verify_passes_on_unmodified_compacted_checkpoint() {
        let ord = compacted_git_history("git-verify-checkpoint-pass");
        let online = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&online).starts_with("verified "), "{online:?}");

        move_git_away(&ord);
        let offline = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&offline).starts_with("verified "), "{offline:?}");
    }

    #[test]
    fn verify_fails_at_op_0_when_checkpoint_commit_has_body_hash_mismatch() {
        let ord = compacted_git_history("git-verify-checkpoint-body-hash");
        let tampered_id = tamper_checkpoint_commit(&ord, |commit| {
            commit.body.extend_from_slice(b"\ntampered\n");
        });

        let out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["verify"]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let err = stderr(&out);
        assert!(err.contains("verification failed at operation 0:"), "{err}");
        assert!(
            err.contains(&format!(
                "git commit record {} has a Git_ID that doesn't match its body",
                tampered_id.render()
            )),
            "{err}"
        );
    }

    #[test]
    fn verify_fails_at_op_0_when_checkpoint_commit_has_parent_mismatch() {
        let ord = compacted_git_history("git-verify-checkpoint-parent-mismatch");
        let tampered_id = tamper_checkpoint_commit(&ord, |commit| {
            let body_str = String::from_utf8(commit.body.clone()).unwrap();
            let mut removed = false;
            let mut new_body = String::with_capacity(body_str.len());
            for line in body_str.split_inclusive('\n') {
                if !removed && line.starts_with("parent ") {
                    removed = true;
                    continue;
                }
                new_body.push_str(line);
            }
            assert!(
                removed,
                "expected a parent line in commit body:\n{body_str}"
            );
            commit.body = new_body.into_bytes();
            commit.id = git_object_id(commit.id.format(), GitObjectType::Commit, &commit.body);
        });

        let out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["verify"]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let err = stderr(&out);
        assert!(err.contains("verification failed at operation 0:"), "{err}");
        assert!(
            err.contains(&format!(
                "git commit record {} has mapped parents that aren't the revision's parents in order",
                tampered_id.render()
            )),
            "{err}"
        );
    }

    #[test]
    fn verify_fails_at_op_0_when_checkpoint_commit_has_invalid_ord_change_header() {
        let ord = compacted_git_history("git-verify-checkpoint-ord-change");
        let tampered_id = tamper_checkpoint_commit(&ord, |commit| {
            let body_str = String::from_utf8(commit.body.clone()).unwrap();
            let mut replaced = false;
            let mut new_body = String::with_capacity(body_str.len());
            for line in body_str.split_inclusive('\n') {
                if !replaced && let Some(rest) = line.strip_prefix("ord-change ") {
                    let alt_a = ChangeId([0xaa; ChangeId::LEN]).render();
                    let alt_b = ChangeId([0xbb; ChangeId::LEN]).render();
                    let bogus = if rest.trim() == alt_a { alt_b } else { alt_a };
                    new_body.push_str("ord-change ");
                    new_body.push_str(&bogus);
                    new_body.push('\n');
                    replaced = true;
                    continue;
                }
                new_body.push_str(line);
            }
            assert!(
                replaced,
                "expected an ord-change header in commit body:\n{body_str}"
            );
            commit.body = new_body.into_bytes();
            commit.id = git_object_id(commit.id.format(), GitObjectType::Commit, &commit.body);
        });

        let out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["verify"]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let err = stderr(&out);
        assert!(err.contains("verification failed at operation 0:"), "{err}");
        assert!(
            err.contains(&format!(
                "git commit record {} has an ord-change header that doesn't match its revision's Change_ID",
                tampered_id.render()
            )),
            "{err}"
        );
    }
}
