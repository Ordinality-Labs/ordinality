#[cfg(unix)]
mod unix_ssh_tag_signing {
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::{Path, PathBuf};

    use pqvcs_cli_core::ops::test_support::TestDir;
    use pqvcs_cli_core::CliError;
    use pqvcs_cli_git::git::tag::{sign_git_tag_body, GitTagSigningConfig};

    struct RemoveFileGuard(PathBuf);

    impl Drop for RemoveFileGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn write_executable_script(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    fn ssh_config(program: &Path) -> GitTagSigningConfig {
        GitTagSigningConfig {
            gpg_format: "ssh".to_owned(),
            ssh_program: Some(program.to_string_lossy().into_owned()),
            signing_key: Some("fake-key.pub".to_owned()),
            ..GitTagSigningConfig::default()
        }
    }

    #[test]
    fn ssh_tag_signing_uses_private_dir_and_payload_and_cleans_up_on_success() {
        let work = TestDir::new();
        let report = work.0.join("report.txt");
        let signer = work.0.join("fake-ssh-keygen.sh");
        let script = format!(
            "#!/bin/sh\n\
             set -eu\n\
             payload=\"\"\n\
             for arg in \"$@\"; do payload=\"$arg\"; done\n\
             dir=$(dirname \"$payload\")\n\
             dir_mode=$(LC_ALL=C ls -ld \"$dir\" | awk '{{print substr($1, 1, 10)}}')\n\
             file_mode=$(LC_ALL=C ls -ld \"$payload\" | awk '{{print substr($1, 1, 10)}}')\n\
             printf '%s\\n%s\\n%s\\n' \"$payload\" \"$dir_mode\" \"$file_mode\" > '{}'\n\
             printf '%s\\n' '-----BEGIN SSH SIGNATURE-----' 'fake-sig' '-----END SSH SIGNATURE-----' > \"${{payload}}.sig\"\n",
            report.display()
        );
        write_executable_script(&signer, &script);

        let unsigned = b"object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v0.1.0\ntagger Test <test@ordinality.dev> 1700000000 +0000\n\nrelease\n";
        let signed = sign_git_tag_body(&ssh_config(&signer), unsigned).unwrap();

        assert!(signed.starts_with(unsigned));
        assert!(String::from_utf8_lossy(&signed).contains("-----BEGIN SSH SIGNATURE-----"));

        let report_text = fs::read_to_string(&report).unwrap();
        let mut lines = report_text.lines();
        let payload_path = PathBuf::from(lines.next().unwrap());
        let dir_mode = lines.next().unwrap();
        let file_mode = lines.next().unwrap();

        let parent_dir = payload_path.parent().unwrap();
        let tmp_root = std::env::temp_dir();
        assert_ne!(
            parent_dir,
            tmp_root.as_path(),
            "payload must be created inside a private subdirectory, not directly in TMPDIR"
        );
        assert_eq!(parent_dir.parent().unwrap(), tmp_root.as_path());
        assert_eq!(payload_path.file_name().unwrap(), "payload");
        assert_eq!(dir_mode, "drwx------", "private temp dir must be 0o700");
        assert_eq!(file_mode, "-rw-------", "payload file must be 0o600");
        assert!(
            !payload_path.exists(),
            "payload file must be removed after signing"
        );
        assert!(
            !parent_dir.exists(),
            "private temp dir must be removed after signing"
        );
    }

    #[test]
    fn ssh_tag_signing_ignores_precreated_predictable_symlink() {
        let work = TestDir::new();
        let canary = work.0.join("canary.txt");
        fs::write(&canary, b"ORIGINAL_CANARY_CONTENT").unwrap();

        let predictable =
            std::env::temp_dir().join(format!("ord-tag-sign-{}-0", std::process::id()));
        let _ = fs::remove_file(&predictable);
        symlink(&canary, &predictable).unwrap();
        let _cleanup = RemoveFileGuard(predictable.clone());

        let signer = work.0.join("fake-ssh-keygen.sh");
        write_executable_script(
            &signer,
            "#!/bin/sh\n\
             set -eu\n\
             payload=\"\"\n\
             for arg in \"$@\"; do payload=\"$arg\"; done\n\
             printf '%s\\n' '-----BEGIN SSH SIGNATURE-----' 'ok' '-----END SSH SIGNATURE-----' > \"${payload}.sig\"\n",
        );

        let unsigned = b"object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v0.1.0\ntagger Test <test@ordinality.dev> 1700000000 +0000\n\nt1\n";
        let signed = sign_git_tag_body(&ssh_config(&signer), unsigned).unwrap();
        assert!(String::from_utf8_lossy(&signed).contains("-----BEGIN SSH SIGNATURE-----"));
        assert_eq!(
            fs::read(&canary).unwrap(),
            b"ORIGINAL_CANARY_CONTENT",
            "pre-created predictable symlink target must not be overwritten"
        );
        assert!(
            fs::symlink_metadata(&predictable).is_ok(),
            "unrelated pre-created symlink must be left untouched"
        );
    }

    #[test]
    fn ssh_tag_signing_cleans_up_temp_dir_on_signer_failure() {
        let work = TestDir::new();
        let report = work.0.join("failed-report.txt");
        let signer = work.0.join("failing-ssh-keygen.sh");
        let script = format!(
            "#!/bin/sh\n\
             set -eu\n\
             payload=\"\"\n\
             for arg in \"$@\"; do payload=\"$arg\"; done\n\
             printf '%s\\n' \"$payload\" > '{}'\n\
             printf 'partial-sig' > \"${{payload}}.sig\"\n\
             printf 'simulated signer failure\\n' >&2\n\
             exit 1\n",
            report.display()
        );
        write_executable_script(&signer, &script);

        let unsigned = b"object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v0.1.0\ntagger Test <test@ordinality.dev> 1700000000 +0000\n\nfail\n";
        let err = sign_git_tag_body(&ssh_config(&signer), unsigned).unwrap_err();
        match err {
            CliError::Git { status, stderr, .. } => {
                assert_eq!(status, Some(1));
                assert!(stderr.contains("simulated signer failure"));
            }
            other => panic!("expected CliError::Git, got {other:?}"),
        }

        let payload_path = PathBuf::from(fs::read_to_string(&report).unwrap().trim());
        let parent_dir = payload_path.parent().unwrap();
        assert!(!payload_path.exists(), "payload must be removed on failure");
        assert!(
            !parent_dir.join("payload.sig").exists(),
            "partial signature must be removed on failure"
        );
        assert!(
            !parent_dir.exists(),
            "private temp dir must be removed on failure"
        );
    }
}

mod tag_import_batching {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use pqvcs_cli_core::ops::test_support::{fixture, init, Fixture};
    use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, EnvGuard};
    use pqvcs_cli_git::git::binary::Git;
    use pqvcs_cli_git::git::colocate;
    use pqvcs_cli_git::git::config;
    use pqvcs_cli_git::git::import::{import, prepare_import};
    use pqvcs_cli_git::git::mapping;
    use pqvcs_cli_git::git::refs;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::error::KernelError;
    use pqvcs_kernel::hash::ObjectId;
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel::tag::Tag;

    struct CountingStore<'a, S: ObjectStore> {
        inner: &'a S,
        put_batch_calls: AtomicUsize,
        put_batch_tag_items: AtomicUsize,
        get_batch_calls: AtomicUsize,
        missing_id: Option<ObjectId>,
    }

    impl<'a, S: ObjectStore> CountingStore<'a, S> {
        fn new(inner: &'a S) -> Self {
            Self {
                inner,
                put_batch_calls: AtomicUsize::new(0),
                put_batch_tag_items: AtomicUsize::new(0),
                get_batch_calls: AtomicUsize::new(0),
                missing_id: None,
            }
        }

        fn with_missing(inner: &'a S, missing_id: ObjectId) -> Self {
            Self {
                missing_id: Some(missing_id),
                ..Self::new(inner)
            }
        }
    }

    impl<S: ObjectStore> ObjectStore for CountingStore<'_, S> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            if self.missing_id.as_ref() == Some(id) {
                return Err(KernelError::NotFound(id.clone()));
            }
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            if self.missing_id.as_ref() == Some(id) {
                return Ok(false);
            }
            self.inner.contains(id)
        }

        fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
            self.put_batch_calls.fetch_add(1, Ordering::Relaxed);
            let tag_count = encoded
                .iter()
                .filter(|bytes| Tag::decode(bytes).is_ok())
                .count();
            self.put_batch_tag_items
                .fetch_add(tag_count, Ordering::Relaxed);
            self.inner.put_batch(encoded)
        }

        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
            self.get_batch_calls.fetch_add(1, Ordering::Relaxed);
            if let Some(missing) = &self.missing_id
                && ids.contains(&missing)
            {
                return Err(KernelError::NotFound(missing.clone()));
            }
            self.inner.get_batch(ids)
        }
    }

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@ordinality.dev")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@ordinality.dev")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn setup_colocated_repo() -> (Fixture, EnvGuard, PathBuf) {
        let mut f = fixture();
        let root = f.repo.root().to_path_buf();
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, &root);
        git(&root, &["init", "-q", "-b", "main"]);
        git(&root, &["config", "user.name", "Tester"]);
        git(&root, &["config", "user.email", "tester@ordinality.dev"]);

        fs::write(root.join("file.txt"), b"one\n").unwrap();
        git(&root, &["add", "file.txt"]);
        git(&root, &["commit", "-qm", "first"]);

        init(&mut f);
        colocate::colocate(&f.repo).unwrap();
        import(&f.repo, &mut f.idx, &f.device).unwrap();
        (f, env, root)
    }

    fn tag_object_map(view: &pqvcs_kernel::history::View) -> BTreeMap<Vec<u8>, ObjectId> {
        view.tag_objects().iter().cloned().collect()
    }

    #[test]
    fn prepare_import_batches_annotated_tags_into_caller_store_and_handles_reuse_update_removal() {
        let (mut f, _env, root) = setup_colocated_repo();

        git(&root, &["tag", "-a", "v1", "-m", "release v1"]);
        git(&root, &["tag", "-a", "v2", "-m", "release v2"]);
        git(&root, &["tag", "-a", "v3", "-m", "release v3"]);
        git(&root, &["tag", "-a", "v4", "-m", "release v4"]);

        let mapping_v1 = mapping::load(&f.repo, &f.idx).unwrap();
        let git_bin = Git::find(&root).unwrap();
        let cfg = config::read(&git_bin, &f.repo).unwrap();
        let state_v1 = refs::read_state(git_bin.git_dir(), &cfg, &git_bin).unwrap();

        let batch = f.repo.store().batch();
        let counting = CountingStore::new(&batch);
        let prepared = prepare_import(
            &f.repo,
            &counting,
            &f.idx,
            &mapping_v1,
            &git_bin,
            &cfg,
            &state_v1,
            None,
        )
        .unwrap();

        let tag_objs = tag_object_map(&prepared.view);
        assert_eq!(tag_objs.len(), 4);
        assert!(
            counting.put_batch_calls.load(Ordering::Relaxed) >= 1,
            "annotated tag writes must use put_batch"
        );
        assert_eq!(
            counting.put_batch_tag_items.load(Ordering::Relaxed),
            4,
            "all four new annotated tags must be written via put_batch"
        );

        for (name, id) in &tag_objs {
            assert!(
                batch.contains(id).unwrap(),
                "staged tag object for {} must be visible in batch before finish()",
                String::from_utf8_lossy(name)
            );
            assert!(
                !f.repo.store().contains(id).unwrap(),
                "tag object for {} leaked to repo.store() before batch.finish()",
                String::from_utf8_lossy(name)
            );
            let decoded = Tag::decode(&batch.get(id).unwrap()).unwrap();
            assert!(decoded.git_tag_body.is_some());
        }

        batch.finish().unwrap();
        for id in tag_objs.values() {
            assert!(
                f.repo.store().contains(id).unwrap(),
                "tag object must be durable in repo.store() after batch.finish()"
            );
        }

        // Commit the initial tags via full import so old_view contains v1..v4.
        import(&f.repo, &mut f.idx, &f.device).unwrap();
        let v1_id_before = tag_objs.get(b"v1".as_slice()).unwrap().clone();
        let v2_id_before = tag_objs.get(b"v2".as_slice()).unwrap().clone();

        // Advance HEAD, keep v1 unchanged (reuse), update v2 (annotated update),
        // convert v3 to lightweight (removal from tag_objects), and delete v4 (removal).
        fs::write(root.join("file.txt"), b"two\n").unwrap();
        git(&root, &["add", "file.txt"]);
        git(&root, &["commit", "-qm", "second"]);
        git(&root, &["tag", "-af", "v2", "-m", "updated v2"]);
        git(&root, &["tag", "-f", "v3"]);
        git(&root, &["tag", "-d", "v4"]);

        let mapping_v2 = mapping::load(&f.repo, &f.idx).unwrap();
        let state_v2 = refs::read_state(git_bin.git_dir(), &cfg, &git_bin).unwrap();

        let batch2 = f.repo.store().batch();
        let counting2 = CountingStore::new(&batch2);
        let prepared2 = prepare_import(
            &f.repo,
            &counting2,
            &f.idx,
            &mapping_v2,
            &git_bin,
            &cfg,
            &state_v2,
            None,
        )
        .unwrap();

        let tag_objs2 = tag_object_map(&prepared2.view);
        assert!(
            counting2.get_batch_calls.load(Ordering::Relaxed) >= 1,
            "existing tag objects must be prefetched via get_batch"
        );
        assert_eq!(
            counting2.put_batch_tag_items.load(Ordering::Relaxed),
            1,
            "only the updated annotated tag v2 should be written via put_batch"
        );
        assert_eq!(
            tag_objs2.get(b"v1".as_slice()),
            Some(&v1_id_before),
            "unchanged annotated tag v1 must be reused"
        );
        let v2_id_after = tag_objs2.get(b"v2".as_slice()).unwrap();
        assert_ne!(
            v2_id_after, &v2_id_before,
            "updated annotated tag v2 must produce a new tag object id"
        );
        assert!(
            batch2.contains(v2_id_after).unwrap(),
            "updated tag v2 must be staged in batch2 before finish()"
        );
        assert!(
            !f.repo.store().contains(v2_id_after).unwrap(),
            "updated tag v2 leaked to repo.store() before batch2.finish()"
        );
        assert!(
            !tag_objs2.contains_key(b"v3".as_slice()),
            "lightweight tag v3 must be removed from tag_objects"
        );
        assert!(
            prepared2.view.tags().iter().any(|(name, _)| name == b"v3"),
            "lightweight tag v3 must remain in view.tags()"
        );
        assert!(
            !tag_objs2.contains_key(b"v4".as_slice()),
            "deleted tag v4 must be removed from tag_objects"
        );
        assert!(
            !prepared2.view.tags().iter().any(|(name, _)| name == b"v4"),
            "deleted tag v4 must be removed from view.tags()"
        );

        batch2.finish().unwrap();
        let updated_v2 = Tag::decode(&f.repo.store().get(v2_id_after).unwrap()).unwrap();
        assert_eq!(updated_v2.message, b"updated v2\n");
    }

    #[test]
    fn prepare_import_falls_back_to_per_tag_get_when_get_batch_errors_on_missing_tag() {
        let (mut f, _env, root) = setup_colocated_repo();

        git(&root, &["tag", "-a", "v1", "-m", "keep v1"]);
        git(&root, &["tag", "-a", "v2", "-m", "missing v2"]);
        import(&f.repo, &mut f.idx, &f.device).unwrap();

        let view_id = f.idx.current_view().unwrap();
        let old_view =
            pqvcs_kernel::history::View::decode(&f.repo.store().get(view_id).unwrap()).unwrap();
        let old_tag_objs = tag_object_map(&old_view);
        let v1_id = old_tag_objs.get(b"v1".as_slice()).unwrap().clone();
        let v2_id = old_tag_objs.get(b"v2".as_slice()).unwrap().clone();

        let mapping_now = mapping::load(&f.repo, &f.idx).unwrap();
        let git_bin = Git::find(&root).unwrap();
        let cfg = config::read(&git_bin, &f.repo).unwrap();
        let state_now = refs::read_state(git_bin.git_dir(), &cfg, &git_bin).unwrap();

        let batch = f.repo.store().batch();
        let store_with_missing = CountingStore::with_missing(&batch, v2_id.clone());
        let prepared = prepare_import(
            &f.repo,
            &store_with_missing,
            &f.idx,
            &mapping_now,
            &git_bin,
            &cfg,
            &state_now,
            None,
        )
        .unwrap();

        let new_tag_objs = tag_object_map(&prepared.view);
        assert!(
            store_with_missing.get_batch_calls.load(Ordering::Relaxed) >= 1,
            "get_batch should be attempted before falling back to per-tag get"
        );
        assert_eq!(
            new_tag_objs.get(b"v1".as_slice()),
            Some(&v1_id),
            "v1 must be reused via per-tag fallback even when get_batch fails for v2"
        );
        assert_eq!(
            new_tag_objs.get(b"v2".as_slice()),
            Some(&v2_id),
            "missing v2 must be re-imported with the same canonical ObjectId"
        );
        assert_eq!(
            store_with_missing
                .put_batch_tag_items
                .load(Ordering::Relaxed),
            1,
            "only missing v2 should be re-written via put_batch"
        );
    }
}
