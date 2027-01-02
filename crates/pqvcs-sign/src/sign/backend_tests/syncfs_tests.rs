//! Unit and regression tests for two-phase Linux `syncfs(2)` batching,
//! `ENOSYS`/`EPERM` bounded-parallel fallbacks, multi-mount `st_dev` grouping,
//! Phase 1 error cleanup, and `PublicationUncertain` fault injection in
//! `sign_batch` and `publish_tlog_outcomes`.

#[cfg(target_os = "linux")]
pub(in crate::sign) mod hook {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::io;
    use std::path::{Path, PathBuf};

    use crate::sign::sync::SyncPhase;

    #[derive(Debug, Clone, Default)]
    pub(in crate::sign) struct Snapshot {
        pub(in crate::sign) phase1_calls: usize,
        pub(in crate::sign) phase2_calls: usize,
        pub(in crate::sign) phase1_devs: Vec<u64>,
        pub(in crate::sign) phase2_devs: Vec<u64>,
        pub(in crate::sign) fallback_file_syncs: usize,
        pub(in crate::sign) fallback_dir_syncs: usize,
    }

    #[derive(Default)]
    struct State {
        snapshot: Snapshot,
        fail_phase_errno: HashMap<SyncPhase, i32>,
        fail_phase_dev_errno: HashMap<(SyncPhase, u64), i32>,
        dev_overrides: HashMap<PathBuf, u64>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    pub(in crate::sign) fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    pub(in crate::sign) fn snapshot() -> Snapshot {
        STATE.with(|s| s.borrow().snapshot.clone())
    }

    pub(in crate::sign) fn fail_phase(phase: SyncPhase, errno: i32) {
        STATE.with(|s| {
            s.borrow_mut().fail_phase_errno.insert(phase, errno);
        });
    }

    pub(in crate::sign) fn fail_phase_dev(phase: SyncPhase, dev: u64, errno: i32) {
        STATE.with(|s| {
            s.borrow_mut()
                .fail_phase_dev_errno
                .insert((phase, dev), errno);
        });
    }

    pub(in crate::sign) fn set_dev_override(dir: impl Into<PathBuf>, dev: u64) {
        STATE.with(|s| {
            s.borrow_mut().dev_overrides.insert(dir.into(), dev);
        });
    }

    pub(in crate::sign) fn override_dev(dir: &Path) -> Option<u64> {
        STATE.with(|s| s.borrow().dev_overrides.get(dir).copied())
    }

    pub(in crate::sign) fn before_syncfs(
        phase: SyncPhase,
        dev: u64,
        _path: &Path,
    ) -> io::Result<()> {
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            match phase {
                SyncPhase::Phase1 => {
                    st.snapshot.phase1_calls += 1;
                    st.snapshot.phase1_devs.push(dev);
                }
                SyncPhase::Phase2 => {
                    st.snapshot.phase2_calls += 1;
                    st.snapshot.phase2_devs.push(dev);
                }
            }
            if let Some(&errno) = st.fail_phase_dev_errno.get(&(phase, dev)) {
                return Err(io::Error::from_raw_os_error(errno));
            }
            if let Some(&errno) = st.fail_phase_errno.get(&phase) {
                return Err(io::Error::from_raw_os_error(errno));
            }
            Ok(())
        })
    }

    pub(in crate::sign) fn record_fallback_file_syncs(count: usize) {
        STATE.with(|s| {
            s.borrow_mut().snapshot.fallback_file_syncs += count;
        });
    }

    pub(in crate::sign) fn record_fallback_dir_syncs(count: usize) {
        STATE.with(|s| {
            s.borrow_mut().snapshot.fallback_dir_syncs += count;
        });
    }
}

#[cfg(target_os = "linux")]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::path::{Path, PathBuf};

    use pqvcs_kernel::artifact::{read_signature_file, verify_artifact, VerifyOptions};
    use pqvcs_kernel::crypto::{KeyPair, Profile};

    use super::hook;
    use crate::error::ToolError;
    use crate::output::{BatchOut, OutputMode};
    use crate::regular_file::open_regular_file;
    use crate::sign::backend_tests::{args, fail_next_dir_sync_for_test, DirSyncFault};
    use crate::sign::sync::{SyncPhase, LINUX_SYNCFS_THRESHOLD};
    use crate::sign::tlog_batch::{
        publish_tlog_outcomes, TlogPublishTarget, TlogSubmissionOutcome,
    };
    use crate::sign::{name_bytes, sign_with_env_and_mode, SignArgs, SIGNATURE_SUFFIX};
    use crate::tlog::VerifiedTlogProof;

    struct HookResetGuard;
    impl Drop for HookResetGuard {
        fn drop(&mut self) {
            hook::reset();
        }
    }

    fn fresh_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pqvcs-sign-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn dummy_tlog_outcome(
        idx: u64,
        log_key_id: pqvcs_kernel::crypto::KeyId,
    ) -> TlogSubmissionOutcome {
        Ok(crate::tlog::SubmittedTlogProof {
            proof_json: format!(r#"{{"index":{idx},"origin":"test"}}"#),
            proof_value: None,
            verified: VerifiedTlogProof {
                origin: "test".to_owned(),
                log_index: idx,
                tree_size: idx + 1,
                integrated_time_ms: 1_700_000_000_000,
                checkpoint_time_ms: 1_700_000_000_010,
                root_hash_hex: "00".repeat(48),
                log_key_id,
            },
        })
    }

    fn verify_all_signatures(key: &KeyPair, files: &[PathBuf], out_dir: Option<&Path>) {
        let pins = [key.key_id()];
        for input in files {
            let file_name = input.file_name().unwrap();
            let mut sig_name = OsString::from(file_name);
            sig_name.push(SIGNATURE_SUFFIX);
            let sig_path = match out_dir {
                Some(d) => d.join(sig_name),
                None => input.parent().unwrap().join(sig_name),
            };
            let sig_bytes =
                read_signature_file(&mut open_regular_file(&sig_path).unwrap()).unwrap();
            let expected_name = name_bytes(file_name);
            let opts = VerifyOptions {
                pins: &pins,
                profile: None,
                digest_pin: None,
                expected_name: &expected_name,
                expected_repo: None,
                expected_revision: None,
                expected_tag: None,
                expected_run: None,
            };
            verify_artifact(
                &sig_bytes,
                &mut std::io::BufReader::new(open_regular_file(input).unwrap()),
                &opts,
            )
            .unwrap();
        }
    }

    #[test]
    fn sign_batch_uses_two_phase_syncfs_across_single_and_multiple_dirs() {
        assert_eq!(LINUX_SYNCFS_THRESHOLD, 2);
        let dir = fresh_dir("syncfs-barriers");
        let out_dir = dir.join("shared-out");
        let sub_a = dir.join("sub-a");
        let sub_b = dir.join("sub-b");
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&sub_a).unwrap();
        fs::create_dir_all(&sub_b).unwrap();

        let (key, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
        let secret_text = secret.to_text().unwrap().as_str().to_owned();
        let env = |name: &str| {
            (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text))
        };

        let files: Vec<PathBuf> = (0..4usize)
            .map(|i| {
                let parent = if i < 2 { &sub_a } else { &sub_b };
                let p = parent.join(format!("item-{i}.bin"));
                fs::write(&p, format!("payload-{i}")).unwrap();
                p
            })
            .collect();

        // Single shared --out-dir: exactly 1 Phase 1 syncfs + 1 Phase 2 syncfs.
        hook::reset();
        let _guard = HookResetGuard;
        let shared_args = SignArgs {
            files: files.clone(),
            out_dir: Some(out_dir.clone()),
            ..args(false)
        };
        sign_with_env_and_mode(&shared_args, env, OutputMode::QUIET).unwrap();
        let snap = hook::snapshot();
        assert_eq!(snap.phase1_calls, 1, "expected 1 Phase 1 syncfs: {snap:?}");
        assert_eq!(snap.phase2_calls, 1, "expected 1 Phase 2 syncfs: {snap:?}");
        assert_eq!(snap.fallback_file_syncs, 0);
        assert_eq!(snap.fallback_dir_syncs, 0);
        verify_all_signatures(&key, &files, Some(&out_dir));
        assert_eq!(fs::read_dir(&out_dir).unwrap().count(), files.len());

        // Multiple output directories on the same mount: still 1 Phase 1 + 1 Phase 2.
        hook::reset();
        let multi_dir_args = SignArgs {
            files: files.clone(),
            ..args(false)
        };
        sign_with_env_and_mode(&multi_dir_args, env, OutputMode::QUIET).unwrap();
        let snap = hook::snapshot();
        assert_eq!(snap.phase1_calls, 1, "expected 1 Phase 1 syncfs: {snap:?}");
        assert_eq!(snap.phase2_calls, 1, "expected 1 Phase 2 syncfs: {snap:?}");
        assert_eq!(snap.fallback_file_syncs, 0);
        assert_eq!(snap.fallback_dir_syncs, 0);
        verify_all_signatures(&key, &files, None);
        assert_eq!(fs::read_dir(&sub_a).unwrap().count(), 4);
        assert_eq!(fs::read_dir(&sub_b).unwrap().count(), 4);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sign_batch_falls_back_to_parallel_syncs_on_enosys_and_eperm() {
        let (key, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
        let secret_text = secret.to_text().unwrap().as_str().to_owned();
        let env = |name: &str| {
            (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text))
        };

        for (label, errno) in [
            ("enosys", rustix::io::Errno::NOSYS.raw_os_error()),
            ("eperm", rustix::io::Errno::PERM.raw_os_error()),
        ] {
            // Phase 1 unsupported -> bounded-parallel sync_all + Phase 2 bounded-parallel sync_dir.
            let dir = fresh_dir(&format!("syncfs-p1-fallback-{label}"));
            let sub_a = dir.join("a");
            let sub_b = dir.join("b");
            fs::create_dir_all(&sub_a).unwrap();
            fs::create_dir_all(&sub_b).unwrap();
            let files = vec![
                sub_a.join("f1.bin"),
                sub_a.join("f2.bin"),
                sub_b.join("f3.bin"),
                sub_b.join("f4.bin"),
            ];
            for (i, f) in files.iter().enumerate() {
                fs::write(f, format!("data-{i}")).unwrap();
            }

            hook::reset();
            let _guard = HookResetGuard;
            hook::fail_phase(SyncPhase::Phase1, errno);
            let sign_args = SignArgs {
                files: files.clone(),
                ..args(false)
            };
            sign_with_env_and_mode(&sign_args, env, OutputMode::QUIET).unwrap();
            let snap = hook::snapshot();
            assert_eq!(snap.phase1_calls, 1);
            assert_eq!(
                snap.phase2_calls, 0,
                "Phase 2 should skip syncfs after Phase 1 {label}"
            );
            assert_eq!(snap.fallback_file_syncs, files.len());
            assert_eq!(snap.fallback_dir_syncs, 2);
            verify_all_signatures(&key, &files, None);
            assert_eq!(fs::read_dir(&sub_a).unwrap().count(), 4);
            assert_eq!(fs::read_dir(&sub_b).unwrap().count(), 4);
            fs::remove_dir_all(&dir).unwrap();

            // Phase 2 unsupported -> Phase 1 syncfs succeeds, Phase 2 falls back to sync_dir.
            let dir = fresh_dir(&format!("syncfs-p2-fallback-{label}"));
            let sub_a = dir.join("a");
            let sub_b = dir.join("b");
            fs::create_dir_all(&sub_a).unwrap();
            fs::create_dir_all(&sub_b).unwrap();
            let files = vec![
                sub_a.join("f1.bin"),
                sub_b.join("f2.bin"),
                sub_b.join("f3.bin"),
            ];
            for (i, f) in files.iter().enumerate() {
                fs::write(f, format!("data-{i}")).unwrap();
            }

            hook::reset();
            hook::fail_phase(SyncPhase::Phase2, errno);
            let sign_args = SignArgs {
                files: files.clone(),
                ..args(false)
            };
            sign_with_env_and_mode(&sign_args, env, OutputMode::QUIET).unwrap();
            let snap = hook::snapshot();
            assert_eq!(snap.phase1_calls, 1);
            assert_eq!(snap.phase2_calls, 1);
            assert_eq!(snap.fallback_file_syncs, 0);
            assert_eq!(snap.fallback_dir_syncs, 2);
            verify_all_signatures(&key, &files, None);
            assert_eq!(fs::read_dir(&sub_a).unwrap().count(), 2);
            assert_eq!(fs::read_dir(&sub_b).unwrap().count(), 4);
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn sign_batch_phase1_io_error_cleans_up_all_staged_temps_before_placement() {
        let dir = fresh_dir("syncfs-p1-eio");
        let (_key, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        let secret_text = secret.to_text().unwrap().as_str().to_owned();
        let files: Vec<PathBuf> = (0..3usize)
            .map(|i| {
                let p = dir.join(format!("item-{i}.bin"));
                fs::write(&p, format!("payload-{i}")).unwrap();
                p
            })
            .collect();

        hook::reset();
        let _guard = HookResetGuard;
        hook::fail_phase(SyncPhase::Phase1, rustix::io::Errno::IO.raw_os_error());
        let sign_args = SignArgs {
            files: files.clone(),
            ..args(false)
        };
        let err = sign_with_env_and_mode(
            &sign_args,
            |name| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
            OutputMode::JSON,
        )
        .unwrap_err();
        match err {
            ToolError::BatchSign {
                failed,
                source,
                signed,
                uncertain,
                not_signed,
            } => {
                assert_eq!(failed, files[0]);
                assert!(matches!(*source, ToolError::Io { .. }), "{source:?}");
                assert!(signed.is_empty(), "nothing should be placed: {signed:?}");
                assert!(
                    uncertain.is_empty(),
                    "nothing should be uncertain: {uncertain:?}"
                );
                assert_eq!(not_signed, files);
            }
            other => panic!("expected BatchSign Io error, got {other:?}"),
        }
        let snap = hook::snapshot();
        assert_eq!(snap.phase1_calls, 1);
        assert_eq!(snap.phase2_calls, 0);
        // Only the 3 input files should remain: no .pqsig and no .tmp files.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), files.len());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sign_batch_multi_mount_grouping_and_partial_phase2_failure() {
        let dir = fresh_dir("syncfs-multimount");
        let dir_a1 = dir.join("mount-a-1");
        let dir_a2 = dir.join("mount-a-2");
        let dir_b = dir.join("mount-b");
        fs::create_dir_all(&dir_a1).unwrap();
        fs::create_dir_all(&dir_a2).unwrap();
        fs::create_dir_all(&dir_b).unwrap();

        let (key, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
        let secret_text = secret.to_text().unwrap().as_str().to_owned();
        let env = |name: &str| {
            (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text))
        };

        let a1 = dir_a1.join("a1.bin");
        let a2 = dir_a2.join("a2.bin");
        let b1 = dir_b.join("b1.bin");
        let b2 = dir_b.join("b2.bin");
        fs::write(&a1, b"a1").unwrap();
        fs::write(&a2, b"a2").unwrap();
        fs::write(&b1, b"b1").unwrap();
        fs::write(&b2, b"b2").unwrap();

        // Two virtual mounts: dir_a1 & dir_a2 -> dev 101; dir_b -> dev 202.
        hook::reset();
        let _guard = HookResetGuard;
        hook::set_dev_override(&dir_a1, 101);
        hook::set_dev_override(&dir_a2, 101);
        hook::set_dev_override(&dir_b, 202);

        let files = vec![a1.clone(), a2.clone(), b1.clone(), b2.clone()];
        let sign_args = SignArgs {
            files: files.clone(),
            ..args(false)
        };
        sign_with_env_and_mode(&sign_args, env, OutputMode::QUIET).unwrap();
        let snap = hook::snapshot();
        assert_eq!(snap.phase1_devs, vec![101, 202]);
        assert_eq!(snap.phase2_devs, vec![101, 202]);
        verify_all_signatures(&key, &files, None);

        // Now fail Phase 2 ONLY on mount 202: mount 101 outputs must be signed,
        // while ONLY mount 202 outputs are marked uncertain.
        hook::reset();
        hook::set_dev_override(&dir_a1, 101);
        hook::set_dev_override(&dir_a2, 101);
        hook::set_dev_override(&dir_b, 202);
        hook::fail_phase_dev(SyncPhase::Phase2, 202, rustix::io::Errno::IO.raw_os_error());

        let force_args = SignArgs {
            files: files.clone(),
            ..args(true)
        };
        let err = sign_with_env_and_mode(&force_args, env, OutputMode::JSON).unwrap_err();
        match err {
            ToolError::BatchSign {
                failed,
                source,
                signed,
                uncertain,
                not_signed,
            } => {
                assert_eq!(failed, b1);
                assert!(
                    matches!(
                        *source,
                        ToolError::PublicationUncertain { ref path, .. }
                            if path == &dir_b.join("b1.bin.pqsig")
                    ),
                    "{source:?}"
                );
                assert_eq!(signed, vec![a1.clone(), a2.clone()]);
                assert_eq!(uncertain, vec![b1.clone(), b2.clone()]);
                assert!(not_signed.is_empty(), "{not_signed:?}");
            }
            other => panic!("expected partial PublicationUncertain, got {other:?}"),
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn publish_tlog_outcomes_uses_two_phase_syncfs_and_handles_fallbacks_and_faults() {
        let dir = fresh_dir("tlog-syncfs");
        let sub_a = dir.join("a");
        let sub_b = dir.join("b");
        fs::create_dir_all(&sub_a).unwrap();
        fs::create_dir_all(&sub_b).unwrap();
        let canon_a = fs::canonicalize(&sub_a).unwrap();
        let canon_b = fs::canonicalize(&sub_b).unwrap();

        let sigs = [
            sub_a.join("f1.pqsig"),
            sub_a.join("f2.pqsig"),
            sub_b.join("f3.pqsig"),
        ];
        let targets = || {
            vec![
                TlogPublishTarget {
                    sig_path: &sigs[0],
                    dir: &sub_a,
                    canonical_dir: &canon_a,
                },
                TlogPublishTarget {
                    sig_path: &sigs[1],
                    dir: &sub_a,
                    canonical_dir: &canon_a,
                },
                TlogPublishTarget {
                    sig_path: &sigs[2],
                    dir: &sub_b,
                    canonical_dir: &canon_b,
                },
            ]
        };

        let key_id = KeyPair::generate(Profile::Default).unwrap().key_id();
        let make_outcomes = || {
            vec![
                dummy_tlog_outcome(0, key_id),
                dummy_tlog_outcome(1, key_id),
                dummy_tlog_outcome(2, key_id),
            ]
        };

        // 1. Happy path across two directories on the same mount -> 1 Phase 1 + 1 Phase 2.
        hook::reset();
        let _guard = HookResetGuard;
        let mut out = BatchOut::default();
        publish_tlog_outcomes(targets(), make_outcomes(), OutputMode::QUIET, &mut out).unwrap();
        let snap = hook::snapshot();
        assert_eq!(snap.phase1_calls, 1);
        assert_eq!(snap.phase2_calls, 1);
        assert_eq!(snap.fallback_file_syncs, 0);
        assert_eq!(snap.fallback_dir_syncs, 0);
        for (i, sig) in sigs.iter().enumerate() {
            let proof_path = crate::tlog::default_tlog_proof_path(sig);
            let content = fs::read_to_string(&proof_path).unwrap();
            assert_eq!(content, format!("{{\"index\":{i},\"origin\":\"test\"}}\n"));
            fs::remove_file(&proof_path).unwrap();
        }
        assert_eq!(fs::read_dir(&sub_a).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&sub_b).unwrap().count(), 0);

        // 2. ENOSYS & EPERM fallback to bounded-parallel sync_all + sync_dir.
        for errno in [
            rustix::io::Errno::NOSYS.raw_os_error(),
            rustix::io::Errno::PERM.raw_os_error(),
        ] {
            hook::reset();
            hook::fail_phase(SyncPhase::Phase1, errno);
            let mut out = BatchOut::default();
            publish_tlog_outcomes(targets(), make_outcomes(), OutputMode::QUIET, &mut out).unwrap();
            let snap = hook::snapshot();
            assert_eq!(snap.phase1_calls, 1);
            assert_eq!(snap.phase2_calls, 0);
            assert_eq!(snap.fallback_file_syncs, 3);
            assert_eq!(snap.fallback_dir_syncs, 2);
            for sig in &sigs {
                let proof_path = crate::tlog::default_tlog_proof_path(sig);
                assert!(proof_path.is_file());
                fs::remove_file(&proof_path).unwrap();
            }
            assert_eq!(fs::read_dir(&sub_a).unwrap().count(), 0);
            assert_eq!(fs::read_dir(&sub_b).unwrap().count(), 0);
        }

        // 3. Phase 1 non-unsupported error cleans up all staged temp files before rename.
        hook::reset();
        hook::fail_phase(SyncPhase::Phase1, rustix::io::Errno::IO.raw_os_error());
        let mut out = BatchOut::default();
        let err = publish_tlog_outcomes(targets(), make_outcomes(), OutputMode::QUIET, &mut out)
            .unwrap_err();
        assert!(matches!(err, ToolError::Io { .. }), "{err:?}");
        assert_eq!(fs::read_dir(&sub_a).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&sub_b).unwrap().count(), 0);

        // 4. Multi-mount grouping -> 2 Phase 1 + 2 Phase 2 syncfs calls.
        hook::reset();
        hook::set_dev_override(&sub_a, 301);
        hook::set_dev_override(&sub_b, 302);
        let mut out = BatchOut::default();
        publish_tlog_outcomes(targets(), make_outcomes(), OutputMode::QUIET, &mut out).unwrap();
        let snap = hook::snapshot();
        assert_eq!(snap.phase1_devs, vec![301, 302]);
        assert_eq!(snap.phase2_devs, vec![301, 302]);
        for sig in &sigs {
            fs::remove_file(crate::tlog::default_tlog_proof_path(sig)).unwrap();
        }

        // 5. Deterministic DIR_SYNC_FAULTS -> PublicationUncertain.
        for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
            hook::reset();
            fail_next_dir_sync_for_test(&sub_b, fault);
            let mut out = BatchOut::default();
            let err =
                publish_tlog_outcomes(targets(), make_outcomes(), OutputMode::QUIET, &mut out)
                    .unwrap_err();
            let expected_proof = crate::tlog::default_tlog_proof_path(&sigs[2]);
            assert!(
                matches!(
                    err,
                    ToolError::PublicationUncertain { ref path, .. } if path == &expected_proof
                ),
                "{err:?}"
            );
            for sig in &sigs {
                let proof_path = crate::tlog::default_tlog_proof_path(sig);
                assert!(proof_path.is_file());
                fs::remove_file(&proof_path).unwrap();
            }
        }

        fs::remove_dir_all(&dir).unwrap();
    }
}
