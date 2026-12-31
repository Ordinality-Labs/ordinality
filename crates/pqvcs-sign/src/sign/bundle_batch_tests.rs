//! Unit and regression tests for parallel `.pqbundle` batch signing,
//! pipelined transparency log embedding, two-phase `syncfs(2)` durability,
//! `ENOSYS`/`EPERM` fallbacks, no-clobber / `--force`, and failure cleanup.

use std::ffi::OsString;
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use pqvcs_kernel::artifact::{verify_artifact, VerifyOptions};
use pqvcs_kernel::crypto::{KeyPair, Profile};
#[cfg(target_os = "linux")]
use pqvcs_kernel::error::ArtifactError;

use crate::bundle::{read_bundle_file, BundleContent, BUNDLE_SUFFIX};
use crate::error::ToolError;
use crate::output::OutputMode;
use crate::regular_file::open_regular_file;
use crate::sign::backend_tests::args;
#[cfg(target_os = "linux")]
use crate::sign::backend_tests::syncfs_tests::hook;
#[cfg(unix)]
use crate::sign::backend_tests::{fail_next_dir_sync_for_test, DirSyncFault};
use crate::sign::bundle::sign_bundles;
#[cfg(any(unix, feature = "https-transport"))]
use crate::sign::sign_with_env_and_mode;
#[cfg(target_os = "linux")]
use crate::sign::sync::SyncPhase;
use crate::sign::{name_bytes, plan, SignArgs};

fn fresh_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-bundle-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn bundle_args(files: Vec<PathBuf>, out_dir: Option<PathBuf>, force: bool) -> SignArgs {
    SignArgs {
        files,
        out_dir,
        bundle: true,
        ..args(force)
    }
}

fn bundle_path_for(input: &Path, out_dir: Option<&Path>) -> PathBuf {
    let mut name = OsString::from(input.file_name().unwrap());
    name.push(BUNDLE_SUFFIX);
    match out_dir {
        Some(d) => d.join(name),
        None => input.parent().unwrap().join(name),
    }
}

fn verify_all_bundles(
    key: &KeyPair,
    files: &[PathBuf],
    out_dir: Option<&Path>,
    expect_tlog_proof: bool,
) {
    let pins = [key.key_id()];
    for input in files {
        let bpath = bundle_path_for(input, out_dir);
        assert!(bpath.is_file(), "missing bundle {}", bpath.display());
        let parsed = read_bundle_file(&bpath).unwrap();
        if expect_tlog_proof {
            assert!(
                parsed.verification_material.tlog_proof.is_some(),
                "expected embedded tlog_proof in {}",
                bpath.display()
            );
        } else {
            assert!(
                parsed.verification_material.tlog_proof.is_none(),
                "unexpected tlog_proof in {}",
                bpath.display()
            );
        }
        let BundleContent::Signature(sig_bytes) = parsed.content else {
            panic!("expected signature bundle in {}", bpath.display());
        };
        let expected_name = name_bytes(input.file_name().unwrap());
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
            &mut BufReader::new(open_regular_file(input).unwrap()),
            &opts,
        )
        .unwrap();
    }
}

#[cfg(target_os = "linux")]
struct HookResetGuard;

#[cfg(target_os = "linux")]
impl Drop for HookResetGuard {
    fn drop(&mut self) {
        hook::reset();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn bundle_batch_uses_two_phase_syncfs_and_single_file_stays_direct() {
    let dir = fresh_dir("syncfs-barriers");
    let out_dir = dir.join("shared-out");
    let sub_a = dir.join("sub-a");
    let sub_b = dir.join("sub-b");
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&sub_a).unwrap();
    fs::create_dir_all(&sub_b).unwrap();

    let (key, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();
    let env =
        |name: &str| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text));

    let files: Vec<PathBuf> = (0..6usize)
        .map(|i| {
            let parent = if i < 3 { &sub_a } else { &sub_b };
            let p = parent.join(format!("item-{i}.bin"));
            fs::write(&p, vec![u8::try_from(i).unwrap(); 2048]).unwrap();
            p
        })
        .collect();

    // Single-file path stays direct (0 syncfs calls).
    hook::reset();
    let _guard = HookResetGuard;
    let single_out = dir.join("single-out");
    fs::create_dir_all(&single_out).unwrap();
    let single_args = bundle_args(vec![files[0].clone()], Some(single_out.clone()), false);
    sign_with_env_and_mode(&single_args, env, OutputMode::QUIET).unwrap();
    let snap = hook::snapshot();
    assert_eq!(snap.phase1_calls, 0);
    assert_eq!(snap.phase2_calls, 0);
    verify_all_bundles(&key, &files[..1], Some(&single_out), false);
    assert_eq!(fs::read_dir(&single_out).unwrap().count(), 1);

    // Multi-file shared --out-dir: 1 Phase 1 + 1 Phase 2 syncfs.
    hook::reset();
    let shared_args = bundle_args(files.clone(), Some(out_dir.clone()), false);
    sign_with_env_and_mode(&shared_args, env, OutputMode::QUIET).unwrap();
    let snap = hook::snapshot();
    assert_eq!(snap.phase1_calls, 1, "expected 1 Phase 1 syncfs: {snap:?}");
    assert_eq!(snap.phase2_calls, 1, "expected 1 Phase 2 syncfs: {snap:?}");
    assert_eq!(snap.fallback_file_syncs, 0);
    assert_eq!(snap.fallback_dir_syncs, 0);
    verify_all_bundles(&key, &files, Some(&out_dir), false);
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), files.len());

    // Multi-file across multiple dirs on same mount: 1 Phase 1 + 1 Phase 2 syncfs.
    hook::reset();
    let multi_dir_args = bundle_args(files.clone(), None, false);
    sign_with_env_and_mode(&multi_dir_args, env, OutputMode::QUIET).unwrap();
    let snap = hook::snapshot();
    assert_eq!(snap.phase1_calls, 1);
    assert_eq!(snap.phase2_calls, 1);
    assert_eq!(snap.fallback_file_syncs, 0);
    assert_eq!(snap.fallback_dir_syncs, 0);
    verify_all_bundles(&key, &files, None, false);
    assert_eq!(fs::read_dir(&sub_a).unwrap().count(), 6);
    assert_eq!(fs::read_dir(&sub_b).unwrap().count(), 6);

    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn bundle_batch_falls_back_to_parallel_syncs_on_enosys_and_eperm() {
    let (key, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();
    let env =
        |name: &str| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text));

    for (label, errno) in [
        ("enosys", rustix::io::Errno::NOSYS.raw_os_error()),
        ("eperm", rustix::io::Errno::PERM.raw_os_error()),
    ] {
        // Phase 1 unsupported -> bounded-parallel sync_all + Phase 2 sync_dir.
        let dir = fresh_dir(&format!("p1-fallback-{label}"));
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
            fs::write(f, format!("bundle-data-{i}")).unwrap();
        }

        hook::reset();
        let _guard = HookResetGuard;
        hook::fail_phase(SyncPhase::Phase1, errno);
        sign_with_env_and_mode(
            &bundle_args(files.clone(), None, false),
            env,
            OutputMode::QUIET,
        )
        .unwrap();
        let snap = hook::snapshot();
        assert_eq!(snap.phase1_calls, 1);
        assert_eq!(snap.phase2_calls, 0);
        assert_eq!(snap.fallback_file_syncs, files.len());
        assert_eq!(snap.fallback_dir_syncs, 2);
        verify_all_bundles(&key, &files, None, false);
        assert_eq!(fs::read_dir(&sub_a).unwrap().count(), 4);
        assert_eq!(fs::read_dir(&sub_b).unwrap().count(), 4);
        fs::remove_dir_all(&dir).unwrap();

        // Phase 2 unsupported -> Phase 1 syncfs succeeds, Phase 2 falls back to sync_dir.
        let dir = fresh_dir(&format!("p2-fallback-{label}"));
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
            fs::write(f, format!("bundle-data-{i}")).unwrap();
        }

        hook::reset();
        hook::fail_phase(SyncPhase::Phase2, errno);
        sign_with_env_and_mode(
            &bundle_args(files.clone(), None, false),
            env,
            OutputMode::QUIET,
        )
        .unwrap();
        let snap = hook::snapshot();
        assert_eq!(snap.phase1_calls, 1);
        assert_eq!(snap.phase2_calls, 1);
        assert_eq!(snap.fallback_file_syncs, 0);
        assert_eq!(snap.fallback_dir_syncs, 2);
        verify_all_bundles(&key, &files, None, false);
        assert_eq!(fs::read_dir(&sub_a).unwrap().count(), 2);
        assert_eq!(fs::read_dir(&sub_b).unwrap().count(), 4);
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn bundle_batch_phase1_io_error_cleans_up_staged_temps() {
    let dir = fresh_dir("p1-eio");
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
    let err = sign_with_env_and_mode(
        &bundle_args(files.clone(), None, false),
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
            assert!(signed.is_empty());
            assert!(uncertain.is_empty());
            assert_eq!(not_signed, files);
        }
        other => panic!("expected BatchSign Io error, got {other:?}"),
    }
    assert_eq!(fs::read_dir(&dir).unwrap().count(), files.len());
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn bundle_batch_dir_sync_fault_reports_publication_uncertain() {
    let (_key, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();
    let env =
        |name: &str| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text));

    for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
        let dir = fresh_dir(&format!("dir-sync-fault-{fault:?}"));
        let a = dir.join("a.bin");
        let b = dir.join("b.bin");
        fs::write(&a, b"alpha").unwrap();
        fs::write(&b, b"beta").unwrap();

        fail_next_dir_sync_for_test(&dir, fault);
        let err = sign_with_env_and_mode(
            &bundle_args(vec![a.clone(), b.clone()], None, false),
            env,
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
                assert_eq!(failed, a);
                assert!(
                    matches!(
                        *source,
                        ToolError::PublicationUncertain { ref path, .. }
                            if path == &dir.join("a.bin.pqbundle")
                    ),
                    "{source:?}"
                );
                assert!(signed.is_empty());
                assert_eq!(uncertain, vec![a.clone(), b.clone()]);
                assert!(not_signed.is_empty());
            }
            other => panic!("expected BatchSign PublicationUncertain, got {other:?}"),
        }
        assert!(dir.join("a.bin.pqbundle").is_file());
        assert!(dir.join("b.bin.pqbundle").is_file());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 4);
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn bundle_batch_no_clobber_race_and_force_overwrite_leave_no_temps() {
    let dir = fresh_dir("noclobber-force");
    let (key, _) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let a = dir.join("a.bin");
    let b = dir.join("b.bin");
    let c = dir.join("c.bin");
    fs::write(&a, b"alpha").unwrap();
    fs::write(&b, b"beta").unwrap();
    fs::write(&c, b"charlie").unwrap();

    // Stage an OutputExists race on b.bin.pqbundle after plan() and before place_staged().
    let sign_args = bundle_args(vec![a.clone(), b.clone(), c.clone()], None, false);
    let plans = plan(&sign_args, &[5, 4, 7]).unwrap();
    let existing_b = dir.join("b.bin.pqbundle");
    fs::write(&existing_b, b"someone else's bundle").unwrap();

    let err = sign_bundles(&plans, None, &key, &sign_args, None, OutputMode::JSON).unwrap_err();
    match err {
        ToolError::BatchSign {
            failed,
            source,
            signed,
            uncertain,
            not_signed,
        } => {
            assert_eq!(failed, b);
            assert!(
                matches!(*source, ToolError::OutputExists(ref p) if p == &existing_b),
                "{source:?}"
            );
            assert_eq!(signed, vec![a.clone()]);
            assert!(uncertain.is_empty());
            assert_eq!(not_signed, vec![b.clone(), c.clone()]);
        }
        other => panic!("expected BatchSign OutputExists, got {other:?}"),
    }
    assert!(dir.join("a.bin.pqbundle").is_file());
    assert_eq!(fs::read(&existing_b).unwrap(), b"someone else's bundle");
    assert!(!dir.join("c.bin.pqbundle").exists());
    // 3 inputs + a.bin.pqbundle + existing b.bin.pqbundle = 5 files (zero temp files).
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 5);

    // With --force, all three bundles are written cleanly and overwrite existing_b.
    let force_args = bundle_args(vec![a.clone(), b.clone(), c.clone()], None, true);
    let force_plans = plan(&force_args, &[5, 4, 7]).unwrap();
    sign_bundles(
        &force_plans,
        None,
        &key,
        &force_args,
        None,
        OutputMode::QUIET,
    )
    .unwrap();
    verify_all_bundles(&key, &[a, b, c], None, false);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 6);
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn bundle_batch_mid_staging_failure_cleans_later_temps() {
    let dir = fresh_dir("mid-staging-fail");
    let (_key, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();
    let a = dir.join("a");
    let b = dir.join("b");
    let c = dir.join("c");
    let d = dir.join("d");
    fs::write(&a, b"alpha").unwrap();
    std::os::unix::fs::symlink("/proc/sys/kernel/random/uuid", &b).unwrap();
    fs::write(&c, b"charlie").unwrap();
    fs::write(&d, b"delta").unwrap();

    let err = sign_with_env_and_mode(
        &bundle_args(
            vec![a.clone(), b.clone(), c.clone(), d.clone()],
            None,
            false,
        ),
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
            assert_eq!(failed, b);
            assert!(
                matches!(*source, ToolError::Verify(ArtifactError::DigestMismatch)),
                "{source:?}"
            );
            assert_eq!(signed, vec![a.clone()]);
            assert!(uncertain.is_empty());
            assert_eq!(not_signed, vec![b.clone(), c.clone(), d.clone()]);
        }
        other => panic!("expected BatchSign DigestMismatch, got {other:?}"),
    }
    assert!(dir.join("a.pqbundle").is_file());
    assert!(!dir.join("b.pqbundle").exists());
    assert!(!dir.join("c.pqbundle").exists());
    assert!(!dir.join("d.pqbundle").exists());
    // 4 inputs + 1 placed bundle = 5 entries (zero temp files).
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 5);
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(feature = "https-transport")]
#[test]
fn bundle_batch_with_tlog_url_embeds_verified_tlog_proofs() {
    use crate::sign::backend_tests::tlog_rollback_tests::TestTlogServer;

    let dir = fresh_dir("tlog-pipelined");
    let ca_dir = fresh_dir("tlog-pipelined-ca");
    let srv = TestTlogServer::start(&ca_dir);

    let (key, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();
    let files: Vec<PathBuf> = (0..6usize)
        .map(|i| {
            let p = dir.join(format!("artifact-{i}.bin"));
            fs::write(&p, format!("tlog-bundle-payload-{i}")).unwrap();
            p
        })
        .collect();

    let sign_args = SignArgs {
        files: files.clone(),
        bundle: true,
        tlog_url: Some(srv.url.clone()),
        ca_bundle: srv.ca_bundle.clone(),
        ..args(false)
    };
    sign_with_env_and_mode(
        &sign_args,
        |name| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
        OutputMode::QUIET,
    )
    .unwrap();

    verify_all_bundles(&key, &files, None, true);
    // 6 inputs + 6 .pqbundle files = 12 entries (no sidecar .tlog.json, no temp files).
    assert_eq!(fs::read_dir(&dir).unwrap().count(), files.len() * 2);

    drop(srv);
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&ca_dir).unwrap();
}
