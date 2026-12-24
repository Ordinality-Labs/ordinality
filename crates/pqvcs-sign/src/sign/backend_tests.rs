use pqvcs_kernel::artifact::read_signature_file;

use super::*;

fn args(force: bool) -> SignArgs {
    SignArgs {
        files: Vec::new(),
        out_dir: None,
        hash: HashArg::Sha384,
        name: None,
        repo: None,
        revision: None,
        tag: None,
        run: None,
        force,
        key_file: None,
        profile: None,
    }
}

/// A `.pqsig` that appears after the existence check (step 2) and before
/// the move is never replaced without `--force` (Requirement 8.5); the
/// race is staged by calling step 3 on a plan whose output now exists.
#[test]
fn a_signature_created_after_the_check_is_left_untouched() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-race-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let input = dir.join("app");
    fs::write(&input, b"app").unwrap();
    let out = dir.join("app.pqsig");
    let p = Plan {
        input: &input,
        name: b"app".to_vec(),
        dir: dir.clone(),
        out: out.clone(),
    };
    let (key, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    fs::write(&out, b"someone else's file").unwrap();

    let err = sign_one(&p, &key, &args(false)).unwrap_err();
    assert!(
        matches!(err, ToolError::OutputExists(ref o) if o == &out),
        "{err:?}"
    );
    assert_eq!(fs::read(&out).unwrap(), b"someone else's file");
    let left: Vec<_> = fs::read_dir(&dir).unwrap().collect();
    assert_eq!(left.len(), 2, "{left:?}");

    // With --force the move replaces it.
    sign_one(&p, &key, &args(true)).unwrap();
    assert_ne!(fs::read(&out).unwrap(), b"someone else's file");
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DirSyncFault {
    Open,
    Flush,
}

#[cfg(unix)]
thread_local! {
    static DIR_SYNC_FAULTS: std::cell::RefCell<std::collections::VecDeque<(PathBuf, DirSyncFault)>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[cfg(unix)]
fn fail_next_dir_sync_for_test(dir: impl Into<PathBuf>, fault: DirSyncFault) {
    DIR_SYNC_FAULTS.with(|faults| faults.borrow_mut().push_back((dir.into(), fault)));
}

#[cfg(unix)]
pub(super) fn take_dir_sync_fault(dir: &Path) -> Option<DirSyncFault> {
    DIR_SYNC_FAULTS.with(|faults| {
        let mut faults = faults.borrow_mut();
        let index = faults.iter().position(|(target, _)| target == dir)?;
        faults.remove(index).map(|(_, fault)| fault)
    })
}

/// Directory-open and directory-flush failures are injected only after a
/// hard link or rename has succeeded. The output is therefore present,
/// the result is uncertain rather than success or clean failure, and a
/// no-force retry refuses to replace it. These are simulated operating
/// system failures in disposable directories, not physical power-loss
/// evidence.
#[cfg(unix)]
#[test]
fn directory_sync_failure_after_publication_is_uncertain() {
    let (key, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    for force in [false, true] {
        for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
            let dir = std::env::temp_dir().join(format!(
                "pqvcs-sign-publish-uncertain-{}-{force}-{:?}",
                std::process::id(),
                fault
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let input = dir.join("app");
            fs::write(&input, b"app").unwrap();
            let out = dir.join("app.pqsig");
            let p = Plan {
                input: &input,
                name: b"app".to_vec(),
                dir: dir.clone(),
                out: out.clone(),
            };
            fail_next_dir_sync_for_test(&dir, fault);

            let err = sign_one(&p, &key, &args(force)).unwrap_err();
            match err {
                ToolError::PublicationUncertain { path, source } => {
                    assert_eq!(path, out);
                    assert!(
                        source.to_string().contains("injected directory"),
                        "{source}"
                    );
                }
                other => panic!("{other:?}"),
            }
            assert!(
                out.is_file(),
                "publication happened before the flush failed"
            );
            assert_eq!(
                fs::read_dir(&dir).unwrap().count(),
                2,
                "no temporary file left"
            );

            let retry = sign_one(&p, &key, &args(false)).unwrap_err();
            assert!(
                matches!(retry, ToolError::OutputExists(ref o) if o == &out),
                "{retry:?}"
            );
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_hard_link_failure_is_no_hard_links() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-no-hard-links-{}", std::process::id()));
    let tmp_dir = Path::new("/dev/shm").join(format!(
        "pqvcs-sign-no-hard-links-tmp-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(&tmp_dir).unwrap();
    let input = dir.join("app");
    fs::write(&input, b"app").unwrap();
    let out = dir.join("app.pqsig");
    let p = Plan {
        input: &input,
        name: b"app".to_vec(),
        dir: dir.clone(),
        out: out.clone(),
    };
    let (key, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let args = args(false);
    let mut input_file = open_regular_file(p.input).unwrap();
    let (digest, length) =
        ArtifactDigest::of_reader(args.hash.into(), &mut BufReader::new(&mut input_file)).unwrap();
    let bytes = SignatureFile::sign(
        &key,
        digest,
        length,
        Claims::new(0).with_name(p.name.clone()),
    )
    .unwrap()
    .encode()
    .unwrap();

    // write_and_place accepts the temp file as a parameter. Putting it on
    // a different filesystem makes the link fail deterministically with
    // EXDEV while the output directory stays writable.
    let tmp = tmp_dir.join("signature-tmp");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .unwrap();
    let err = write_and_place(&p, &key, &args, &bytes, &tmp, file, &mut input_file).unwrap_err();
    assert!(
        matches!(err, ToolError::NoHardLinks(ref o) if o == &out),
        "{err:?}"
    );
    assert!(!out.exists());
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&tmp_dir).unwrap();
}

#[test]
fn batch_sign_shared_out_dir_produces_valid_signatures() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-batch-shared-{}", std::process::id()));
    let out_dir = dir.join("sigs");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&out_dir).unwrap();

    let (key, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();
    let mut files = Vec::new();
    for idx in 0..8usize {
        let path = dir.join(format!("artifact-{idx:02}.bin"));
        fs::write(&path, vec![u8::try_from(idx).unwrap(); 4096]).unwrap();
        files.push(path);
    }

    let sign_args = SignArgs {
        files: files.clone(),
        out_dir: Some(out_dir.clone()),
        ..args(false)
    };
    let selected = sign_with_env_and_mode(
        &sign_args,
        |name| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
        OutputMode::Quiet,
    )
    .unwrap();
    assert_eq!(selected.pair.key_id(), key.key_id());

    let pins = [key.key_id()];
    for input in &files {
        let file_name = input.file_name().unwrap();
        let mut sig_name = OsString::from(file_name);
        sig_name.push(SIGNATURE_SUFFIX);
        let sig_path = out_dir.join(sig_name);
        let sig_bytes = read_signature_file(&mut open_regular_file(&sig_path).unwrap()).unwrap();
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
            &mut BufReader::new(open_regular_file(input).unwrap()),
            &opts,
        )
        .unwrap();
    }
    assert_eq!(
        fs::read_dir(&out_dir).unwrap().count(),
        files.len(),
        "no temporary files left in shared out_dir"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn mid_batch_staging_failure_cleans_up_later_staged_temps() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-batch-midfail-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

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

    let sign_args = SignArgs {
        files: vec![a.clone(), b.clone(), c.clone(), d.clone()],
        ..args(false)
    };
    let err = sign_with_env_and_mode(
        &sign_args,
        |name| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
        OutputMode::Json,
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
            assert!(uncertain.is_empty(), "{uncertain:?}");
            assert_eq!(not_signed, vec![b.clone(), c.clone(), d.clone()]);
        }
        other => panic!("{other:?}"),
    }

    assert!(dir.join("a.pqsig").is_file());
    assert!(!dir.join("b.pqsig").exists());
    assert!(!dir.join("c.pqsig").exists());
    assert!(!dir.join("d.pqsig").exists());
    let left: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        left.len(),
        5,
        "only a, b, c, d, and a.pqsig should remain (no .tmp-* files): {left:?}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn batch_directory_sync_failure_marks_all_dir_files_uncertain() {
    let (_key, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();

    for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-sign-batch-sync-uncertain-{}-{:?}",
            std::process::id(),
            fault
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a");
        let b = dir.join("b");
        fs::write(&a, b"alpha").unwrap();
        fs::write(&b, b"beta").unwrap();

        fail_next_dir_sync_for_test(&dir, fault);
        let sign_args = SignArgs {
            files: vec![a.clone(), b.clone()],
            ..args(false)
        };
        let err = sign_with_env_and_mode(
            &sign_args,
            |name| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
            OutputMode::Json,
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
                            if path == &dir.join("a.pqsig")
                    ),
                    "{source:?}"
                );
                assert!(signed.is_empty(), "{signed:?}");
                assert_eq!(uncertain, vec![a.clone(), b.clone()]);
                assert!(not_signed.is_empty(), "{not_signed:?}");
            }
            other => panic!("{other:?}"),
        }
        assert!(dir.join("a.pqsig").is_file());
        assert!(dir.join("b.pqsig").is_file());
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            4,
            "no temporary files left"
        );

        // Also verify Human/Quiet mode returns PublicationUncertain directly.
        let _ = fs::remove_file(dir.join("a.pqsig"));
        let _ = fs::remove_file(dir.join("b.pqsig"));
        fail_next_dir_sync_for_test(&dir, fault);
        let err = sign_with_env_and_mode(
            &sign_args,
            |name| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
            OutputMode::Quiet,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ToolError::PublicationUncertain { ref path, .. }
                    if path == &dir.join("a.pqsig")
            ),
            "{err:?}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
