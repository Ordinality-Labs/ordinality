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
