//! End-to-end CLI integration tests for:
//! - `ord key backup` and `ord key restore`
//! - `ord hosted status` (credential presence/identity/expiry), `ord hosted logout`,
//!   and `ord hosted unenroll` (default cleanup vs `--keep-credentials`)
//! - `ord doctor` and `ord bugreport` local read-only hosted diagnostics & redaction

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::Path;

use pqvcs_cli_test_support::{ok_output as ok, stderr, stdout, OrdHarness};

fn write_passphrase_file(dir: &Path, name: &str, passphrase: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    fs::write(&p, format!("{passphrase}\n")).expect("write passphrase file");
    p
}

#[test]
fn key_backup_and_restore_recovers_corrupted_device_key_and_preserves_zero_secret_leakage() {
    let h = OrdHarness::new("key-backup-restore-cli");
    ok(h.run_in_process(["init", "--no-git"]));

    // Determine original Key_ID via `ord key list --full --json`.
    let list_before = ok(h.run_in_process(["key", "list", "--full", "--json"]));
    let list_before_str = stdout(&list_before);

    let pass = "correct-horse-battery-staple-99";
    let pass_file = write_passphrase_file(h.dir(), "pass.txt", pass);
    let wrong_pass_file = write_passphrase_file(h.dir(), "wrong-pass.txt", "wrong-passphrase");
    let backup_path = h.dir().join("device.key.bak");

    // 1. Create encrypted backup with `--json`.
    let backup_out = ok(h.run_in_process([
        "key",
        "backup",
        "--output",
        backup_path.to_str().unwrap(),
        "--passphrase-file",
        pass_file.to_str().unwrap(),
        "--json",
    ]));
    let backup_stdout = stdout(&backup_out);
    assert!(backup_stdout.contains("\"schema\":\"pqvcs/key-backup/v1\""));
    assert!(
        !backup_stdout.contains(pass),
        "passphrase leaked in backup stdout"
    );
    assert!(
        !backup_stdout.contains("pqvcs/secretkey"),
        "secret key leaked in backup stdout"
    );

    // Verify encrypted backup file format and 0600 permissions.
    let backup_bytes = fs::read(&backup_path).expect("read backup file");
    let backup_text = String::from_utf8_lossy(&backup_bytes);
    assert!(backup_text.starts_with("schema = pqvcs/key-backup/v1\n"));
    assert!(!backup_text.contains(pass));
    assert!(!backup_text.contains("pqvcs/secretkey"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&backup_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "backup file must be mode 0600");
    }

    // 2. Corrupt the live device key file in the harness key directory.
    let keys_dir = h.key_dir();
    let live_key = pqvcs_cli_test_support::key_store(&h).path(pqvcs_keystore::device_entry_name(
        pqvcs_kernel::crypto::default_composite_algorithm(),
    ));
    let live_key_name = live_key.file_name().unwrap().to_string_lossy().into_owned();
    assert!(live_key.is_file(), "expected live key at {live_key:?}");
    let original_key_bytes = fs::read(&live_key).expect("read live key");
    fs::write(&live_key, b"corrupted-garbage-not-a-valid-key\n").expect("corrupt live key");

    // 3. Wrong passphrase must fail and leave the key dir untouched.
    let bad_restore = h.run_in_process([
        "key",
        "restore",
        backup_path.to_str().unwrap(),
        "--passphrase-file",
        wrong_pass_file.to_str().unwrap(),
    ]);
    assert!(!bad_restore.status.success(), "wrong passphrase must fail");
    let bad_err = stderr(&bad_restore);
    assert!(!bad_err.contains("wrong-passphrase"));
    assert_eq!(
        fs::read(&live_key).unwrap(),
        b"corrupted-garbage-not-a-valid-key\n",
        "failed restore must not touch existing key file"
    );

    // 4. Correct passphrase restores the key and archives the damaged file non-overwritingly.
    let restore_out = ok(h.run_in_process([
        "key",
        "restore",
        backup_path.to_str().unwrap(),
        "--passphrase-file",
        pass_file.to_str().unwrap(),
        "--json",
    ]));
    let restore_stdout = stdout(&restore_out);
    assert!(restore_stdout.contains("\"archive_entry\":"));
    assert!(!restore_stdout.contains(pass));
    assert!(!restore_stdout.contains("pqvcs/secretkey"));

    assert_eq!(
        fs::read(&live_key).unwrap(),
        original_key_bytes,
        "restored key must match original key bytes"
    );
    let archived_prefix = format!("{live_key_name}.");
    let archived_count = fs::read_dir(&keys_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with(&archived_prefix) && !name.ends_with(".durable")
        })
        .count();
    assert_eq!(archived_count, 1, "damaged key must be archived");

    // 5. Restored key has identical Key_ID and can sign new saves.
    let list_after = ok(h.run_in_process(["key", "list", "--full", "--json"]));
    assert_eq!(list_before_str, stdout(&list_after));
    fs::write(h.work().join("hello.txt"), "restored key works\n").unwrap();
    ok(h.run_in_process(["save", "-m", "signed with restored key"]));

    // 6. Fresh harness (new machine) can restore from the backup without an existing key.
    let fresh = OrdHarness::new("key-restore-fresh-machine");
    let fresh_restore = ok(fresh.run_in_process([
        "key",
        "restore",
        backup_path.to_str().unwrap(),
        "--passphrase-file",
        pass_file.to_str().unwrap(),
    ]));
    assert!(stdout(&fresh_restore).contains("restored device key"));
    let fresh_key = pqvcs_cli_test_support::key_store(&fresh).path(
        pqvcs_keystore::device_entry_name(pqvcs_kernel::crypto::default_composite_algorithm()),
    );
    assert_eq!(fs::read(&fresh_key).unwrap(), original_key_bytes);
}

fn enroll_local_repo(h: &OrdHarness) -> String {
    let hex16 = |b: u8| hex::encode([b; 16]);
    let hex48 = |b: u8| hex::encode([b; 48]);
    let base_args = |verb: &str| -> Vec<String> {
        let mut out = vec![
            "hosted".to_owned(),
            verb.to_owned(),
            "--team".to_owned(),
            hex16(1),
            "--authority-journal".to_owned(),
            hex16(2),
            "--target-log".to_owned(),
            hex16(3),
            "--target".to_owned(),
            "refs/heads/main".to_owned(),
            "--trusted-policy-publisher".to_owned(),
            hex48(4),
            "--witness-roster-digest".to_owned(),
            hex48(5),
        ];
        for g in [
            "enrolled-reader",
            "policy-publisher",
            "witness-submitter",
            "evidence-writer",
            "evidence-reader",
            "exporter",
        ] {
            out.push("--grant".to_owned());
            out.push(g.to_owned());
        }
        for t in [
            "policy-distribution",
            "witness-operations",
            "evidence-retention",
        ] {
            out.push("--transfer".to_owned());
            out.push(t.to_owned());
        }
        out.push("--evidence".to_owned());
        out.push("enrollment-metadata".to_owned());
        out.push("--retention-ms".to_owned());
        out.push("86400000".to_owned());
        out.push("--cancellation-export-ms".to_owned());
        out.push("3600000".to_owned());
        out
    };

    let preview = ok(h.run_in_process(base_args("preview")));
    let preview_str = stdout(&preview);
    let digest = preview_str
        .lines()
        .find_map(|l| l.strip_prefix("preview_digest = "))
        .map(str::trim)
        .expect("preview digest in preview output")
        .to_owned();

    let mut enroll = base_args("enroll");
    enroll.push("--approve-digest".to_owned());
    enroll.push(digest.clone());
    ok(h.run_in_process(enroll));
    digest
}

#[test]
fn hosted_status_logout_unenroll_and_doctor_bugreport_hosted_checks() {
    let h = OrdHarness::shared("hosted-auth-diag-cli");
    ok(h.run_in_process(["init", "--no-git"]));
    let _digest = enroll_local_repo(&h);

    let ord_dir = h.work().join(".ord");
    let transport_path = ord_dir.join("hosted-transport");
    let creds_path = ord_dir.join("hosted-credentials.conf");

    let secret_peer = "deadbeefcafebabe00112233445566778899aabbccddeeff0011223344556677";
    let secret_pkcs8 = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02";

    fs::write(
        &transport_path,
        "schema = pqvcs/hosted-transport/v1\n\
         endpoint = 127.0.0.1:8443\n\
         service_identity = appliance.ordinality.local\n\
         credentials_path = hosted-credentials.conf\n",
    )
    .unwrap();
    fs::write(
        &creds_path,
        format!(
            "schema = pqvcs/hosted-client-credentials/v1\n\
             identity = alice@example.com\n\
             expires_at_ms = 4102444800000\n\
             peer_secret_hex = {secret_peer}\n\
             private_key_pkcs8_der_hex = {secret_pkcs8}\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&creds_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 1. `ord hosted status` (text & JSON) shows valid credentials without network calls or secret leakage.
    let status_text = stdout(&ok(h.run_in_process(["hosted", "status"])));
    assert!(status_text.contains("alice@example.com"));
    assert!(status_text.contains("2100-01-01T00:00:00Z"));
    assert!(!status_text.contains(secret_peer));
    assert!(!status_text.contains(secret_pkcs8));

    let status_json = stdout(&ok(h.run_in_process(["hosted", "status", "--json"])));
    assert!(status_json.contains("\"credentials_present\":true"));
    assert!(status_json.contains("\"identity\":\"alice@example.com\""));
    assert!(status_json.contains("\"expired\":false"));
    assert!(!status_json.contains(secret_peer));
    assert!(!status_json.contains(secret_pkcs8));

    // 2. Expired credentials + overly broad permissions (0644 on Unix) flagged by status, doctor, and bugreport.
    fs::write(
        &creds_path,
        format!(
            "schema = pqvcs/hosted-client-credentials/v1\n\
             identity = alice@example.com\n\
             expires_at_ms = 1000000000000\n\
             peer_secret_hex = {secret_peer}\n\
             private_key_pkcs8_der_hex = {secret_pkcs8}\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&creds_path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let expired_json = stdout(&ok(h.run_in_process(["hosted", "status", "--json"])));
    assert!(expired_json.contains("\"expired\":true"));

    let doctor_out = h.run_in_process(["doctor", "--json"]);
    assert_eq!(
        doctor_out.status.code(),
        Some(1),
        "doctor should exit 1 when hosted credentials are expired/insecure"
    );
    let doctor_json = stdout(&doctor_out);
    assert!(doctor_json.contains("hosted_enrollment"));
    assert!(doctor_json.contains("hosted_transport"));
    assert!(doctor_json.contains("hosted_credentials"));
    assert!(doctor_json.contains("expired"));
    assert!(!doctor_json.contains(secret_peer));
    assert!(!doctor_json.contains(secret_pkcs8));

    let bugreport_md = stdout(&ok(h.run_in_process(["bugreport"])));
    assert!(bugreport_md.contains("Hosted"));
    assert!(!bugreport_md.contains(secret_peer));
    assert!(!bugreport_md.contains(secret_pkcs8));

    let bugreport_json = stdout(&ok(h.run_in_process(["bugreport", "--json"])));
    assert!(bugreport_json.contains("\"hosted\":"));
    assert!(!bugreport_json.contains(secret_peer));
    assert!(!bugreport_json.contains(secret_pkcs8));

    // 3. `ord hosted logout` removes credentials and clears `credentials_path` in transport.
    ok(h.run_in_process(["hosted", "logout"]));
    assert!(
        !creds_path.exists(),
        "logout must remove hosted-credentials.conf"
    );
    let transport_after_logout = fs::read_to_string(&transport_path).unwrap();
    assert!(
        !transport_after_logout.contains("credentials_path"),
        "logout must clear credentials_path from hosted-transport"
    );
    assert!(
        ord_dir.join("hosted-enrollment").is_file(),
        "logout must preserve hosted-enrollment"
    );
    let after_logout_json = stdout(&ok(h.run_in_process(["hosted", "status", "--json"])));
    assert!(after_logout_json.contains("\"credentials_present\":false"));

    // 4. `ord hosted unenroll --keep-credentials` keeps credentials and transport.
    fs::write(&creds_path, "identity = bob@example.com\n").unwrap();
    ok(h.run_in_process(["hosted", "unenroll", "--yes", "--keep-credentials"]));
    assert!(!ord_dir.join("hosted-enrollment").exists());
    assert!(
        creds_path.is_file(),
        "--keep-credentials must keep credentials"
    );
    assert!(
        transport_path.is_file(),
        "--keep-credentials must keep hosted-transport"
    );

    // 5. Default `ord hosted unenroll` removes enrollment, credentials, and transport.
    let _ = enroll_local_repo(&h);
    ok(h.run_in_process(["hosted", "unenroll", "--yes"]));
    assert!(!ord_dir.join("hosted-enrollment").exists());
    assert!(
        !creds_path.exists(),
        "default unenroll must remove credentials"
    );
    assert!(
        !transport_path.exists(),
        "default unenroll must remove hosted-transport"
    );
}
