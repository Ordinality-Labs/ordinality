//! Integration tests for `ord key {export, list, label, trust, untrust}`,
//! signer label display across `log`, `who`, `file annotate`, `blame`, and
//! `verify`, and `ord verify --trusted-only`.

use std::fs;

use pqvcs_cli::keys::{ensure_signer_file, signer_path, Signer};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{ChangeId, EntryKind};
use pqvcs_kernel::record::{op_type, PublicKeyFile};

use pqvcs_cli_test_support::fixture::{Built, By, Hist, Item};
use pqvcs_cli_test_support::{ok_output as ok, stderr, stdout, OrdHarness};

#[test]
fn export_and_trust_across_two_devices_installs_signer_and_lists_json() {
    let laptop = OrdHarness::new("key-export-laptop");
    ok(laptop.run_in_process(["init", "--no-git"]));

    // Export device public key to a file and to stdout; both must match and
    // decode as `pqvcs/publickey/v1` without exposing secret key material.
    let pub_path = laptop.dir().join("laptop.pub");
    ok(laptop.run_in_process(["key", "export", "--output", pub_path.to_str().unwrap()]));
    let file_bytes = fs::read(&pub_path).unwrap();
    let stdout_out = ok(laptop.run_in_process(["key", "export"]));
    assert_eq!(stdout_out.stdout, file_bytes);

    let decoded = PublicKeyFile::decode(&file_bytes).unwrap();
    let laptop_id = hex::encode(decoded.key.key_id().as_bytes());
    let raw_text = String::from_utf8_lossy(&file_bytes);
    assert!(!raw_text.contains("pqvcs/secretkey"));

    // Exporting by explicit Key_ID from `.ord/signers/` produces the same bytes.
    let by_id = ok(laptop.run_in_process(["key", "export", &laptop_id]));
    assert_eq!(by_id.stdout, file_bytes);

    // Desktop initializes its own repository and trusts laptop's exported key.
    let desktop = OrdHarness::new("key-trust-desktop");
    ok(desktop.run_in_process(["init", "--no-git"]));
    let trust_out = ok(desktop.run_in_process([
        "key",
        "trust",
        pub_path.to_str().unwrap(),
        "--label",
        "laptop",
    ]));
    assert!(stdout(&trust_out).contains(&laptop_id));
    assert!(stdout(&trust_out).contains("laptop"));

    // Signer file was installed in desktop's `.ord/signers/<key_id>`.
    let installed = desktop.work().join(".ord").join("signers").join(&laptop_id);
    assert!(installed.is_file(), "expected signer file at {installed:?}");
    assert_eq!(fs::read(&installed).unwrap(), file_bytes);

    // `ord key list` shows compact 12-char prefixes by default, full 96-char IDs with `--full`,
    // and stable JSON envelope.
    let laptop_prefix = &laptop_id[..12];
    let list_text = stdout(&ok(desktop.run_in_process(["key", "list"])));
    assert!(list_text.contains(laptop_prefix), "{list_text}");
    assert!(!list_text.contains(&laptop_id), "{list_text}");
    assert!(list_text.contains("trusted"), "{list_text}");
    assert!(list_text.contains("global"), "{list_text}");
    assert!(list_text.contains("laptop"), "{list_text}");

    let list_full = stdout(&ok(desktop.run_in_process(["key", "list", "--full"])));
    assert!(list_full.contains(&laptop_id), "{list_full}");

    let list_json = stdout(&ok(desktop.run_in_process(["key", "list", "--json"])));
    assert!(
        list_json.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"key list\",\"ok\":true,\"data\":{\"keys\":["
        ),
        "{list_json}"
    );
    assert!(
        list_json.contains(&format!(
            "\"key_id\":\"{laptop_id}\",\"label\":\"laptop\",\"trusted\":true,\"scope\":\"global\",\"active_device\":false,\"in_repository\":true"
        )),
        "{list_json}"
    );
}

#[test]
fn labels_appear_across_log_who_annotate_blame_and_verify_with_escaping() {
    let mut b = Built::new_isolated("key-labels-display", Profile::Default, true);
    let blob_a = b.blob(b"line one\n");
    let blob_b = b.blob(b"line one\nline two\n");
    let tree0 = b.tree(&[]);
    let tree1 = b.tree(&[(b"a.txt", EntryKind::File, &blob_a)]);
    let tree2 = b.tree(&[(b"a.txt", EntryKind::File, &blob_b)]);

    let c0 = ChangeId::random().unwrap();
    let c1 = ChangeId::random().unwrap();
    let c2 = ChangeId::random().unwrap();
    let r0 = b.change(c0, None, &tree0, b"", 1_700_000_000_000);
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    let r1 = b.change(c1, Some(&r0), &tree1, b"by you", 1_700_000_060_000);
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &r1,
        std::slice::from_ref(&r1),
        None,
    );
    let r2 = b.change(c2, Some(&r1), &tree2, b"by laptop", 1_700_000_120_000);
    b.record(
        By::Other,
        op_type::SNAPSHOT,
        &r2,
        std::slice::from_ref(&r2),
        None,
    );

    let you_id = hex::encode(b.you.key().key_id().as_bytes());
    let other_id = hex::encode(b.other.key().key_id().as_bytes());
    let you12 = &you_id[..12];
    let other12 = &other_id[..12];
    let r2_prefix = hex::encode(r2.digest())[..12].to_owned();
    let ord = b.finish();

    // Unlabeled fallback matches baseline output.
    let log_before = stdout(&ok(ord.run_in_process(["log"])));
    assert!(log_before.contains(&format!("you {you12}")), "{log_before}");
    assert!(
        log_before.contains(&format!("other device {other12}")),
        "{log_before}"
    );
    let who_before = stdout(&ok(ord.run_in_process(["who"])));
    assert!(!who_before.contains("Label:"), "{who_before}");

    // Label both keys, including control sequences in the second label to
    // verify terminal escaping everywhere.
    ok(ord.run_in_process(["key", "label", &you_id, "desktop"]));
    let hostile_label = "laptop\x1b[31m\nbad";
    let escaped_label = "laptop\\x1b[31m\\x0abad";
    ok(ord.run_in_process(["key", "trust", &other_id, "--label", hostile_label]));

    // `ord who` shows active device label.
    let who_after = stdout(&ok(ord.run_in_process(["who"])));
    assert!(who_after.contains("Label:     desktop\n"), "{who_after}");

    // `ord log` shows both labels and escapes control bytes.
    let log_after = stdout(&ok(ord.run_in_process(["log"])));
    assert!(
        log_after.contains(&format!("you (desktop) {you12}")),
        "{log_after}"
    );
    assert!(
        log_after.contains(&format!("{escaped_label} {other12}")),
        "{log_after}"
    );
    assert!(!log_after.contains('\x1b'), "{log_after}");

    // `ord who <path>`, `ord file annotate`, and `ord blame` render the same labels.
    let who_path = stdout(&ok(ord.run_in_process(["who", "a.txt"])));
    assert!(
        who_path.contains(&format!("{escaped_label} {other12}")),
        "{who_path}"
    );
    assert!(!who_path.contains('\x1b'), "{who_path}");

    let annotate =
        stdout(&ok(ord.run_in_process([
            "file", "annotate", "-r", &r2_prefix, "a.txt",
        ])));
    assert!(
        annotate.contains(&format!("{escaped_label} {other12}")),
        "{annotate}"
    );
    assert!(!annotate.contains('\x1b'), "{annotate}");

    let blame = stdout(&ok(ord.run_in_process(["blame", "-r", &r2_prefix, "a.txt"])));
    assert_eq!(blame, annotate);

    // `ord verify` and `ord key list` also escape control bytes.
    let verify_text = stdout(&ok(ord.run_in_process(["verify"])));
    assert!(
        verify_text.contains(&format!("  {you_id} device (desktop, untrusted)\n")),
        "{verify_text}"
    );
    assert!(
        verify_text.contains(&format!("  {other_id} device ({escaped_label}, trusted)\n")),
        "{verify_text}"
    );
    assert!(!verify_text.contains('\x1b'), "{verify_text}");

    let list_text = stdout(&ok(ord.run_in_process(["key", "list"])));
    assert!(list_text.contains(escaped_label), "{list_text}");
    assert!(!list_text.contains('\x1b'), "{list_text}");
}

#[test]
fn local_store_overrides_global_label_and_trust() {
    let ord = OrdHarness::new("key-precedence");
    ok(ord.run_in_process(["init", "--no-git"]));

    // Extract active device Key_ID from `ord who`.
    let who_out = stdout(&ok(ord.run_in_process(["who"])));
    let key_id = who_out
        .lines()
        .find_map(|line| line.strip_prefix("Key_ID:    "))
        .unwrap()
        .to_owned();

    // Trust and label globally.
    ok(ord.run_in_process(["key", "trust", &key_id, "--label", "global-box"]));
    let list_global = stdout(&ok(ord.run_in_process(["key", "list", "--json"])));
    assert!(
        list_global.contains("\"label\":\"global-box\",\"trusted\":true,\"scope\":\"global\""),
        "{list_global}"
    );

    // Override only the label locally: trust remains true from global.
    ok(ord.run_in_process(["key", "label", &key_id, "repo-box", "--local"]));
    let list_local_label = stdout(&ok(ord.run_in_process(["key", "list", "--json"])));
    assert!(
        list_local_label.contains("\"label\":\"repo-box\",\"trusted\":true,\"scope\":\"local\""),
        "{list_local_label}"
    );
    assert!(stdout(&ok(ord.run_in_process(["who"]))).contains("Label:     repo-box\n"));
    ok(ord.run_in_process(["verify", "--trusted-only"]));

    // Untrust locally: overrides global trust without removing local label.
    ok(ord.run_in_process(["key", "untrust", &key_id, "--local"]));
    let list_local_untrust = stdout(&ok(ord.run_in_process(["key", "list", "--json"])));
    assert!(
        list_local_untrust.contains("\"label\":\"repo-box\",\"trusted\":false,\"scope\":\"local\""),
        "{list_local_untrust}"
    );
    let untrusted_verify = ord.run_in_process(["verify", "--trusted-only"]);
    assert_eq!(untrusted_verify.status.code(), Some(1));
    assert!(stderr(&untrusted_verify).contains(&key_id));
}

#[test]
fn untrust_keeps_signer_file_and_verify_trusted_only_checks_device_and_agent_delegators() {
    let ord = OrdHarness::new("key-trusted-only");
    let mut h = Hist::new(&ord.work(), HashAlgorithm::Sha384, Profile::Default);
    h.init();

    // Second device signer records a snapshot.
    let other_pair = KeyPair::generate(Profile::Default).unwrap();
    ensure_signer_file(h.repo(), other_pair.public()).unwrap();
    let other = Signer::Device(other_pair);
    h.snapshot_as(
        Some(&other),
        op_type::SNAPSHOT,
        &[(b"other.txt".to_vec(), Item::File(b"from laptop".to_vec()))],
    );

    // Agent run delegated by `h.device` with a valid 8-hour window.
    let agent = h.agent([0x42; 16], 8);
    h.run_start(&agent);
    h.snapshot_as(
        Some(&agent),
        op_type::SNAPSHOT,
        &[(b"agent.txt".to_vec(), Item::File(b"from agent".to_vec()))],
    );
    h.run_end(&agent);

    let you_id = h.device.key().key_id();
    let other_id = other.key().key_id();
    let you_hex = hex::encode(you_id.as_bytes());
    let other_hex = hex::encode(other_id.as_bytes());
    let other_signer_file = signer_path(h.repo(), &other_id);
    h.close();

    // Initially neither device key is trusted -> `--trusted-only` fails with exit 1.
    let fail_both = ord.run_in_process(["verify", "--trusted-only"]);
    assert_eq!(fail_both.status.code(), Some(1));
    let fail_both_err = stderr(&fail_both);
    assert!(fail_both_err.contains(&you_hex), "{fail_both_err}");
    assert!(fail_both_err.contains(&other_hex), "{fail_both_err}");

    // `--trusted-only --json` emits structured error envelope with exit 1.
    let fail_json = ord.run_in_process(["verify", "--trusted-only", "--json"]);
    assert_eq!(fail_json.status.code(), Some(1));
    let fail_json_err = stderr(&fail_json);
    assert!(
        fail_json_err.contains("\"kind\":\"untrusted_signer\""),
        "{fail_json_err}"
    );
    assert!(fail_json_err.contains(&you_hex), "{fail_json_err}");

    // Trust `h.device` only -> still fails because `other` is untrusted.
    ok(ord.run_in_process(["key", "trust", &you_hex, "--label", "desktop"]));
    let fail_other = ord.run_in_process(["verify", "--trusted-only"]);
    assert_eq!(fail_other.status.code(), Some(1));
    assert!(stderr(&fail_other).contains(&other_hex));
    assert!(!stderr(&fail_other).contains(&you_hex));

    // Trust `other` -> `--trusted-only` succeeds and `--json` includes labels & trust.
    ok(ord.run_in_process(["key", "trust", &other_hex, "--label", "laptop"]));
    let ok_trusted = ok(ord.run_in_process(["verify", "--trusted-only"]));
    let ok_text = stdout(&ok_trusted);
    assert!(
        ok_text.contains(&format!("  {you_hex} device (desktop, trusted)\n")),
        "{ok_text}"
    );
    assert!(
        ok_text.contains(&format!("  {other_hex} device (laptop, trusted)\n")),
        "{ok_text}"
    );
    assert!(
        ok_text.contains("(desktop, trusted)\n"),
        "agent should inherit delegator label and trust: {ok_text}"
    );

    let ok_json = stdout(&ok(ord.run_in_process([
        "verify",
        "--trusted-only",
        "--json",
    ])));
    assert!(
        ok_json.contains("\"label\":\"desktop\",\"trusted\":true"),
        "{ok_json}"
    );
    assert!(
        ok_json.contains("\"label\":\"laptop\",\"trusted\":true"),
        "{ok_json}"
    );
    assert!(
        ok_json.contains(&format!("\"delegator\":\"{you_hex}\"")),
        "{ok_json}"
    );

    // Untrust `other`: signer file remains in `.ord/signers/`, plain `ord verify`
    // still succeeds, and `ord verify --trusted-only` rejects it.
    ok(ord.run_in_process(["key", "untrust", &other_hex]));
    assert!(
        other_signer_file.is_file(),
        "untrust must not delete .ord/signers/<key_id>"
    );
    let plain_verify = ok(ord.run_in_process(["verify"]));
    assert!(stdout(&plain_verify).contains(&format!("  {other_hex} device (laptop, untrusted)\n")));

    let fail_after_untrust = ord.run_in_process(["verify", "--trusted-only"]);
    assert_eq!(fail_after_untrust.status.code(), Some(1));
    assert!(stderr(&fail_after_untrust).contains(&other_hex));
}

#[test]
fn readonly_commands_use_device_key_metadata_and_export_verifies_key_pair() {
    let mut b = Built::new_isolated("meta-key-cli", Profile::Default, true);
    let empty = b.tree(&[]);
    let r0 = b.change(
        ChangeId::random().unwrap(),
        None,
        &empty,
        b"init",
        1_700_000_000,
    );
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    let full_id = hex::encode(b.you.key().key_id().as_bytes());
    let you12 = &full_id[..12];
    let ord = b.finish();

    let key_entry = pqvcs_keystore::device_entry_name(default_composite_algorithm());
    let key_path = ord.key_dir().join(key_entry);
    let original_bytes = fs::read(&key_path).unwrap();

    // Valid key: `log`, `who`, `key list` (in repo and outside repo), and `key export` work.
    let log_ok = stdout(&ok(ord.run_in_process(["log", "-n", "1"])));
    assert!(log_ok.contains(&format!("you {you12}")), "{log_ok}");

    let who_ok = stdout(&ok(ord.run_in_process(["who"])));
    assert!(
        who_ok.contains(&format!("Key_ID:    {full_id}")),
        "{who_ok}"
    );

    let list_ok = stdout(&ok(ord.run_in_process(["key", "list"])));
    assert!(list_ok.contains(you12), "{list_ok}");
    assert!(!list_ok.contains(&full_id), "{list_ok}");
    let list_full = stdout(&ok(ord.run_in_process(["key", "list", "--full"])));
    assert!(list_full.contains(&full_id), "{list_full}");

    let outside = ord.dir().join("outside-repo");
    fs::create_dir_all(&outside).unwrap();
    let list_norepo = stdout(&ok(
        ord.run_in_process_in(&outside, ["key", "list", "--json"])
    ));
    assert!(
        list_norepo.contains(&format!("\"key_id\":\"{full_id}\""))
            && list_norepo.contains("\"active_device\":true"),
        "{list_norepo}"
    );

    let export_ok = ok(ord.run_in_process(["key", "export"]));
    assert!(!export_ok.stdout.is_empty());

    // Malformed key file: `log` warns and falls back to `other device`, while
    // `who`, `key list`, and `key export` fail cleanly.
    fs::write(&key_path, b"not-a-secret-key\n").unwrap();
    let log_damaged = ok(ord.run_in_process(["log", "-n", "1"]));
    let log_damaged_out = stdout(&log_damaged);
    let log_damaged_err = String::from_utf8_lossy(&log_damaged.stderr);
    assert!(
        log_damaged_out.contains(&format!("other device {you12}")),
        "{log_damaged_out}"
    );
    assert!(
        log_damaged_err.contains("can't read the device key"),
        "{log_damaged_err}"
    );
    assert!(!ord.run_in_process(["who"]).status.success());
    assert!(!ord.run_in_process(["key", "list"]).status.success());
    assert!(!ord
        .run_in_process_in(&outside, ["key", "list"])
        .status
        .success());
    assert!(!ord.run_in_process(["key", "export"]).status.success());

    // Restore valid key and verify Unix permission rejection on read-only paths.
    fs::write(&key_path, &original_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let log_perm = ok(ord.run_in_process(["log", "-n", "1"]));
        assert!(
            String::from_utf8_lossy(&log_perm.stderr).contains("can't read the device key"),
            "{}",
            String::from_utf8_lossy(&log_perm.stderr)
        );
        assert!(!ord.run_in_process(["who"]).status.success());
        assert!(!ord.run_in_process(["key", "list"]).status.success());
        assert!(!ord.run_in_process(["key", "export"]).status.success());
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Valid framing with a tampered Key_ID: metadata-only `who` / `key list`
    // read the stored Key_ID, while `key export` still rejects the mismatch.
    let original_text = std::str::from_utf8(&original_bytes).unwrap().trim_end();
    let hex_part = original_text.strip_prefix("pqvcs-secret-key-v1:").unwrap();
    let mut encoded = hex::decode(hex_part).unwrap();
    *encoded.last_mut().unwrap() ^= 0x01;
    let tampered_text = format!("pqvcs-secret-key-v1:{}\n", hex::encode(&encoded));
    fs::write(&key_path, tampered_text.as_bytes()).unwrap();

    let mut tampered_id_bytes = hex::decode(&full_id).unwrap();
    *tampered_id_bytes.last_mut().unwrap() ^= 0x01;
    let tampered_id = hex::encode(&tampered_id_bytes);

    let who_tampered = stdout(&ok(ord.run_in_process(["who"])));
    assert!(
        who_tampered.contains(&format!("Key_ID:    {tampered_id}")),
        "{who_tampered}"
    );
    let export_tampered = ord.run_in_process(["key", "export"]);
    assert!(!export_tampered.status.success());
}

#[test]
fn verify_propagates_keystore_error_and_supports_local_trust_only_and_log_warns() {
    let ord = OrdHarness::new("verify-local-trust-only");
    ok(ord.run_in_process(["init", "--no-git"]));
    let pub_bytes = ok(ord.run_in_process(["key", "export"])).stdout;
    let decoded = PublicKeyFile::decode(&pub_bytes).unwrap();
    let key_id = hex::encode(decoded.key.key_id().as_bytes());
    ok(ord.run_in_process(["key", "trust", &key_id, "--local", "--label", "repo-dev"]));

    let run_without_key_env = |args: &[&str]| {
        ord.run_in_process_with_env(
            &ord.work(),
            args.iter().copied(),
            &[
                ("PQVCS_KEY_DIR", None),
                ("HOME", None),
                ("XDG_DATA_HOME", None),
                ("LOCALAPPDATA", None),
            ],
        )
    };

    // Default `ord verify` fails with exit 1 when KeyStore::device_default() cannot resolve.
    let fail_verify = run_without_key_env(&["verify"]);
    assert_eq!(fail_verify.status.code(), Some(1), "{fail_verify:?}");
    let fail_verify_err = stderr(&fail_verify);
    assert!(
        fail_verify_err.contains("PQVCS_KEY_DIR") || fail_verify_err.contains("key"),
        "expected keystore error on stderr: {fail_verify_err}"
    );

    // `ord verify --trusted-only` also fails with the keystore error.
    let fail_trusted = run_without_key_env(&["verify", "--trusted-only"]);
    assert_eq!(fail_trusted.status.code(), Some(1), "{fail_trusted:?}");
    let fail_trusted_err = stderr(&fail_trusted);
    assert!(
        fail_trusted_err.contains("PQVCS_KEY_DIR") || fail_trusted_err.contains("key"),
        "expected keystore error on stderr: {fail_trusted_err}"
    );

    // `ord verify --local-trust-only` evaluates only the repo-local trust store and succeeds.
    let ok_local = run_without_key_env(&["verify", "--local-trust-only"]);
    assert_eq!(ok_local.status.code(), Some(0), "{ok_local:?}");
    let ok_local_out = stdout(&ok_local);
    assert!(
        ok_local_out.contains(&format!("  {key_id} device (repo-dev, trusted)\n")),
        "{ok_local_out}"
    );

    let ok_trusted_local = run_without_key_env(&["verify", "--trusted-only", "--local-trust-only"]);
    assert_eq!(
        ok_trusted_local.status.code(),
        Some(0),
        "{ok_trusted_local:?}"
    );

    // Read-only `ord log` uses TrustStore::load_merged_or_warn: warns on stderr and still succeeds.
    let log_out = run_without_key_env(&["log"]);
    assert_eq!(log_out.status.code(), Some(0), "{log_out:?}");
    let log_err = stderr(&log_out);
    assert!(
        log_err.contains("ord: warning:"),
        "expected warning on stderr: {log_err}"
    );
    assert!(
        log_err.contains("PQVCS_KEY_DIR") || log_err.contains("key"),
        "expected keystore error details in warning: {log_err}"
    );
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn key_presentation_compact_ids_full_flag_color_quiet_and_json_parity() {
    let ord = OrdHarness::new("key-presentation");
    ok(ord.run_in_process(["init", "--no-git"]));

    let pub_bytes = ok(ord.run_in_process(["key", "export"])).stdout;
    let decoded = PublicKeyFile::decode(&pub_bytes).unwrap();
    let full_id = hex::encode(decoded.key.key_id().as_bytes());
    let prefix12 = &full_id[..12];

    // Trust with a standard label and check styled confirmation + quiet suppression.
    let trust_colored = ok(ord.run_in_process([
        "--color=always",
        "key",
        "trust",
        &full_id,
        "--label",
        "work-laptop",
    ]));
    let trust_text = stdout(&trust_colored);
    assert!(
        trust_text.contains("\x1b[1;32mtrusted\x1b[0m"),
        "{trust_text:?}"
    );
    assert!(
        trust_text.contains("\x1b[1;36mwork-laptop\x1b[0m"),
        "{trust_text:?}"
    );
    assert!(strip_ansi(&trust_text).contains(&full_id), "{trust_text:?}");

    // Default `key list` uses 12-char prefixes and fits within 80 columns.
    let colored = ok(ord.run_in_process(["--color=always", "--no-pager", "key", "list"]));
    let plain = ok(ord.run_in_process(["--color=never", "--no-pager", "key", "list"]));
    let colored_text = stdout(&colored);
    let plain_text = stdout(&plain);
    assert!(colored_text.contains("\x1b[1;34m"), "{colored_text:?}");
    assert!(colored_text.contains("\x1b[0m\x1b[2m"), "{colored_text:?}");
    assert!(
        colored_text.contains("\x1b[1;32mtrusted\x1b[0m"),
        "{colored_text:?}"
    );
    assert!(!plain_text.contains('\x1b'), "{plain_text:?}");
    assert_eq!(strip_ansi(&colored_text), plain_text);
    for line in plain_text.lines() {
        assert!(
            line.len() <= 80,
            "expected row <= 80 cols ({}): {line}",
            line.len()
        );
    }
    assert!(plain_text.contains(prefix12), "{plain_text}");
    assert!(!plain_text.contains(&full_id), "{plain_text}");

    // `--full` prints full 96-char hex IDs with color parity.
    let full_colored = ok(ord.run_in_process(["--color=always", "key", "list", "--full"]));
    let full_plain = ok(ord.run_in_process(["--color=never", "key", "list", "--full"]));
    assert!(
        stdout(&full_plain).contains(&full_id),
        "{}",
        stdout(&full_plain)
    );
    assert_eq!(strip_ansi(&stdout(&full_colored)), stdout(&full_plain));

    // `--quiet` suppresses list and mutation stdout.
    assert!(stdout(&ok(ord.run_in_process(["--quiet", "key", "list"]))).is_empty());
    assert!(stdout(&ok(
        ord.run_in_process(["--quiet", "key", "label", &full_id, "renamed"])
    ))
    .is_empty());
    assert!(stdout(&ok(
        ord.run_in_process(["--quiet", "key", "untrust", &full_id])
    ))
    .is_empty());

    // Untrusted key renders bold yellow `untrusted` badge.
    let untrusted_colored = stdout(&ok(ord.run_in_process(["--color=always", "key", "list"])));
    assert!(
        untrusted_colored.contains("\x1b[1;33muntrusted\x1b[0m"),
        "{untrusted_colored:?}"
    );

    // `--json` parity under `--color=always`.
    let json_colored = stdout(&ok(ord.run_in_process([
        "--color=always",
        "key",
        "list",
        "--json",
    ])));
    let json_plain = stdout(&ok(ord.run_in_process([
        "--color=never",
        "key",
        "list",
        "--json",
    ])));
    assert!(!json_colored.contains('\x1b'), "{json_colored:?}");
    assert_eq!(json_colored, json_plain);
}

#[test]
fn team_manifest_export_dry_run_and_bulk_import_enable_local_trusted_verify() {
    let ord = OrdHarness::new("key-manifest-bulk-import");
    let mut h = Hist::new(&ord.work(), HashAlgorithm::Sha384, Profile::Default);
    h.init();

    // Create two teammate keys and record operations from both.
    let alice_pair = KeyPair::generate(Profile::Default).unwrap();
    let bob_pair = KeyPair::generate(Profile::Default).unwrap();
    ensure_signer_file(h.repo(), alice_pair.public()).unwrap();
    ensure_signer_file(h.repo(), bob_pair.public()).unwrap();
    let alice_id = hex::encode(alice_pair.key_id().as_bytes());
    let bob_id = hex::encode(bob_pair.key_id().as_bytes());
    let init_id = hex::encode(h.device.key().key_id().as_bytes());

    let alice_pub_bytes = PublicKeyFile {
        key: alice_pair.public().clone(),
    }
    .encode()
    .unwrap();
    let bob_pub_bytes = PublicKeyFile {
        key: bob_pair.public().clone(),
    }
    .encode()
    .unwrap();

    let alice = Signer::Device(alice_pair);
    let bob = Signer::Device(bob_pair);
    h.snapshot_as(
        Some(&alice),
        op_type::SNAPSHOT,
        &[(b"alice.txt".to_vec(), Item::File(b"from alice\n".to_vec()))],
    );
    h.snapshot_as(
        Some(&bob),
        op_type::SNAPSHOT,
        &[(b"bob.txt".to_vec(), Item::File(b"from bob\n".to_vec()))],
    );
    h.close();

    // Perform a local write so `ord`'s own device key exists in its keystore.
    fs::write(ord.work().join("ci.txt"), b"from ci\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "ci commit"]));
    let you_pub_bytes = ok(ord.run_in_process(["key", "export"])).stdout;
    let you_id = hex::encode(
        PublicKeyFile::decode(&you_pub_bytes)
            .unwrap()
            .key
            .key_id()
            .as_bytes(),
    );

    // Remove alice's and bob's signer files from `.ord/signers/` temporarily to
    // prove `ord key import` installs them (and `--dry-run` does not).
    let alice_signer = ord.work().join(".ord").join("signers").join(&alice_id);
    let bob_signer = ord.work().join(".ord").join("signers").join(&bob_id);
    fs::remove_file(&alice_signer).unwrap();
    fs::remove_file(&bob_signer).unwrap();

    // Build a team manifest using `export-manifest` for our own key plus inline & relative-path teammates.
    let manifest_dir = ord.dir().join("team");
    fs::create_dir_all(manifest_dir.join("keys")).unwrap();
    fs::write(manifest_dir.join("keys").join("bob.pub"), &bob_pub_bytes).unwrap();
    let manifest_path = manifest_dir.join("signers.manifest");

    ok(ord.run_in_process([
        "key",
        "export-manifest",
        "--label",
        "ci-runner",
        "-o",
        manifest_path.to_str().unwrap(),
    ]));
    let mut manifest_text = fs::read_to_string(&manifest_path).unwrap();
    assert!(!manifest_text.contains("pqvcs-secret-key"));
    manifest_text.push_str(&format!(
        "\n[signer]\nkey_id = {init_id}\nlabel = repo-init\nstatus = active\n"
    ));
    manifest_text.push_str(&format!(
        "\n[signer]\nkey_id = {alice_id}\nlabel = alice\nstatus = active\npublic_key = {}\n",
        hex::encode(&alice_pub_bytes)
    ));
    manifest_text.push_str(&format!(
        "\n[signer]\nkey_id = {bob_id}\nlabel = bob\nstatus = active\npublic_key_path = keys/bob.pub\n"
    ));
    fs::write(&manifest_path, &manifest_text).unwrap();

    // `--dry-run` prints deterministic diff without modifying TrustStore or `.ord/signers/`.
    let dry = ok(ord.run_in_process([
        "key",
        "import",
        "--local",
        "--dry-run",
        manifest_path.to_str().unwrap(),
    ]));
    let dry_out = stdout(&dry);
    assert!(dry_out.contains(&you_id), "{dry_out}");
    assert!(dry_out.contains(&init_id), "{dry_out}");
    assert!(dry_out.contains(&alice_id), "{dry_out}");
    assert!(dry_out.contains(&bob_id), "{dry_out}");
    assert!(dry_out.contains("dry-run: no changes made"), "{dry_out}");
    assert!(!alice_signer.exists(), "dry-run must not install signers");
    assert!(!bob_signer.exists(), "dry-run must not install signers");
    assert!(
        !ord.work().join(".ord").join("key-trust").exists(),
        "dry-run must not create local trust store"
    );

    // Without `--yes` in non-interactive mode, import refuses cleanly.
    let needs_yes =
        ord.run_in_process(["key", "import", "--local", manifest_path.to_str().unwrap()]);
    assert_eq!(needs_yes.status.code(), Some(1));

    // `--local --yes` imports all teammates, installs public keys, and lets CI verify pass.
    let imported = ok(ord.run_in_process([
        "key",
        "import",
        "--local",
        "--yes",
        manifest_path.to_str().unwrap(),
    ]));
    assert!(stdout(&imported).contains("imported 4 signer(s)"));
    assert!(alice_signer.is_file());
    assert!(bob_signer.is_file());
    assert_eq!(fs::read(&alice_signer).unwrap(), alice_pub_bytes);
    assert_eq!(fs::read(&bob_signer).unwrap(), bob_pub_bytes);

    let verified = ok(ord.run_in_process(["verify", "--trusted-only", "--local-trust-only"]));
    let verify_out = stdout(&verified);
    assert!(verify_out.contains("alice, trusted"), "{verify_out}");
    assert!(verify_out.contains("bob, trusted"), "{verify_out}");
    assert!(verify_out.contains("ci-runner, trusted"), "{verify_out}");
}

#[test]
fn key_rotate_archives_old_key_carries_label_and_keeps_history_verifiable() {
    let ord = OrdHarness::new("key-rotate-e2e");
    ok(ord.run_in_process(["init", "--no-git"]));

    let who_before = stdout(&ok(ord.run_in_process(["who"])));
    let old_id = who_before
        .lines()
        .find_map(|line| line.strip_prefix("Key_ID:    "))
        .unwrap()
        .to_owned();
    ok(ord.run_in_process(["key", "label", &old_id, "workstation"]));

    fs::write(ord.work().join("before.txt"), b"before rotation\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "before rotation"]));

    let rot = ok(ord.run_in_process(["key", "rotate"]));
    let rot_out = stdout(&rot);
    assert!(
        rot_out.contains("archived previous device key"),
        "{rot_out}"
    );
    assert!(rot_out.contains(&old_id), "{rot_out}");
    assert!(!rot_out.contains("pqvcs-secret-key"), "{rot_out}");

    let who_after = stdout(&ok(ord.run_in_process(["who"])));
    let new_id = who_after
        .lines()
        .find_map(|line| line.strip_prefix("Key_ID:    "))
        .unwrap()
        .to_owned();
    assert_ne!(new_id, old_id);
    assert!(
        who_after.contains("Label:     workstation\n"),
        "expected label to carry over: {who_after}"
    );

    // Both historical and new signer files exist in `.ord/signers/`.
    assert!(ord
        .work()
        .join(".ord")
        .join("signers")
        .join(&old_id)
        .is_file());
    assert!(ord
        .work()
        .join(".ord")
        .join("signers")
        .join(&new_id)
        .is_file());

    // Archived secret key exists in KeyStore directory.
    let archived_prefix = format!(
        "{}.archived-{}",
        pqvcs_keystore::device_entry_name(default_composite_algorithm()),
        &old_id[..12]
    );
    assert!(
        ord.key_dir().join(&archived_prefix).is_file(),
        "expected archived key at {:?}",
        ord.key_dir().join(&archived_prefix)
    );

    // Subsequent saves use the new key and full repository history verifies cleanly.
    fs::write(ord.work().join("after.txt"), b"after rotation\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "after rotation"]));
    let verified = stdout(&ok(ord.run_in_process(["verify"])));
    assert!(verified.contains(&old_id), "{verified}");
    assert!(verified.contains(&new_id), "{verified}");
}

#[test]
fn key_revoke_marks_key_revoked_in_list_verify_and_fails_trusted_only() {
    let ord = OrdHarness::new("key-revoke-e2e");
    ok(ord.run_in_process(["init", "--no-git"]));

    let who_out = stdout(&ok(ord.run_in_process(["who"])));
    let key_id = who_out
        .lines()
        .find_map(|line| line.strip_prefix("Key_ID:    "))
        .unwrap()
        .to_owned();

    ok(ord.run_in_process(["key", "trust", &key_id, "--label", "lost-laptop"]));
    ok(ord.run_in_process(["verify", "--trusted-only"]));

    let revoke_out = stdout(&ok(ord.run_in_process([
        "key",
        "revoke",
        &key_id,
        "--reason",
        "stolen device",
    ])));
    assert!(revoke_out.contains("revoked"), "{revoke_out}");
    assert!(revoke_out.contains("stolen device"), "{revoke_out}");

    // Signer file is preserved for offline history verification.
    assert!(ord
        .work()
        .join(".ord")
        .join("signers")
        .join(&key_id)
        .is_file());

    // `ord key list` text and JSON show revoked + reason.
    let list_text = stdout(&ok(ord.run_in_process(["key", "list"])));
    assert!(list_text.contains("revoked"), "{list_text}");
    assert!(list_text.contains("stolen device"), "{list_text}");

    let list_json = stdout(&ok(ord.run_in_process(["key", "list", "--json"])));
    assert!(list_json.contains("\"trusted\":false"), "{list_json}");
    assert!(list_json.contains("\"revoked\":true"), "{list_json}");
    assert!(
        list_json.contains("\"revocation_reason\":\"stolen device\""),
        "{list_json}"
    );

    // Plain `ord verify` still passes and displays revoked status.
    let plain_verify = stdout(&ok(ord.run_in_process(["verify"])));
    assert!(
        plain_verify.contains(&format!(
            "  {key_id} device (lost-laptop, revoked: stolen device)\n"
        )),
        "{plain_verify}"
    );

    // `ord verify --trusted-only` fails with revocation error + reason.
    let fail_trusted = ord.run_in_process(["verify", "--trusted-only"]);
    assert_eq!(fail_trusted.status.code(), Some(1));
    let fail_err = stderr(&fail_trusted);
    assert!(fail_err.contains("revoked"), "{fail_err}");
    assert!(fail_err.contains("stolen device"), "{fail_err}");

    let fail_json = ord.run_in_process(["verify", "--trusted-only", "--json"]);
    assert_eq!(fail_json.status.code(), Some(1));
    assert!(
        stderr(&fail_json).contains("\"kind\":\"revoked_signer\""),
        "{}",
        stderr(&fail_json)
    );
}
