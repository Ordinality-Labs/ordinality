//! Integration tests for `ord key {export, list, label, trust, untrust}`,
//! signer label display across `log`, `who`, `file annotate`, `blame`, and
//! `verify`, and `ord verify --trusted-only`.

use std::fs;

use pqvcs_cli::keys::{ensure_signer_file, signer_path, Signer};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{ChangeId, EntryKind};
use pqvcs_kernel::record::{op_type, PublicKeyFile};

use crate::common::fixture::{Built, By, Hist, Item};
use crate::common::{ok_output as ok, stderr, stdout, OrdHarness};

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

    // `ord key list` shows both keys in human text and stable JSON envelope.
    let list_text = stdout(&ok(desktop.run_in_process(["key", "list"])));
    assert!(list_text.contains(&laptop_id), "{list_text}");
    assert!(list_text.contains("trusted"), "{list_text}");
    assert!(list_text.contains("global"), "{list_text}");
    assert!(list_text.contains("laptop"), "{list_text}");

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
    let mut b = Built::new("key-labels-display", Profile::Default, true);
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
    let sor = b.finish();

    // Unlabeled fallback matches baseline output.
    let log_before = stdout(&ok(sor.run_in_process(["log"])));
    assert!(log_before.contains(&format!("you {you12}")), "{log_before}");
    assert!(
        log_before.contains(&format!("other device {other12}")),
        "{log_before}"
    );
    let who_before = stdout(&ok(sor.run_in_process(["who"])));
    assert!(!who_before.contains("Label:"), "{who_before}");

    // Label both keys, including control sequences in the second label to
    // verify terminal escaping everywhere.
    ok(sor.run_in_process(["key", "label", &you_id, "desktop"]));
    let hostile_label = "laptop\x1b[31m\nbad";
    let escaped_label = "laptop\\x1b[31m\\x0abad";
    ok(sor.run_in_process(["key", "trust", &other_id, "--label", hostile_label]));

    // `ord who` shows active device label.
    let who_after = stdout(&ok(sor.run_in_process(["who"])));
    assert!(who_after.contains("Label:     desktop\n"), "{who_after}");

    // `ord log` shows both labels and escapes control bytes.
    let log_after = stdout(&ok(sor.run_in_process(["log"])));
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
    let who_path = stdout(&ok(sor.run_in_process(["who", "a.txt"])));
    assert!(
        who_path.contains(&format!("{escaped_label} {other12}")),
        "{who_path}"
    );
    assert!(!who_path.contains('\x1b'), "{who_path}");

    let annotate = stdout(&ok(sor.run_in_process(["file", "annotate", "a.txt"])));
    assert!(
        annotate.contains(&format!("{escaped_label} {other12}")),
        "{annotate}"
    );
    assert!(!annotate.contains('\x1b'), "{annotate}");

    let blame = stdout(&ok(sor.run_in_process(["blame", "a.txt"])));
    assert_eq!(blame, annotate);

    // `ord verify` and `ord key list` also escape control bytes.
    let verify_text = stdout(&ok(sor.run_in_process(["verify"])));
    assert!(
        verify_text.contains(&format!("  {you_id} device (desktop, untrusted)\n")),
        "{verify_text}"
    );
    assert!(
        verify_text.contains(&format!("  {other_id} device ({escaped_label}, trusted)\n")),
        "{verify_text}"
    );
    assert!(!verify_text.contains('\x1b'), "{verify_text}");

    let list_text = stdout(&ok(sor.run_in_process(["key", "list"])));
    assert!(list_text.contains(escaped_label), "{list_text}");
    assert!(!list_text.contains('\x1b'), "{list_text}");
}

#[test]
fn local_store_overrides_global_label_and_trust() {
    let sor = OrdHarness::new("key-precedence");
    ok(sor.run_in_process(["init", "--no-git"]));

    // Extract active device Key_ID from `ord who`.
    let who_out = stdout(&ok(sor.run_in_process(["who"])));
    let key_id = who_out
        .lines()
        .find_map(|line| line.strip_prefix("Key_ID:    "))
        .unwrap()
        .to_owned();

    // Trust and label globally.
    ok(sor.run_in_process(["key", "trust", &key_id, "--label", "global-box"]));
    let list_global = stdout(&ok(sor.run_in_process(["key", "list", "--json"])));
    assert!(
        list_global.contains("\"label\":\"global-box\",\"trusted\":true,\"scope\":\"global\""),
        "{list_global}"
    );

    // Override only the label locally: trust remains true from global.
    ok(sor.run_in_process(["key", "label", &key_id, "repo-box", "--local"]));
    let list_local_label = stdout(&ok(sor.run_in_process(["key", "list", "--json"])));
    assert!(
        list_local_label.contains("\"label\":\"repo-box\",\"trusted\":true,\"scope\":\"local\""),
        "{list_local_label}"
    );
    assert!(stdout(&ok(sor.run_in_process(["who"]))).contains("Label:     repo-box\n"));
    ok(sor.run_in_process(["verify", "--trusted-only"]));

    // Untrust locally: overrides global trust without removing local label.
    ok(sor.run_in_process(["key", "untrust", &key_id, "--local"]));
    let list_local_untrust = stdout(&ok(sor.run_in_process(["key", "list", "--json"])));
    assert!(
        list_local_untrust.contains("\"label\":\"repo-box\",\"trusted\":false,\"scope\":\"local\""),
        "{list_local_untrust}"
    );
    let untrusted_verify = sor.run_in_process(["verify", "--trusted-only"]);
    assert_eq!(untrusted_verify.status.code(), Some(1));
    assert!(stderr(&untrusted_verify).contains(&key_id));
}

#[test]
fn untrust_keeps_signer_file_and_verify_trusted_only_checks_device_and_agent_delegators() {
    let sor = OrdHarness::new("key-trusted-only");
    let mut h = Hist::new(&sor.work(), HashAlgorithm::Sha384, Profile::Default);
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
    let fail_both = sor.run_in_process(["verify", "--trusted-only"]);
    assert_eq!(fail_both.status.code(), Some(1));
    let fail_both_err = stderr(&fail_both);
    assert!(fail_both_err.contains(&you_hex), "{fail_both_err}");
    assert!(fail_both_err.contains(&other_hex), "{fail_both_err}");

    // `--trusted-only --json` emits structured error envelope with exit 1.
    let fail_json = sor.run_in_process(["verify", "--trusted-only", "--json"]);
    assert_eq!(fail_json.status.code(), Some(1));
    let fail_json_err = stderr(&fail_json);
    assert!(
        fail_json_err.contains("\"kind\":\"untrusted_signer\""),
        "{fail_json_err}"
    );
    assert!(fail_json_err.contains(&you_hex), "{fail_json_err}");

    // Trust `h.device` only -> still fails because `other` is untrusted.
    ok(sor.run_in_process(["key", "trust", &you_hex, "--label", "desktop"]));
    let fail_other = sor.run_in_process(["verify", "--trusted-only"]);
    assert_eq!(fail_other.status.code(), Some(1));
    assert!(stderr(&fail_other).contains(&other_hex));
    assert!(!stderr(&fail_other).contains(&you_hex));

    // Trust `other` -> `--trusted-only` succeeds and `--json` includes labels & trust.
    ok(sor.run_in_process(["key", "trust", &other_hex, "--label", "laptop"]));
    let ok_trusted = ok(sor.run_in_process(["verify", "--trusted-only"]));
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

    let ok_json = stdout(&ok(sor.run_in_process([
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
    ok(sor.run_in_process(["key", "untrust", &other_hex]));
    assert!(
        other_signer_file.is_file(),
        "untrust must not delete .ord/signers/<key_id>"
    );
    let plain_verify = ok(sor.run_in_process(["verify"]));
    assert!(stdout(&plain_verify).contains(&format!("  {other_hex} device (laptop, untrusted)\n")));

    let fail_after_untrust = sor.run_in_process(["verify", "--trusted-only"]);
    assert_eq!(fail_after_untrust.status.code(), Some(1));
    assert!(stderr(&fail_after_untrust).contains(&other_hex));
}
