//! Integration tests for `--json` output across governance commands:
//! - all 8 newly JSON-enabled `ord key` subcommands (`export`, `export-manifest`,
//!   `import`, `rotate`, `revoke`, `label`, `trust`, `untrust`)
//! - all 5 mutating `ord hosted` subcommands (`enroll`, `unenroll`,
//!   `trust-publisher`, `disable-sync`, `enable-sync`)
//! - negative contract checks that non-governance utilities still return `json_unsupported`.

use std::fs;

use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;

use crate::cli_json::assert_valid_envelope;
use pqvcs_cli_test_support::{ok_output as ok, stderr, stdout, OrdHarness};

fn extract_json_string<'a>(json: &'a str, key: &str) -> &'a str {
    let marker = format!("\"{key}\":\"");
    let start = json
        .find(&marker)
        .unwrap_or_else(|| panic!("missing {marker} in {json}"))
        + marker.len();
    let end = start + json[start..].find('"').unwrap();
    &json[start..end]
}

fn hex16(byte: u8) -> String {
    hex::encode([byte; 16])
}

fn hex48(byte: u8) -> String {
    hex::encode([byte; 48])
}

fn enrollment_args_for(verb: &str, team_byte: u8, publisher: [u8; 48]) -> Vec<String> {
    let mut out = vec![
        "hosted".to_owned(),
        verb.to_owned(),
        "--team".to_owned(),
        hex16(team_byte),
        "--authority-journal".to_owned(),
        hex16(2),
        "--target-log".to_owned(),
        hex16(3),
        "--target".to_owned(),
        "refs/heads/main".to_owned(),
        "--trusted-policy-publisher".to_owned(),
        hex::encode(publisher),
        "--witness-roster-digest".to_owned(),
        hex48(5),
    ];
    for grant in ["enrolled-reader", "policy-publisher"] {
        out.push("--grant".to_owned());
        out.push(grant.to_owned());
    }
    for transfer in ["policy-distribution", "witness-operations"] {
        out.push("--transfer".to_owned());
        out.push(transfer.to_owned());
    }
    for evidence in ["enrollment-metadata", "policy-releases"] {
        out.push("--evidence".to_owned());
        out.push(evidence.to_owned());
    }
    out.push("--retention-ms".to_owned());
    out.push("30000".to_owned());
    out.push("--cancellation-export-ms".to_owned());
    out.push("5000".to_owned());
    out
}

#[test]
fn key_export_and_export_manifest_json_succeed_with_and_without_output() {
    let ord = OrdHarness::shared("gov-json-key-export");
    ok(ord.run_in_process(["init", "--no-git"]));

    // `ord key export --json` without `--output` embeds hex public key inside JSON data.
    let exp_stdout = ok(ord.run_in_process(["key", "export", "--json"]));
    assert!(exp_stdout.stderr.is_empty(), "{}", stderr(&exp_stdout));
    let exp_stdout_text = stdout(&exp_stdout);
    assert_valid_envelope(&exp_stdout_text, "key export", true);
    let key_id = extract_json_string(&exp_stdout_text, "key_id").to_owned();
    assert_eq!(key_id.len(), 96);
    assert!(exp_stdout_text.contains("\"output_path\":null"));
    assert!(exp_stdout_text.contains("\"bytes_written\":"));
    let pub_hex = extract_json_string(&exp_stdout_text, "public_key_hex");
    let pub_bytes = hex::decode(pub_hex).expect("valid hex public key");
    let decoded = PublicKeyFile::decode(&pub_bytes).expect("valid pqvcs/publickey/v1");
    assert_eq!(hex::encode(decoded.key.key_id().as_bytes()), key_id);
    assert!(!exp_stdout_text.contains("pqvcs/secretkey"));
    assert!(!exp_stdout_text.contains("pqvcs-secret-key"));

    // Human `ord key export` still writes raw bytes to stdout.
    let human_raw = ok(ord.run_in_process(["key", "export"]));
    assert_eq!(human_raw.stdout, pub_bytes);

    // `ord key export --output <path> --json` writes the file and emits metadata without public_key_hex.
    let out_pub = ord.dir().join("device.pub");
    let exp_file = ok(ord.run_in_process([
        "key",
        "export",
        "--output",
        out_pub.to_str().unwrap(),
        "--json",
    ]));
    assert!(exp_file.stderr.is_empty(), "{}", stderr(&exp_file));
    let exp_file_text = stdout(&exp_file);
    assert_valid_envelope(&exp_file_text, "key export", true);
    assert!(exp_file_text.contains(&format!("\"key_id\":\"{key_id}\"")));
    assert!(exp_file_text.contains(&format!("\"bytes_written\":{}", pub_bytes.len())));
    assert!(!exp_file_text.contains("\"public_key_hex\""));
    assert_eq!(fs::read(&out_pub).unwrap(), pub_bytes);

    // `ord key export-manifest --json` without `--output` embeds rendered manifest text inside JSON data.
    let man_stdout =
        ok(ord.run_in_process(["key", "export-manifest", "--label", "ci-signer", "--json"]));
    assert!(man_stdout.stderr.is_empty(), "{}", stderr(&man_stdout));
    let man_stdout_text = stdout(&man_stdout);
    assert_valid_envelope(&man_stdout_text, "key export-manifest", true);
    assert!(man_stdout_text.contains("\"output_path\":null"));
    assert!(man_stdout_text.contains("\"entry_count\":1"));
    assert!(man_stdout_text.contains(&format!(
        "\"key_id\":\"{key_id}\",\"label\":\"ci-signer\",\"status\":\"active\",\"reason\":null,\"has_public_key\":true"
    )));
    assert!(man_stdout_text.contains("\"manifest\":\"format = 1\\n"));
    assert!(!man_stdout_text.contains("pqvcs/secretkey"));

    // `ord key export-manifest --output <path> --json` writes file and emits metadata.
    let out_manifest = ord.dir().join("team.manifest");
    let man_file = ok(ord.run_in_process([
        "key",
        "export-manifest",
        "--label",
        "ci-signer",
        "--output",
        out_manifest.to_str().unwrap(),
        "--json",
    ]));
    assert!(man_file.stderr.is_empty(), "{}", stderr(&man_file));
    let man_file_text = stdout(&man_file);
    assert_valid_envelope(&man_file_text, "key export-manifest", true);
    assert!(man_file_text.contains("\"entry_count\":1"));
    assert!(!man_file_text.contains("\"manifest\":"));
    let written_manifest = fs::read_to_string(&out_manifest).unwrap();
    assert!(written_manifest.starts_with("format = 1\n"));
    assert!(man_file_text.contains(&format!("\"bytes_written\":{}", written_manifest.len())));

    // Error envelopes for both export commands.
    let bad_export = ord.run_in_process(["key", "export", "deadbeef", "--json"]);
    assert_eq!(bad_export.status.code(), Some(1));
    assert!(bad_export.stdout.is_empty());
    assert_valid_envelope(&stderr(&bad_export), "key export", false);

    let bad_manifest = ord.run_in_process(["key", "export-manifest", "deadbeef", "--json"]);
    assert_eq!(bad_manifest.status.code(), Some(1));
    assert!(bad_manifest.stdout.is_empty());
    assert_valid_envelope(&stderr(&bad_manifest), "key export-manifest", false);
}

#[test]
fn key_import_json_dry_run_requires_yes_and_applies_cleanly() {
    let source = OrdHarness::shared("gov-json-import-src");
    ok(source.run_in_process(["init", "--no-git"]));
    let manifest_path = source.dir().join("team.manifest");
    ok(source.run_in_process([
        "key",
        "export-manifest",
        "--label",
        "alice-laptop",
        "--output",
        manifest_path.to_str().unwrap(),
    ]));

    let exp = ok(source.run_in_process(["key", "export", "--json"]));
    let alice_id = extract_json_string(&stdout(&exp), "key_id").to_owned();

    let target = OrdHarness::new("gov-json-import-dst");
    ok(target.run_in_process(["init", "--no-git"]));

    // 1. `--json` without `--yes` or `--dry-run` fails fast with confirmation_required.
    let no_yes = target.run_in_process([
        "key",
        "import",
        manifest_path.to_str().unwrap(),
        "--local",
        "--json",
    ]);
    assert_eq!(no_yes.status.code(), Some(1));
    assert!(no_yes.stdout.is_empty(), "{}", stdout(&no_yes));
    let no_yes_err = stderr(&no_yes);
    assert_valid_envelope(&no_yes_err, "key import", false);
    assert!(
        no_yes_err.contains("\"kind\":\"confirmation_required\""),
        "{no_yes_err}"
    );
    assert!(!target.work().join(".ord/signers").join(&alice_id).exists());
    assert!(!target.work().join(".ord/trust.toml").exists());

    // 2. `--json --dry-run` emits full planned diff without mutating trust stores or `.ord/signers/`.
    let dry = ok(target.run_in_process([
        "key",
        "import",
        manifest_path.to_str().unwrap(),
        "--local",
        "--dry-run",
        "--json",
    ]));
    assert!(dry.stderr.is_empty(), "{}", stderr(&dry));
    let dry_text = stdout(&dry);
    assert_valid_envelope(&dry_text, "key import", true);
    for expected in [
        "\"scope\":\"local\"",
        "\"dry_run\":true",
        "\"applied\":false",
        "\"change_count\":1",
        "\"installed_count\":0",
        &format!("\"key_id\":\"{alice_id}\""),
        "\"label\":\"alice-laptop\"",
        "\"status\":\"active\"",
        "\"changed\":true",
        "\"updates_trust\":true",
        "\"install_signer\":true",
        "\"add (trust)\"",
        "\"install public key\"",
    ] {
        assert!(
            dry_text.contains(expected),
            "missing {expected}: {dry_text}"
        );
    }
    assert!(!target.work().join(".ord/signers").join(&alice_id).exists());
    assert!(!target.work().join(".ord/trust.toml").exists());

    // 3. `--json --yes` suppresses plain-text summary, applies changes, and emits JSON result.
    let applied = ok(target.run_in_process([
        "key",
        "import",
        manifest_path.to_str().unwrap(),
        "--local",
        "--yes",
        "--json",
    ]));
    assert!(applied.stderr.is_empty(), "{}", stderr(&applied));
    let applied_text = stdout(&applied);
    assert_valid_envelope(&applied_text, "key import", true);
    assert!(applied_text.contains("\"dry_run\":false"));
    assert!(applied_text.contains("\"applied\":true"));
    assert!(applied_text.contains("\"change_count\":1"));
    assert!(applied_text.contains("\"installed_count\":1"));
    assert!(target.work().join(".ord/signers").join(&alice_id).is_file());

    // 4. Re-running with `--yes --json` when nothing changed reports applied:false, change_count:0.
    let noop = ok(target.run_in_process([
        "key",
        "import",
        manifest_path.to_str().unwrap(),
        "--local",
        "--yes",
        "--json",
    ]));
    assert!(noop.stderr.is_empty(), "{}", stderr(&noop));
    let noop_text = stdout(&noop);
    assert_valid_envelope(&noop_text, "key import", true);
    assert!(noop_text.contains("\"applied\":false"));
    assert!(noop_text.contains("\"change_count\":0"));
    assert!(noop_text.contains("\"installed_count\":0"));

    // 5. Missing manifest file emits error envelope on stderr.
    let missing = target.run_in_process([
        "key",
        "import",
        target.dir().join("missing.manifest").to_str().unwrap(),
        "--yes",
        "--json",
    ]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stdout.is_empty());
    assert_valid_envelope(&stderr(&missing), "key import", false);
}

#[test]
fn key_rotate_revoke_label_trust_untrust_emit_json_and_error_envelopes() {
    let ord = OrdHarness::new("gov-json-key-mutate");
    ok(ord.run_in_process(["init", "--no-git"]));

    let initial_exp = ok(ord.run_in_process(["key", "export", "--json"]));
    let initial_id = extract_json_string(&stdout(&initial_exp), "key_id").to_owned();

    // `ord key label --json`
    let label_out = ok(ord.run_in_process([
        "key",
        "label",
        &initial_id,
        "workstation",
        "--local",
        "--json",
    ]));
    assert!(label_out.stderr.is_empty(), "{}", stderr(&label_out));
    let label_text = stdout(&label_out);
    assert_valid_envelope(&label_text, "key label", true);
    assert!(label_text.contains(&format!(
        "\"key_id\":\"{initial_id}\",\"label\":\"workstation\",\"scope\":\"local\""
    )));

    // `ord key trust --json` (by public key file installs signer in repo)
    let peer_pair = KeyPair::generate(Profile::Default).unwrap();
    let peer_id = hex::encode(peer_pair.public().key_id().as_bytes());
    let peer_pub = ord.dir().join("peer.pub");
    fs::write(
        &peer_pub,
        PublicKeyFile {
            key: peer_pair.public().clone(),
        }
        .encode()
        .unwrap(),
    )
    .unwrap();

    let trust_out = ok(ord.run_in_process([
        "key",
        "trust",
        peer_pub.to_str().unwrap(),
        "--label",
        "peer-ci",
        "--local",
        "--json",
    ]));
    assert!(trust_out.stderr.is_empty(), "{}", stderr(&trust_out));
    let trust_text = stdout(&trust_out);
    assert_valid_envelope(&trust_text, "key trust", true);
    assert!(trust_text.contains(&format!(
        "\"key_id\":\"{peer_id}\",\"scope\":\"local\",\"trusted\":true,\"label\":\"peer-ci\",\"installed_in_repository\":true"
    )));

    // `ord key untrust --json`
    let untrust_out = ok(ord.run_in_process(["key", "untrust", &peer_id, "--local", "--json"]));
    assert!(untrust_out.stderr.is_empty(), "{}", stderr(&untrust_out));
    let untrust_text = stdout(&untrust_out);
    assert_valid_envelope(&untrust_text, "key untrust", true);
    assert!(untrust_text.contains(&format!(
        "\"key_id\":\"{peer_id}\",\"scope\":\"local\",\"trusted\":false"
    )));

    // `ord key rotate --json`
    let rotate_out = ok(ord.run_in_process(["key", "rotate", "--local", "--json"]));
    assert!(rotate_out.stderr.is_empty(), "{}", stderr(&rotate_out));
    let rotate_text = stdout(&rotate_out);
    assert_valid_envelope(&rotate_text, "key rotate", true);
    let new_id = extract_json_string(&rotate_text, "key_id").to_owned();
    assert_ne!(new_id, initial_id);
    assert!(rotate_text.contains(&format!("\"previous_key_id\":\"{initial_id}\"")));
    assert!(rotate_text.contains("\"archive_entry\":\""));
    assert!(rotate_text.contains("\"label\":\"workstation\""));
    assert!(rotate_text.contains("\"scope\":\"local\""));
    assert!(rotate_text.contains("\"installed_in_repository\":true"));
    assert!(!rotate_text.contains("pqvcs/secretkey"));
    assert!(!rotate_text.contains("pqvcs-secret-key"));

    // `ord key revoke --json`
    let revoke_out = ok(ord.run_in_process([
        "key",
        "revoke",
        &initial_id,
        "--local",
        "--reason",
        "rotated out",
        "--json",
    ]));
    assert!(revoke_out.stderr.is_empty(), "{}", stderr(&revoke_out));
    let revoke_text = stdout(&revoke_out);
    assert_valid_envelope(&revoke_text, "key revoke", true);
    assert!(revoke_text.contains(&format!(
        "\"key_id\":\"{initial_id}\",\"scope\":\"local\",\"revoked\":true,\"reason\":\"rotated out\""
    )));

    // Human output still works unchanged for mutating key commands.
    let human_label =
        ok(ord.run_in_process(["key", "label", &new_id, "workstation-v2", "--local"]));
    assert!(stdout(&human_label).contains("labeled"));
    assert!(stdout(&human_label).contains("workstation-v2"));

    // Error envelopes for each of label, trust, untrust, rotate, revoke.
    let bad_label = ord.run_in_process(["key", "label", "zz", "bad", "--json"]);
    assert_eq!(bad_label.status.code(), Some(1));
    assert!(bad_label.stdout.is_empty());
    assert_valid_envelope(&stderr(&bad_label), "key label", false);

    let bad_trust = ord.run_in_process(["key", "trust", "does-not-exist.pub", "--json"]);
    assert_eq!(bad_trust.status.code(), Some(1));
    assert!(bad_trust.stdout.is_empty());
    assert_valid_envelope(&stderr(&bad_trust), "key trust", false);

    let bad_untrust = ord.run_in_process(["key", "untrust", "zz", "--json"]);
    assert_eq!(bad_untrust.status.code(), Some(1));
    assert!(bad_untrust.stdout.is_empty());
    assert_valid_envelope(&stderr(&bad_untrust), "key untrust", false);

    let bad_rotate = ord.run_in_process(["key", "rotate", "--label", "", "--json"]);
    assert_eq!(bad_rotate.status.code(), Some(1));
    assert!(bad_rotate.stdout.is_empty());
    assert_valid_envelope(&stderr(&bad_rotate), "key rotate", false);

    let bad_revoke = ord.run_in_process(["key", "revoke", &initial_id, "--reason", "", "--json"]);
    assert_eq!(bad_revoke.status.code(), Some(1));
    assert!(bad_revoke.stdout.is_empty());
    assert_valid_envelope(&stderr(&bad_revoke), "key revoke", false);
}

#[test]
fn hosted_mutating_commands_emit_json_and_error_envelopes() {
    let ord = OrdHarness::shared("gov-json-hosted");
    ok(ord.run_in_process(["init", "--no-git"]));

    // Prepare publisher key and install via `ord hosted trust-publisher --json`.
    let pub_pair = KeyPair::generate(Profile::Default).unwrap();
    let pub_id = hex::encode(pub_pair.public().key_id().as_bytes());
    let pub_path = ord.dir().join("publisher.pub");
    fs::write(
        &pub_path,
        PublicKeyFile {
            key: pub_pair.public().clone(),
        }
        .encode()
        .unwrap(),
    )
    .unwrap();

    let trust = ok(ord.run_in_process([
        "hosted",
        "trust-publisher",
        pub_path.to_str().unwrap(),
        "--json",
    ]));
    assert!(trust.stderr.is_empty(), "{}", stderr(&trust));
    let trust_text = stdout(&trust);
    assert_valid_envelope(&trust_text, "hosted trust-publisher", true);
    assert!(trust_text.contains(&format!("\"key_id\":\"{pub_id}\",\"installed\":true")));

    // Preview to obtain exact digest.
    let mut prev1_args = enrollment_args_for("preview", 1, *pub_pair.public().key_id().as_bytes());
    prev1_args.push("--json".to_owned());
    let prev1 = ok(ord.run_in_process(prev1_args));
    let digest1 = extract_json_string(&stdout(&prev1), "preview_digest").to_owned();

    // 1. `ord hosted enroll --json` -> outcome: "pinned"
    let mut enroll1_args = enrollment_args_for("enroll", 1, *pub_pair.public().key_id().as_bytes());
    enroll1_args.push("--approve-digest".to_owned());
    enroll1_args.push(digest1.clone());
    enroll1_args.push("--json".to_owned());
    let enroll1 = ok(ord.run_in_process(enroll1_args.clone()));
    assert!(enroll1.stderr.is_empty(), "{}", stderr(&enroll1));
    let enroll1_text = stdout(&enroll1);
    assert_valid_envelope(&enroll1_text, "hosted enroll", true);
    for expected in [
        "\"enrolled\":true",
        &format!("\"preview_digest\":\"{digest1}\""),
        "\"sync_enabled\":true",
        "\"outcome\":\"pinned\"",
    ] {
        assert!(
            enroll1_text.contains(expected),
            "missing {expected}: {enroll1_text}"
        );
    }

    // 2. Retry `ord hosted enroll --json` -> outcome: "already_pinned"
    let enroll_retry = ok(ord.run_in_process(enroll1_args));
    assert!(enroll_retry.stderr.is_empty(), "{}", stderr(&enroll_retry));
    let retry_text = stdout(&enroll_retry);
    assert_valid_envelope(&retry_text, "hosted enroll", true);
    assert!(retry_text.contains("\"outcome\":\"already_pinned\""));

    // 3. `ord hosted disable-sync --json`
    let disable = ok(ord.run_in_process(["hosted", "disable-sync", "--json"]));
    assert!(disable.stderr.is_empty(), "{}", stderr(&disable));
    let disable_text = stdout(&disable);
    assert_valid_envelope(&disable_text, "hosted disable-sync", true);
    assert!(disable_text.contains("\"enrolled\":true"));
    assert!(disable_text.contains(&format!("\"preview_digest\":\"{digest1}\"")));
    assert!(disable_text.contains("\"sync_enabled\":false"));

    // 4. `ord hosted enable-sync --json`
    let enable = ok(ord.run_in_process(["hosted", "enable-sync", "--json"]));
    assert!(enable.stderr.is_empty(), "{}", stderr(&enable));
    let enable_text = stdout(&enable);
    assert_valid_envelope(&enable_text, "hosted enable-sync", true);
    assert!(enable_text.contains("\"enrolled\":true"));
    assert!(enable_text.contains(&format!("\"preview_digest\":\"{digest1}\"")));
    assert!(enable_text.contains("\"sync_enabled\":true"));

    // 5. `ord hosted enroll --replace --json` -> outcome: "replaced"
    let mut prev2_args = enrollment_args_for("preview", 2, *pub_pair.public().key_id().as_bytes());
    prev2_args.push("--json".to_owned());
    let prev2 = ok(ord.run_in_process(prev2_args));
    let digest2 = extract_json_string(&stdout(&prev2), "preview_digest").to_owned();
    let mut enroll2_args = enrollment_args_for("enroll", 2, *pub_pair.public().key_id().as_bytes());
    enroll2_args.push("--approve-digest".to_owned());
    enroll2_args.push(digest2.clone());
    enroll2_args.push("--replace".to_owned());
    enroll2_args.push("--json".to_owned());
    let enroll2 = ok(ord.run_in_process(enroll2_args));
    assert!(enroll2.stderr.is_empty(), "{}", stderr(&enroll2));
    let enroll2_text = stdout(&enroll2);
    assert_valid_envelope(&enroll2_text, "hosted enroll", true);
    assert!(enroll2_text.contains(&format!("\"preview_digest\":\"{digest2}\"")));
    assert!(enroll2_text.contains("\"outcome\":\"replaced\""));

    // 6. `ord hosted unenroll --yes --json`
    let unenroll = ok(ord.run_in_process(["hosted", "unenroll", "--yes", "--json"]));
    assert!(unenroll.stderr.is_empty(), "{}", stderr(&unenroll));
    let unenroll_text = stdout(&unenroll);
    assert_valid_envelope(&unenroll_text, "hosted unenroll", true);
    assert!(unenroll_text.contains("\"enrolled\":false"));
    assert!(unenroll_text.contains(&format!("\"preview_digest\":\"{digest2}\"")));
    assert!(unenroll_text.contains("\"sync_enabled\":false"));

    // Error envelopes for all 5 mutating hosted commands.
    let bad_enroll = {
        let mut args = enrollment_args_for("enroll", 1, *pub_pair.public().key_id().as_bytes());
        args.push("--approve-digest".to_owned());
        args.push(hex48(0));
        args.push("--json".to_owned());
        ord.run_in_process(args)
    };
    assert_eq!(bad_enroll.status.code(), Some(1));
    assert!(bad_enroll.stdout.is_empty());
    assert_valid_envelope(&stderr(&bad_enroll), "hosted enroll", false);

    let bad_unenroll = ord.run_in_process(["hosted", "unenroll", "--yes", "--json"]);
    assert_eq!(bad_unenroll.status.code(), Some(1));
    assert!(bad_unenroll.stdout.is_empty());
    assert_valid_envelope(&stderr(&bad_unenroll), "hosted unenroll", false);

    let bad_trust = ord.run_in_process([
        "hosted",
        "trust-publisher",
        ord.dir().join("missing.pub").to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(bad_trust.status.code(), Some(1));
    assert!(bad_trust.stdout.is_empty());
    assert_valid_envelope(&stderr(&bad_trust), "hosted trust-publisher", false);

    let bad_disable = ord.run_in_process(["hosted", "disable-sync", "--json"]);
    assert_eq!(bad_disable.status.code(), Some(1));
    assert!(bad_disable.stdout.is_empty());
    assert_valid_envelope(&stderr(&bad_disable), "hosted disable-sync", false);

    let bad_enable = ord.run_in_process(["hosted", "enable-sync", "--json"]);
    assert_eq!(bad_enable.status.code(), Some(1));
    assert!(bad_enable.stdout.is_empty());
    assert_valid_envelope(&stderr(&bad_enable), "hosted enable-sync", false);
}

#[test]
fn non_governance_utilities_remain_json_unsupported() {
    let ord = OrdHarness::shared("gov-json-excluded-utilities");
    ok(ord.run_in_process(["init", "--no-git"]));
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "init"]));

    for (args, expected_cmd) in [
        (vec!["--json", "file", "show", "a.txt"], "file show"),
        (vec!["--json", "completions", "bash"], "completions"),
        (vec!["--json", "agent", "--", "echo", "hi"], "agent"),
        (vec!["--json", "git", "lfs", "status"], "git lfs"),
        (
            vec!["--json", "git", "submodule", "status"],
            "git submodule",
        ),
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected failure for {expected_cmd}"
        );
        assert!(out.stdout.is_empty(), "{}", stdout(&out));
        let err = stderr(&out);
        assert_valid_envelope(&err, expected_cmd, false);
        assert!(
            err.contains("\"kind\":\"json_unsupported\""),
            "expected json_unsupported for {expected_cmd}: {err}"
        );
    }
}
