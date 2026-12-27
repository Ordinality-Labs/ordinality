//! Integration tests for JSON envelopes on history reshaping, stash, recovery,
//! tag, key, proof protect, and local hosted management commands.

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

use super::cli_json::assert_valid_envelope;

#[test]
fn history_reshaping_and_op_restore_json_envelopes() {
    let ord = OrdHarness::shared("json-reshape-and-op-restore");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    std::fs::write(ord.work().join("a.txt"), "one\n").unwrap();
    std::fs::write(ord.work().join("b.txt"), "two\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "initial"]).status.code(), Some(0));

    // `ord describe --json` without `-m` refuses to spawn an editor.
    let desc_no_msg = ord.run(["describe", "--json"]);
    assert_eq!(desc_no_msg.status.code(), Some(1));
    assert!(desc_no_msg.stdout.is_empty(), "{}", stdout(&desc_no_msg));
    assert_valid_envelope(&stderr(&desc_no_msg), "describe", false);

    // `ord describe --json -m ...` (dry-run and real)
    let desc_dry = ord.run([
        "describe",
        "-r",
        "@-",
        "-m",
        "renamed",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(desc_dry.status.code(), Some(0), "{}", stderr(&desc_dry));
    let desc_dry_text = stdout(&desc_dry);
    assert_valid_envelope(&desc_dry_text, "describe", true);
    assert!(
        desc_dry_text.contains("\"dry_run\":true"),
        "{desc_dry_text}"
    );

    let desc = ord.run(["describe", "-r", "@-", "-m", "renamed", "--json"]);
    assert_eq!(desc.status.code(), Some(0), "{}", stderr(&desc));
    let desc_text = stdout(&desc);
    assert_valid_envelope(&desc_text, "describe", true);
    assert!(desc_text.contains("\"dry_run\":false"), "{desc_text}");
    assert!(desc_text.contains("\"op_id\":\""), "{desc_text}");

    // `ord split --json`
    let split = ord.run(["split", "-r", "@-", "-m", "only a", "--json", "a.txt"]);
    assert_eq!(split.status.code(), Some(0), "{}", stderr(&split));
    let split_text = stdout(&split);
    assert_valid_envelope(&split_text, "split", true);
    assert!(split_text.contains("\"dry_run\":false"), "{split_text}");
    assert!(split_text.contains("\"op_id\":\""), "{split_text}");

    // `ord squash --json`
    let squash = ord.run(["squash", "-r", "@-", "-m", "squashed", "--json"]);
    assert_eq!(squash.status.code(), Some(0), "{}", stderr(&squash));
    let squash_text = stdout(&squash);
    assert_valid_envelope(&squash_text, "squash", true);
    assert!(squash_text.contains("\"dry_run\":false"), "{squash_text}");
    assert!(squash_text.contains("\"op_id\":\""), "{squash_text}");

    // `ord abandon --json`
    std::fs::write(ord.work().join("c.txt"), "three\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "to abandon"]).status.code(), Some(0));
    let abandon = ord.run(["abandon", "@-", "--json"]);
    assert_eq!(abandon.status.code(), Some(0), "{}", stderr(&abandon));
    let abandon_text = stdout(&abandon);
    assert_valid_envelope(&abandon_text, "abandon", true);
    assert!(abandon_text.contains("\"dry_run\":false"), "{abandon_text}");

    // `ord op restore --dry-run --json` and `ord op restore --json`
    let op_marker = "\"op_id\":\"";
    let op_start = squash_text.find(op_marker).unwrap() + op_marker.len();
    let op_end = squash_text[op_start..].find('"').unwrap() + op_start;
    let target_op_id = &squash_text[op_start..op_end];

    let op_restore_dry = ord.run(["op", "restore", target_op_id, "--dry-run", "--json"]);
    assert_eq!(
        op_restore_dry.status.code(),
        Some(0),
        "{}",
        stderr(&op_restore_dry)
    );
    let op_restore_dry_text = stdout(&op_restore_dry);
    assert_valid_envelope(&op_restore_dry_text, "op restore", true);
    assert!(
        op_restore_dry_text.contains("\"dry_run\":true"),
        "{op_restore_dry_text}"
    );

    let op_restore = ord.run(["op", "restore", target_op_id, "--json"]);
    assert_eq!(op_restore.status.code(), Some(0), "{}", stderr(&op_restore));
    let op_restore_text = stdout(&op_restore);
    assert_valid_envelope(&op_restore_text, "op restore", true);
    assert!(
        op_restore_text.contains("\"dry_run\":false"),
        "{op_restore_text}"
    );
    assert!(
        op_restore_text.contains("\"op_id\":\""),
        "{op_restore_text}"
    );
}

#[test]
fn stash_tag_and_key_mutations_json_envelopes() {
    let ord = OrdHarness::shared("json-stash-tag-key");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));
    std::fs::write(ord.work().join("file.txt"), "base\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "base"]).status.code(), Some(0));

    // `ord stash push --json`, `ord stash pop --dry-run --json`, `ord stash pop --json`, `ord stash drop --json`
    std::fs::write(ord.work().join("file.txt"), "stashed 1\n").unwrap();
    let push1 = ord.run(["stash", "push", "-m", "first stash", "--json"]);
    assert_eq!(push1.status.code(), Some(0), "{}", stderr(&push1));
    let push1_text = stdout(&push1);
    assert_valid_envelope(&push1_text, "stash push", true);
    assert!(push1_text.contains("\"op_id\":\""), "{push1_text}");

    let pop_dry = ord.run(["stash", "pop", "--dry-run", "--json"]);
    assert_eq!(pop_dry.status.code(), Some(0), "{}", stderr(&pop_dry));
    let pop_dry_text = stdout(&pop_dry);
    assert_valid_envelope(&pop_dry_text, "stash pop", true);
    assert!(pop_dry_text.contains("\"dry_run\":true"), "{pop_dry_text}");

    let pop = ord.run(["stash", "pop", "--json"]);
    assert_eq!(pop.status.code(), Some(0), "{}", stderr(&pop));
    let pop_text = stdout(&pop);
    assert_valid_envelope(&pop_text, "stash pop", true);
    assert!(pop_text.contains("\"dry_run\":false"), "{pop_text}");

    let push2 = ord.run(["stash", "push", "-m", "second stash", "--json"]);
    assert_eq!(push2.status.code(), Some(0), "{}", stderr(&push2));
    let drop = ord.run(["stash", "drop", "--json"]);
    assert_eq!(drop.status.code(), Some(0), "{}", stderr(&drop));
    let drop_text = stdout(&drop);
    assert_valid_envelope(&drop_text, "stash drop", true);
    assert!(drop_text.contains("\"dropped_op_id\":\""), "{drop_text}");

    // `ord tag set --json` and `ord tag delete --json`
    let tag_set = ord.run(["tag", "set", "v1.0", "--json"]);
    assert_eq!(tag_set.status.code(), Some(0), "{}", stderr(&tag_set));
    let tag_set_text = stdout(&tag_set);
    assert_valid_envelope(&tag_set_text, "tag set", true);
    assert!(tag_set_text.contains("\"name\":\"v1.0\""), "{tag_set_text}");
    assert!(tag_set_text.contains("\"created\":true"), "{tag_set_text}");

    let tag_del = ord.run(["tag", "delete", "v1.0", "--json"]);
    assert_eq!(tag_del.status.code(), Some(0), "{}", stderr(&tag_del));
    let tag_del_text = stdout(&tag_del);
    assert_valid_envelope(&tag_del_text, "tag delete", true);
    assert!(tag_del_text.contains("\"name\":\"v1.0\""), "{tag_del_text}");

    // `ord key export --json` (inline and `-o`), `key label`, `key trust`, `key untrust`
    let export_inline = ord.run(["key", "export", "--json"]);
    assert_eq!(
        export_inline.status.code(),
        Some(0),
        "{}",
        stderr(&export_inline)
    );
    let export_inline_text = stdout(&export_inline);
    assert_valid_envelope(&export_inline_text, "key export", true);
    assert!(
        export_inline_text.contains("\"public_key_hex\":\""),
        "{export_inline_text}"
    );
    let marker = "\"key_id\":\"";
    let start = export_inline_text.find(marker).unwrap() + marker.len();
    let end = export_inline_text[start..].find('"').unwrap() + start;
    let key_id = export_inline_text[start..end].to_owned();

    let key_file = ord.work().join("exported.pub");
    let export_file = ord.run(["key", "export", "-o", key_file.to_str().unwrap(), "--json"]);
    assert_eq!(
        export_file.status.code(),
        Some(0),
        "{}",
        stderr(&export_file)
    );
    let export_file_text = stdout(&export_file);
    assert_valid_envelope(&export_file_text, "key export", true);
    assert!(key_file.is_file());

    let label = ord.run(["key", "label", &key_id, "alice", "--local", "--json"]);
    assert_eq!(label.status.code(), Some(0), "{}", stderr(&label));
    let label_text = stdout(&label);
    assert_valid_envelope(&label_text, "key label", true);
    assert!(label_text.contains("\"label\":\"alice\""), "{label_text}");

    let trust = ord.run([
        "key",
        "trust",
        key_file.to_str().unwrap(),
        "--local",
        "--json",
    ]);
    assert_eq!(trust.status.code(), Some(0), "{}", stderr(&trust));
    let trust_text = stdout(&trust);
    assert_valid_envelope(&trust_text, "key trust", true);
    assert!(trust_text.contains("\"trusted\":true"), "{trust_text}");

    let untrust = ord.run(["key", "untrust", &key_id, "--local", "--json"]);
    assert_eq!(untrust.status.code(), Some(0), "{}", stderr(&untrust));
    let untrust_text = stdout(&untrust);
    assert_valid_envelope(&untrust_text, "key untrust", true);
    assert!(untrust_text.contains("\"trusted\":false"), "{untrust_text}");

    // `ord key export-manifest --json` (inline and `-o`), `key import --json`, `key rotate --json`, `key revoke --json`
    let manifest_inline = ord.run(["key", "export-manifest", "--json"]);
    assert_eq!(
        manifest_inline.status.code(),
        Some(0),
        "{}",
        stderr(&manifest_inline)
    );
    let manifest_inline_text = stdout(&manifest_inline);
    assert_valid_envelope(&manifest_inline_text, "key export-manifest", true);
    assert!(
        manifest_inline_text.contains("\"manifest\":\""),
        "{manifest_inline_text}"
    );

    let manifest_file = ord.work().join("team.manifest");
    let manifest_out = ord.run([
        "key",
        "export-manifest",
        "-o",
        manifest_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        manifest_out.status.code(),
        Some(0),
        "{}",
        stderr(&manifest_out)
    );
    let manifest_out_text = stdout(&manifest_out);
    assert_valid_envelope(&manifest_out_text, "key export-manifest", true);
    assert!(manifest_file.is_file());

    let import_dry = ord.run([
        "key",
        "import",
        manifest_file.to_str().unwrap(),
        "--local",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(import_dry.status.code(), Some(0), "{}", stderr(&import_dry));
    let import_dry_text = stdout(&import_dry);
    assert_valid_envelope(&import_dry_text, "key import", true);
    assert!(
        import_dry_text.contains("\"dry_run\":true"),
        "{import_dry_text}"
    );

    let import_yes = ord.run([
        "key",
        "import",
        manifest_file.to_str().unwrap(),
        "--local",
        "--yes",
        "--json",
    ]);
    assert_eq!(import_yes.status.code(), Some(0), "{}", stderr(&import_yes));
    let import_yes_text = stdout(&import_yes);
    assert_valid_envelope(&import_yes_text, "key import", true);
    assert!(
        import_yes_text.contains("\"applied\":true"),
        "{import_yes_text}"
    );

    let rotate = ord.run(["key", "rotate", "--local", "--json"]);
    assert_eq!(rotate.status.code(), Some(0), "{}", stderr(&rotate));
    let rotate_text = stdout(&rotate);
    assert_valid_envelope(&rotate_text, "key rotate", true);
    assert!(
        rotate_text.contains("\"previous_key_id\":\""),
        "{rotate_text}"
    );

    let revoke = ord.run([
        "key", "revoke", &key_id, "--local", "--reason", "rotated", "--json",
    ]);
    assert_eq!(revoke.status.code(), Some(0), "{}", stderr(&revoke));
    let revoke_text = stdout(&revoke);
    assert_valid_envelope(&revoke_text, "key revoke", true);
    assert!(revoke_text.contains("\"revoked\":true"), "{revoke_text}");
}

#[test]
fn hosted_local_mutations_and_proof_protect_json_envelopes() {
    let ord = OrdHarness::shared("json-hosted-and-proof-protect");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    // Export device key to use as a valid `pqvcs/publickey/v1` publisher key file.
    let key_file = ord.work().join("publisher.pub");
    let exported = ord.run(["key", "export", "-o", key_file.to_str().unwrap(), "--json"]);
    assert_eq!(exported.status.code(), Some(0), "{}", stderr(&exported));

    let trust_pub = ord.run([
        "hosted",
        "trust-publisher",
        key_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(trust_pub.status.code(), Some(0), "{}", stderr(&trust_pub));
    let trust_pub_text = stdout(&trust_pub);
    assert_valid_envelope(&trust_pub_text, "hosted trust-publisher", true);
    assert!(
        trust_pub_text.contains("\"installed\":true"),
        "{trust_pub_text}"
    );

    let team = "11".repeat(16);
    let journal = "22".repeat(16);
    let target_log = "33".repeat(16);
    let publisher = "44".repeat(48);
    let roster = "55".repeat(48);
    let preview_file = ord.work().join("preview.bin");

    let preview = ord.run([
        "hosted",
        "preview",
        "--team",
        &team,
        "--authority-journal",
        &journal,
        "--target-log",
        &target_log,
        "--target",
        "main",
        "--trusted-policy-publisher",
        &publisher,
        "--witness-roster-digest",
        &roster,
        "--grant",
        "enrolled-reader",
        "--transfer",
        "policy-distribution",
        "--evidence",
        "policy-releases",
        "--retention-ms",
        "86400000",
        "--cancellation-export-ms",
        "86400000",
        "--out",
        preview_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(preview.status.code(), Some(0), "{}", stderr(&preview));
    let preview_text = stdout(&preview);
    let marker = "\"preview_digest\":\"";
    let start = preview_text.find(marker).unwrap() + marker.len();
    let end = preview_text[start..].find('"').unwrap() + start;
    let digest = &preview_text[start..end];

    let enroll = ord.run([
        "hosted",
        "enroll",
        "--from-preview",
        preview_file.to_str().unwrap(),
        "--approve-digest",
        digest,
        "--json",
    ]);
    assert_eq!(enroll.status.code(), Some(0), "{}", stderr(&enroll));
    let enroll_text = stdout(&enroll);
    assert_valid_envelope(&enroll_text, "hosted enroll", true);
    assert!(enroll_text.contains("\"enrolled\":true"), "{enroll_text}");

    let disable = ord.run(["hosted", "disable-sync", "--json"]);
    assert_eq!(disable.status.code(), Some(0), "{}", stderr(&disable));
    let disable_text = stdout(&disable);
    assert_valid_envelope(&disable_text, "hosted disable-sync", true);
    assert!(
        disable_text.contains("\"sync_enabled\":false"),
        "{disable_text}"
    );

    let enable = ord.run(["hosted", "enable-sync", "--json"]);
    assert_eq!(enable.status.code(), Some(0), "{}", stderr(&enable));
    let enable_text = stdout(&enable);
    assert_valid_envelope(&enable_text, "hosted enable-sync", true);
    assert!(
        enable_text.contains("\"sync_enabled\":true"),
        "{enable_text}"
    );

    let unenroll = ord.run(["hosted", "unenroll", "--yes", "--json"]);
    assert_eq!(unenroll.status.code(), Some(0), "{}", stderr(&unenroll));
    let unenroll_text = stdout(&unenroll);
    assert_valid_envelope(&unenroll_text, "hosted unenroll", true);
    assert!(
        unenroll_text.contains("\"enrolled\":false"),
        "{unenroll_text}"
    );

    // `ord proof protect --json` is accepted by the parser and emits a
    // structured JSON envelope (error envelope here since input files are missing).
    let protect = ord.run([
        "proof",
        "protect",
        "missing.ocp",
        "--descriptor",
        "missing.desc",
        "--reconciliation",
        "missing.rec",
        "--evaluation-time",
        "100",
        "--trust-anchors",
        key_file.to_str().unwrap(),
        "-o",
        ord.work().join("protected.ocp").to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(protect.status.code(), Some(1));
    assert!(protect.stdout.is_empty(), "{}", stdout(&protect));
    let protect_err = stderr(&protect);
    assert_valid_envelope(&protect_err, "proof protect", false);
    assert!(protect_err.contains("\"kind\":\"io\""), "{protect_err}");
}
