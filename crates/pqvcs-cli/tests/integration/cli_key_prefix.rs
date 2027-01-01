//! Integration tests for unique `Key_ID` prefix resolution across all six
//! key-targeting `ord key` subcommands (`export`, `export-manifest`, `label`,
//! `trust`, `untrust`, `revoke`), file-vs-prefix precedence in `ord key trust`,
//! and strict 96-character parsing for persisted files.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::trust::parse_key_id;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;

use pqvcs_cli_test_support::{ok_output as ok, stderr, stdout, OrdHarness};

fn write_trusted_key(ord: &OrdHarness, key_id_hex: &str, label: &str) {
    ok(ord.run_in_process(["key", "trust", key_id_hex, "--label", label]));
}

#[test]
fn unique_prefixes_work_across_all_six_key_subcommands() {
    let ord = OrdHarness::new("key-prefix-all-six");
    ok(ord.run_in_process(["init", "--no-git"]));

    // Export the active device key to obtain its full 96-char Key_ID and bytes.
    let device_pub_bytes = ok(ord.run_in_process(["key", "export"])).stdout;
    let decoded = PublicKeyFile::decode(&device_pub_bytes).unwrap();
    let full_id = hex::encode(decoded.key.key_id().as_bytes());
    let prefix12 = &full_id[..12];
    let prefix4_upper = full_id[..4].to_ascii_uppercase();

    // `ord key list` displays the 12-char prefix.
    let list_out = stdout(&ok(ord.run_in_process(["key", "list"])));
    assert!(list_out.contains(prefix12), "{list_out}");

    // 1. `ord key export` with 12-char and 4-char (uppercase) unique prefixes.
    let export_12 = ok(ord.run_in_process(["key", "export", prefix12]));
    assert_eq!(export_12.stdout, device_pub_bytes);
    let export_4 = ok(ord.run_in_process(["key", "export", &prefix4_upper]));
    assert_eq!(export_4.stdout, device_pub_bytes);

    // 2. `ord key export-manifest` with 12-char and 4-char unique prefixes.
    let manifest_12 = stdout(&ok(ord.run_in_process([
        "key",
        "export-manifest",
        prefix12,
    ])));
    assert!(
        manifest_12.contains(&format!("key_id = {full_id}")),
        "{manifest_12}"
    );
    let manifest_4 = stdout(&ok(ord.run_in_process([
        "key",
        "export-manifest",
        &prefix4_upper,
    ])));
    assert!(
        manifest_4.contains(&format!("key_id = {full_id}")),
        "{manifest_4}"
    );

    // 3. `ord key label` with 12-char prefix.
    let label_out = stdout(&ok(ord.run_in_process([
        "key",
        "label",
        prefix12,
        "workstation",
    ])));
    assert!(label_out.contains(&full_id), "{label_out}");
    assert!(label_out.contains("workstation"), "{label_out}");

    // 4. `ord key trust` with 4-char uppercase prefix (known key, not a file).
    let trust_out = stdout(&ok(ord.run_in_process([
        "key",
        "trust",
        &prefix4_upper,
        "--local",
    ])));
    assert!(trust_out.contains(&full_id), "{trust_out}");

    // 5. `ord key untrust` with 12-char prefix.
    let untrust_out = stdout(&ok(
        ord.run_in_process(["key", "untrust", prefix12, "--local"])
    ));
    assert!(untrust_out.contains(&full_id), "{untrust_out}");

    // 6. `ord key revoke` with 4-char prefix.
    let revoke_out = stdout(&ok(ord.run_in_process([
        "key",
        "revoke",
        &prefix4_upper,
        "--local",
        "--reason",
        "rotated",
    ])));
    assert!(revoke_out.contains(&full_id), "{revoke_out}");
    assert!(revoke_out.contains("rotated"), "{revoke_out}");

    // Verify JSON output still emits full 96-character key_id.
    let list_json = stdout(&ok(ord.run_in_process(["key", "list", "--json"])));
    assert!(
        list_json.contains(&format!("\"key_id\":\"{full_id}\"")),
        "{list_json}"
    );
    assert!(list_json.contains("\"revoked\":true"), "{list_json}");
}

#[test]
fn ambiguous_and_too_short_prefixes_return_key_error() {
    let ord = OrdHarness::new("key-prefix-ambiguous");
    ok(ord.run_in_process(["init", "--no-git"]));

    // Two distinct 96-char Key_IDs sharing the first 6 hex characters.
    let key_a = format!("aabbcc{}", "11".repeat(45));
    let key_b = format!("aabbcc{}", "22".repeat(45));
    write_trusted_key(&ord, &key_a, "alice");
    write_trusted_key(&ord, &key_b, "bob");

    // Ambiguous 4-char and 6-char prefixes fail with CliError::Key across commands.
    for args in [
        vec!["key", "label", "aabb", "new-label"],
        vec!["key", "trust", "aabbcc"],
        vec!["key", "untrust", "aabbcc"],
        vec!["key", "revoke", "aabb"],
        vec!["key", "export", "aabbcc"],
        vec!["key", "export-manifest", "aabbcc"],
    ] {
        let out = ord.run_in_process(args.clone());
        assert!(!out.status.success(), "expected failure for {args:?}");
        let err = stderr(&out);
        assert!(
            err.contains("ambiguous Key_ID prefix") && err.contains("more hex characters"),
            "unexpected stderr for {args:?}: {err}"
        );
        assert!(
            err.contains("ord key list --full"),
            "expected --full hint for {args:?}: {err}"
        );
    }

    // Adding enough hex digits disambiguates.
    let disambiguated = stdout(&ok(
        ord.run_in_process(["key", "label", "aabbcc1", "alice2"])
    ));
    assert!(disambiguated.contains(&key_a), "{disambiguated}");

    // Prefixes shorter than 4 hex characters are always rejected even when unique.
    let short = ord.run_in_process(["key", "label", "aab", "nope"]);
    assert!(!short.status.success());
    let short_err = stderr(&short);
    assert!(
        short_err.contains("too short") && short_err.contains("4 hex characters"),
        "{short_err}"
    );
}

#[test]
fn trust_distinguishes_unknown_hex_prefix_from_missing_file_and_prefers_existing_file() {
    let laptop = OrdHarness::new("key-prefix-trust-laptop");
    ok(laptop.run_in_process(["init", "--no-git"]));
    let laptop_pub = ok(laptop.run_in_process(["key", "export"])).stdout;
    let laptop_id = hex::encode(
        PublicKeyFile::decode(&laptop_pub)
            .unwrap()
            .key
            .key_id()
            .as_bytes(),
    );

    let desktop = OrdHarness::new("key-prefix-trust-desktop");
    ok(desktop.run_in_process(["init", "--no-git"]));

    // Unknown hex prefix (no path separators) returns CliError::Key, not CliError::Io.
    let unknown_hex = desktop.run_in_process(["key", "trust", "deadbeef1234"]);
    assert!(!unknown_hex.status.success());
    let unknown_err = stderr(&unknown_hex);
    assert!(
        unknown_err.contains("no known key matches Key_ID prefix")
            && unknown_err.contains("ord key list --full"),
        "expected key error diagnostic, got: {unknown_err}"
    );
    assert!(
        !unknown_err.contains("entity not found") && !unknown_err.contains("No such file"),
        "must not fall through to file I/O: {unknown_err}"
    );

    // Missing file paths with path separators or non-hex chars still return CliError::Io.
    for missing in ["./deadbeef", "keys/deadbeef", "missing.pub"] {
        let out = desktop.run_in_process(["key", "trust", missing]);
        assert!(!out.status.success(), "expected failure for {missing}");
        let err = stderr(&out);
        assert!(
            !err.contains("no known key matches Key_ID prefix")
                && !err.contains("ord key list --full"),
            "expected io error diagnostic for {missing}, got: {err}"
        );
        assert!(
            err.contains(missing),
            "expected missing path {missing} in io diagnostic, got: {err}"
        );
    }

    // Existing file whose name is a valid hex prefix matching a known key takes precedence.
    let known_id = format!("cafe{}", "33".repeat(46));
    write_trusted_key(&desktop, &known_id, "known-other");

    let hex_named_file = desktop.work().join("cafe3333");
    fs::write(&hex_named_file, &laptop_pub).unwrap();

    let trust_file = stdout(&ok(desktop.run_in_process([
        "key",
        "trust",
        "cafe3333",
        "--label",
        "from-file",
    ])));
    // Must trust the public key inside the file (`laptop_id`), NOT `known_id`.
    assert!(trust_file.contains(&laptop_id), "{trust_file}");
    assert!(!trust_file.contains(&known_id), "{trust_file}");
}

#[test]
fn unknown_full_96_char_key_id_remains_accepted_and_export_stays_restricted_to_repo_signers() {
    let ord = OrdHarness::new("key-prefix-out-of-band");
    ok(ord.run_in_process(["init", "--no-git"]));

    let out_of_band_id = "de".repeat(48);
    assert_eq!(out_of_band_id.len(), 96);

    // Full 96-character Key_ID not present in any local store succeeds for label/trust/untrust/revoke.
    ok(ord.run_in_process(["key", "label", &out_of_band_id, "external"]));
    ok(ord.run_in_process(["key", "trust", &out_of_band_id]));
    ok(ord.run_in_process(["key", "untrust", &out_of_band_id]));
    ok(ord.run_in_process(["key", "revoke", &out_of_band_id, "--reason", "test"]));

    // Now the key is known in the trust store, so its 12-char prefix resolves:
    // `export` must still report it is not in `.ord/signers/`, while
    // `export-manifest` succeeds for TrustStore-only keys without inline public_key bytes.
    let prefix12 = &out_of_band_id[..12];
    let export_out = ord.run_in_process(["key", "export", prefix12]);
    assert!(
        !export_out.status.success(),
        "expected failure for key export"
    );
    let err = stderr(&export_out);
    assert!(
        err.contains("not found in repository signers") && err.contains(&out_of_band_id),
        "unexpected stderr for key export: {err}"
    );

    let manifest_out = stdout(&ok(ord.run_in_process([
        "key",
        "export-manifest",
        prefix12,
    ])));
    assert!(
        manifest_out.contains(&format!("key_id = {out_of_band_id}\n")),
        "{manifest_out}"
    );
    assert!(
        manifest_out.contains("label = external\n"),
        "{manifest_out}"
    );
    assert!(
        manifest_out.contains("status = revoked\n"),
        "{manifest_out}"
    );
    assert!(manifest_out.contains("reason = test\n"), "{manifest_out}");
    assert!(
        !manifest_out.contains("public_key ="),
        "TrustStore-only key should omit public_key: {manifest_out}"
    );

    // Strict parser remains 96 hex characters only (used for persisted stores, signer files, manifests).
    assert!(parse_key_id(prefix12).is_err());
    assert!(parse_key_id(&out_of_band_id).is_ok());

    // Team signer manifests must still reject truncated key_id values.
    let bad_manifest = ord.dir().join("bad.manifest");
    fs::write(
        &bad_manifest,
        format!("format = 1\n\n[signer]\nkey_id = {prefix12}\nlabel = short\nstatus = active\n"),
    )
    .unwrap();
    let import_out = ord.run_in_process(["key", "import", bad_manifest.to_str().unwrap(), "--yes"]);
    assert!(!import_out.status.success());
    assert!(
        stderr(&import_out).contains("invalid Key_ID"),
        "{}",
        stderr(&import_out)
    );
}
