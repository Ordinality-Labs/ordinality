//! Integration tests for full team key manifest sync (`export-manifest --all`,
//! single-key TrustStore-only `export-manifest`, `key import --check` and `--prune`)
//! and `ord verify --fail-on-revoked`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::keys::{ensure_signer_file, signer_path, Signer};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::fixture::{Hist, Item};
use pqvcs_cli_test_support::{ok_output as ok, stderr, stdout, OrdHarness};

#[test]
fn export_manifest_all_and_single_include_trust_store_keys_and_exclude_label_only() {
    let ord = OrdHarness::new("key-manifest-export-trust-store");
    ok(ord.run_in_process(["init", "--no-git"]));

    let who_out = stdout(&ok(ord.run_in_process(["who"])));
    let device_id = who_out
        .lines()
        .find_map(|line| line.strip_prefix("Key_ID:    "))
        .unwrap()
        .to_owned();

    // Three TrustStore-only keys (absent from `.ord/signers/`):
    // 1. trusted teammate
    // 2. pre-revoked key with reason
    // 3. label-only untrusted key (must NOT be promoted into `--all` manifest)
    let trusted_only_id = "aa".repeat(48);
    let revoked_only_id = "bb".repeat(48);
    let label_only_id = "cc".repeat(48);

    ok(ord.run_in_process([
        "key",
        "trust",
        &trusted_only_id,
        "--label",
        "onboarded-teammate",
    ]));
    ok(ord.run_in_process(["key", "label", &revoked_only_id, "departed-contractor"]));
    ok(ord.run_in_process([
        "key",
        "revoke",
        &revoked_only_id,
        "--reason",
        "offboarded Q4",
    ]));
    ok(ord.run_in_process(["key", "label", &label_only_id, "external-observer"]));

    // `export-manifest --all` includes device key, trusted TrustStore-only key,
    // and revoked TrustStore-only key (with label + reason), while excluding
    // the label-only untrusted entry.
    let all_manifest = stdout(&ok(ord.run_in_process(["key", "export-manifest", "--all"])));
    assert!(
        all_manifest.contains(&format!("key_id = {device_id}\n")),
        "{all_manifest}"
    );
    assert!(
        all_manifest.contains(&format!(
            "key_id = {trusted_only_id}\nlabel = onboarded-teammate\nstatus = active\n"
        )),
        "{all_manifest}"
    );
    assert!(
        all_manifest.contains(&format!(
            "key_id = {revoked_only_id}\nlabel = departed-contractor\nstatus = revoked\nreason = offboarded Q4\n"
        )),
        "{all_manifest}"
    );
    assert!(
        !all_manifest.contains(&label_only_id),
        "label-only untrusted key must not be exported by --all: {all_manifest}"
    );

    // Single-key `export-manifest <key_id>` works for a TrustStore-only key without `.ord/signers/`.
    let single = stdout(&ok(ord.run_in_process([
        "key",
        "export-manifest",
        &trusted_only_id,
    ])));
    assert!(
        single.contains(&format!(
            "key_id = {trusted_only_id}\nlabel = onboarded-teammate\nstatus = active\n"
        )),
        "{single}"
    );
    assert!(
        !single.contains("public_key ="),
        "TrustStore-only key has no public key bytes: {single}"
    );

    // Unknown full Key_ID absent from `.ord/signers/`, active device, and TrustStore fails.
    let unknown_id = "dd".repeat(48);
    let err_out = ord.run_in_process(["key", "export-manifest", &unknown_id]);
    assert_eq!(err_out.status.code(), Some(1));
    assert!(
        stderr(&err_out)
            .contains("not found in repository signers, active device key, or trust store"),
        "{}",
        stderr(&err_out)
    );
}

#[test]
fn import_check_and_prune_detect_drift_enforce_confirmation_and_preserve_signers() {
    let ord = OrdHarness::new("key-manifest-check-prune");
    let mut h = Hist::new(&ord.work(), HashAlgorithm::Sha384, Profile::Default);
    h.init();

    let alice_pair = KeyPair::generate(Profile::Default).unwrap();
    let bob_pair = KeyPair::generate(Profile::Default).unwrap();
    ensure_signer_file(h.repo(), alice_pair.public()).unwrap();
    ensure_signer_file(h.repo(), bob_pair.public()).unwrap();
    let alice_id = hex::encode(alice_pair.key_id().as_bytes());
    let bob_id = hex::encode(bob_pair.key_id().as_bytes());
    let bob_signer = signer_path(h.repo(), &bob_pair.key_id());
    h.close();

    // Trust both alice and bob globally, and also add a label-only untrusted key.
    let observer_id = "ee".repeat(48);
    ok(ord.run_in_process(["key", "trust", &alice_id, "--label", "alice"]));
    ok(ord.run_in_process(["key", "trust", &bob_id, "--label", "bob"]));
    ok(ord.run_in_process(["key", "label", &observer_id, "observer"]));

    // Manifest contains only alice (bob was offboarded and dropped from the manifest).
    let manifest_path = ord.dir().join("team.manifest");
    fs::write(
        &manifest_path,
        format!("format = 1\n\n[signer]\nkey_id = {alice_id}\nlabel = alice\nstatus = active\n"),
    )
    .unwrap();
    let manifest_arg = manifest_path.to_str().unwrap();

    // `--check` conflicts with `--yes` and `--dry-run`.
    let conflict_yes = ord.run_in_process(["key", "import", manifest_arg, "--check", "--yes"]);
    assert_eq!(conflict_yes.status.code(), Some(2));
    let conflict_dry = ord.run_in_process(["key", "import", manifest_arg, "--check", "--dry-run"]);
    assert_eq!(conflict_dry.status.code(), Some(2));

    // Without `--prune`, `--check` sees alice already matches -> exit 0.
    let check_no_prune = ok(ord.run_in_process(["key", "import", manifest_arg, "--check"]));
    assert!(
        stdout(&check_no_prune).contains("check: trust store is up to date"),
        "{}",
        stdout(&check_no_prune)
    );

    // With `--prune --check`, bob is detected as stale drift -> exit 1 without modifying disk.
    let check_prune = ord.run_in_process(["key", "import", manifest_arg, "--check", "--prune"]);
    assert_eq!(check_prune.status.code(), Some(1));
    let check_prune_out = stdout(&check_prune);
    assert!(check_prune_out.contains(&bob_id), "{check_prune_out}");
    assert!(
        check_prune_out.contains("prune (clear trust)"),
        "{check_prune_out}"
    );
    assert!(
        !check_prune_out.contains(&observer_id),
        "label-only key must not be pruned: {check_prune_out}"
    );
    assert!(
        stderr(&check_prune).contains("trust store drift detected"),
        "{}",
        stderr(&check_prune)
    );

    // `--dry-run --prune` still exits 0 and makes no changes.
    let dry_prune = ok(ord.run_in_process(["key", "import", manifest_arg, "--dry-run", "--prune"]));
    assert!(
        stdout(&dry_prune).contains("dry-run: no changes made"),
        "{}",
        stdout(&dry_prune)
    );

    // `--prune` without `--yes` in non-interactive mode fails with confirmation_required.
    let needs_yes = ord.run_in_process(["key", "import", manifest_arg, "--prune"]);
    assert_eq!(needs_yes.status.code(), Some(1));
    assert!(
        stderr(&needs_yes).contains("--yes"),
        "{}",
        stderr(&needs_yes)
    );

    // `--prune --yes` clears bob's trust, preserves bob's `.ord/signers/` file,
    // and keeps alice trusted and observer's label intact.
    let pruned = ok(ord.run_in_process(["key", "import", manifest_arg, "--prune", "--yes"]));
    assert!(
        stdout(&pruned).contains("1 signer(s) pruned"),
        "{}",
        stdout(&pruned)
    );
    assert!(
        bob_signer.is_file(),
        "prune must never delete .ord/signers/<key_id>"
    );

    let list_json = stdout(&ok(ord.run_in_process(["key", "list", "--json"])));
    assert!(
        list_json.contains(&format!(
            "\"key_id\":\"{alice_id}\",\"label\":\"alice\",\"trusted\":true"
        )),
        "{list_json}"
    );
    assert!(
        list_json.contains(&format!(
            "\"key_id\":\"{bob_id}\",\"label\":\"bob\",\"trusted\":false"
        )),
        "{list_json}"
    );
    assert!(
        list_json.contains(&format!(
            "\"key_id\":\"{observer_id}\",\"label\":\"observer\",\"trusted\":false"
        )),
        "{list_json}"
    );

    // Follow-up `--check --prune` now exits 0 (idempotent).
    ok(ord.run_in_process(["key", "import", manifest_arg, "--check", "--prune"]));
}

#[test]
fn import_local_prune_records_untrust_override_shadowing_global_trust() {
    let ord = OrdHarness::new("key-manifest-local-prune");
    ok(ord.run_in_process(["init", "--no-git"]));

    let who_out = stdout(&ok(ord.run_in_process(["who"])));
    let device_id = who_out
        .lines()
        .find_map(|line| line.strip_prefix("Key_ID:    "))
        .unwrap()
        .to_owned();
    let departed_id = "ab".repeat(48);

    // Departed key is trusted in BOTH user-global and repo-local scopes.
    ok(ord.run_in_process(["key", "trust", &departed_id, "--label", "departed"]));
    ok(ord.run_in_process([
        "key",
        "trust",
        &departed_id,
        "--local",
        "--label",
        "departed",
    ]));
    ok(ord.run_in_process([
        "key",
        "trust",
        &device_id,
        "--local",
        "--label",
        "active-dev",
    ]));

    // Manifest retains only `device_id`.
    let manifest_path = ord.dir().join("repo.manifest");
    fs::write(
        &manifest_path,
        format!(
            "format = 1\n\n[signer]\nkey_id = {device_id}\nlabel = active-dev\nstatus = active\n"
        ),
    )
    .unwrap();
    let manifest_arg = manifest_path.to_str().unwrap();

    // `--local --prune --yes` must write an explicit local untrust override so
    // global trust for `departed_id` does not leak through.
    let pruned =
        ok(ord.run_in_process(["key", "import", manifest_arg, "--local", "--prune", "--yes"]));
    assert!(
        stdout(&pruned).contains("prune (untrust override)"),
        "{}",
        stdout(&pruned)
    );

    let list_json = stdout(&ok(ord.run_in_process(["key", "list", "--json"])));
    assert!(
        list_json.contains(&format!(
            "\"key_id\":\"{departed_id}\",\"label\":\"departed\",\"trusted\":false,\"scope\":\"local\""
        )),
        "expected local untrust override to shadow global trust: {list_json}"
    );

    // Re-running `--local --check --prune` is idempotent and exits 0.
    ok(ord.run_in_process([
        "key",
        "import",
        manifest_arg,
        "--local",
        "--check",
        "--prune",
    ]));
}

#[test]
fn verify_fail_on_revoked_gates_device_and_agent_delegator_with_local_trust_only_and_json() {
    let ord = OrdHarness::new("verify-fail-on-revoked");
    let mut h = Hist::new(&ord.work(), HashAlgorithm::Sha384, Profile::Default);
    h.init();

    // Second device signer (remains untrusted, never revoked).
    let contributor_pair = KeyPair::generate(Profile::Default).unwrap();
    ensure_signer_file(h.repo(), contributor_pair.public()).unwrap();
    let contributor = Signer::Device(contributor_pair);
    h.snapshot_as(
        Some(&contributor),
        op_type::SNAPSHOT,
        &[(
            b"contrib.txt".to_vec(),
            Item::File(b"from contributor\n".to_vec()),
        )],
    );

    // Agent run delegated by `h.device`.
    let agent = h.agent([0x77; 16], 8);
    h.run_start(&agent);
    h.snapshot_as(
        Some(&agent),
        op_type::SNAPSHOT,
        &[(b"agent.txt".to_vec(), Item::File(b"from agent\n".to_vec()))],
    );
    h.run_end(&agent);

    let delegator_hex = hex::encode(h.device.key().key_id().as_bytes());
    let contributor_hex = hex::encode(contributor.key().key_id().as_bytes());
    h.close();

    // Both signers are untrusted, none revoked:
    // - default `ord verify`: exit 0
    // - `ord verify --fail-on-revoked`: exit 0
    // - `ord verify --trusted-only`: exit 1 (untrusted_signer)
    ok(ord.run_in_process(["verify"]));
    ok(ord.run_in_process(["verify", "--fail-on-revoked"]));
    ok(ord.run_in_process(["verify", "--fail-on-revoked", "--json"]));
    let untrusted_fail = ord.run_in_process(["verify", "--trusted-only"]);
    assert_eq!(untrusted_fail.status.code(), Some(1));
    assert!(stderr(&untrusted_fail).contains(&contributor_hex));

    // Revoke `delegator_hex` globally (covers both device signer and agent delegator):
    ok(ord.run_in_process([
        "key",
        "revoke",
        &delegator_hex,
        "--reason",
        "compromised key",
    ]));

    // Default `ord verify` still exits 0.
    ok(ord.run_in_process(["verify"]));

    // `ord verify --fail-on-revoked` fails with exit 1 and revocation reason.
    let fail_revoked = ord.run_in_process(["verify", "--fail-on-revoked"]);
    assert_eq!(fail_revoked.status.code(), Some(1));
    let fail_err = stderr(&fail_revoked);
    assert!(fail_err.contains(&delegator_hex), "{fail_err}");
    assert!(fail_err.contains("compromised key"), "{fail_err}");
    assert!(
        !fail_err.contains(&contributor_hex),
        "unrevoked untrusted contributor must not be reported under --fail-on-revoked: {fail_err}"
    );

    // `--fail-on-revoked --json` emits structured `revoked_signer` envelope.
    let fail_revoked_json = ord.run_in_process(["verify", "--fail-on-revoked", "--json"]);
    assert_eq!(fail_revoked_json.status.code(), Some(1));
    let fail_json_err = stderr(&fail_revoked_json);
    assert!(
        fail_json_err.contains("\"kind\":\"revoked_signer\""),
        "{fail_json_err}"
    );
    assert!(fail_json_err.contains(&delegator_hex), "{fail_json_err}");

    // `--trusted-only` still reports revoked first (even though contributor is also untrusted).
    let fail_trusted_json = ord.run_in_process(["verify", "--trusted-only", "--json"]);
    assert_eq!(fail_trusted_json.status.code(), Some(1));
    assert!(
        stderr(&fail_trusted_json).contains("\"kind\":\"revoked_signer\""),
        "{}",
        stderr(&fail_trusted_json)
    );

    // With `--local-trust-only`, global revocation is ignored -> exit 0.
    ok(ord.run_in_process(["verify", "--fail-on-revoked", "--local-trust-only"]));

    // Revoking locally causes `--fail-on-revoked --local-trust-only` to fail with exit 1.
    ok(ord.run_in_process([
        "key",
        "revoke",
        &delegator_hex,
        "--local",
        "--reason",
        "local block",
    ]));
    let fail_local = ord.run_in_process(["verify", "--fail-on-revoked", "--local-trust-only"]);
    assert_eq!(fail_local.status.code(), Some(1));
    assert!(
        stderr(&fail_local).contains("local block"),
        "{}",
        stderr(&fail_local)
    );
}
