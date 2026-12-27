//! M5 verifier and proof-create JSON contract integration tests.

use std::fs;

use pqvcs_wire_proofs::change_proof::{self, RecordKind};

use pqvcs_cli_test_support::{binary, TestDir};

const POSITIVE_BUNDLE: &[u8] = include_bytes!("../fixtures/positive-agent-change.ocp");

#[test]
fn proof_verify_json_emits_structured_decode_scope_and_incomplete_contracts() {
    let dir = TestDir::new("proof-verify-m5-contract");

    // 1. JSON projection -> exit 1, ERR_PCC_SCHEMA_UNSUPPORTED with offset and cause.
    let json_projection = dir.path().join("projection.json");
    fs::write(&json_projection, b"{\"schema\":\"m5-proof-fixture/v1\"}\n").unwrap();
    let json_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&json_projection)
        .arg("--json")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(1));
    assert!(json_out.stdout.is_empty());
    let json_text = String::from_utf8(json_out.stderr).unwrap();
    for needle in [
        "\"schema\":\"ordinality.cli.v1\"",
        "\"command\":\"proof verify\"",
        "\"ok\":false",
        "\"kind\":\"proof_refused\"",
        "\"status\":\"refused\"",
        "\"accepted\":false",
        "\"code\":\"ERR_PCC_SCHEMA_UNSUPPORTED\"",
        "\"offset\":0",
        "\"cause\":{",
        "\"detail\":\"json_projection\"",
    ] {
        assert!(json_text.contains(needle), "missing {needle}: {json_text}");
    }
    assert!(!json_text.contains("\"proof_digest\""), "{json_text}");
    assert!(!json_text.contains("\"capsule_digest\""), "{json_text}");
    assert!(!json_text.contains("\"proof_path\""), "{json_text}");

    // 2. Wrong-tag binary file -> exit 1, ERR_PCC_SCHEMA_UNSUPPORTED with offset and cause.
    let wrong_tag = dir.path().join("wrong-tag.ocp");
    fs::write(&wrong_tag, b"not-a-pcc-tag\0payload").unwrap();
    let tag_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&wrong_tag)
        .arg("--json")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(tag_out.status.code(), Some(1));
    assert!(tag_out.stdout.is_empty());
    let tag_text = String::from_utf8(tag_out.stderr).unwrap();
    for needle in [
        "\"schema\":\"ordinality.cli.v1\"",
        "\"kind\":\"proof_refused\"",
        "\"code\":\"ERR_PCC_SCHEMA_UNSUPPORTED\"",
        "\"offset\":0",
        "\"cause\":{",
    ] {
        assert!(tag_text.contains(needle), "missing {needle}: {tag_text}");
    }

    // 3. Over-budget v2 bundle (> PCC_V2_MAX_BYTES) -> exit 1, ERR_PCC_RESOURCE_LIMIT with cause and v2 input metadata.
    // Place only this 16 MiB fixture in a scoped disk temp dir so small `/dev/shm` mounts never hit ENOSPC.
    {
        let over_budget_dir = TestDir::new_on_disk("proof-verify-m5-over-budget");
        let over_budget = over_budget_dir.path().join("over-budget-v2.ocp");
        let mut oversized = Vec::with_capacity(change_proof::PCC_V2_MAX_BYTES + 1);
        oversized.extend_from_slice(change_proof::CHANGE_PROOF_TAG_V2);
        oversized.resize(change_proof::PCC_V2_MAX_BYTES + 1, 0u8);
        fs::write(&over_budget, &oversized).unwrap();
        let budget_out = std::process::Command::new(binary())
            .args(["proof", "verify"])
            .arg(&over_budget)
            .arg("--json")
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert_eq!(budget_out.status.code(), Some(1));
        assert!(budget_out.stdout.is_empty());
        let budget_text = String::from_utf8(budget_out.stderr).unwrap();
        for needle in [
            "\"schema\":\"ordinality.cli.v1\"",
            "\"kind\":\"proof_refused\"",
            "\"code\":\"ERR_PCC_RESOURCE_LIMIT\"",
            "\"format\":\"pqvcs/change-proof/v2\"",
            "\"cause\":{",
            "\"category\":\"resource_limit\"",
        ] {
            assert!(
                budget_text.contains(needle),
                "missing {needle}: {budget_text}"
            );
        }
    }

    // 4. ERR_ACW_SCOPE verification refusal -> rule, expected_scope, path, cause, exact next_action token.
    let mut scope_envelope = change_proof::decode(POSITIVE_BUNDLE).unwrap();
    let expected_warrant_paths = vec![b"demo/allowed.txt".to_vec()];
    for record in &mut scope_envelope.records {
        if record.kind == RecordKind::Warrant {
            for field in &mut record.fields {
                if field.id == change_proof::W_PATHS {
                    field.value = change_proof::PccValue::BytesList(expected_warrant_paths.clone());
                }
            }
        }
    }
    let first_encoded = change_proof::encode(&scope_envelope).unwrap();
    let mut scope_envelope = change_proof::decode(&first_encoded).unwrap();
    let updated_env_digest = change_proof::projected_envelope_digest(&scope_envelope).unwrap();
    for record in &mut scope_envelope.records {
        if record.kind == RecordKind::Result {
            for field in &mut record.fields {
                if field.id == 6 {
                    field.value = change_proof::PccValue::Bytes(updated_env_digest.to_vec());
                }
            }
        }
    }
    let scope_bytes = change_proof::encode(&scope_envelope).unwrap();
    let scope_path = dir.path().join("scope-refusal.ocp");
    fs::write(&scope_path, &scope_bytes).unwrap();
    let scope_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&scope_path)
        .arg("--json")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(scope_out.status.code(), Some(1));
    assert!(scope_out.stdout.is_empty());
    let scope_text = String::from_utf8(scope_out.stderr).unwrap();
    for needle in [
        "\"schema\":\"ordinality.cli.v1\"",
        "\"kind\":\"proof_refused\"",
        "\"code\":\"ERR_ACW_SCOPE\"",
        "\"field\":\"warrant.paths\"",
        "\"rule\":\"canonical-path-coverage\"",
        "\"expected_scope\":[\"demo/allowed.txt\"]",
        "\"next_action\":\"narrow-change-or-reissue\"",
        "\"cause\":null",
    ] {
        assert!(
            scope_text.contains(needle),
            "missing {needle}: {scope_text}"
        );
    }
    assert!(!scope_text.contains("\"path\":null"), "{scope_text}");

    // 5. Incomplete verification -> exit 3, specific code/field/next_action/cause.
    let ord = pqvcs_cli_test_support::OrdHarness::shared("proof-verify-m5-incomplete");
    assert!(ord.run(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("incomplete.txt"), b"incomplete contract\n").unwrap();
    let create = ord.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let create_stdout = String::from_utf8(create.stdout).unwrap();
    let needle = "\"proof_path\":\"";
    let start = create_stdout.find(needle).unwrap() + needle.len();
    let rest = &create_stdout[start..];
    let end = rest.find('"').unwrap();
    let positive = ord.work().join(&rest[..end]);
    let signers_dir = ord.work().join(".ord").join("signers");
    let empty_root = dir.path().join("empty-root");
    fs::create_dir(&empty_root).unwrap();
    let inc_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&positive)
        .arg("--trust-anchors")
        .arg(&signers_dir)
        .arg("--object-root")
        .arg(&empty_root)
        .arg("--json")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(inc_out.status.code(), Some(3));
    assert!(inc_out.stdout.is_empty());
    let inc_text = String::from_utf8(inc_out.stderr).unwrap();
    for needle in [
        "\"schema\":\"ordinality.cli.v1\"",
        "\"command\":\"proof verify\"",
        "\"ok\":false",
        "\"kind\":\"proof_incomplete\"",
        "\"status\":\"incomplete\"",
        "\"code\":\"ERR_PCC_MISSING_OBJECT\"",
        "\"next_action\":\"supply-evidence-object\"",
        "\"cause\":null",
    ] {
        assert!(inc_text.contains(needle), "missing {needle}: {inc_text}");
    }
    assert!(
        !inc_text.contains("\"field\":\"proof.evidence\""),
        "incomplete field should come from the first missing dependency: {inc_text}"
    );
}

#[test]
fn proof_create_json_emits_refusal_json_for_warrant_window_and_delegation_failures() {
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::record::{sign_warrant, AgentChangeWarrant, StoredRecord};
    use pqvcs_keystore::KeyStore;

    let ord = pqvcs_cli_test_support::OrdHarness::new("proof-create-warrant-refusals");
    assert!(ord.run(["init", "--no-git"]).status.success());

    // Start an agent run that prints its env and leaves an active delegation.
    let env_file = ord.dir().join("agent-env.txt");
    let script = format!(
        "printf '%s\\n%s\\n' \"$ORD_AGENT_RUN\" \"$ORD_AGENT_KEY\" > '{}'",
        env_file.display()
    );
    let agent = ord.run([
        "agent",
        "--name",
        "warrant-test",
        "--hours",
        "1",
        "--",
        "sh",
        "-c",
        &script,
    ]);
    assert!(
        agent.status.success(),
        "ord agent failed: {}",
        String::from_utf8_lossy(&agent.stderr)
    );
    let env_text = fs::read_to_string(&env_file).unwrap();
    let mut lines = env_text.lines();
    let run_hex = lines.next().unwrap().to_owned();
    let agent_key_hex = lines.next().unwrap().to_owned();

    // Create a pending change after the agent command exits so `ord proof warrant`
    // and `ord proof create` see a non-empty working-copy scan.
    let demo = ord.work().join("demo");
    fs::create_dir_all(&demo).unwrap();
    fs::write(demo.join("allowed.txt"), b"warrant window test\n").unwrap();

    // Issue a valid baseline warrant via `ord proof warrant` so we can mutate
    // only its time window and re-sign it with the repository's device key.
    let base_warrant_path = ord.dir().join("base.acw");
    let issue = ord.run([
        "proof",
        "warrant",
        "--run",
        &run_hex,
        "--output",
        base_warrant_path.to_str().unwrap(),
    ]);
    assert!(
        issue.status.success(),
        "ord proof warrant failed: {}",
        String::from_utf8_lossy(&issue.stderr)
    );
    let base_bytes = fs::read(&base_warrant_path).unwrap();
    let base_stored = StoredRecord::decode(&base_bytes).unwrap();
    let base_signed = base_stored.to_signed::<AgentChangeWarrant>().unwrap();
    let base_warrant = base_signed.decode_record().unwrap();

    let (device_signer, profile) = {
        let repo =
            pqvcs_cli::repo::Repo::open(&ord.work(), pqvcs_cli::repo::LockMode::Read).unwrap();
        let key_store = KeyStore::file(ord.key_dir());
        let device_signer = pqvcs_cli::keys::existing_device_signer(&repo, &key_store)
            .unwrap()
            .expect("device signer");
        (device_signer, repo.config().profile)
    };
    let device_key = device_signer.key();

    let run_create = |warrant: &AgentChangeWarrant, label: &str| {
        let signed = sign_warrant(warrant, device_key, profile).unwrap();
        let path = ord.dir().join(format!("{label}.acw"));
        fs::write(&path, StoredRecord::from_signed(&signed).encode().unwrap()).unwrap();
        let mut cmd = ord.command(["proof", "create", "--json", "--warrant"]);
        cmd.arg(&path)
            .env("ORD_AGENT_RUN", &run_hex)
            .env("ORD_AGENT_KEY", &agent_key_hex);
        cmd.output().unwrap()
    };

    // 1. Expired warrant -> ERR_ACW_EXPIRED (keep not_before unchanged so proposal digest matches).
    let mut expired = base_warrant.clone();
    expired.expiry = base_warrant.not_before;
    std::thread::sleep(std::time::Duration::from_millis(10));
    let expired_out = run_create(&expired, "expired");
    assert_eq!(expired_out.status.code(), Some(1));
    assert!(expired_out.stdout.is_empty());
    let expired_json = String::from_utf8(expired_out.stderr).unwrap();
    for needle in [
        "\"schema\":\"ordinality.cli.v1\"",
        "\"command\":\"proof create\"",
        "\"ok\":false",
        "\"kind\":\"proof_refused\"",
        "\"accepted\":false",
        "\"status\":\"refused\"",
        "\"code\":\"ERR_ACW_EXPIRED\"",
        "\"field\":\"warrant.expiry\"",
        "\"next_action\":\"reissue-warrant\"",
        "\"cause\":null",
    ] {
        assert!(
            expired_json.contains(needle),
            "missing {needle}: {expired_json}"
        );
    }

    // 2. Warrant exceeding delegation expiry -> ERR_ACW_DELEGATION_REJECTED
    let mut exceeds_delegation = base_warrant.clone();
    exceeds_delegation.expiry = base_warrant.expiry.saturating_add(86_400_000);
    exceeds_delegation.maximum_one_use_window = 100_000_000;
    let deleg_out = run_create(&exceeds_delegation, "delegation-rejected");
    assert_eq!(deleg_out.status.code(), Some(1));
    assert!(deleg_out.stdout.is_empty());
    let deleg_json = String::from_utf8(deleg_out.stderr).unwrap();
    for needle in [
        "\"schema\":\"ordinality.cli.v1\"",
        "\"kind\":\"proof_refused\"",
        "\"accepted\":false",
        "\"status\":\"refused\"",
        "\"code\":\"ERR_ACW_DELEGATION_REJECTED\"",
        "\"field\":\"warrant.expiry\"",
        "\"next_action\":\"repair-delegation\"",
        "\"cause\":null",
    ] {
        assert!(
            deleg_json.contains(needle),
            "missing {needle}: {deleg_json}"
        );
    }

    // 3. Mismatched proposal binding (e.g. altered not_before/result) -> ERR_ACW_RESULT_MISMATCH
    let mut wrong_result = base_warrant.clone();
    wrong_result.not_before = base_warrant.expiry.saturating_add(60_000);
    wrong_result.expiry = wrong_result.not_before.saturating_add(60_000);
    let result_out = run_create(&wrong_result, "wrong-result");
    assert_eq!(result_out.status.code(), Some(1));
    assert!(result_out.stdout.is_empty());
    let result_json = String::from_utf8(result_out.stderr).unwrap();
    for needle in [
        "\"schema\":\"ordinality.cli.v1\"",
        "\"kind\":\"proof_refused\"",
        "\"accepted\":false",
        "\"status\":\"refused\"",
        "\"code\":\"ERR_ACW_RESULT_MISMATCH\"",
        "\"field\":\"warrant.proposal\"",
        "\"next_action\":\"reissue-for-result\"",
        "\"cause\":null",
    ] {
        assert!(
            result_json.contains(needle),
            "missing {needle}: {result_json}"
        );
    }
}

#[test]
fn proof_create_clean_tree_exits_with_proof_specific_diagnostic() {
    let ord = pqvcs_cli_test_support::OrdHarness::shared("proof-clean-tree");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());

    let create = ord.run_in_process(["proof", "create"]);
    assert_eq!(create.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&create.stderr);
    assert!(
        stderr.contains("no uncommitted working-copy changes to include in proof"),
        "expected proof-specific clean-tree diagnostic, got: {stderr}"
    );
    assert!(
        stderr.contains("uncommitted working-copy edits rather than already-saved revisions")
            && stderr.contains("ord status"),
        "expected actionable proof hint, got: {stderr}"
    );

    // Same clear diagnostic when running `ord proof create` right after `ord save`.
    fs::write(ord.work().join("saved.txt"), b"saved\n").unwrap();
    assert!(ord
        .run_in_process(["save", "-m", "already saved"])
        .status
        .success());
    let after_save = ord.run_in_process(["proof", "create"]);
    assert_eq!(after_save.status.code(), Some(1));
    let after_save_stderr = String::from_utf8_lossy(&after_save.stderr);
    assert!(
        after_save_stderr.contains("no uncommitted working-copy changes to include in proof"),
        "expected proof-specific diagnostic after save, got: {after_save_stderr}"
    );
    assert!(
        after_save_stderr.contains("already-saved revisions")
            && after_save_stderr.contains("ord status"),
        "expected actionable proof hint after save, got: {after_save_stderr}"
    );
}

fn assert_structured_refusal(
    out: &std::process::Output,
    legacy: bool,
    expected_code: &str,
    expected_field: &str,
    expected_cause_needles: &[&str],
) {
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1, stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let payload = if legacy {
        assert!(
            out.stderr.is_empty(),
            "legacy refusal must not write to stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout.clone()).unwrap()
    } else {
        assert!(
            out.stdout.is_empty(),
            "default --json refusal must not write to stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        String::from_utf8(out.stderr.clone()).unwrap()
    };
    if legacy {
        assert!(
            payload.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
            "missing legacy refusal schema: {payload}"
        );
    } else {
        for needle in [
            "\"schema\":\"ordinality.cli.v1\"",
            "\"command\":\"proof verify\"",
            "\"ok\":false",
            "\"kind\":\"proof_refused\"",
        ] {
            assert!(payload.contains(needle), "missing {needle}: {payload}");
        }
    }
    let code_needle = format!("\"code\":\"{expected_code}\"");
    let field_needle = format!("\"field\":\"{expected_field}\"");
    for needle in [
        "\"contract\":\"pqvcs/read-only-verifier-contract/v1\"",
        "\"accepted\":false",
        "\"status\":\"refused\"",
        code_needle.as_str(),
        field_needle.as_str(),
        "\"next_action\":\"",
        "\"evidence\":{",
        "\"resource_budget\":{",
        "\"cause\":{",
    ] {
        assert!(payload.contains(needle), "missing {needle}: {payload}");
    }
    for needle in expected_cause_needles {
        assert!(
            payload.contains(needle),
            "missing cause {needle}: {payload}"
        );
    }
}

fn run_verify_both_modes(
    dir: &std::path::Path,
    args: &[&std::ffi::OsStr],
) -> (std::process::Output, std::process::Output) {
    let default_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .args(args)
        .arg("--json")
        .env_remove("ORD_LEGACY_PROOF_JSON")
        .current_dir(dir)
        .output()
        .unwrap();
    let legacy_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .args(args)
        .arg("--json")
        .env("ORD_LEGACY_PROOF_JSON", "1")
        .current_dir(dir)
        .output()
        .unwrap();
    (default_out, legacy_out)
}

#[test]
fn proof_verify_anchor_and_config_failures_emit_structured_refusals_in_both_json_modes() {
    use std::ffi::OsStr;

    let dir = TestDir::new("proof-verify-anchor-config-refusals");
    let bundle = dir.path().join("positive.ocp");
    fs::write(&bundle, POSITIVE_BUNDLE).unwrap();

    // 1. Malformed --trust-anchors file.
    let bad_anchor = dir.path().join("bad-anchor.pub");
    fs::write(&bad_anchor, b"not a canonical public key file").unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--trust-anchors"),
            bad_anchor.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_NONCANONICAL",
        "trustAnchors.publicKey",
        &[
            "\"category\":\"trust_anchors\"",
            "\"ERR_TRUST_ANCHOR_MALFORMED\"",
        ],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_NONCANONICAL",
        "trustAnchors.publicKey",
        &[
            "\"category\":\"trust_anchors\"",
            "\"ERR_TRUST_ANCHOR_MALFORMED\"",
        ],
    );

    // 2. Oversized --trust-anchors file (> 65_536 bytes).
    let oversized_anchor = dir.path().join("oversized-anchor.pub");
    fs::write(&oversized_anchor, vec![b'x'; 65_537]).unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--trust-anchors"),
            oversized_anchor.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_RESOURCE_LIMIT",
        "trustAnchors.bytes",
        &["\"category\":\"resource_limit\""],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_RESOURCE_LIMIT",
        "trustAnchors.bytes",
        &["\"category\":\"resource_limit\""],
    );

    // 3. Malformed and oversized .ord/signers inside --repo.
    let bad_signers_repo = dir.path().join("repo-bad-signers");
    fs::create_dir_all(bad_signers_repo.join(".ord").join("signers")).unwrap();
    fs::write(
        bad_signers_repo
            .join(".ord")
            .join("signers")
            .join("bad.pub"),
        b"corrupt signer key",
    )
    .unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--repo"),
            bad_signers_repo.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_NONCANONICAL",
        "repository.signers.publicKey",
        &[
            "\"category\":\"trust_anchors\"",
            "\"ERR_TRUST_ANCHOR_MALFORMED\"",
        ],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_NONCANONICAL",
        "repository.signers.publicKey",
        &[
            "\"category\":\"trust_anchors\"",
            "\"ERR_TRUST_ANCHOR_MALFORMED\"",
        ],
    );

    let big_signers_repo = dir.path().join("repo-big-signers");
    fs::create_dir_all(big_signers_repo.join(".ord").join("signers")).unwrap();
    fs::write(
        big_signers_repo
            .join(".ord")
            .join("signers")
            .join("big.pub"),
        vec![b'y'; 65_537],
    )
    .unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--repo"),
            big_signers_repo.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_RESOURCE_LIMIT",
        "repository.signers.bytes",
        &["\"category\":\"resource_limit\""],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_RESOURCE_LIMIT",
        "repository.signers.bytes",
        &["\"category\":\"resource_limit\""],
    );

    // 4. Malformed and oversized --witness-trust-anchors.
    let bad_witness = dir.path().join("bad-witness.bin");
    fs::write(&bad_witness, b"not witness trust anchors").unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--witness-trust-anchors"),
            bad_witness.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_NONCANONICAL",
        "witnessTrustAnchors.format",
        &[
            "\"category\":\"witness\"",
            "\"ERR_WITNESS_TRUST_ANCHORS_MALFORMED\"",
        ],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_NONCANONICAL",
        "witnessTrustAnchors.format",
        &[
            "\"category\":\"witness\"",
            "\"ERR_WITNESS_TRUST_ANCHORS_MALFORMED\"",
        ],
    );

    let big_witness = dir.path().join("big-witness.bin");
    fs::write(&big_witness, vec![b'w'; 262_145]).unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--witness-trust-anchors"),
            big_witness.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_RESOURCE_LIMIT",
        "witnessTrustAnchors.bytes",
        &["\"category\":\"resource_limit\""],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_RESOURCE_LIMIT",
        "witnessTrustAnchors.bytes",
        &["\"category\":\"resource_limit\""],
    );

    // 5. Malformed and oversized .ord/config inside --repo.
    let bad_cfg_repo = dir.path().join("repo-bad-config");
    fs::create_dir_all(bad_cfg_repo.join(".ord").join("signers")).unwrap();
    fs::write(
        bad_cfg_repo.join(".ord").join("config"),
        b"garbage without eq",
    )
    .unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--repo"),
            bad_cfg_repo.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_NONCANONICAL",
        "repository.config",
        &["\"category\":\"config\"", "\"ERR_CONFIG_INVALID\""],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_NONCANONICAL",
        "repository.config",
        &["\"category\":\"config\"", "\"ERR_CONFIG_INVALID\""],
    );

    let big_cfg_repo = dir.path().join("repo-big-config");
    fs::create_dir_all(big_cfg_repo.join(".ord").join("signers")).unwrap();
    fs::write(big_cfg_repo.join(".ord").join("config"), vec![b'c'; 4097]).unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--repo"),
            big_cfg_repo.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_RESOURCE_LIMIT",
        "repository.config",
        &["\"category\":\"resource_limit\""],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_RESOURCE_LIMIT",
        "repository.config",
        &["\"category\":\"resource_limit\""],
    );

    // 6. Symlinked --trust-anchors, .ord/signers, --witness-trust-anchors, and .ord/config.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let link_anchor = dir.path().join("anchor.link");
        symlink(&bad_anchor, &link_anchor).unwrap();
        let (def, leg) = run_verify_both_modes(
            dir.path(),
            &[
                bundle.as_os_str(),
                OsStr::new("--trust-anchors"),
                link_anchor.as_os_str(),
            ],
        );
        assert_structured_refusal(
            &def,
            false,
            "ERR_PCC_NONCANONICAL",
            "trustAnchors.path",
            &[
                "\"category\":\"trust_anchors\"",
                "\"ERR_TRUST_ANCHOR_SYMLINK\"",
            ],
        );
        assert_structured_refusal(
            &leg,
            true,
            "ERR_PCC_NONCANONICAL",
            "trustAnchors.path",
            &[
                "\"category\":\"trust_anchors\"",
                "\"ERR_TRUST_ANCHOR_SYMLINK\"",
            ],
        );

        let link_signers_repo = dir.path().join("repo-link-signers");
        fs::create_dir_all(link_signers_repo.join(".ord")).unwrap();
        let ext_signers = dir.path().join("ext-signers");
        fs::create_dir(&ext_signers).unwrap();
        symlink(&ext_signers, link_signers_repo.join(".ord").join("signers")).unwrap();
        let (def, leg) = run_verify_both_modes(
            dir.path(),
            &[
                bundle.as_os_str(),
                OsStr::new("--repo"),
                link_signers_repo.as_os_str(),
            ],
        );
        assert_structured_refusal(
            &def,
            false,
            "ERR_PCC_NONCANONICAL",
            "repository.signers",
            &[
                "\"category\":\"trust_anchors\"",
                "\"ERR_TRUST_ANCHOR_SYMLINK\"",
            ],
        );
        assert_structured_refusal(
            &leg,
            true,
            "ERR_PCC_NONCANONICAL",
            "repository.signers",
            &[
                "\"category\":\"trust_anchors\"",
                "\"ERR_TRUST_ANCHOR_SYMLINK\"",
            ],
        );

        let link_witness = dir.path().join("witness.link");
        symlink(&bad_witness, &link_witness).unwrap();
        let (def, leg) = run_verify_both_modes(
            dir.path(),
            &[
                bundle.as_os_str(),
                OsStr::new("--witness-trust-anchors"),
                link_witness.as_os_str(),
            ],
        );
        assert_structured_refusal(
            &def,
            false,
            "ERR_PCC_NONCANONICAL",
            "witnessTrustAnchors.path",
            &[
                "\"category\":\"witness\"",
                "\"ERR_WITNESS_TRUST_ANCHORS_SYMLINK\"",
            ],
        );
        assert_structured_refusal(
            &leg,
            true,
            "ERR_PCC_NONCANONICAL",
            "witnessTrustAnchors.path",
            &[
                "\"category\":\"witness\"",
                "\"ERR_WITNESS_TRUST_ANCHORS_SYMLINK\"",
            ],
        );

        let link_cfg_repo = dir.path().join("repo-link-config");
        fs::create_dir_all(link_cfg_repo.join(".ord").join("signers")).unwrap();
        let ext_cfg = dir.path().join("ext-config");
        fs::write(&ext_cfg, b"format = 1\n").unwrap();
        symlink(&ext_cfg, link_cfg_repo.join(".ord").join("config")).unwrap();
        let (def, leg) = run_verify_both_modes(
            dir.path(),
            &[
                bundle.as_os_str(),
                OsStr::new("--repo"),
                link_cfg_repo.as_os_str(),
            ],
        );
        assert_structured_refusal(
            &def,
            false,
            "ERR_PCC_NONCANONICAL",
            "repository.config",
            &["\"category\":\"config\"", "\"ERR_CONFIG_SYMLINK\""],
        );
        assert_structured_refusal(
            &leg,
            true,
            "ERR_PCC_NONCANONICAL",
            "repository.config",
            &["\"category\":\"config\"", "\"ERR_CONFIG_SYMLINK\""],
        );
    }

    // 7. Empty --trust-anchors directory still fails closed with standard cryptographic refusal.
    let empty_anchors = dir.path().join("empty-anchors");
    fs::create_dir(&empty_anchors).unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--trust-anchors"),
            empty_anchors.as_os_str(),
        ],
    );
    assert_eq!(def.status.code(), Some(1));
    assert!(def.stdout.is_empty());
    let def_text = String::from_utf8(def.stderr).unwrap();
    assert!(
        def_text.contains("\"kind\":\"proof_refused\""),
        "{def_text}"
    );
    assert!(def_text.contains("\"cause\":null"), "{def_text}");
    assert_eq!(leg.status.code(), Some(1));
    assert!(leg.stderr.is_empty());
    let leg_text = String::from_utf8(leg.stdout).unwrap();
    assert!(
        leg_text.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "{leg_text}"
    );
    assert!(leg_text.contains("\"cause\":null"), "{leg_text}");
}

#[test]
fn proof_verify_missing_or_unreadable_inputs_exit_74_with_empty_stdout_in_json_modes() {
    use std::ffi::OsStr;

    let dir = TestDir::new("proof-verify-io-exit-74");
    let bundle = dir.path().join("positive.ocp");
    fs::write(&bundle, POSITIVE_BUNDLE).unwrap();

    let assert_exit_74 = |args: &[&OsStr]| {
        let (def, leg) = run_verify_both_modes(dir.path(), args);
        for (label, out) in [("default", def), ("legacy", leg)] {
            assert_eq!(
                out.status.code(),
                Some(74),
                "{label} expected exit 74, stdout={}, stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
            assert!(
                out.stdout.is_empty(),
                "{label} must leave stdout empty on exit 74: {}",
                String::from_utf8_lossy(&out.stdout)
            );
            assert!(
                !out.stderr.is_empty(),
                "{label} must write an I/O diagnostic to stderr on exit 74"
            );
        }
    };

    // Missing bundle file.
    let missing_bundle = dir.path().join("missing.ocp");
    assert_exit_74(&[missing_bundle.as_os_str()]);

    // Missing --trust-anchors path.
    let missing_anchor = dir.path().join("missing-anchor.pub");
    assert_exit_74(&[
        bundle.as_os_str(),
        OsStr::new("--trust-anchors"),
        missing_anchor.as_os_str(),
    ]);

    // Missing --witness-trust-anchors path.
    let missing_witness = dir.path().join("missing-witness.bin");
    assert_exit_74(&[
        bundle.as_os_str(),
        OsStr::new("--witness-trust-anchors"),
        missing_witness.as_os_str(),
    ]);

    // Missing .ord directory inside --repo.
    let missing_ord_repo = dir.path().join("repo-without-ord");
    fs::create_dir(&missing_ord_repo).unwrap();
    assert_exit_74(&[
        bundle.as_os_str(),
        OsStr::new("--repo"),
        missing_ord_repo.as_os_str(),
    ]);

    // Unreadable bundle file (chmod 000 on non-root Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let unreadable = dir.path().join("unreadable.ocp");
        fs::write(&unreadable, POSITIVE_BUNDLE).unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&unreadable).is_err() {
            assert_exit_74(&[unreadable.as_os_str()]);
        }
        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600));
    }
}
