//! M5 verifier and proof-create JSON contract integration tests.

use std::ffi::OsStr;
use std::fs;

use pqvcs_wire_proofs::change_proof::{self, RecordKind};

use pqvcs_cli_test_support::{run_in_process_in, TestDir};

const POSITIVE_BUNDLE: &[u8] = include_bytes!("../fixtures/positive-agent-change.ocp");

#[test]
fn proof_verify_json_emits_structured_decode_scope_and_incomplete_contracts() {
    let dir = TestDir::new("proof-verify-m5-contract");

    // 1. JSON projection -> exit 1, ERR_PCC_SCHEMA_UNSUPPORTED with offset and cause.
    let json_projection = dir.path().join("projection.json");
    fs::write(&json_projection, b"{\"schema\":\"m5-proof-fixture/v1\"}\n").unwrap();
    let json_out = run_in_process_in(
        dir.path(),
        [
            OsStr::new("proof"),
            OsStr::new("verify"),
            json_projection.as_os_str(),
            OsStr::new("--json"),
        ],
    );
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
    let tag_out = run_in_process_in(
        dir.path(),
        [
            OsStr::new("proof"),
            OsStr::new("verify"),
            wrong_tag.as_os_str(),
            OsStr::new("--json"),
        ],
    );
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
    // Prefer tmpfs (`TestDir::new`) to avoid disk-write stalls, falling back to disk if a small `/dev/shm` mount fails to write.
    {
        let mut oversized = Vec::with_capacity(change_proof::PCC_V2_MAX_BYTES + 1);
        oversized.extend_from_slice(change_proof::CHANGE_PROOF_TAG_V2);
        oversized.resize(change_proof::PCC_V2_MAX_BYTES + 1, 0u8);

        let tmp_dir = TestDir::new("proof-verify-m5-over-budget");
        let tmp_path = tmp_dir.path().join("over-budget-v2.ocp");
        let (_over_budget_dir, over_budget) = if fs::write(&tmp_path, &oversized).is_ok() {
            (tmp_dir, tmp_path)
        } else {
            drop(tmp_dir);
            let disk_dir = TestDir::new_on_disk("proof-verify-m5-over-budget");
            let disk_path = disk_dir.path().join("over-budget-v2.ocp");
            fs::write(&disk_path, &oversized).unwrap();
            (disk_dir, disk_path)
        };
        let budget_out = run_in_process_in(
            dir.path(),
            [
                OsStr::new("proof"),
                OsStr::new("verify"),
                over_budget.as_os_str(),
                OsStr::new("--json"),
            ],
        );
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
    let scope_out = run_in_process_in(
        dir.path(),
        [
            OsStr::new("proof"),
            OsStr::new("verify"),
            scope_path.as_os_str(),
            OsStr::new("--json"),
        ],
    );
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
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("incomplete.txt"), b"incomplete contract\n").unwrap();
    let create = ord.run_in_process(["proof", "create", "--json"]);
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
    let inc_out = run_in_process_in(
        dir.path(),
        [
            OsStr::new("proof"),
            OsStr::new("verify"),
            positive.as_os_str(),
            OsStr::new("--trust-anchors"),
            signers_dir.as_os_str(),
            OsStr::new("--object-root"),
            empty_root.as_os_str(),
            OsStr::new("--json"),
        ],
    );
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

    let ord = pqvcs_cli_test_support::OrdHarness::shared("proof-create-warrant-refusals");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());

    // Start an agent run that prints its env and leaves an active delegation.
    let env_file = ord.dir().join("agent-env.txt");
    #[cfg(windows)]
    let agent = {
        let script_path = ord.dir().join("dump-agent-env.cmd");
        fs::write(
            &script_path,
            format!(
                "@echo off\r\necho %ORD_AGENT_RUN%> \"{}\"\r\necho %ORD_AGENT_KEY%>> \"{}\"\r\n",
                env_file.display(),
                env_file.display(),
            ),
        )
        .unwrap();
        ord.run([
            "agent",
            "--name",
            "warrant-test",
            "--hours",
            "1",
            "--allow-write",
            ord.dir().to_str().unwrap(),
            "--",
            script_path.to_str().unwrap(),
        ])
    };
    #[cfg(not(windows))]
    let agent = {
        let script = format!(
            "printf '%s\\n%s\\n' \"$ORD_AGENT_RUN\" \"$ORD_AGENT_KEY\" > '{}'",
            env_file.display()
        );
        ord.run([
            "agent",
            "--name",
            "warrant-test",
            "--hours",
            "1",
            "--allow-write",
            ord.dir().to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &script,
        ])
    };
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
    let issue = ord.run_in_process([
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
        ord.run_in_process_with_env(
            &ord.work(),
            [
                OsStr::new("proof"),
                OsStr::new("create"),
                OsStr::new("--json"),
                OsStr::new("--warrant"),
                path.as_os_str(),
            ],
            &[
                ("ORD_AGENT_RUN", Some(OsStr::new(&run_hex))),
                ("ORD_AGENT_KEY", Some(OsStr::new(&agent_key_hex))),
            ],
        )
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

#[test]
fn proof_create_appends_wc_state_journal_without_rewriting_base() {
    let ord = pqvcs_cli_test_support::OrdHarness::shared("proof-create-delta-journal");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());
    for i in 0..60usize {
        fs::write(
            ord.work().join(format!("f{i:03}.txt")),
            format!("v1-{i:03}\n"),
        )
        .unwrap();
    }
    assert!(ord.run_in_process(["save", "-m", "base"]).status.success());

    let base_path = ord.work().join(".ord/wc-state");
    let jpath = ord.work().join(".ord/wc-state.journal");
    let base_bytes = fs::read(&base_path).unwrap();
    assert!(!jpath.exists());

    fs::write(ord.work().join("f000.txt"), b"proof-change\n").unwrap();
    let create = ord.run_in_process(["proof", "create"]);
    assert!(
        create.status.success(),
        "proof create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_eq!(
        fs::read(&base_path).unwrap(),
        base_bytes,
        "proof create must append journal delta instead of rewriting base .ord/wc-state"
    );
    assert!(
        jpath.exists(),
        "proof create must create .ord/wc-state.journal"
    );
    assert!(ord.run_in_process(["verify"]).status.success());
}
