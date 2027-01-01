//! Cryptographic trust-anchor, signature-forgery, bounded-file, and action regression tests
//! for `ord proof verify` and `actions/verify-proof/run.sh`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pqvcs_wire_proofs::change_proof::{self, PccValue, RecordKind, W_NOT_BEFORE};

use crate::in_process_runner::{run_in_process_in, run_in_process_with_env};
use pqvcs_cli_test_support::{binary, OrdHarness, TestDir};

const AUTH_SIGNATURE_BYTES_FIELD: u64 = 12;
const WARRANT_DEVICE_SIGNATURE_BYTES_FIELD: u64 = 24;
const RESULT_TRANSPORT_DIGEST_FIELD: u64 = 6;

fn proof_path(stdout: &[u8]) -> String {
    let text = std::str::from_utf8(stdout).expect("UTF-8 proof create JSON");
    let marker = "\"proof_path\":\"";
    let start = text.find(marker).expect("proof_path field") + marker.len();
    let end = start + text[start..].find('"').expect("proof_path closing quote");
    text[start..end].to_owned()
}

fn create_human_proof(name: &str) -> (OrdHarness, PathBuf, PathBuf) {
    let ord = OrdHarness::shared(name);
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("hello.txt"), b"authentic change\n").unwrap();
    let create = ord.run_in_process(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create failed: {}{}",
        String::from_utf8_lossy(&create.stdout),
        String::from_utf8_lossy(&create.stderr)
    );
    let proof = ord.work().join(proof_path(&create.stdout));
    let signers = ord.work().join(".ord").join("signers");
    (ord, proof, signers)
}

fn recompute_transport_digest(envelope: &mut change_proof::ProofEnvelope) -> Vec<u8> {
    let provisional = change_proof::encode(envelope).expect("encode provisional envelope");
    let decoded = change_proof::decode(&provisional).expect("decode provisional envelope");
    let result_record = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
        .expect("Result record");
    let transport_field = result_record
        .fields
        .iter_mut()
        .find(|field| field.id == RESULT_TRANSPORT_DIGEST_FIELD)
        .expect("result.transportDigest field");
    transport_field.value = PccValue::Bytes(decoded.transport_digest.to_vec());
    change_proof::encode(envelope).expect("encode forged envelope")
}

fn forge_signature_field(
    proof_bytes: &[u8],
    kind: RecordKind,
    field_id: u64,
    mutate: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let mut envelope = change_proof::decode(proof_bytes).expect("decode valid proof");
    let record = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == kind)
        .expect("target record");
    let field = record
        .fields
        .iter_mut()
        .find(|field| field.id == field_id)
        .expect("target signature field");
    let PccValue::Bytes(bytes) = &mut field.value else {
        panic!("expected bytes field for {kind:?}.{field_id}");
    };
    mutate(bytes);
    recompute_transport_digest(&mut envelope)
}

fn run_verify(cwd: &Path, args: &[&str]) -> Output {
    run_in_process_in(
        cwd,
        std::iter::once("proof")
            .chain(std::iter::once("verify"))
            .chain(args.iter().copied()),
    )
}

#[test]
fn proof_verify_refuses_all_zero_action_signature_with_recomputed_digests() {
    let (ord, valid_proof, signers) = create_human_proof("proof-verify-zero-sig");
    let valid_bytes = fs::read(&valid_proof).unwrap();
    let forged_bytes = forge_signature_field(
        &valid_bytes,
        RecordKind::Authorization,
        AUTH_SIGNATURE_BYTES_FIELD,
        |sig| sig.fill(0),
    );
    let forged_proof = ord.dir().join("forged-zero.ocp");
    fs::write(&forged_proof, &forged_bytes).unwrap();

    let valid_out = run_verify(
        ord.dir(),
        &[
            valid_proof.to_str().unwrap(),
            "--repo",
            ord.work().to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(valid_out.status.code(), Some(0));
    let valid_text = String::from_utf8(valid_out.stdout).unwrap();
    assert!(
        valid_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{valid_text}"
    );
    assert!(valid_text.contains("\"ok\":true"), "{valid_text}");
    assert!(valid_text.contains("\"accepted\":true"), "{valid_text}");

    for extra_args in [
        vec!["--repo", ord.work().to_str().unwrap()],
        vec!["--trust-anchors", signers.to_str().unwrap()],
    ] {
        let mut args = vec![forged_proof.to_str().unwrap()];
        args.extend(extra_args);
        args.push("--json");
        let forged_out = run_verify(ord.dir(), &args);
        assert_eq!(
            forged_out.status.code(),
            Some(1),
            "forged all-zero signature must exit 1: stdout={} stderr={}",
            String::from_utf8_lossy(&forged_out.stdout),
            String::from_utf8_lossy(&forged_out.stderr)
        );
        assert!(forged_out.stdout.is_empty(), "{forged_out:?}");
        let text = String::from_utf8(forged_out.stderr).unwrap();
        assert!(text.contains("\"schema\":\"ordinality.cli.v1\""), "{text}");
        assert!(text.contains("\"ok\":false"), "{text}");
        assert!(text.contains("\"kind\":\"proof_refused\""), "{text}");
        assert!(text.contains("\"accepted\":false"), "{text}");
        assert!(
            text.contains("\"code\":\"ERR_PCC_ACTION_SIGNATURE_INVALID\""),
            "{text}"
        );
    }
}

#[test]
fn proof_verify_refuses_bit_flipped_action_signature_with_recomputed_digests() {
    let (ord, valid_proof, signers) = create_human_proof("proof-verify-flipped-sig");
    let valid_bytes = fs::read(&valid_proof).unwrap();
    let forged_bytes = forge_signature_field(
        &valid_bytes,
        RecordKind::Authorization,
        AUTH_SIGNATURE_BYTES_FIELD,
        |sig| {
            assert!(!sig.is_empty());
            sig[0] ^= 0x01;
        },
    );
    let forged_proof = ord.dir().join("forged-flipped.ocp");
    fs::write(&forged_proof, &forged_bytes).unwrap();

    let out = run_verify(
        ord.dir(),
        &[
            forged_proof.to_str().unwrap(),
            "--trust-anchors",
            signers.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{out:?}");
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(text.contains("\"schema\":\"ordinality.cli.v1\""), "{text}");
    assert!(text.contains("\"ok\":false"), "{text}");
    assert!(text.contains("\"kind\":\"proof_refused\""), "{text}");
    assert!(text.contains("\"accepted\":false"), "{text}");
    assert!(
        text.contains("\"code\":\"ERR_PCC_ACTION_SIGNATURE_INVALID\""),
        "{text}"
    );
}

#[test]
fn proof_verify_refuses_untrusted_signer_key() {
    let (ord_a, valid_proof_a, _signers_a) = create_human_proof("proof-verify-untrusted-a");
    let ord_b = OrdHarness::new("proof-verify-untrusted-b");
    assert!(ord_b.run_in_process(["init", "--no-git"]).status.success());
    let signers_b = ord_b.work().join(".ord").join("signers");

    let out = run_verify(
        ord_a.dir(),
        &[
            valid_proof_a.to_str().unwrap(),
            "--trust-anchors",
            signers_b.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{out:?}");
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(text.contains("\"schema\":\"ordinality.cli.v1\""), "{text}");
    assert!(text.contains("\"ok\":false"), "{text}");
    assert!(text.contains("\"kind\":\"proof_refused\""), "{text}");
    assert!(text.contains("\"accepted\":false"), "{text}");
    assert!(
        text.contains("\"code\":\"ERR_PCC_ACTION_SIGNATURE_INVALID\""),
        "{text}"
    );
}

#[test]
fn proof_verify_fails_closed_without_trust_anchors() {
    let (_ord, valid_proof, _signers) = create_human_proof("proof-verify-no-anchors");
    let fresh_dir = TestDir::new("proof-verify-no-anchors-cwd");

    let out = run_verify(fresh_dir.path(), &[valid_proof.to_str().unwrap(), "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "missing trust anchors must fail closed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty(), "{out:?}");
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(text.contains("\"schema\":\"ordinality.cli.v1\""), "{text}");
    assert!(text.contains("\"command\":\"proof verify\""), "{text}");
    assert!(text.contains("\"ok\":false"), "{text}");
    assert!(text.contains("\"kind\":\"proof_refused\""), "{text}");
    assert!(text.contains("\"accepted\":false"), "{text}");
    assert!(
        text.contains("\"code\":\"ERR_PCC_ACTION_SIGNATURE_INVALID\""),
        "{text}"
    );
    assert!(text.contains("\"next_action\":\"resign-action\""), "{text}");
    assert!(
        text.contains(
            "\"next_action_detail\":\"trust anchors are required: pass --trust-anchors <PATH> or --repo <PATH>\""
        ),
        "{text}"
    );

    let human_out = run_verify(fresh_dir.path(), &[valid_proof.to_str().unwrap()]);
    assert_eq!(
        human_out.status.code(),
        Some(1),
        "missing trust anchors must fail closed in human mode: stdout={} stderr={}",
        String::from_utf8_lossy(&human_out.stdout),
        String::from_utf8_lossy(&human_out.stderr)
    );
    let human_text = String::from_utf8(human_out.stdout).unwrap();
    assert!(
        human_text.contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
        "{human_text}"
    );
    assert!(
        human_text.contains("--trust-anchors <PATH>"),
        "{human_text}"
    );
    assert!(human_text.contains("--repo <PATH>"), "{human_text}");
    assert!(!human_text.contains("resign-action"), "{human_text}");

    let empty_anchors = fresh_dir.path().join("empty-signers");
    fs::create_dir(&empty_anchors).unwrap();
    let empty_out = run_verify(
        fresh_dir.path(),
        &[
            valid_proof.to_str().unwrap(),
            "--trust-anchors",
            empty_anchors.to_str().unwrap(),
        ],
    );
    assert_eq!(empty_out.status.code(), Some(1), "{empty_out:?}");
    let empty_text = String::from_utf8(empty_out.stdout).unwrap();
    assert!(
        empty_text.contains("--trust-anchors <PATH>"),
        "{empty_text}"
    );
    assert!(empty_text.contains("--repo <PATH>"), "{empty_text}");
    assert!(!empty_text.contains("resign-action"), "{empty_text}");

    let legacy_empty_out = run_in_process_with_env(
        fresh_dir.path(),
        [
            "proof",
            "verify",
            valid_proof.to_str().unwrap(),
            "--trust-anchors",
            empty_anchors.to_str().unwrap(),
            "--json",
        ],
        &[("ORD_LEGACY_PROOF_JSON", Some(OsStr::new("1")))],
    );
    assert_eq!(
        legacy_empty_out.status.code(),
        Some(1),
        "{legacy_empty_out:?}"
    );
    assert!(legacy_empty_out.stderr.is_empty(), "{legacy_empty_out:?}");
    let legacy_text = String::from_utf8(legacy_empty_out.stdout).unwrap();
    assert!(
        legacy_text.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "{legacy_text}"
    );
    assert!(
        legacy_text.contains("\"next_action\":\"resign-action\""),
        "{legacy_text}"
    );
    assert!(
        legacy_text.contains(
            "\"next_action_detail\":\"trust anchors are empty; supply at least one trusted signer public key via --trust-anchors <PATH> or --repo <PATH>\""
        ),
        "{legacy_text}"
    );
}

#[test]
#[ignore]
fn proof_verify_crypto_warrant_child_helper() {
    let capture = PathBuf::from(std::env::var("ORD_CRYPTO_TEST_CAPTURE").expect("capture path"));
    let ord_bin = PathBuf::from(std::env::var("ORD_CRYPTO_TEST_BIN").expect("ord bin"));
    let run_id = std::env::var("ORD_AGENT_RUN").expect("ORD_AGENT_RUN");
    let warrant_file = capture.parent().unwrap().join("issued.acw");

    fs::write("agent-change.txt", b"warranted agent change\n").unwrap();

    let issue = Command::new(&ord_bin)
        .args([
            "proof",
            "warrant",
            "--run",
            &run_id,
            "--output",
            warrant_file.to_str().unwrap(),
        ])
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .output()
        .expect("issue warrant");
    assert!(
        issue.status.success(),
        "ord proof warrant failed: {}{}",
        String::from_utf8_lossy(&issue.stdout),
        String::from_utf8_lossy(&issue.stderr)
    );

    let create = Command::new(&ord_bin)
        .args([
            "proof",
            "create",
            "--json",
            "--warrant",
            warrant_file.to_str().unwrap(),
        ])
        .output()
        .expect("create warranted proof");
    fs::write(&capture, &create.stdout).unwrap();
    assert!(
        create.status.success(),
        "ord proof create failed: {}{}",
        String::from_utf8_lossy(&create.stdout),
        String::from_utf8_lossy(&create.stderr)
    );
}

#[test]
fn proof_verify_refuses_tampered_warrant_device_signature() {
    let ord = OrdHarness::shared("proof-verify-warrant-tamper");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());

    let capture = ord.dir().join("agent-create.json");
    let mut cmd = ord.command(["agent", "--sandbox=off", "--name=crypto-warrant-test", "--"]);
    let agent = cmd
        .arg(std::env::current_exe().expect("current test binary"))
        .args([
            "--exact",
            "proof_verify_crypto::proof_verify_crypto_warrant_child_helper",
            "--ignored",
            "--nocapture",
        ])
        .env("ORD_CRYPTO_TEST_CAPTURE", &capture)
        .env("ORD_CRYPTO_TEST_BIN", binary())
        .output()
        .expect("run ord agent");
    assert!(
        agent.status.success(),
        "ord agent failed: stdout={} stderr={}",
        String::from_utf8_lossy(&agent.stdout),
        String::from_utf8_lossy(&agent.stderr)
    );

    let create_stdout = fs::read(&capture).expect("read captured proof create output");
    let valid_proof = ord.work().join(proof_path(&create_stdout));
    let valid_bytes = fs::read(&valid_proof).unwrap();
    let signers = ord.work().join(".ord").join("signers");

    let envelope = change_proof::decode(&valid_bytes).expect("decode agent proof");
    let not_before = envelope
        .record(RecordKind::Warrant)
        .and_then(|record| record.uint(W_NOT_BEFORE))
        .expect("warrant notBefore")
        .to_string();

    let ok = run_verify(
        ord.dir(),
        &[
            valid_proof.to_str().unwrap(),
            "--trust-anchors",
            signers.to_str().unwrap(),
            "--evaluation-time",
            &not_before,
            "--json",
        ],
    );
    assert_eq!(
        ok.status.code(),
        Some(0),
        "valid warranted proof should verify: stdout={} stderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );

    let forged_bytes = forge_signature_field(
        &valid_bytes,
        RecordKind::Warrant,
        WARRANT_DEVICE_SIGNATURE_BYTES_FIELD,
        |sig| {
            assert!(!sig.is_empty());
            sig[0] ^= 0x80;
        },
    );
    let forged_proof = ord.dir().join("forged-warrant.ocp");
    fs::write(&forged_proof, &forged_bytes).unwrap();

    let refused = run_verify(
        ord.dir(),
        &[
            forged_proof.to_str().unwrap(),
            "--trust-anchors",
            signers.to_str().unwrap(),
            "--evaluation-time",
            &not_before,
            "--json",
        ],
    );
    assert_eq!(
        refused.status.code(),
        Some(1),
        "tampered warrant signature must exit 1: stdout={} stderr={}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(refused.stdout.is_empty(), "{refused:?}");
    let text = String::from_utf8(refused.stderr).unwrap();
    assert!(text.contains("\"schema\":\"ordinality.cli.v1\""), "{text}");
    assert!(text.contains("\"ok\":false"), "{text}");
    assert!(text.contains("\"kind\":\"proof_refused\""), "{text}");
    assert!(text.contains("\"accepted\":false"), "{text}");
    assert!(
        text.contains("\"code\":\"ERR_ACW_SIGNATURE_INVALID\""),
        "{text}"
    );
}

#[cfg(unix)]
#[test]
fn proof_verify_rejects_symlink_and_fifo_bundle_without_blocking() {
    use std::os::unix::fs::symlink;

    let (ord, valid_proof, signers) = create_human_proof("proof-verify-non-regular");

    let link_path = ord.dir().join("bundle-link.ocp");
    symlink(&valid_proof, &link_path).unwrap();
    let link_out = run_verify(
        ord.dir(),
        &[
            link_path.to_str().unwrap(),
            "--trust-anchors",
            signers.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(
        link_out.status.code(),
        Some(1),
        "symlink proof bundle must fail with exit 1 in JSON mode: stdout={} stderr={}",
        String::from_utf8_lossy(&link_out.stdout),
        String::from_utf8_lossy(&link_out.stderr)
    );
    assert!(link_out.stdout.is_empty(), "{link_out:?}");
    let link_err = String::from_utf8(link_out.stderr).unwrap();
    for needle in [
        "\"schema\":\"ordinality.cli.v1\"",
        "\"command\":\"proof verify\"",
        "\"ok\":false",
        "\"kind\":\"io\"",
        "not a regular file",
    ] {
        assert!(
            link_err.contains(needle),
            "missing {needle} in stderr: {link_err}"
        );
    }

    let fifo_path = ord.dir().join("bundle-fifo.ocp");
    let mkfifo = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("run mkfifo");
    assert!(mkfifo.success(), "mkfifo failed");
    let fifo_out = run_verify(
        ord.dir(),
        &[
            fifo_path.to_str().unwrap(),
            "--trust-anchors",
            signers.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(
        fifo_out.status.code(),
        Some(1),
        "FIFO proof bundle must fail immediately with exit 1 in JSON mode: stdout={} stderr={}",
        String::from_utf8_lossy(&fifo_out.stdout),
        String::from_utf8_lossy(&fifo_out.stderr)
    );
    assert!(fifo_out.stdout.is_empty(), "{fifo_out:?}");
    let fifo_err = String::from_utf8(fifo_out.stderr).unwrap();
    for needle in [
        "\"schema\":\"ordinality.cli.v1\"",
        "\"command\":\"proof verify\"",
        "\"ok\":false",
        "\"kind\":\"io\"",
        "not a regular file",
    ] {
        assert!(
            fifo_err.contains(needle),
            "missing {needle} in stderr: {fifo_err}"
        );
    }
}

#[cfg(unix)]
fn resolve_action_bash() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        Some(PathBuf::from("bash"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Mirror scripts/check.sh::resolve_onramp_bash: actions/verify-proof/run.sh
        // requires Bash 4+ (`globstar`, `declare -A`) and `jq`. macOS ships Bash 3.2
        // at `/bin/bash`, so probe Homebrew/usr-local Bash 4+ before skipping.
        let has_jq = Command::new("jq")
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success());
        if !has_jq {
            return None;
        }
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(env_bash) = std::env::var_os("BASH").filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(env_bash));
        }
        candidates.push(PathBuf::from("bash"));
        candidates.push(PathBuf::from("/opt/homebrew/bin/bash"));
        candidates.push(PathBuf::from("/usr/local/bin/bash"));

        for candidate in candidates {
            let Ok(out) = Command::new(&candidate)
                .args(["-c", r#"printf '%s' "${BASH_VERSINFO[0]:-0}""#])
                .output()
            else {
                continue;
            };
            if !out.status.success() {
                continue;
            }
            let major = String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse::<u32>()
                .unwrap_or(0);
            if major >= 4 {
                return Some(candidate);
            }
        }
        None
    }
}

#[cfg(unix)]
#[test]
fn verify_proof_action_script_enforces_trust_anchors_and_rejects_forgeries() {
    use std::os::unix::fs::symlink;

    let Some(bash_bin) = resolve_action_bash() else {
        eprintln!(
            "skipping verify_proof_action_script_enforces_trust_anchors_and_rejects_forgeries: \
             Bash 4+ and jq are required for actions/verify-proof/run.sh"
        );
        return;
    };

    let (ord, valid_proof, signers) = create_human_proof("verify-proof-action-script");
    let valid_bytes = fs::read(&valid_proof).unwrap();
    let forged_bytes = forge_signature_field(
        &valid_bytes,
        RecordKind::Authorization,
        AUTH_SIGNATURE_BYTES_FIELD,
        |sig| sig.fill(0),
    );
    let forged_proof = ord.dir().join("forged.ocp");
    fs::write(&forged_proof, &forged_bytes).unwrap();

    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let run_sh = workspace_root.join("actions/verify-proof/run.sh");

    let missing_anchors = Command::new(&bash_bin)
        .arg(&run_sh)
        .arg("--validate-only")
        .env("INPUT_FILES", &valid_proof)
        .env_remove("INPUT_TRUST_ANCHORS")
        .env_remove("INPUT_REPO")
        .env_remove("INPUT_OBJECT_ROOTS")
        .env_remove("INPUT_WITNESS_TRUST_ANCHORS")
        .env_remove("INPUT_EVALUATION_TIME")
        .output()
        .expect("run verify-proof validate-only");
    assert!(
        !missing_anchors.status.success(),
        "validate-only must fail when neither trust-anchors nor repo is provided"
    );

    let symlink_anchors = ord.dir().join("signers-link");
    symlink(&signers, &symlink_anchors).unwrap();
    let bad_symlink = Command::new(&bash_bin)
        .arg(&run_sh)
        .arg("--validate-only")
        .env("INPUT_FILES", &valid_proof)
        .env("INPUT_TRUST_ANCHORS", &symlink_anchors)
        .env_remove("INPUT_REPO")
        .env_remove("INPUT_OBJECT_ROOTS")
        .env_remove("INPUT_WITNESS_TRUST_ANCHORS")
        .env_remove("INPUT_EVALUATION_TIME")
        .output()
        .expect("run verify-proof validate-only symlink");
    assert!(
        !bad_symlink.status.success(),
        "validate-only must reject symlink trust-anchors"
    );

    let ok_gh_out = ord.dir().join("gh-out-ok.txt");
    let ok_gh_summary = ord.dir().join("gh-summary-ok.txt");
    fs::write(&ok_gh_out, b"").unwrap();
    fs::write(&ok_gh_summary, b"").unwrap();
    let ok_run = Command::new(&bash_bin)
        .arg(&run_sh)
        .env("ORD_BIN", binary())
        .env("INPUT_FILES", &valid_proof)
        .env("INPUT_TRUST_ANCHORS", &signers)
        .env_remove("INPUT_REPO")
        .env_remove("INPUT_OBJECT_ROOTS")
        .env_remove("INPUT_WITNESS_TRUST_ANCHORS")
        .env_remove("INPUT_EVALUATION_TIME")
        .env("GITHUB_OUTPUT", &ok_gh_out)
        .env("GITHUB_STEP_SUMMARY", &ok_gh_summary)
        .output()
        .expect("run verify-proof action on valid proof");
    assert_eq!(
        ok_run.status.code(),
        Some(0),
        "action must accept valid proof with trust-anchors: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_run.stdout),
        String::from_utf8_lossy(&ok_run.stderr)
    );
    let ok_outputs = fs::read_to_string(&ok_gh_out).unwrap();
    assert!(ok_outputs.contains("status=accepted"), "{ok_outputs}");
    assert!(ok_outputs.contains("verified-count=1"), "{ok_outputs}");

    let bad_gh_out = ord.dir().join("gh-out-forged.txt");
    let bad_gh_summary = ord.dir().join("gh-summary-forged.txt");
    fs::write(&bad_gh_out, b"").unwrap();
    fs::write(&bad_gh_summary, b"").unwrap();
    let bad_run = Command::new(&bash_bin)
        .arg(&run_sh)
        .env("ORD_BIN", binary())
        .env("INPUT_FILES", &forged_proof)
        .env("INPUT_TRUST_ANCHORS", &signers)
        .env_remove("INPUT_REPO")
        .env_remove("INPUT_OBJECT_ROOTS")
        .env_remove("INPUT_WITNESS_TRUST_ANCHORS")
        .env_remove("INPUT_EVALUATION_TIME")
        .env("GITHUB_OUTPUT", &bad_gh_out)
        .env("GITHUB_STEP_SUMMARY", &bad_gh_summary)
        .output()
        .expect("run verify-proof action on forged proof");
    assert_eq!(
        bad_run.status.code(),
        Some(1),
        "action must refuse forged proof: stdout={} stderr={}",
        String::from_utf8_lossy(&bad_run.stdout),
        String::from_utf8_lossy(&bad_run.stderr)
    );
    let bad_outputs = fs::read_to_string(&bad_gh_out).unwrap();
    assert!(bad_outputs.contains("status=refused"), "{bad_outputs}");
    assert!(bad_outputs.contains("verified-count=0"), "{bad_outputs}");
    assert!(
        bad_outputs.contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
        "{bad_outputs}"
    );
}

#[cfg(unix)]
#[test]
fn verify_proof_action_script_reports_io_error_as_error() {
    let Some(bash_bin) = resolve_action_bash() else {
        eprintln!(
            "skipping verify_proof_action_script_reports_io_error_as_error: \
             Bash 4+ and jq are required for actions/verify-proof/run.sh"
        );
        return;
    };

    let (ord, valid_proof, _signers) = create_human_proof("verify-proof-action-io-error");

    // An existing directory without `.ord/` passes run.sh's `[ -d "$repo_path" ]`
    // input validation, then causes `ord proof verify --json --repo=...` to fail
    // with CliError::Io (exit 1, empty stdout, ordinality.cli.v1 io error envelope on stderr).
    let empty_repo = ord.dir().join("empty-repo");
    fs::create_dir(&empty_repo).unwrap();

    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let run_sh = workspace_root.join("actions/verify-proof/run.sh");

    let gh_out = ord.dir().join("gh-out-io-error.txt");
    let gh_summary = ord.dir().join("gh-summary-io-error.txt");
    fs::write(&gh_out, b"").unwrap();
    fs::write(&gh_summary, b"").unwrap();

    let io_err_run = Command::new(&bash_bin)
        .arg(&run_sh)
        .env("ORD_BIN", binary())
        .env("INPUT_FILES", &valid_proof)
        .env("INPUT_REPO", &empty_repo)
        .env_remove("INPUT_TRUST_ANCHORS")
        .env_remove("INPUT_OBJECT_ROOTS")
        .env_remove("INPUT_WITNESS_TRUST_ANCHORS")
        .env_remove("INPUT_EVALUATION_TIME")
        .env("GITHUB_OUTPUT", &gh_out)
        .env("GITHUB_STEP_SUMMARY", &gh_summary)
        .output()
        .expect("run verify-proof action on I/O error");
    assert_eq!(
        io_err_run.status.code(),
        Some(1),
        "action must exit 1 on --json I/O error: stdout={} stderr={}",
        String::from_utf8_lossy(&io_err_run.stdout),
        String::from_utf8_lossy(&io_err_run.stderr)
    );

    let outputs = fs::read_to_string(&gh_out).unwrap();
    assert!(outputs.contains("status=error\n"), "{outputs}");
    assert!(outputs.contains("verified-count=0\n"), "{outputs}");

    let results_json = outputs
        .lines()
        .skip_while(|line| !line.starts_with("results-json<<"))
        .nth(1)
        .expect("results-json payload line in GITHUB_OUTPUT");
    let jq_check = Command::new("jq")
        .args([
            "-e",
            "length == 1 and .[0].status == \"error\" and .[0].exit_code == 1 and .[0].result == null and (.[0].error | length > 0)",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child
                .stdin
                .as_mut()
                .expect("jq stdin")
                .write_all(results_json.as_bytes())?;
            child.wait_with_output()
        })
        .expect("validate results-json with jq");
    assert!(
        jq_check.status.success(),
        "results-json must record status=error, exit_code=1, result=null: {results_json} (stderr={})",
        String::from_utf8_lossy(&jq_check.stderr)
    );

    let summary = fs::read_to_string(&gh_summary).unwrap();
    assert!(summary.contains("- **Status:** `error`"), "{summary}");
    assert!(summary.contains("| **error** | `1` |"), "{summary}");
}

#[test]
fn independent_verifier_accepts_copied_bundle_in_another_process_and_directory() {
    let ord = OrdHarness::shared("proof-producer");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("copied.txt"), b"copied bundle\n").unwrap();
    let create = ord.run_in_process(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let original = ord
        .work()
        .join(crate::proof_verify::proof_path(&create.stdout));
    let signers_dir = ord.work().join(".ord").join("signers");

    // Record the producer-side result in-process, then verify the copied bundle
    // in an independent verifier subprocess to check cross-process parity.
    let recorded = run_in_process_in(
        &ord.work(),
        [
            OsStr::new("proof"),
            OsStr::new("verify"),
            original.as_os_str(),
            OsStr::new("--trust-anchors"),
            signers_dir.as_os_str(),
            OsStr::new("--json"),
        ],
    );
    assert!(
        recorded.status.success(),
        "producer-side proof evaluation failed: {}{}",
        String::from_utf8_lossy(&recorded.stdout),
        String::from_utf8_lossy(&recorded.stderr)
    );
    let recorded_result = String::from_utf8(recorded.stdout).unwrap();
    assert!(recorded_result.contains("\"schema\":\"ordinality.cli.v1\""));
    assert!(recorded_result.contains("\"ok\":true"));
    assert!(recorded_result.contains("\"accepted\":true"));
    assert!(recorded_result.contains("\"code\":\"OK\""));

    let verifier_dir = ord.dir().join("verifier-only");
    fs::create_dir(&verifier_dir).unwrap();
    let copied = verifier_dir.join("copied-proof.ocp");
    fs::copy(&original, &copied).unwrap();
    let copied_signers = verifier_dir.join("signers");
    fs::create_dir(&copied_signers).unwrap();
    for entry in fs::read_dir(&signers_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            fs::copy(&path, copied_signers.join(path.file_name().unwrap())).unwrap();
        }
    }
    let producer_before = crate::proof_verify::snapshot(&ord.work());
    let verifier_before = crate::proof_verify::snapshot(&verifier_dir);

    let verified = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&copied)
        .arg("--trust-anchors")
        .arg(&copied_signers)
        .arg("--json")
        .current_dir(&verifier_dir)
        .output()
        .expect("run independent verifier process");
    assert!(
        verified.status.success(),
        "independent verifier failed: {}{}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
    assert_eq!(verified.stdout, recorded_result.as_bytes());
    assert_eq!(crate::proof_verify::snapshot(&ord.work()), producer_before);
    assert_eq!(
        crate::proof_verify::snapshot(&verifier_dir),
        verifier_before
    );
}
