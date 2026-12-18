//! Process-boundary coverage for the portable M5 proof verifier.

use std::fs;
use std::path::{Path, PathBuf};

use crate::common::{binary, TestDir};

const POSITIVE_BUNDLE: &[u8] = include_bytes!("../fixtures/positive-agent-change.ocp");

fn snapshot(directory: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn collect(directory: &Path, files: &mut Vec<(PathBuf, Vec<u8>)>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect(&path, files);
            } else {
                files.push((path.clone(), fs::read(path).unwrap()));
            }
        }
    }
    let mut files = Vec::new();
    collect(directory, &mut files);
    files.sort_by(|left, right| left.0.cmp(&right.0));
    files
}

#[test]
fn independent_verifier_accepts_copied_bundle_in_another_process_and_directory() {
    let producer = TestDir::new_on_disk("proof-producer");
    let producer_cwd = producer.path().join("producer");
    fs::create_dir(&producer_cwd).unwrap();
    let original = producer.path().join("positive.ocp");
    fs::write(&original, POSITIVE_BUNDLE).unwrap();

    // This process records the producer-side result, then exits before the
    // verifier subprocess is started. The accepted proof's result record and
    // the CLI projection are both checked against the second process output.
    let recorded = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&original)
        .arg("--json")
        .current_dir(&producer_cwd)
        .output()
        .expect("run producer-side proof evaluation");
    assert!(
        recorded.status.success(),
        "producer-side proof evaluation failed: {}",
        String::from_utf8_lossy(&recorded.stderr)
    );
    let recorded_result = String::from_utf8(recorded.stdout).unwrap();
    assert!(recorded_result.contains("\"accepted\":true"));
    assert!(recorded_result.contains("\"code\":\"OK\""));
    assert!(recorded_result.contains("pqvcs/proof-verify-result/v1"));

    let verifier_dir = producer.path().join("verifier-only");
    fs::create_dir(&verifier_dir).unwrap();
    let copied = verifier_dir.join("copied-proof.ocp");
    fs::copy(&original, &copied).unwrap();
    let producer_before = snapshot(producer.path());
    let verifier_before = snapshot(&verifier_dir);

    let verified = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&copied)
        .arg("--json")
        .current_dir(&verifier_dir)
        .output()
        .expect("run independent verifier process");
    assert!(
        verified.status.success(),
        "independent verifier failed: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert_eq!(verified.stdout, recorded_result.as_bytes());
    assert_eq!(snapshot(producer.path()), producer_before);
    assert_eq!(snapshot(&verifier_dir), verifier_before);
}

fn proof_path(output: &[u8]) -> String {
    let text = String::from_utf8(output.to_vec()).unwrap();
    let marker = "\"proof_path\":\"";
    let start = text.find(marker).unwrap() + marker.len();
    let end = text[start..].find('"').unwrap() + start;
    text[start..end].to_owned()
}

fn assert_human_create_json(output: &[u8], git_present: bool) {
    let text = String::from_utf8(output.to_vec()).unwrap();
    for required in [
        "\"schema\":\"pqvcs/proof-create-result/v1\"",
        "\"accepted\":true",
        "\"code\":\"OK\"",
        "\"warrant_id\":null",
        "\"warrant_path\":null",
        "\"warrant\":{\"status\":\"verified\",\"present\":false,\"absence\":\"explicit_human_device\"}",
    ] {
        assert!(text.contains(required), "missing {required}: {text}");
    }
    let mapping = format!("\"git_mapping\":{{\"present\":{git_present}");
    assert!(text.contains(&mapping), "missing {mapping}: {text}");
}

fn copied_verify_matches(
    sor: &crate::common::Sor,
    relative_proof: &str,
    label: &str,
) -> (Vec<u8>, Vec<u8>) {
    let original_verify = sor.run(["proof", "verify", relative_proof, "--json"]);
    assert!(
        original_verify.status.success(),
        "{label} original verify: {}",
        String::from_utf8_lossy(&original_verify.stderr)
    );
    let outside = sor.dir().join(format!("{label}-verifier"));
    fs::create_dir(&outside).unwrap();
    let copied = outside.join("copied-proof.ocp");
    fs::copy(sor.work().join(relative_proof), &copied).unwrap();
    let copied_verify = sor
        .command_in(&outside, ["proof", "verify"])
        .arg(&copied)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        copied_verify.status.success(),
        "{label} copied verify: {}",
        String::from_utf8_lossy(&copied_verify.stderr)
    );
    assert_eq!(copied_verify.stdout, original_verify.stdout);
    (original_verify.stdout, copied_verify.stdout)
}

#[test]
fn human_proof_create_and_verify_work_in_a_standalone_repository() {
    let sor = crate::common::Sor::new("proof-human-standalone");
    let init = sor.run(["init", "--no-git"]);
    assert!(
        init.status.success(),
        "ord init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(sor.work().join("human.txt"), b"human proof\n").unwrap();
    let create = sor.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_human_create_json(&create.stdout, false);
    let proof = proof_path(&create.stdout);
    assert!(!sor.work().join(".sor/proofs/warrants").exists());
    let (original, copied) = copied_verify_matches(&sor, &proof, "standalone");
    assert!(original.windows(15).any(|w| w == b"\"accepted\":true"));
    assert_eq!(original, copied);
}

#[test]
fn human_proof_create_and_verify_work_in_a_colocated_repository() {
    let sor = crate::common::Sor::new("proof-human-colocated");
    crate::git_common::init_git(&sor, "true");
    let mut init_command = sor.command(["init", "--git"]);
    crate::git_common::isolate_git(&mut init_command, &sor);
    let init = init_command.output().unwrap();
    assert!(
        init.status.success(),
        "ord init --git: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(sor.work().join("human.txt"), b"human proof\n").unwrap();
    let mut create_command = sor.command(["proof", "create", "--json"]);
    crate::git_common::isolate_git(&mut create_command, &sor);
    let create = create_command.output().unwrap();
    assert!(
        create.status.success(),
        "proof create: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_human_create_json(&create.stdout, true);
    let proof = proof_path(&create.stdout);
    copied_verify_matches(&sor, &proof, "colocated");
}

#[test]
fn human_proof_create_rejects_an_agent_warrant_before_mutation() {
    let sor = crate::common::Sor::new("proof-human-warrant-rejected");
    let init = sor.run(["init", "--no-git"]);
    assert!(init.status.success());
    fs::write(sor.work().join("human.txt"), b"human proof\n").unwrap();
    fs::write(sor.dir().join("supplied.acw"), b"not a warrant").unwrap();
    let before = snapshot(&sor.work());
    let create = sor
        .command(["proof", "create", "--json", "--warrant"])
        .arg(sor.dir().join("supplied.acw"))
        .output()
        .unwrap();
    assert!(!create.status.success());
    assert!(
        String::from_utf8_lossy(&create.stderr).contains("active agent run"),
        "stderr: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_eq!(snapshot(&sor.work()), before);
}

fn extract_missing_object_ids(json_output: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let marker = "\"object_id\":\"";
    let mut rest = json_output;
    while let Some(pos) = rest.find(marker) {
        let after = &rest[pos + marker.len()..];
        let end = after.find('"').expect("closing quote for object_id");
        ids.push(after[..end].to_owned());
        rest = &after[end + 1..];
    }
    ids
}

#[test]
fn proof_verify_rejects_oversized_bundle_before_reading() {
    let dir = TestDir::new_on_disk("proof-verify-oversized");
    let bundle = dir.path().join("oversized.ocp");
    let file = fs::File::create(&bundle).unwrap();
    file.set_len(268_435_457).unwrap();
    drop(file);

    let output = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&bundle)
        .arg("--json")
        .output()
        .expect("run proof verify on oversized bundle");
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("\"status\":\"refused\""), "{stdout}");
    assert!(
        stdout.contains("\"code\":\"ERR_PCC_RESOURCE_LIMIT\""),
        "{stdout}"
    );
}

#[cfg(unix)]
#[test]
fn proof_verify_rejects_fifo_input_immediately() {
    let dir = TestDir::new_on_disk("proof-verify-fifo");
    let fifo = dir.path().join("bundle.ocp");
    let mkfifo = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("create fifo");
    assert!(mkfifo.success(), "mkfifo failed");

    let output = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&fifo)
        .arg("--json")
        .output()
        .expect("run proof verify on fifo");
    assert_eq!(
        output.status.code(),
        Some(74),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("expected a regular file"), "{stderr}");
}

#[test]
fn proof_verify_rejects_spoofed_zero_byte_object_root_files() {
    let dir = TestDir::new_on_disk("proof-verify-spoofed-objects");
    let bundle = dir.path().join("positive.ocp");
    fs::write(&bundle, POSITIVE_BUNDLE).unwrap();
    let empty_root = dir.path().join("empty-root");
    fs::create_dir(&empty_root).unwrap();

    let incomplete = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&bundle)
        .arg("--object-root")
        .arg(&empty_root)
        .arg("--json")
        .output()
        .expect("run proof verify with empty object root");
    assert_eq!(
        incomplete.status.code(),
        Some(2),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&incomplete.stdout),
        String::from_utf8_lossy(&incomplete.stderr)
    );
    let missing_ids = extract_missing_object_ids(&String::from_utf8(incomplete.stdout).unwrap());
    assert!(
        !missing_ids.is_empty(),
        "positive fixture should report required object IDs when --object-root is empty"
    );

    let spoof_root = dir.path().join("spoof-root");
    fs::create_dir(&spoof_root).unwrap();
    for oid in &missing_ids {
        fs::write(spoof_root.join(oid), b"").unwrap();
        let (shard, rest) = oid.split_at(2);
        let sharded = spoof_root.join("objects").join("sha384").join(shard);
        fs::create_dir_all(&sharded).unwrap();
        fs::write(sharded.join(rest), b"not matching content").unwrap();
    }

    let spoofed = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&bundle)
        .arg("--object-root")
        .arg(&spoof_root)
        .arg("--json")
        .output()
        .expect("run proof verify with spoofed object root");
    assert_eq!(
        spoofed.status.code(),
        Some(2),
        "spoofed 0-byte objects must not be accepted; stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&spoofed.stdout),
        String::from_utf8_lossy(&spoofed.stderr)
    );
    let stdout = String::from_utf8(spoofed.stdout).unwrap();
    assert!(stdout.contains("\"status\":\"incomplete\""), "{stdout}");
    assert!(
        stdout.contains("\"code\":\"ERR_PCC_MISSING_OBJECT\""),
        "{stdout}"
    );
    assert_eq!(extract_missing_object_ids(&stdout), missing_ids);
}

#[test]
fn proof_verify_rejects_object_root_exceeding_traversal_limits() {
    let dir = TestDir::new_on_disk("proof-verify-traversal-limit");
    let bundle = dir.path().join("positive.ocp");
    fs::write(&bundle, POSITIVE_BUNDLE).unwrap();

    // 1) Exceed maximum recursion depth (> 16).
    let deep_root = dir.path().join("deep-root");
    let mut nested = deep_root.clone();
    for level in 0..18 {
        nested.push(format!("d{level}"));
    }
    fs::create_dir_all(&nested).unwrap();

    let deep_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&bundle)
        .arg("--object-root")
        .arg(&deep_root)
        .arg("--json")
        .output()
        .expect("run proof verify on deep object root");
    assert_eq!(
        deep_out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deep_out.stdout),
        String::from_utf8_lossy(&deep_out.stderr)
    );
    let deep_stdout = String::from_utf8(deep_out.stdout).unwrap();
    assert!(
        deep_stdout.contains("\"code\":\"ERR_PCC_RESOURCE_LIMIT\""),
        "{deep_stdout}"
    );

    // 2) Exceed maximum visited entry count (> 4,096).
    let wide_root = dir.path().join("wide-root");
    fs::create_dir(&wide_root).unwrap();
    for i in 0..4_100 {
        fs::write(wide_root.join(format!("f{i}")), b"").unwrap();
    }

    let wide_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&bundle)
        .arg("--object-root")
        .arg(&wide_root)
        .arg("--json")
        .output()
        .expect("run proof verify on wide object root");
    assert_eq!(
        wide_out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&wide_out.stdout),
        String::from_utf8_lossy(&wide_out.stderr)
    );
    let wide_stdout = String::from_utf8(wide_out.stdout).unwrap();
    assert!(
        wide_stdout.contains("\"code\":\"ERR_PCC_RESOURCE_LIMIT\""),
        "{wide_stdout}"
    );
}
