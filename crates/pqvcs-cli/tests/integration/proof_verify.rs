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

#[test]
fn proof_create_existing_output_fails_before_mutation() {
    let sor = crate::common::Sor::new("proof-existing-output");
    assert!(sor.run(["init", "--no-git"]).status.success());
    fs::write(sor.work().join("file.txt"), b"changed\n").unwrap();
    let existing = sor.dir().join("already-exists.ocp");
    fs::write(&existing, b"do not overwrite").unwrap();

    let before_work = snapshot(&sor.work());
    let create = sor
        .command(["proof", "create", "--json", "--output"])
        .arg(&existing)
        .output()
        .unwrap();
    assert!(!create.status.success());
    assert!(
        String::from_utf8_lossy(&create.stderr).contains("already exists"),
        "stderr: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_eq!(fs::read(&existing).unwrap(), b"do not overwrite");
    assert_eq!(snapshot(&sor.work()), before_work);
}

#[test]
fn proof_create_json_reports_custom_output_path() {
    let sor = crate::common::Sor::new("proof-custom-output");
    assert!(sor.run(["init", "--no-git"]).status.success());
    fs::write(sor.work().join("file.txt"), b"custom path\n").unwrap();
    let custom = sor.dir().join("custom-dir").join("my-proof.ocp");

    let create = sor
        .command(["proof", "create", "--json", "--output"])
        .arg(&custom)
        .output()
        .unwrap();
    assert!(
        create.status.success(),
        "proof create --output failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let reported = proof_path(&create.stdout);
    assert_eq!(PathBuf::from(&reported), custom);
    assert!(custom.is_file());

    let verified = sor
        .command(["proof", "verify"])
        .arg(&custom)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "verify custom output failed: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

#[test]
fn proof_create_clean_tree_exits_with_nothing_to_save() {
    let sor = crate::common::Sor::new("proof-clean-tree");
    assert!(sor.run(["init", "--no-git"]).status.success());

    let create = sor.run(["proof", "create"]);
    assert_eq!(create.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&create.stderr);
    assert!(
        stderr.contains("nothing to save"),
        "expected 'nothing to save', got: {stderr}"
    );
}

#[test]
fn proof_create_message_advances_colocated_non_main_branch() {
    use pqvcs_cli::keys::device_signer;
    use pqvcs_cli::ops::{record, OpIndex};
    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState, ObjectFormat};
    use pqvcs_kernel::history::View;
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_keystore::KeyStore;

    let sor = crate::common::Sor::new("proof-colocated-branch-msg");
    crate::cli_git_colocate::ok(crate::cli_git_colocate::sor_command(&sor, &["init"]));
    fs::write(sor.work().join("note.txt"), b"one\n").unwrap();
    crate::cli_git_colocate::ok(crate::cli_git_colocate::sor_command(
        &sor,
        &["save", "-m", "one"],
    ));

    let first = crate::cli_git_colocate::git_ok(&sor, &["rev-parse", "HEAD"]);
    crate::cli_git_colocate::git_ok(&sor, &["branch", "topic"]);
    crate::cli_git_colocate::git_ok(&sor, &["symbolic-ref", "HEAD", "refs/heads/topic"]);
    {
        let first_bytes = hex::decode(String::from_utf8_lossy(&first).trim()).unwrap();
        let first_git = GitId::new(ObjectFormat::Sha1, &first_bytes).unwrap();
        let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = KeyStore::file(sor.key_dir());
        let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        let parent = view.branch(b"main").unwrap().clone();
        let mut branches = view.branches().to_vec();
        branches.push((b"topic".to_vec(), parent));
        let imported = View::new(view.working_copy.clone(), branches).unwrap();
        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Attached(b"refs/heads/topic".to_vec()),
            vec![
                (b"refs/heads/main".to_vec(), first_git.clone()),
                (b"refs/heads/topic".to_vec(), first_git),
            ],
            vec![],
            vec![],
        )
        .unwrap();
        let sync_id = repo.store().put(&sync.encode().unwrap()).unwrap();
        record(
            &repo,
            &mut idx,
            &signer,
            op_type::GIT_IMPORT,
            &imported,
            &[sync_id],
            None,
        )
        .unwrap();
    }

    fs::write(sor.work().join("note.txt"), b"two\n").unwrap();
    let create = crate::cli_git_colocate::sor_command(
        &sor,
        &["proof", "create", "-m", "proof branch note", "--json"],
    )
    .output()
    .unwrap();
    assert!(
        create.status.success(),
        "proof create -m on topic failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );

    let main_ref = crate::cli_git_colocate::git_ok(&sor, &["rev-parse", "refs/heads/main"]);
    let topic_ref = crate::cli_git_colocate::git_ok(&sor, &["rev-parse", "refs/heads/topic"]);
    let head_ref = crate::cli_git_colocate::git_ok(&sor, &["rev-parse", "HEAD"]);
    let commit_msg = crate::cli_git_colocate::git_ok(&sor, &["log", "-1", "--format=%s"]);
    assert_eq!(main_ref, first, "main branch must not move");
    assert_ne!(topic_ref, first, "topic branch must advance");
    assert_eq!(head_ref, topic_ref);
    assert_eq!(
        String::from_utf8_lossy(&commit_msg).trim(),
        "proof branch note"
    );
}

#[test]
fn proof_create_post_record_write_failure_returns_recorded_then_failed() {
    let sor = crate::common::Sor::new("proof-post-record-recovery");
    assert!(sor.run(["init", "--no-git"]).status.success());
    fs::write(sor.work().join("file.txt"), b"work\n").unwrap();
    // Block .sor/proofs with a regular file so write_atomic fails after op_type::SAVE.
    let proofs_blocker = sor.work().join(".sor").join("proofs");
    fs::write(&proofs_blocker, b"blocker").unwrap();

    let create = sor.run(["proof", "create"]);
    assert_eq!(create.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&create.stderr);
    assert!(
        stderr.contains("recorded operation sha384:"),
        "expected recorded operation prefix, got: {stderr}"
    );
    assert!(
        stderr.contains("run 'ord undo'"),
        "expected ord undo guidance, got: {stderr}"
    );

    // Follow the recovery guidance: remove blocker and undo the recorded save.
    fs::remove_file(&proofs_blocker).unwrap();
    let undo = sor.run(["undo"]);
    assert!(
        undo.status.success(),
        "ord undo recovery failed: {}",
        String::from_utf8_lossy(&undo.stderr)
    );
}

#[test]
fn proof_verify_human_mode_prints_readable_errors_instead_of_json() {
    let dir = TestDir::new_on_disk("proof-verify-human-errors");
    let malformed = dir.path().join("malformed.ocp");
    fs::write(&malformed, b"not a valid proof bundle").unwrap();

    let bad_human = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&malformed)
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(bad_human.status.code(), Some(1));
    let bad_stdout = String::from_utf8(bad_human.stdout).unwrap();
    assert!(
        !bad_stdout.trim_start().starts_with('{'),
        "human mode printed JSON: {bad_stdout}"
    );
    assert!(bad_stdout.contains("proof refused:"), "{bad_stdout}");
    assert!(
        bad_stdout.contains("ERR_PCC_CAPSULE_MISMATCH"),
        "{bad_stdout}"
    );
    assert!(bad_stdout.contains("next action:"), "{bad_stdout}");

    let empty_root = dir.path().join("empty-objects");
    fs::create_dir(&empty_root).unwrap();
    let positive = dir.path().join("positive.ocp");
    fs::write(&positive, POSITIVE_BUNDLE).unwrap();

    let inc_human = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&positive)
        .arg("--object-root")
        .arg(&empty_root)
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(inc_human.status.code(), Some(2));
    let inc_stdout = String::from_utf8(inc_human.stdout).unwrap();
    assert!(
        !inc_stdout.trim_start().starts_with('{'),
        "human mode printed JSON: {inc_stdout}"
    );
    assert!(inc_stdout.contains("proof incomplete:"), "{inc_stdout}");
    assert!(inc_stdout.contains("missing object:"), "{inc_stdout}");
    assert!(inc_stdout.contains("next action:"), "{inc_stdout}");

    // JSON mode still emits the stable incomplete schema.
    let inc_json = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&positive)
        .arg("--object-root")
        .arg(&empty_root)
        .arg("--json")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(inc_json.status.code(), Some(2));
    let inc_json_stdout = String::from_utf8(inc_json.stdout).unwrap();
    assert!(
        inc_json_stdout.contains("\"schema\":\"pqvcs/proof-incomplete/v1\""),
        "{inc_json_stdout}"
    );
}

#[test]
fn proof_verify_repo_resolves_objects_read_only_and_checks_repository_id() {
    let sor = crate::common::Sor::new("proof-verify-repo");
    assert!(sor.run(["init", "--no-git"]).status.success());
    fs::write(sor.work().join("hello.txt"), b"hello repo verify\n").unwrap();
    let create = sor.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let rel_proof = proof_path(&create.stdout);
    let outside = sor.dir().join("outside");
    fs::create_dir(&outside).unwrap();
    let copied = outside.join("copied.ocp");
    fs::copy(sor.work().join(&rel_proof), &copied).unwrap();

    // Snapshot the repository before verifying with --repo to guarantee zero writes.
    let before = snapshot(&sor.work());
    let verified = sor
        .command_in(&outside, ["proof", "verify"])
        .arg(&copied)
        .arg("--repo")
        .arg(sor.work())
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "proof verify --repo failed: {}{}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&verified.stdout),
        "proof accepted\n"
    );
    assert_eq!(snapshot(&sor.work()), before);

    // Passing a different repository refuses with ERR_PCC_REPOSITORY_MISMATCH.
    let other = crate::common::Sor::new("proof-verify-other-repo");
    assert!(other.run(["init", "--no-git"]).status.success());
    let other_before = snapshot(&other.work());
    let mismatch = sor
        .command_in(&outside, ["proof", "verify"])
        .arg(&copied)
        .arg("--repo")
        .arg(other.work())
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(1));
    let mismatch_stdout = String::from_utf8(mismatch.stdout).unwrap();
    assert!(
        !mismatch_stdout.trim_start().starts_with('{'),
        "{mismatch_stdout}"
    );
    assert!(
        mismatch_stdout.contains("ERR_PCC_REPOSITORY_MISMATCH"),
        "{mismatch_stdout}"
    );
    assert_eq!(snapshot(&other.work()), other_before);

    // JSON mode also emits ERR_PCC_REPOSITORY_MISMATCH under pqvcs/proof-refusal/v1.
    let mismatch_json = sor
        .command_in(&outside, ["proof", "verify"])
        .arg(&copied)
        .arg("--repo")
        .arg(other.work())
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(mismatch_json.status.code(), Some(1));
    let mismatch_json_stdout = String::from_utf8(mismatch_json.stdout).unwrap();
    assert!(
        mismatch_json_stdout.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "{mismatch_json_stdout}"
    );
    assert!(
        mismatch_json_stdout.contains("\"code\":\"ERR_PCC_REPOSITORY_MISMATCH\""),
        "{mismatch_json_stdout}"
    );
    assert_eq!(snapshot(&other.work()), other_before);
}
