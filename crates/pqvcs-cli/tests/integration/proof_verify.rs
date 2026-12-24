//! Process-boundary coverage for the portable M5 proof verifier.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_wire::change_proof::{self, missing_dependencies, sha384, MissingDependency, RecordKind};
use pqvcs_wire::offline_bundle::{read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes};

use crate::common::{binary, TestDir};

const POSITIVE_BUNDLE: &[u8] = include_bytes!("../fixtures/positive-agent-change.ocp");
const TEST_EVALUATION_TIME: &str = "150";

fn copy_dir_recursive(source: &Path, target: &Path) {
    fs::create_dir_all(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap().path();
        let destination = target.join(entry.file_name().unwrap());
        if entry.is_dir() {
            copy_dir_recursive(&entry, &destination);
        } else {
            fs::copy(&entry, &destination).unwrap();
        }
    }
}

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
    let ord = crate::common::OrdHarness::shared("proof-producer");
    assert!(ord.run(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("hello.txt"), b"independent verify\n").unwrap();
    let create = ord.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let rel_proof = proof_path(&create.stdout);
    let original = ord.work().join(&rel_proof);
    let producer_anchors = ord.work().join(".ord/signers");

    // This process records the producer-side result, then exits before the
    // verifier subprocess is started. The accepted proof's result record and
    // the CLI projection are both checked against the second process output.
    let recorded = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&original)
        .arg("--trust-anchors")
        .arg(&producer_anchors)
        .args(["--evaluation-time", TEST_EVALUATION_TIME, "--json"])
        .current_dir(ord.work())
        .output()
        .expect("run producer-side proof evaluation");
    assert!(
        recorded.status.success(),
        "producer-side proof evaluation failed: {}{}",
        String::from_utf8_lossy(&recorded.stdout),
        String::from_utf8_lossy(&recorded.stderr)
    );
    let recorded_result = String::from_utf8(recorded.stdout).unwrap();
    assert!(recorded_result.contains("\"accepted\":true"));
    assert!(recorded_result.contains("\"code\":\"OK\""));
    assert!(recorded_result.contains("pqvcs/proof-verify-result/v1"));

    let verifier_dir = ord.dir().join("verifier-only");
    fs::create_dir(&verifier_dir).unwrap();
    let copied = verifier_dir.join("copied-proof.ocp");
    fs::copy(&original, &copied).unwrap();
    let copied_anchors = verifier_dir.join("signers");
    copy_dir_recursive(&producer_anchors, &copied_anchors);
    let producer_before = snapshot(&ord.work());
    let verifier_before = snapshot(&verifier_dir);

    let verified = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&copied)
        .arg("--trust-anchors")
        .arg(&copied_anchors)
        .args(["--evaluation-time", TEST_EVALUATION_TIME, "--json"])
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
    assert_eq!(snapshot(&ord.work()), producer_before);
    assert_eq!(snapshot(&verifier_dir), verifier_before);
}

fn proof_path(output: &[u8]) -> String {
    let text = String::from_utf8(output.to_vec()).unwrap();
    let marker = "\"proof_path\":\"";
    let start = text.find(marker).unwrap() + marker.len();
    let end = text[start..].find('"').unwrap() + start;
    text[start..end].to_owned()
}

struct DecodedPublication {
    kind: Vec<u8>,
    target_ref: Vec<u8>,
    before_git_head: Vec<u8>,
    after_git_commit: Vec<u8>,
    git_tree: Vec<u8>,
    ordinal_head: Vec<u8>,
    mapping_record: Vec<u8>,
    receipt: Vec<u8>,
    reread: bool,
    status: Vec<u8>,
}

fn decode_publication(path: &Path) -> DecodedPublication {
    let bytes = fs::read(path).unwrap();
    let envelope = change_proof::decode(&bytes).unwrap();
    let publication = envelope.record(RecordKind::Publication).unwrap();
    let bytes = |id: u64| publication.bytes(id).unwrap().to_vec();
    DecodedPublication {
        kind: bytes(1),
        target_ref: bytes(2),
        before_git_head: bytes(3),
        after_git_commit: bytes(4),
        git_tree: bytes(5),
        ordinal_head: bytes(6),
        mapping_record: bytes(7),
        receipt: bytes(8),
        reread: publication.bool(9).unwrap(),
        status: bytes(10),
    }
}

fn create_colocated_proof(ord: &crate::common::OrdHarness) -> String {
    let mut command = ord.command(["proof", "create", "--json"]);
    crate::git_common::isolate_git(&mut command, ord);
    let create = command.output().unwrap();
    assert!(
        create.status.success(),
        "proof create: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    proof_path(&create.stdout)
}

fn verify_proof_output(ord: &crate::common::OrdHarness, proof: &str) {
    let signers = ord.work().join(".ord/signers");
    let verified = ord
        .command(["proof", "verify", proof])
        .arg("--trust-anchors")
        .arg(&signers)
        .args(["--evaluation-time", TEST_EVALUATION_TIME, "--json"])
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "proof verify: {}{}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(String::from_utf8_lossy(&verified.stdout).contains("\"accepted\":true"));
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
    ord: &crate::common::OrdHarness,
    relative_proof: &str,
    label: &str,
) -> (Vec<u8>, Vec<u8>) {
    let signers = ord.work().join(".ord/signers");
    let original_verify = ord
        .command(["proof", "verify", relative_proof])
        .arg("--trust-anchors")
        .arg(&signers)
        .args(["--evaluation-time", TEST_EVALUATION_TIME, "--json"])
        .output()
        .unwrap();
    assert!(
        original_verify.status.success(),
        "{label} original verify: {}{}",
        String::from_utf8_lossy(&original_verify.stdout),
        String::from_utf8_lossy(&original_verify.stderr)
    );
    let outside = ord.dir().join(format!("{label}-verifier"));
    fs::create_dir(&outside).unwrap();
    let copied = outside.join("copied-proof.ocp");
    fs::copy(ord.work().join(relative_proof), &copied).unwrap();
    let copied_signers = outside.join("signers");
    copy_dir_recursive(&signers, &copied_signers);
    let copied_verify = ord
        .command_in(&outside, ["proof", "verify"])
        .arg(&copied)
        .arg("--trust-anchors")
        .arg(&copied_signers)
        .args(["--evaluation-time", TEST_EVALUATION_TIME, "--json"])
        .output()
        .unwrap();
    assert!(
        copied_verify.status.success(),
        "{label} copied verify: {}{}",
        String::from_utf8_lossy(&copied_verify.stdout),
        String::from_utf8_lossy(&copied_verify.stderr)
    );
    assert_eq!(copied_verify.stdout, original_verify.stdout);
    (original_verify.stdout, copied_verify.stdout)
}

#[test]
fn human_proof_create_and_verify_work_in_a_standalone_repository() {
    let ord = crate::common::OrdHarness::shared("proof-human-standalone");
    let init = ord.run(["init", "--no-git"]);
    assert!(
        init.status.success(),
        "ord init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(ord.work().join("human.txt"), b"human proof\n").unwrap();
    let create = ord.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_human_create_json(&create.stdout, false);
    let proof = proof_path(&create.stdout);
    assert!(!ord.work().join(".ord/proofs/warrants").exists());
    let publication = decode_publication(&ord.work().join(&proof));
    assert_eq!(publication.kind, b"local-ordinal-status");
    assert!(publication.after_git_commit.is_empty());
    assert!(publication.git_tree.is_empty());
    assert!(!publication.receipt.is_empty());
    assert!(publication.reread);
    let (original, copied) = copied_verify_matches(&ord, &proof, "standalone");
    assert!(original.windows(15).any(|w| w == b"\"accepted\":true"));
    assert_eq!(original, copied);
}

#[test]
fn human_proof_create_and_verify_work_in_a_colocated_repository() {
    let ord = crate::common::OrdHarness::shared("proof-human-colocated");
    crate::git_common::init_git(&ord, "true");
    let mut init_command = ord.command(["init", "--git"]);
    crate::git_common::isolate_git(&mut init_command, &ord);
    let init = init_command.output().unwrap();
    assert!(
        init.status.success(),
        "ord init --git: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(ord.work().join("human.txt"), b"human proof\n").unwrap();
    let mut create_command = ord.command(["proof", "create", "--json"]);
    crate::git_common::isolate_git(&mut create_command, &ord);
    let create = create_command.output().unwrap();
    assert!(
        create.status.success(),
        "proof create: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_human_create_json(&create.stdout, true);
    let proof = proof_path(&create.stdout);
    copied_verify_matches(&ord, &proof, "colocated");
}

#[test]
fn m7_git_publication_first_and_next_proofs_bind_actual_git_rereads() {
    let ord = crate::common::OrdHarness::shared("m7-git-publication-rereads");
    crate::git_common::init_git(&ord, "true");
    let mut init_command = ord.command(["init", "--git"]);
    crate::git_common::isolate_git(&mut init_command, &ord);
    let init = init_command.output().unwrap();
    assert!(
        init.status.success(),
        "ord init --git: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    fs::write(ord.work().join("human.txt"), b"first proof\n").unwrap();
    let first_proof = create_colocated_proof(&ord);
    verify_proof_output(&ord, &first_proof);
    let first = decode_publication(&ord.work().join(&first_proof));
    assert_eq!(first.kind, b"git-colocation");
    assert_eq!(first.target_ref, b"refs/heads/main");
    assert!(first.before_git_head.is_empty());
    assert_eq!(first.after_git_commit.len(), 20);
    assert_eq!(first.git_tree.len(), 20);
    assert_eq!(first.ordinal_head.len(), 48);
    assert_ne!(first.mapping_record, vec![0; 48]);
    assert_eq!(
        change_proof::sha384(&first.receipt).as_slice(),
        first.mapping_record.as_slice()
    );
    assert!(first.reread);
    assert_eq!(first.status, b"published");

    let first_head = crate::git_common::git(&ord, ["rev-parse", "--verify", "refs/heads/main"]);
    assert!(first_head.status.success(), "{first_head:?}");
    assert_eq!(
        String::from_utf8(first_head.stdout).unwrap().trim(),
        hex::encode(&first.after_git_commit)
    );
    let first_tree = crate::git_common::git(&ord, ["rev-parse", "refs/heads/main^{tree}"]);
    assert!(first_tree.status.success(), "{first_tree:?}");
    assert_eq!(
        String::from_utf8(first_tree.stdout).unwrap().trim(),
        hex::encode(&first.git_tree)
    );
    let first_mapping = ord.run(["git", "mapping"]);
    assert!(first_mapping.status.success(), "{first_mapping:?}");
    assert!(
        String::from_utf8_lossy(&first_mapping.stdout).contains(&format!(
            "{} sha384:{}\n",
            hex::encode(&first.after_git_commit),
            hex::encode(&first.ordinal_head)
        ))
    );

    fs::write(ord.work().join("human.txt"), b"first proof\nsecond proof\n").unwrap();
    let second_proof = create_colocated_proof(&ord);
    verify_proof_output(&ord, &second_proof);
    let second = decode_publication(&ord.work().join(&second_proof));
    assert_eq!(second.kind, b"git-colocation");
    assert_eq!(second.target_ref, b"refs/heads/main");
    assert_eq!(second.before_git_head, first.after_git_commit);
    assert_eq!(second.after_git_commit.len(), 20);
    assert_ne!(second.after_git_commit, first.after_git_commit);
    assert_eq!(second.git_tree.len(), 20);
    assert_ne!(second.ordinal_head, first.ordinal_head);
    assert_eq!(
        change_proof::sha384(&second.receipt).as_slice(),
        second.mapping_record.as_slice()
    );
    assert!(second.reread);
    assert_eq!(second.status, b"published");

    let second_head = crate::git_common::git(&ord, ["rev-parse", "--verify", "refs/heads/main"]);
    assert!(second_head.status.success(), "{second_head:?}");
    assert_eq!(
        String::from_utf8(second_head.stdout).unwrap().trim(),
        hex::encode(&second.after_git_commit)
    );
    let second_tree = crate::git_common::git(&ord, ["rev-parse", "refs/heads/main^{tree}"]);
    assert!(second_tree.status.success(), "{second_tree:?}");
    assert_eq!(
        String::from_utf8(second_tree.stdout).unwrap().trim(),
        hex::encode(&second.git_tree)
    );
    let second_mapping = ord.run(["git", "mapping"]);
    assert!(second_mapping.status.success(), "{second_mapping:?}");
    assert!(
        String::from_utf8_lossy(&second_mapping.stdout).contains(&format!(
            "{} sha384:{}\n",
            hex::encode(&second.after_git_commit),
            hex::encode(&second.ordinal_head)
        ))
    );
}

#[test]
fn m7_git_publication_proof_create_succeeds_with_unexported_ancestor() {
    let ord = crate::common::OrdHarness::shared("m7-git-publication-multi-export");
    let init = ord.run(["init"]);
    assert!(
        init.status.success(),
        "ord init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(ord.work().join("ancestor.txt"), b"unexported ancestor\n").unwrap();
    let save = ord.run(["save", "-m", "unexported ancestor"]);
    assert!(
        save.status.success(),
        "ord save: {}",
        String::from_utf8_lossy(&save.stderr)
    );

    crate::git_common::init_git(&ord, "true");
    let mut colocate_cmd = ord.command(["git", "colocate"]);
    crate::git_common::isolate_git(&mut colocate_cmd, &ord);
    let colocate = colocate_cmd.output().unwrap();
    assert!(
        colocate.status.success(),
        "ord git colocate: {}",
        String::from_utf8_lossy(&colocate.stderr)
    );

    fs::write(ord.work().join("head.txt"), b"batched head\n").unwrap();
    let proof = create_colocated_proof(&ord);
    verify_proof_output(&ord, &proof);

    let verify = ord.run(["verify"]);
    assert!(
        verify.status.success(),
        "ord verify: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let count = crate::git_common::git(&ord, ["rev-list", "--count", "refs/heads/main"]);
    assert!(count.status.success(), "{count:?}");
    assert_eq!(String::from_utf8(count.stdout).unwrap().trim(), "2");
}

#[test]
fn human_proof_create_rejects_an_agent_warrant_before_mutation() {
    let ord = crate::common::OrdHarness::shared("proof-human-warrant-rejected");
    let init = ord.run(["init", "--no-git"]);
    assert!(init.status.success());
    fs::write(ord.work().join("human.txt"), b"human proof\n").unwrap();
    fs::write(ord.dir().join("supplied.acw"), b"not a warrant").unwrap();
    let before = snapshot(&ord.work());
    let create = ord
        .command(["proof", "create", "--json", "--warrant"])
        .arg(ord.dir().join("supplied.acw"))
        .output()
        .unwrap();
    assert!(!create.status.success());
    assert!(
        String::from_utf8_lossy(&create.stderr).contains("active agent run"),
        "stderr: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_eq!(snapshot(&ord.work()), before);
}

#[test]
fn proof_create_existing_output_fails_before_mutation() {
    let ord = crate::common::OrdHarness::shared("proof-existing-output");
    assert!(ord.run(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("file.txt"), b"changed\n").unwrap();
    let existing = ord.dir().join("already-exists.ocp");
    fs::write(&existing, b"do not overwrite").unwrap();

    let before_work = snapshot(&ord.work());
    let create = ord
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
    assert_eq!(snapshot(&ord.work()), before_work);
}

#[test]
fn proof_create_json_reports_custom_output_path() {
    let ord = crate::common::OrdHarness::shared("proof-custom-output");
    assert!(ord.run(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("file.txt"), b"custom path\n").unwrap();
    let custom = ord.dir().join("custom-dir").join("my-proof.ocp");

    let create = ord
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

    let verified = ord
        .command(["proof", "verify"])
        .arg(&custom)
        .arg("--trust-anchors")
        .arg(ord.work().join(".ord/signers"))
        .args(["--evaluation-time", TEST_EVALUATION_TIME, "--json"])
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "verify custom output failed: {}{}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
}

#[test]
fn proof_create_clean_tree_exits_with_nothing_to_save() {
    let ord = crate::common::OrdHarness::shared("proof-clean-tree");
    assert!(ord.run(["init", "--no-git"]).status.success());

    let create = ord.run(["proof", "create"]);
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

    let ord = crate::common::OrdHarness::shared("proof-colocated-branch-msg");
    crate::cli_git_colocate::ok(crate::cli_git_colocate::ord_command(&ord, &["init"]));
    fs::write(ord.work().join("note.txt"), b"one\n").unwrap();
    crate::cli_git_colocate::ok(crate::cli_git_colocate::ord_command(
        &ord,
        &["save", "-m", "one"],
    ));

    let first = crate::cli_git_colocate::git_ok(&ord, &["rev-parse", "HEAD"]);
    crate::cli_git_colocate::git_ok(&ord, &["branch", "topic"]);
    crate::cli_git_colocate::git_ok(&ord, &["symbolic-ref", "HEAD", "refs/heads/topic"]);
    {
        let first_bytes = hex::decode(String::from_utf8_lossy(&first).trim()).unwrap();
        let first_git = GitId::new(ObjectFormat::Sha1, &first_bytes).unwrap();
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = KeyStore::file(ord.key_dir());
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

    fs::write(ord.work().join("note.txt"), b"two\n").unwrap();
    let create = crate::cli_git_colocate::ord_command(
        &ord,
        &["proof", "create", "-m", "proof branch note", "--json"],
    )
    .output()
    .unwrap();
    assert!(
        create.status.success(),
        "proof create -m on topic failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );

    let main_ref = crate::cli_git_colocate::git_ok(&ord, &["rev-parse", "refs/heads/main"]);
    let topic_ref = crate::cli_git_colocate::git_ok(&ord, &["rev-parse", "refs/heads/topic"]);
    let head_ref = crate::cli_git_colocate::git_ok(&ord, &["rev-parse", "HEAD"]);
    let commit_msg = crate::cli_git_colocate::git_ok(&ord, &["log", "-1", "--format=%s"]);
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
    let ord = crate::common::OrdHarness::shared("proof-post-record-recovery");
    assert!(ord.run(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("file.txt"), b"work\n").unwrap();
    // Block .ord/proofs with a regular file so write_atomic fails after op_type::SAVE.
    let proofs_blocker = ord.work().join(".ord").join("proofs");
    fs::write(&proofs_blocker, b"blocker").unwrap();

    let create = ord.run(["proof", "create"]);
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
    let undo = ord.run(["undo"]);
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
    let ord = crate::common::OrdHarness::shared("proof-verify-repo");
    assert!(ord.run(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("hello.txt"), b"hello repo verify\n").unwrap();
    let create = ord.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let rel_proof = proof_path(&create.stdout);
    let outside = ord.dir().join("outside");
    fs::create_dir(&outside).unwrap();
    let copied = outside.join("copied.ocp");
    fs::copy(ord.work().join(&rel_proof), &copied).unwrap();

    // Snapshot the repository before verifying with --repo to guarantee zero writes.
    let before = snapshot(&ord.work());
    let verified = ord
        .command_in(&outside, ["proof", "verify"])
        .arg(&copied)
        .arg("--repo")
        .arg(ord.work())
        .args(["--evaluation-time", TEST_EVALUATION_TIME])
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
    assert_eq!(snapshot(&ord.work()), before);

    // Passing a different repository refuses with ERR_PCC_REPOSITORY_MISMATCH.
    let other = crate::common::OrdHarness::shared("proof-verify-other-repo");
    assert!(other.run(["init", "--no-git"]).status.success());
    let other_before = snapshot(&other.work());
    let mismatch = ord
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
    let mismatch_json = ord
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

#[cfg(unix)]
#[test]
fn proof_show_rejects_fifo_and_symlink_without_hanging_and_accepts_regular_file() {
    use std::os::unix::fs::symlink;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = TestDir::new_on_disk("proof-show-regular-file");
    let regular = dir.path().join("positive.ocp");
    fs::write(&regular, POSITIVE_BUNDLE).unwrap();

    let ok = Command::new(binary())
        .args(["proof", "show"])
        .arg(&regular)
        .arg("--json")
        .output()
        .expect("run ord proof show on regular file");
    assert!(
        ok.status.success(),
        "ord proof show failed on regular file: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("\"diagnosticOnly\":true"));

    let run_show_with_timeout = |path: &Path| {
        let mut child = Command::new(binary())
            .args(["proof", "show"])
            .arg(path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ord proof show");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if child.try_wait().unwrap().is_some() {
                return child.wait_with_output().unwrap();
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("ord proof show hung on {}", path.display());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    let fifo = dir.path().join("proof.fifo");
    let mkfifo = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(mkfifo.success(), "mkfifo failed");
    let fifo_out = run_show_with_timeout(&fifo);
    assert_eq!(fifo_out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&fifo_out.stderr).contains("expected a regular file"),
        "stderr: {}",
        String::from_utf8_lossy(&fifo_out.stderr)
    );

    let link = dir.path().join("proof-link.ocp");
    symlink(&regular, &link).unwrap();
    let link_out = run_show_with_timeout(&link);
    assert_eq!(link_out.status.code(), Some(1));
}

struct ObjectRootFixture {
    _sor: crate::common::OrdHarness,
    proof_path: PathBuf,
    objects: Vec<([u8; 48], Vec<u8>)>,
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn create_object_root_fixture(label: &str) -> ObjectRootFixture {
    let ord = crate::common::OrdHarness::new(label);
    let init = ord.run(["init", "--no-git"]);
    assert!(
        init.status.success(),
        "ord init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(ord.work().join("tracked.txt"), b"targeted object lookup\n").unwrap();
    let create = ord.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let relative_proof = proof_path(&create.stdout);
    let proof_path = ord.work().join(relative_proof);
    let proof_bytes = fs::read(&proof_path).unwrap();
    let mut source = SliceBundleBytes::new(&proof_bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).unwrap();
    let required: BTreeSet<[u8; 48]> = missing_dependencies(&bundle.envelope, &BTreeSet::new())
        .into_iter()
        .filter_map(|item| match item {
            MissingDependency::Object { object_id, .. } => object_id.as_slice().try_into().ok(),
            _ => None,
        })
        .collect();
    assert!(
        !required.is_empty(),
        "generated proof must reference at least one external object"
    );

    let mut objects = Vec::with_capacity(required.len());
    for object_id in required {
        let hex = hex_bytes(&object_id);
        let store_path = ord
            .work()
            .join(".ord/objects/sha384")
            .join(&hex[..2])
            .join(&hex[2..]);
        let bytes = fs::read(&store_path).unwrap_or_else(|error| {
            panic!("read closure object {}: {error}", store_path.display())
        });
        assert_eq!(sha384(&bytes), object_id);
        objects.push((object_id, bytes));
    }

    ObjectRootFixture {
        _sor: ord,
        proof_path,
        objects,
    }
}

fn verify_with_object_roots(
    proof: &Path,
    trust_anchors: &Path,
    roots: &[&Path],
) -> std::process::Output {
    let mut cmd = std::process::Command::new(binary());
    cmd.args(["proof", "verify"])
        .arg(proof)
        .arg("--trust-anchors")
        .arg(trust_anchors)
        .args(["--evaluation-time", TEST_EVALUATION_TIME]);
    for root in roots {
        cmd.arg("--object-root").arg(root);
    }
    cmd.arg("--json").output().expect("run ord proof verify")
}

#[test]
fn object_root_resolves_flat_and_sharded_layouts() {
    let fixture = create_object_root_fixture("proof-object-root-layouts");
    let dir = TestDir::new_on_disk("proof-object-root-layouts-store");

    let flat_root = dir.path().join("flat");
    let shard1_root = dir.path().join("shard1");
    let shard2_root = dir.path().join("shard2");
    fs::create_dir_all(&flat_root).unwrap();
    fs::create_dir_all(&shard1_root).unwrap();
    fs::create_dir_all(&shard2_root).unwrap();

    for (object_id, bytes) in &fixture.objects {
        let hex = hex_bytes(object_id);
        fs::write(flat_root.join(&hex), bytes).unwrap();

        let level1 = shard1_root.join(&hex[..2]);
        fs::create_dir_all(&level1).unwrap();
        fs::write(level1.join(&hex), bytes).unwrap();

        let level2 = shard2_root.join(&hex[..2]).join(&hex[2..4]);
        fs::create_dir_all(&level2).unwrap();
        fs::write(level2.join(&hex), bytes).unwrap();
    }

    let trust_anchors = fixture._sor.work().join(".ord/signers");
    for (label, root) in [
        ("flat", flat_root.as_path()),
        ("one-level shard", shard1_root.as_path()),
        ("two-level shard", shard2_root.as_path()),
    ] {
        let output = verify_with_object_roots(&fixture.proof_path, &trust_anchors, &[root]);
        assert!(
            output.status.success(),
            "{label} verify failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("\"accepted\":true"), "{label}: {stdout}");
    }
}

#[test]
fn object_root_resolves_nested_fallback_layout() {
    let fixture = create_object_root_fixture("proof-object-root-fallback");
    let dir = TestDir::new_on_disk("proof-object-root-fallback-store");
    let root = dir.path().join("objects");
    let nested = root.join("archive").join("deep");
    fs::create_dir_all(&nested).unwrap();

    for (index, (object_id, bytes)) in fixture.objects.iter().enumerate() {
        let hex = if index == 0 {
            hex_bytes(object_id).to_ascii_uppercase()
        } else {
            hex_bytes(object_id)
        };
        fs::write(nested.join(&hex), bytes).unwrap();
    }

    let trust_anchors = fixture._sor.work().join(".ord/signers");
    let output = verify_with_object_roots(&fixture.proof_path, &trust_anchors, &[&root]);
    assert!(
        output.status.success(),
        "nested fallback verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("\"accepted\":true"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn object_root_rejects_symlinks_to_valid_objects() {
    let fixture = create_object_root_fixture("proof-object-root-symlink");
    let dir = TestDir::new_on_disk("proof-object-root-symlink-store");
    let target_dir = dir.path().join("external");
    let flat_root = dir.path().join("flat-symlinks");
    let nested_root = dir.path().join("nested-symlinks");
    fs::create_dir_all(&target_dir).unwrap();
    fs::create_dir_all(&flat_root).unwrap();
    fs::create_dir_all(nested_root.join("deep")).unwrap();

    for (object_id, bytes) in &fixture.objects {
        let hex = hex_bytes(object_id);
        let real_path = target_dir.join(&hex);
        fs::write(&real_path, bytes).unwrap();
        std::os::unix::fs::symlink(&real_path, flat_root.join(&hex)).unwrap();
        std::os::unix::fs::symlink(&real_path, nested_root.join("deep").join(&hex)).unwrap();
    }

    let trust_anchors = fixture._sor.work().join(".ord/signers");
    for (label, root) in [
        ("flat symlink", flat_root.as_path()),
        ("nested symlink", nested_root.as_path()),
    ] {
        let output = verify_with_object_roots(&fixture.proof_path, &trust_anchors, &[root]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{label} should report incomplete: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.contains("\"code\":\"ERR_PCC_MISSING_OBJECT\""),
            "{label}: {stdout}"
        );
    }
}

#[test]
fn object_root_corrupted_digest_does_not_block_valid_second_root() {
    let fixture = create_object_root_fixture("proof-object-root-corrupted");
    let dir = TestDir::new_on_disk("proof-object-root-corrupted-store");
    let bad_root = dir.path().join("bad");
    let good_root = dir.path().join("good");
    fs::create_dir_all(&bad_root).unwrap();
    fs::create_dir_all(&good_root).unwrap();

    for (object_id, bytes) in &fixture.objects {
        let hex = hex_bytes(object_id);
        fs::write(bad_root.join(&hex), b"corrupted payload").unwrap();
        fs::write(good_root.join(&hex), bytes).unwrap();
    }

    let trust_anchors = fixture._sor.work().join(".ord/signers");
    let only_bad = verify_with_object_roots(&fixture.proof_path, &trust_anchors, &[&bad_root]);
    assert_eq!(only_bad.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&only_bad.stdout).contains("\"code\":\"ERR_PCC_MISSING_OBJECT\"")
    );

    let both = verify_with_object_roots(
        &fixture.proof_path,
        &trust_anchors,
        &[&bad_root, &good_root],
    );
    assert!(
        both.status.success(),
        "verify with fallback root failed: stdout={} stderr={}",
        String::from_utf8_lossy(&both.stdout),
        String::from_utf8_lossy(&both.stderr)
    );
    assert!(String::from_utf8_lossy(&both.stdout).contains("\"accepted\":true"));
}

#[test]
fn object_root_rejects_oversized_required_file() {
    let fixture = create_object_root_fixture("proof-object-root-oversized");
    let dir = TestDir::new_on_disk("proof-object-root-oversized-store");
    let root = dir.path().join("objects");
    fs::create_dir_all(&root).unwrap();

    for (index, (object_id, bytes)) in fixture.objects.iter().enumerate() {
        let hex = hex_bytes(object_id);
        let path = root.join(&hex);
        if index == 0 {
            let file = fs::File::create(&path).unwrap();
            file.set_len((256 << 20) + 1).unwrap();
        } else {
            fs::write(&path, bytes).unwrap();
        }
    }

    let trust_anchors = fixture._sor.work().join(".ord/signers");
    let output = verify_with_object_roots(&fixture.proof_path, &trust_anchors, &[&root]);
    assert_eq!(
        output.status.code(),
        Some(74),
        "oversized required file should fail with I/O error (EX_IOERR=74): stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("exceeds per-file limit"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn object_root_ignores_many_unrelated_objects() {
    let fixture = create_object_root_fixture("proof-object-root-unrelated");
    let dir = TestDir::new_on_disk("proof-object-root-unrelated-store");
    let root = dir.path().join("objects");
    fs::create_dir_all(&root).unwrap();

    for (object_id, bytes) in &fixture.objects {
        let hex = hex_bytes(object_id);
        fs::write(root.join(&hex), bytes).unwrap();
    }

    // Add many unrelated 96-hex-character files, plus an oversized unrelated
    // 96-hex-character file that a full directory scan would fail to read.
    for index in 0u32..500 {
        let unrelated_id = sha384(&index.to_le_bytes());
        let hex = hex_bytes(&unrelated_id);
        fs::write(root.join(&hex), b"unrelated object").unwrap();
    }
    let oversized_unrelated = root.join(hex_bytes(&sha384(b"oversized-unrelated")));
    fs::File::create(&oversized_unrelated)
        .unwrap()
        .set_len((256 << 20) + 1)
        .unwrap();

    let trust_anchors = fixture._sor.work().join(".ord/signers");
    let output = verify_with_object_roots(&fixture.proof_path, &trust_anchors, &[&root]);
    assert!(
        output.status.success(),
        "verify with unrelated objects failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("\"accepted\":true"));
}

#[test]
fn proof_create_multi_file_persists_all_objects_via_batch() {
    let ord = crate::common::OrdHarness::new("proof-create-batch-persist");
    let init = ord.run(["init", "--no-git"]);
    assert!(
        init.status.success(),
        "ord init: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    for idx in 0..20usize {
        let dir = ord.work().join(format!("dir_{:02}", idx / 5));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(format!("file_{idx:02}.txt")),
            format!("batched overlay payload {idx}\n"),
        )
        .unwrap();
    }

    let create = ord.run(["proof", "create", "--json", "-m", "batched multi-file"]);
    assert!(
        create.status.success(),
        "proof create: stdout={} stderr={}",
        String::from_utf8_lossy(&create.stdout),
        String::from_utf8_lossy(&create.stderr)
    );

    let relative_proof = proof_path(&create.stdout);
    let proof_file = ord.work().join(&relative_proof);
    let proof_bytes = fs::read(&proof_file).unwrap();
    let mut source = SliceBundleBytes::new(&proof_bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).unwrap();

    // Every object referenced by the proof must exist durably in .ord/objects
    // with matching SHA-384 digest, and no staged temp files may remain.
    let required: BTreeSet<[u8; 48]> = missing_dependencies(&bundle.envelope, &BTreeSet::new())
        .into_iter()
        .filter_map(|item| match item {
            MissingDependency::Object { object_id, .. } => object_id.as_slice().try_into().ok(),
            _ => None,
        })
        .collect();
    assert!(
        required.len() >= 20,
        "expected at least 20 persisted objects, found {}",
        required.len()
    );
    for object_id in &required {
        let hex = hex_bytes(object_id);
        let store_path = ord
            .work()
            .join(".ord/objects/sha384")
            .join(&hex[..2])
            .join(&hex[2..]);
        let bytes = fs::read(&store_path).unwrap_or_else(|error| {
            panic!("missing persisted object {}: {error}", store_path.display())
        });
        assert_eq!(sha384(&bytes), *object_id);
    }
    let objects_root = ord.work().join(".ord/objects");
    for (path, _) in snapshot(&objects_root) {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        assert!(
            !name.starts_with(".tmp-"),
            "leftover temporary staging file: {}",
            path.display()
        );
    }

    let verified = ord
        .command(["proof", "verify", &relative_proof])
        .arg("--trust-anchors")
        .arg(ord.work().join(".ord/signers"))
        .args(["--evaluation-time", TEST_EVALUATION_TIME, "--json"])
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "proof verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(String::from_utf8_lossy(&verified.stdout).contains("\"accepted\":true"));

    // On Linux when strace is available, verify that a multi-file `ord proof create`
    // triggers batched `syncfs` barriers via `FsStoreBatch::finish` rather than
    // falling back to per-object `write_atomically` (which never calls `syncfs`).
    #[cfg(target_os = "linux")]
    if std::process::Command::new("strace")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        for idx in 0..10usize {
            let dir = ord.work().join(format!("dir_{:02}", idx / 5));
            fs::write(
                dir.join(format!("file_{idx:02}.txt")),
                format!("batched strace check {idx}\n"),
            )
            .unwrap();
        }
        let mut cmd = std::process::Command::new("strace");
        cmd.args(["-e", "trace=syncfs", "--"])
            .arg(binary())
            .args(["proof", "create", "--json", "-m", "strace syncfs check"])
            .current_dir(ord.work())
            .env("PQVCS_KEY_DIR", ord.key_dir())
            .env("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir())
            .env("ORD_CONFIG_HOME", ord.dir().join("config-home"))
            .env_remove("ORD_AGENT_RUN")
            .env_remove("ORD_AGENT_KEY");
        let traced = cmd.output().expect("run strace ord proof create");
        let stderr = String::from_utf8_lossy(&traced.stderr);
        if traced.status.success() {
            let syncfs_calls = stderr.matches("syncfs(").count();
            assert!(
                syncfs_calls >= 2,
                "expected >= 2 batched syncfs calls from FsStoreBatch::finish, got {syncfs_calls}:\n{stderr}"
            );
        }
    }
}

fn recompute_and_reencode_envelope(envelope: &mut change_proof::ProofEnvelope) -> Vec<u8> {
    use change_proof::PccValue;

    let digests = change_proof::recompute_proof_digests(envelope, None).unwrap();
    if let Some(warrant) = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Warrant)
    {
        if let Some(field) = warrant.fields.iter_mut().find(|field| field.id == 25) {
            field.value = PccValue::Bytes(digests.warrant.to_vec());
        }
    }
    if let Some(auth) = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Authorization)
    {
        if let Some(field) = auth.fields.iter_mut().find(|field| field.id == 16) {
            field.value = PccValue::Bytes(digests.authorization.to_vec());
        }
    }
    if let Some(result) = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
    {
        if let Some(field) = result.fields.iter_mut().find(|field| field.id == 9) {
            field.value = PccValue::Bytes(digests.warrant.to_vec());
        }
        if let Some(field) = result.fields.iter_mut().find(|field| field.id == 10) {
            field.value = PccValue::Bytes(digests.authorization.to_vec());
        }
    }
    let encoded = change_proof::encode(envelope).unwrap();
    let mut decoded = change_proof::decode(&encoded).unwrap();
    let env_digest = change_proof::projected_envelope_digest(&decoded).unwrap();
    if let Some(result) = decoded
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
    {
        if let Some(field) = result.fields.iter_mut().find(|field| field.id == 6) {
            field.value = PccValue::Bytes(env_digest.to_vec());
        }
    }
    change_proof::encode(&decoded).unwrap()
}

fn flip_record_bytes_field(bytes: &[u8], kind: RecordKind, field_id: u64) -> Vec<u8> {
    use change_proof::PccValue;

    let mut envelope = change_proof::decode(bytes).unwrap();
    let record = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == kind)
        .expect("record present");
    let field = record
        .fields
        .iter_mut()
        .find(|field| field.id == field_id)
        .expect("field present");
    match &mut field.value {
        PccValue::Bytes(buf) => {
            assert!(!buf.is_empty(), "field {field_id} must be non-empty");
            let last = buf.len() - 1;
            buf[last] ^= 0x01;
        }
        other => panic!("expected bytes for field {field_id}, got {other:?}"),
    }
    recompute_and_reencode_envelope(&mut envelope)
}

#[test]
fn proof_verify_returns_incomplete_when_evaluation_time_or_trust_anchors_missing() {
    let ord = crate::common::OrdHarness::shared("proof-verify-incomplete-inputs");
    assert!(ord.run(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("file.txt"), b"incomplete check\n").unwrap();
    let create = ord.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let proof_file = ord.work().join(proof_path(&create.stdout));
    let signers = ord.work().join(".ord/signers");

    // 1. Omitting --evaluation-time returns exit 2 with pqvcs/proof-incomplete/v1.
    let no_time = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&proof_file)
        .arg("--trust-anchors")
        .arg(&signers)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(no_time.status.code(), Some(2), "{no_time:?}");
    let no_time_json = String::from_utf8(no_time.stdout).unwrap();
    assert!(
        no_time_json.contains("\"schema\":\"pqvcs/proof-incomplete/v1\""),
        "{no_time_json}"
    );
    assert!(
        no_time_json.contains("\"category\":\"warrant-evidence\""),
        "{no_time_json}"
    );
    assert!(
        no_time_json.contains("\"accepted\":false"),
        "{no_time_json}"
    );

    // 2. Omitting --trust-anchors (without --repo) returns exit 2 with pqvcs/proof-incomplete/v1.
    let no_anchors = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&proof_file)
        .args(["--evaluation-time", TEST_EVALUATION_TIME, "--json"])
        .output()
        .unwrap();
    assert_eq!(no_anchors.status.code(), Some(2), "{no_anchors:?}");
    let no_anchors_json = String::from_utf8(no_anchors.stdout).unwrap();
    assert!(
        no_anchors_json.contains("\"schema\":\"pqvcs/proof-incomplete/v1\""),
        "{no_anchors_json}"
    );
    assert!(
        no_anchors_json.contains("\"category\":\"authorization-evidence\""),
        "{no_anchors_json}"
    );
    assert!(
        no_anchors_json.contains("\"code\":\"ERR_PCC_AUTHORIZATION_INCOMPLETE\""),
        "{no_anchors_json}"
    );

    // 3. Synthetic-signature legacy bundle is refused (exit 1) when evaluated with real trust anchors.
    let synthetic_path = ord.dir().join("synthetic.ocp");
    fs::write(&synthetic_path, POSITIVE_BUNDLE).unwrap();
    let synthetic_res = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&synthetic_path)
        .arg("--trust-anchors")
        .arg(&signers)
        .args(["--evaluation-time", TEST_EVALUATION_TIME, "--json"])
        .output()
        .unwrap();
    assert_eq!(synthetic_res.status.code(), Some(1), "{synthetic_res:?}");
    let synthetic_json = String::from_utf8(synthetic_res.stdout).unwrap();
    assert!(
        synthetic_json.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "{synthetic_json}"
    );
}

#[test]
fn proof_verify_refuses_forged_signatures_untrusted_signers_and_out_of_window_warrants() {
    let ord = crate::common::OrdHarness::shared("proof-verify-agent-crypto");
    assert!(ord.run(["init", "--no-git"]).status.success());
    let other_ord = crate::common::OrdHarness::new("proof-verify-untrusted-signer");
    assert!(other_ord.run(["init", "--no-git"]).status.success());

    // Create a real agent-warranted v1 proof via `ord agent` + `ord proof warrant` + `ord proof create`.
    let demo = ord.work().join("demo");
    fs::create_dir_all(&demo).unwrap();
    let run_id_file = ord.dir().join("agent-run-id.txt");
    let proof_path_file = ord.dir().join("agent-proof-path.txt");

    // Start an agent run, write an in-scope file, issue a warrant from outside the run, and create proof.
    let agent_helper_dir = ord.dir().join("agent-helper");
    fs::create_dir_all(&agent_helper_dir).unwrap();
    let warrant_file = ord.dir().join("issued.acw");
    let script = format!(
        "set -euo pipefail\n\
         printf '%s' \"$ORD_AGENT_RUN\" > '{}'\n\
         printf 'agent verified change\\n' > demo/allowed.txt\n\
         env -u ORD_AGENT_RUN -u ORD_AGENT_KEY '{}' proof warrant --run \"$ORD_AGENT_RUN\" --output '{}'\n\
         '{}' proof create --json --warrant '{}' > '{}'\n",
        run_id_file.display(),
        binary().display(),
        warrant_file.display(),
        binary().display(),
        warrant_file.display(),
        proof_path_file.display(),
    );
    let agent_out = ord
        .command(["agent", "--name", "verifier-test", "--", "bash", "-c"])
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        agent_out.status.success(),
        "agent run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&agent_out.stdout),
        String::from_utf8_lossy(&agent_out.stderr)
    );

    let create_json = fs::read(&proof_path_file).unwrap();
    let rel_proof = proof_path(&create_json);
    let valid_proof = ord.work().join(&rel_proof);
    let valid_bytes = fs::read(&valid_proof).unwrap();
    let signers = ord.work().join(".ord/signers");
    let wrong_signers = other_ord.work().join(".ord/signers");

    let envelope = change_proof::decode(&valid_bytes).unwrap();
    let warrant_rec = envelope.record(RecordKind::Warrant).unwrap();
    let not_before = warrant_rec.uint(19).expect("warrant not_before");
    let expiry = warrant_rec.uint(20).expect("warrant expiry");
    assert!(not_before > 0 && expiry >= not_before);

    // 1. Valid agent proof with matching trust anchors and in-window evaluation time exits 0.
    let ok = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&valid_proof)
        .arg("--trust-anchors")
        .arg(&signers)
        .args(["--evaluation-time", &not_before.to_string(), "--json"])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");
    let ok_json = String::from_utf8(ok.stdout).unwrap();
    assert!(
        ok_json.contains("\"schema\":\"pqvcs/proof-verify-result/v1\""),
        "{ok_json}"
    );
    assert!(ok_json.contains("\"accepted\":true"), "{ok_json}");

    // 2. Evaluation time before not_before exits 1 with ERR_ACW_NOT_YET_VALID.
    let early = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&valid_proof)
        .arg("--trust-anchors")
        .arg(&signers)
        .args([
            "--evaluation-time",
            &not_before.saturating_sub(1).to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(early.status.code(), Some(1), "{early:?}");
    let early_json = String::from_utf8(early.stdout).unwrap();
    assert!(
        early_json.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "{early_json}"
    );
    assert!(
        early_json.contains("\"code\":\"ERR_ACW_NOT_YET_VALID\""),
        "{early_json}"
    );

    // 3. Evaluation time after expiry exits 1 with ERR_ACW_EXPIRED.
    let expired = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&valid_proof)
        .arg("--trust-anchors")
        .arg(&signers)
        .args([
            "--evaluation-time",
            &expiry.saturating_add(1).to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(expired.status.code(), Some(1), "{expired:?}");
    let expired_json = String::from_utf8(expired.stdout).unwrap();
    assert!(
        expired_json.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "{expired_json}"
    );
    assert!(
        expired_json.contains("\"code\":\"ERR_ACW_EXPIRED\""),
        "{expired_json}"
    );

    // 4. Untrusted signer key exits 1 with pqvcs/proof-refusal/v1.
    let untrusted = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&valid_proof)
        .arg("--trust-anchors")
        .arg(&wrong_signers)
        .args(["--evaluation-time", &not_before.to_string(), "--json"])
        .output()
        .unwrap();
    assert_eq!(untrusted.status.code(), Some(1), "{untrusted:?}");
    let untrusted_json = String::from_utf8(untrusted.stdout).unwrap();
    assert!(
        untrusted_json.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "{untrusted_json}"
    );

    // 5. Mutating warrant signature (Warrant field 24), delegation bytes (Authorization field 13),
    //    or action signature (Authorization field 12) exits 1 with pqvcs/proof-refusal/v1.
    for (label, kind, field_id) in [
        ("forged-warrant-sig", RecordKind::Warrant, 24u64),
        ("forged-delegation-sig", RecordKind::Authorization, 13u64),
        ("forged-action-sig", RecordKind::Authorization, 12u64),
    ] {
        let mutated_bytes = flip_record_bytes_field(&valid_bytes, kind, field_id);
        let mutated_path = ord.dir().join(format!("{label}.ocp"));
        fs::write(&mutated_path, mutated_bytes).unwrap();
        let refused = std::process::Command::new(binary())
            .args(["proof", "verify"])
            .arg(&mutated_path)
            .arg("--trust-anchors")
            .arg(&signers)
            .args(["--evaluation-time", &not_before.to_string(), "--json"])
            .output()
            .unwrap();
        assert_eq!(
            refused.status.code(),
            Some(1),
            "{label} should be refused: stdout={} stderr={}",
            String::from_utf8_lossy(&refused.stdout),
            String::from_utf8_lossy(&refused.stderr)
        );
        let refused_json = String::from_utf8(refused.stdout).unwrap();
        assert!(
            refused_json.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
            "{label}: {refused_json}"
        );
        assert!(
            !refused_json.contains("\"accepted\":true"),
            "{label}: {refused_json}"
        );
    }
}
