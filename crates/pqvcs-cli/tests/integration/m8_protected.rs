//! M8-2.2 protected CLI proof composition and replay evidence.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::common::{binary, Sor, TestDir};
use aws_lc_rs::digest;
use pqvcs_wire::change_proof::{self, RecordKind};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .to_path_buf()
}

fn run_evidence_helper(
    root: &Path,
    v1_proof: &Path,
    git_evidence: &Path,
    output: &Path,
    self_contained: bool,
) {
    let mut command = Command::new("python3");
    command
        .arg(root.join("docs/m7/protected_journey_evidence.py"))
        .arg("--v1-proof")
        .arg(v1_proof)
        .arg("--git-evidence")
        .arg(git_evidence)
        .arg("--output-dir")
        .arg(output)
        .arg("--epoch")
        .arg("0")
        .arg("--tree-size")
        .arg("1");
    if self_contained {
        command.arg("--self-contained");
    } else {
        command
            .arg("--object-source")
            .arg(v1_proof.parent().unwrap().join("store-objects"));
    }
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "evidence helper: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn compose_with_ord(v1_proof: &Path, artifact: &Path, output: &Path, external: bool) -> Output {
    compose_with_ord_anchors(
        v1_proof,
        artifact,
        output,
        external,
        Some(&artifact.join("trust-anchors.bin")),
    )
}

fn compose_with_ord_anchors(
    v1_proof: &Path,
    artifact: &Path,
    output: &Path,
    external: bool,
    trust_anchors: Option<&Path>,
) -> Output {
    let mut command = Command::new(binary());
    command
        .args(["proof", "protect"])
        .arg(v1_proof)
        .arg("--descriptor")
        .arg(artifact.join("descriptor.bin"))
        .arg("--reconciliation")
        .arg(artifact.join("reconciliation.bin"))
        .arg("--evaluation-time")
        .arg("150")
        .arg("--output")
        .arg(output);
    if let Some(anchors) = trust_anchors {
        command.arg("--witness-trust-anchors").arg(anchors);
    }
    if external {
        command.arg("--object-root").arg(artifact.join("objects"));
    }
    command.output().unwrap()
}

fn verify_proof(proof: &Path, objects: Option<&Path>, trust_anchors: Option<&Path>) -> Output {
    let mut command = Command::new(binary());
    command.args(["proof", "verify"]).arg(proof);
    if let Some(objects) = objects {
        command.arg("--object-root").arg(objects);
    }
    if let Some(anchors) = trust_anchors {
        command.arg("--witness-trust-anchors").arg(anchors);
    }
    command
        .arg("--evaluation-time")
        .arg("150")
        .arg("--json")
        .output()
        .unwrap()
}

fn tree_snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            entries.push((
                path.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read(path).unwrap(),
            ));
        }
    }
    entries.sort();
    entries
}

fn write_replay_export(
    dir: &Path,
    name: &str,
    proof: &Path,
    object_source: Option<&Path>,
    trust_anchors: &Path,
) -> PathBuf {
    let export = dir.join(name);
    fs::create_dir(&export).unwrap();
    fs::copy(proof, export.join("change.ocp")).unwrap();
    fs::copy(trust_anchors, export.join("trust-anchors.bin")).unwrap();
    if let Some(object_source) = object_source {
        let objects = export.join("objects");
        fs::create_dir(&objects).unwrap();
        let envelope = change_proof::decode(&fs::read(proof).unwrap()).unwrap();
        for object_id in change_proof::object_closure_roots(&envelope) {
            let object_hex = hex::encode(object_id);
            fs::copy(object_source.join(&object_hex), objects.join(&object_hex)).unwrap();
        }
    }
    fs::write(export.join("replay.json"), "{\"evaluationTimeMs\":150}\n").unwrap();
    export
}

fn run_replay_runner(root: &Path, exports: &[PathBuf]) -> Output {
    let ord = binary();
    let ord_bytes = fs::read(&ord).unwrap();
    let ord_digest = digest::digest(&digest::SHA384, &ord_bytes);
    let ord_pin = format!("sha384:{}", hex::encode(ord_digest.as_ref()));
    let mut command = Command::new("python3");
    command
        .arg(root.join("scripts/m8_replay.py"))
        .arg("--ord-binary")
        .arg(&ord)
        .arg("--ord-sha384")
        .arg(ord_pin);
    for export in exports {
        command.arg("--export").arg(export);
    }
    command.output().unwrap()
}

fn prepare_case(
    dir: &TestDir,
    name: &str,
    self_contained: bool,
    evidence: &[u8],
) -> (PathBuf, PathBuf) {
    let root = workspace_root();
    let case = dir.path().join(name);
    fs::create_dir_all(&case).unwrap();
    let sor = Sor::new(name);
    crate::git_common::init_git(&sor, "true");
    let mut init = sor.command(["init", "--git"]);
    crate::git_common::isolate_git(&mut init, &sor);
    assert!(init.output().unwrap().status.success());
    fs::write(sor.work().join("human.txt"), evidence).unwrap();
    let mut create = sor.command(["proof", "create", "--json"]);
    crate::git_common::isolate_git(&mut create, &sor);
    let create = create.output().unwrap();
    assert!(
        create.status.success(),
        "{}",
        String::from_utf8_lossy(&create.stderr)
    );
    let text = String::from_utf8(create.stdout).unwrap();
    let marker = "\"proof_path\":\"";
    let start = text.find(marker).unwrap() + marker.len();
    let end = text[start..].find('"').unwrap() + start;
    let proof = sor.work().join(&text[start..end]);
    let v1 = case.join("source.ocp");
    fs::copy(&proof, &v1).unwrap();
    let envelope = change_proof::decode(&fs::read(&proof).unwrap()).unwrap();
    let receipt = envelope
        .record(RecordKind::Publication)
        .unwrap()
        .bytes(8)
        .unwrap();
    let git_evidence = case.join("git-evidence.bin");
    fs::write(&git_evidence, receipt).unwrap();
    let store_objects = case.join("store-objects");
    copy_dir(&sor.work().join(".sor/objects/sha384"), &store_objects);
    let artifact = case.join("artifact");
    run_evidence_helper(&root, &v1, &git_evidence, &artifact, self_contained);
    (v1, artifact)
}

fn copy_dir(source: &Path, target: &Path) {
    fs::create_dir(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap().path();
        let destination = target.join(entry.file_name().unwrap());
        if entry.is_dir() {
            copy_dir(&entry, &destination);
        } else {
            fs::copy(&entry, &destination).unwrap();
        }
    }
}

#[test]
fn m8_protected_compose_and_replay_both_closure_encodings() {
    let dir = TestDir::new("m8-protected-closures");

    let (v1, external_artifact) =
        prepare_case(&dir, "external", false, b"m8 external git evidence");
    let external_proof = dir.path().join("protected-external.ocp");
    let compose = compose_with_ord(&v1, &external_artifact, &external_proof, true);
    assert!(
        compose.status.success(),
        "compose external stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compose.stdout),
        String::from_utf8_lossy(&compose.stderr)
    );
    let replay_dir = dir.path().join("external-replay");
    fs::create_dir(&replay_dir).unwrap();
    let replay_proof = replay_dir.join("proof.ocp");
    let replay_objects = replay_dir.join("objects");
    fs::copy(&external_proof, &replay_proof).unwrap();
    fs::create_dir(&replay_objects).unwrap();
    for entry in fs::read_dir(external_artifact.join("objects")).unwrap() {
        let entry = entry.unwrap().path();
        fs::copy(&entry, replay_objects.join(entry.file_name().unwrap())).unwrap();
    }
    let before = tree_snapshot(&replay_dir);
    let external_anchors = external_artifact.join("trust-anchors.bin");
    let first = verify_proof(
        &replay_proof,
        Some(&replay_objects),
        Some(&external_anchors),
    );
    assert!(
        first.status.success(),
        "external verify stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let second = verify_proof(
        &replay_proof,
        Some(&replay_objects),
        Some(&external_anchors),
    );
    assert!(second.status.success());
    assert_eq!(first.stdout, second.stdout);
    assert!(String::from_utf8_lossy(&first.stdout).contains("\"accepted\":true"));
    assert_eq!(tree_snapshot(&replay_dir), before);

    let (inline_v1, inline_artifact) =
        prepare_case(&dir, "inline", true, b"m8 inline git evidence");
    let inline_proof = dir.path().join("protected-inline.ocp");
    let compose = compose_with_ord(&inline_v1, &inline_artifact, &inline_proof, false);
    assert!(
        compose.status.success(),
        "compose inline stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compose.stdout),
        String::from_utf8_lossy(&compose.stderr)
    );
    let inline_anchors = inline_artifact.join("trust-anchors.bin");
    let first = verify_proof(&inline_proof, None, Some(&inline_anchors));
    assert!(
        first.status.success(),
        "inline verify stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let second = verify_proof(&inline_proof, None, Some(&inline_anchors));
    assert!(second.status.success());
    assert_eq!(first.stdout, second.stdout);

    let exports = vec![
        write_replay_export(
            dir.path(),
            "external-export",
            &external_proof,
            Some(&external_artifact.join("objects")),
            &external_anchors,
        ),
        write_replay_export(
            dir.path(),
            "inline-export",
            &inline_proof,
            None,
            &inline_anchors,
        ),
    ];
    let replay = run_replay_runner(&workspace_root(), &exports);
    assert!(
        replay.status.success(),
        "m8 replay stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr)
    );
    let replay_stdout = String::from_utf8_lossy(&replay.stdout);
    for needle in [
        "\"status\":\"passed\"",
        "\"self-contained-command\"",
        "\"object-root-command\"",
        "\"missing-dependency\"",
        "\"altered-inventory-entry\"",
        "synthetic local compatibility evidence only",
    ] {
        assert!(
            replay_stdout.contains(needle),
            "missing {needle}: {replay_stdout}"
        );
    }
}

#[test]
fn m8_protected_missing_dependency_and_exact_witness_mismatch() {
    let dir = TestDir::new("m8-protected-negatives");
    let (v1, base) = prepare_case(&dir, "base", false, b"base witness evidence");
    let base_anchors = base.join("trust-anchors.bin");
    let protected = dir.path().join("protected.ocp");
    let compose = compose_with_ord(&v1, &base, &protected, true);
    assert!(compose.status.success(), "{compose:?}");

    // Without witness trust anchors, both `ord proof protect` and `ord proof verify` must fail closed.
    let no_anchor_out = dir.path().join("no-anchor.ocp");
    let no_anchor_compose = compose_with_ord_anchors(&v1, &base, &no_anchor_out, true, None);
    assert!(
        !no_anchor_compose.status.success(),
        "protect without trust anchors must fail closed: {no_anchor_compose:?}"
    );
    assert!(!no_anchor_out.exists());

    let no_anchor_verify = verify_proof(&protected, Some(&base.join("objects")), None);
    assert_eq!(
        no_anchor_verify.status.code(),
        Some(1),
        "{no_anchor_verify:?}"
    );
    let no_anchor_text = String::from_utf8_lossy(&no_anchor_verify.stdout);
    assert!(
        no_anchor_text.contains("\"code\":\"ERR_PCC_WITNESS_MISMATCH\""),
        "{no_anchor_text}"
    );
    assert!(!no_anchor_text.contains("\"accepted\":true"));

    let missing_dir = dir.path().join("missing-objects");
    fs::create_dir(&missing_dir).unwrap();
    for entry in fs::read_dir(base.join("objects")).unwrap() {
        let entry = entry.unwrap().path();
        fs::copy(&entry, missing_dir.join(entry.file_name().unwrap())).unwrap();
    }
    let metadata = fs::read_to_string(base.join("metadata.json")).unwrap();
    let key = "\"receiptDigest\": \"";
    let start = metadata.find(key).unwrap() + key.len();
    let receipt = metadata[start..start + 96].to_owned();
    fs::remove_file(missing_dir.join(receipt)).unwrap();
    let missing = verify_proof(&protected, Some(&missing_dir), Some(&base_anchors));
    assert_eq!(missing.status.code(), Some(2), "{missing:?}");
    assert!(String::from_utf8_lossy(&missing.stdout).contains("\"status\":\"incomplete\""));

    let (_, donor) = prepare_case(&dir, "donor", false, b"donor witness evidence");
    let donor1 = dir.path().join("donor1");
    let cut = Command::new("python3")
        .arg(workspace_root().join("docs/m7/protected_journey_evidence.py"))
        .arg("--v1-proof")
        .arg(&v1)
        .arg("--git-evidence")
        .arg(dir.path().join("donor/git-evidence.bin"))
        .arg("--object-source")
        .arg(dir.path().join("donor/store-objects"))
        .arg("--output-dir")
        .arg(&donor1)
        .arg("--epoch")
        .arg("1")
        .arg("--tree-size")
        .arg("2")
        .arg("--cut-size")
        .arg("1")
        .arg("--prior-receipt")
        .arg(donor.join("receipt.bin"))
        .output()
        .unwrap();
    assert!(
        cut.status.success(),
        "{}",
        String::from_utf8_lossy(&cut.stderr)
    );
    let donor = donor1;
    let substituted = dir.path().join("substituted");
    let mut command = Command::new("python3");
    command
        .arg(workspace_root().join("docs/m7/protected_journey_evidence.py"))
        .arg("--substitute")
        .arg("--v1-proof")
        .arg(&v1)
        .arg("--base-descriptor")
        .arg(base.join("descriptor.bin"))
        .arg("--base-reconciliation")
        .arg(base.join("reconciliation.bin"))
        .arg("--donor-request")
        .arg(donor.join("request.bin"))
        .arg("--donor-receipt")
        .arg(donor.join("receipt.bin"))
        .arg("--source-objects")
        .arg(base.join("objects"))
        .arg("--output-dir")
        .arg(&substituted)
        .arg("--git-evidence")
        .arg(dir.path().join("base/git-evidence.bin"))
        .arg("--epoch")
        .arg("0")
        .arg("--tree-size")
        .arg("1");
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "substitute helper: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let mismatch = verify_proof(
        &substituted.join("proof.ocp"),
        Some(&substituted.join("objects")),
        Some(&substituted.join("trust-anchors.bin")),
    );
    assert_eq!(mismatch.status.code(), Some(1), "{mismatch:?}");
    let text = String::from_utf8_lossy(&mismatch.stdout);
    assert!(
        text.contains("\"code\":\"ERR_PCC_WITNESS_MISMATCH\""),
        "{text}"
    );
}
