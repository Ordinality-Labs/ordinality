//! M8-2.2 protected CLI proof composition and replay evidence.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use crate::m8_evidence::{self, BuildOptions, SubstituteOptions};
use pqvcs_cli::InProcessOutput;
use pqvcs_cli_test_support::{binary, OrdHarness, TestDir};
use pqvcs_wire_proofs::change_proof::{self, PccValue, RecordKind};

pub(crate) fn compose_with_ord(
    v1_proof: &Path,
    artifact: &Path,
    signer_anchors: &Path,
    output: &Path,
    external: bool,
) -> InProcessOutput {
    compose_with_ord_anchors(
        v1_proof,
        artifact,
        signer_anchors,
        output,
        external,
        Some(&artifact.join("trust-anchors.bin")),
    )
}

fn compose_with_ord_anchors(
    v1_proof: &Path,
    artifact: &Path,
    signer_anchors: &Path,
    output: &Path,
    external: bool,
    witness_anchors: Option<&Path>,
) -> InProcessOutput {
    let mut args: Vec<OsString> = vec![
        OsString::from("proof"),
        OsString::from("protect"),
        v1_proof.as_os_str().to_os_string(),
        OsString::from("--descriptor"),
        artifact.join("descriptor.bin").into_os_string(),
        OsString::from("--reconciliation"),
        artifact.join("reconciliation.bin").into_os_string(),
        OsString::from("--evaluation-time"),
        OsString::from("150"),
        OsString::from("--trust-anchors"),
        signer_anchors.as_os_str().to_os_string(),
        OsString::from("--output"),
        output.as_os_str().to_os_string(),
    ];
    if let Some(anchors) = witness_anchors {
        args.push(OsString::from("--witness-trust-anchors"));
        args.push(anchors.as_os_str().to_os_string());
    }
    if external {
        args.push(OsString::from("--object-root"));
        args.push(artifact.join("objects").into_os_string());
    }
    pqvcs_cli::run_in_process(output.parent().unwrap(), &args)
}

fn verify_proof(
    proof: &Path,
    objects: Option<&Path>,
    signer_anchors: &Path,
    witness_anchors: Option<&Path>,
) -> InProcessOutput {
    let mut args: Vec<OsString> = vec![
        OsString::from("proof"),
        OsString::from("verify"),
        proof.as_os_str().to_os_string(),
        OsString::from("--trust-anchors"),
        signer_anchors.as_os_str().to_os_string(),
    ];
    if let Some(objects) = objects {
        args.push(OsString::from("--object-root"));
        args.push(objects.as_os_str().to_os_string());
    }
    if let Some(anchors) = witness_anchors {
        args.push(OsString::from("--witness-trust-anchors"));
        args.push(anchors.as_os_str().to_os_string());
    }
    args.push(OsString::from("--evaluation-time"));
    args.push(OsString::from("150"));
    args.push(OsString::from("--json"));
    pqvcs_cli::run_in_process(proof.parent().unwrap(), &args)
}

fn collect_tree_snapshot(root: &Path, current: &Path, entries: &mut Vec<(PathBuf, Vec<u8>)>) {
    for entry in fs::read_dir(current).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_tree_snapshot(root, &path, entries);
        } else if path.is_file() {
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            entries.push((rel, fs::read(&path).unwrap()));
        }
    }
}

fn tree_snapshot(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut entries = Vec::new();
    collect_tree_snapshot(root, root, &mut entries);
    entries.sort();
    entries
}

fn write_replay_export(
    dir: &Path,
    name: &str,
    proof: &Path,
    object_source: Option<&Path>,
    signer_anchors: &Path,
    trust_anchors: &Path,
) -> PathBuf {
    let export = dir.join(name);
    fs::create_dir(&export).unwrap();
    fs::copy(proof, export.join("change.ocp")).unwrap();
    copy_dir(signer_anchors, &export.join("signers"));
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

fn copy_export(source: &Path, target: &Path) {
    fs::create_dir_all(target).unwrap();
    fs::copy(source.join("change.ocp"), target.join("change.ocp")).unwrap();
    let signers = source.join("signers");
    if signers.is_dir() {
        copy_dir(&signers, &target.join("signers"));
    }
    let trust_anchors = source.join("trust-anchors.bin");
    if trust_anchors.is_file() {
        fs::copy(&trust_anchors, target.join("trust-anchors.bin")).unwrap();
    }
    let objects = source.join("objects");
    if objects.is_dir() {
        copy_dir(&objects, &target.join("objects"));
    }
}

fn verify_replay_stage(cwd: &Path, object_root: bool, evaluation_time_ms: u64) -> InProcessOutput {
    let before = tree_snapshot(cwd);
    let mut args: Vec<OsString> = vec![
        OsString::from("proof"),
        OsString::from("verify"),
        OsString::from("change.ocp"),
    ];
    if cwd.join("signers").is_dir() {
        args.push(OsString::from("--trust-anchors"));
        args.push(OsString::from("signers"));
    }
    if object_root {
        args.push(OsString::from("--object-root"));
        args.push(OsString::from("objects"));
    }
    if cwd.join("trust-anchors.bin").is_file() {
        args.push(OsString::from("--witness-trust-anchors"));
        args.push(OsString::from("trust-anchors.bin"));
    }
    args.push(OsString::from("--evaluation-time"));
    args.push(OsString::from(evaluation_time_ms.to_string()));
    args.push(OsString::from("--json"));
    let output = pqvcs_cli::run_in_process(cwd, &args);
    assert_eq!(
        tree_snapshot(cwd),
        before,
        "proof verification mutated the isolated export at {}",
        cwd.display()
    );
    output
}

fn collect_relative_files(root: &Path, current: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(current).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_relative_files(root, &path, out);
        } else if path.is_file() {
            out.push(path.strip_prefix(root).unwrap().to_path_buf());
        }
    }
}

fn verify_replay_export(work: &Path, source: &Path, evaluation_time_ms: u64) {
    assert!(
        source.is_dir(),
        "export directory missing: {}",
        source.display()
    );
    assert!(
        source.join("change.ocp").is_file(),
        "export lacks change.ocp: {}",
        source.display()
    );
    let name = source.file_name().unwrap().to_string_lossy();
    let has_objects = source.join("objects").is_dir();

    let stage = work.join(name.as_ref());
    copy_export(source, &stage);
    let plain = verify_replay_stage(&stage, false, evaluation_time_ms);

    if has_objects {
        assert_eq!(
            plain.exit_code,
            3,
            "external export without --object-root must exit 3: stdout={}, stderr={}",
            String::from_utf8_lossy(&plain.stdout),
            String::from_utf8_lossy(&plain.stderr)
        );

        let object_run = verify_replay_stage(&stage, true, evaluation_time_ms);
        assert_eq!(
            object_run.exit_code,
            0,
            "external export with --object-root must exit 0: stdout={}, stderr={}",
            String::from_utf8_lossy(&object_run.stdout),
            String::from_utf8_lossy(&object_run.stderr)
        );

        let objects_dir = stage.join("objects");
        let mut object_files = Vec::new();
        collect_relative_files(&objects_dir, &objects_dir, &mut object_files);
        object_files.sort();
        assert!(
            !object_files.is_empty(),
            "object-root export has an empty inventory"
        );
        let victim = &object_files[0];

        let missing_stage = work.join(format!("{name}-missing"));
        copy_export(source, &missing_stage);
        fs::remove_file(missing_stage.join("objects").join(victim)).unwrap();
        let missing = verify_replay_stage(&missing_stage, true, evaluation_time_ms);
        assert_eq!(
            missing.exit_code,
            3,
            "missing dependency must exit 3: stdout={}, stderr={}",
            String::from_utf8_lossy(&missing.stdout),
            String::from_utf8_lossy(&missing.stderr)
        );

        let altered_stage = work.join(format!("{name}-altered"));
        copy_export(source, &altered_stage);
        let victim_path = altered_stage.join("objects").join(victim);
        let mut victim_bytes = fs::read(&victim_path).unwrap();
        assert!(!victim_bytes.is_empty(), "object inventory entry is empty");
        victim_bytes[0] ^= 1;
        fs::write(&victim_path, &victim_bytes).unwrap();
        let altered = verify_replay_stage(&altered_stage, true, evaluation_time_ms);
        assert_ne!(
            altered.exit_code,
            0,
            "altered inventory entry must fail verification: stdout={}, stderr={}",
            String::from_utf8_lossy(&altered.stdout),
            String::from_utf8_lossy(&altered.stderr)
        );
    } else {
        assert_eq!(
            plain.exit_code,
            0,
            "inline export without --object-root must exit 0: stdout={}, stderr={}",
            String::from_utf8_lossy(&plain.stdout),
            String::from_utf8_lossy(&plain.stderr)
        );
    }
}

struct PreparedV1Case {
    v1: PathBuf,
    git_evidence: PathBuf,
    store_objects: PathBuf,
    trust_anchors: PathBuf,
    case_dir: PathBuf,
}

fn shared_v1_case() -> &'static PreparedV1Case {
    static BASELINE: OnceLock<(TestDir, PreparedV1Case)> = OnceLock::new();
    let (_, case) = BASELINE.get_or_init(|| {
        let dir = TestDir::new("m8-protected-baseline");
        let case = prepare_v1_case(&dir, "baseline", b"m8 baseline git evidence");
        (dir, case)
    });
    case
}

fn prepare_v1_case(dir: &TestDir, name: &str, evidence: &[u8]) -> PreparedV1Case {
    let case = dir.path().join(name);
    fs::create_dir_all(&case).unwrap();
    let ord = pqvcs_cli_test_support::git::colocated_repo(name);
    fs::write(ord.work().join("human.txt"), evidence).unwrap();
    let create = crate::in_process_runner::run_ord_in_process(&ord, &["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "{}",
        String::from_utf8_lossy(&create.stderr)
    );
    let text = String::from_utf8(create.stdout).unwrap();
    let marker = "\"proof_path\":\"";
    let start = text.find(marker).unwrap() + marker.len();
    let end = text[start..].find('"').unwrap() + start;
    let proof = ord.work().join(&text[start..end]);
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
    hardlink_dir(&ord.work().join(".ord/objects/sha384"), &store_objects);
    let trust_anchors = case.join("trust-anchors");
    copy_dir(&ord.work().join(".ord/signers"), &trust_anchors);
    PreparedV1Case {
        v1,
        git_evidence,
        store_objects,
        trust_anchors,
        case_dir: case,
    }
}

fn prepare_signer_anchors(dir: &TestDir, name: &str) -> PathBuf {
    let case = dir.path().join(name);
    fs::create_dir_all(&case).unwrap();
    let ord = OrdHarness::new(name);
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());
    let trust_anchors = case.join("trust-anchors");
    copy_dir(&ord.work().join(".ord/signers"), &trust_anchors);
    trust_anchors
}

fn prepare_case_from(
    prepared: &PreparedV1Case,
    artifact: PathBuf,
    self_contained: bool,
) -> (PathBuf, PathBuf, PathBuf) {
    m8_evidence::build_evidence(&BuildOptions {
        v1_proof: &prepared.v1,
        git_evidence: &prepared.git_evidence,
        object_source: (!self_contained).then_some(prepared.store_objects.as_path()),
        output_dir: &artifact,
        epoch: 0,
        tree_size: 1,
        evaluation_time: 150,
        self_contained,
        cut_sizes: &[],
        prior_receipts: &[],
    });
    (
        prepared.v1.clone(),
        artifact,
        prepared.trust_anchors.clone(),
    )
}

pub(crate) fn prepare_case_shared(
    dir: &TestDir,
    name: &str,
    self_contained: bool,
) -> (PathBuf, PathBuf, PathBuf) {
    let case = dir.path().join(name);
    fs::create_dir_all(&case).unwrap();
    prepare_case_from(shared_v1_case(), case.join("artifact"), self_contained)
}

fn prepare_case_native(
    dir: &TestDir,
    name: &str,
    self_contained: bool,
    evidence: &[u8],
) -> (PathBuf, PathBuf, PathBuf) {
    let prepared = prepare_v1_case(dir, name, evidence);
    let artifact = prepared.case_dir.join("artifact");
    prepare_case_from(&prepared, artifact, self_contained)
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

fn hardlink_dir(source: &Path, target: &Path) {
    fs::create_dir(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap().path();
        let destination = target.join(entry.file_name().unwrap());
        if entry.is_dir() {
            hardlink_dir(&entry, &destination);
        } else if fs::hard_link(&entry, &destination).is_err() {
            fs::copy(&entry, &destination).unwrap();
        }
    }
}

#[test]
fn m8_protected_compose_and_replay_both_closure_encodings() {
    let dir = TestDir::new("m8-protected-closures");

    let (v1, external_artifact, external_signer_anchors) =
        prepare_case_shared(&dir, "external", false);
    let external_proof = dir.path().join("protected-external.ocp");
    let compose = compose_with_ord(
        &v1,
        &external_artifact,
        &external_signer_anchors,
        &external_proof,
        true,
    );
    assert_eq!(
        compose.exit_code,
        0,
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
        &external_signer_anchors,
        Some(&external_anchors),
    );
    assert_eq!(
        first.exit_code,
        0,
        "external verify stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let second = verify_proof(
        &replay_proof,
        Some(&replay_objects),
        &external_signer_anchors,
        Some(&external_anchors),
    );
    assert_eq!(second.exit_code, 0);
    assert_eq!(first.stdout, second.stdout);
    let first_stdout = String::from_utf8_lossy(&first.stdout);
    assert!(first_stdout.contains("\"accepted\":true"), "{first_stdout}");
    assert!(
        first_stdout.contains("\"witness_quorum\":\"verified\""),
        "protected v2 proof must report verified witness_quorum: {first_stdout}"
    );
    assert_eq!(tree_snapshot(&replay_dir), before);

    let (inline_v1, inline_artifact, inline_signer_anchors) =
        prepare_case_shared(&dir, "inline", true);
    let inline_proof = dir.path().join("protected-inline.ocp");
    let compose = compose_with_ord(
        &inline_v1,
        &inline_artifact,
        &inline_signer_anchors,
        &inline_proof,
        false,
    );
    assert_eq!(
        compose.exit_code,
        0,
        "compose inline stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compose.stdout),
        String::from_utf8_lossy(&compose.stderr)
    );
    let inline_anchors = inline_artifact.join("trust-anchors.bin");
    let first = verify_proof(
        &inline_proof,
        None,
        &inline_signer_anchors,
        Some(&inline_anchors),
    );
    assert_eq!(
        first.exit_code,
        0,
        "inline verify stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let second = verify_proof(
        &inline_proof,
        None,
        &inline_signer_anchors,
        Some(&inline_anchors),
    );
    assert_eq!(second.exit_code, 0);
    assert_eq!(first.stdout, second.stdout);

    let exports = vec![
        write_replay_export(
            dir.path(),
            "external-export",
            &external_proof,
            Some(&external_artifact.join("objects")),
            &external_signer_anchors,
            &external_anchors,
        ),
        write_replay_export(
            dir.path(),
            "inline-export",
            &inline_proof,
            None,
            &inline_signer_anchors,
            &inline_anchors,
        ),
    ];
    let replay_work = dir.path().join("replay-work");
    fs::create_dir(&replay_work).unwrap();
    for export in &exports {
        verify_replay_export(&replay_work, export, 150);
    }
}

#[test]
fn m8_protected_missing_dependency_and_exact_witness_mismatch() {
    let dir = TestDir::new("m8-protected-negatives");
    let (v1, base, base_signer_anchors) = prepare_case_shared(&dir, "base", false);
    let base_witness_anchors = base.join("trust-anchors.bin");
    let protected = dir.path().join("protected.ocp");
    let compose = compose_with_ord(&v1, &base, &base_signer_anchors, &protected, true);
    assert_eq!(compose.exit_code, 0, "{compose:?}");

    // Without witness trust anchors, both `ord proof protect` and `ord proof verify` must fail closed.
    let no_anchor_out = dir.path().join("no-anchor.ocp");
    let no_anchor_compose =
        compose_with_ord_anchors(&v1, &base, &base_signer_anchors, &no_anchor_out, true, None);
    assert_ne!(
        no_anchor_compose.exit_code, 0,
        "protect without trust anchors must fail closed: {no_anchor_compose:?}"
    );
    assert!(!no_anchor_out.exists());

    let no_anchor_verify = verify_proof(
        &protected,
        Some(&base.join("objects")),
        &base_signer_anchors,
        None,
    );
    assert_eq!(no_anchor_verify.exit_code, 1, "{no_anchor_verify:?}");
    assert!(no_anchor_verify.stdout.is_empty(), "{no_anchor_verify:?}");
    let no_anchor_text = String::from_utf8_lossy(&no_anchor_verify.stderr);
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
    let missing = verify_proof(
        &protected,
        Some(&missing_dir),
        &base_signer_anchors,
        Some(&base_witness_anchors),
    );
    assert_eq!(missing.exit_code, 3, "{missing:?}");
    assert!(missing.stdout.is_empty(), "{missing:?}");
    assert!(String::from_utf8_lossy(&missing.stderr).contains("\"status\":\"incomplete\""));

    let (_, donor, _) = prepare_case_native(&dir, "donor", false, b"donor witness evidence");
    let donor1 = dir.path().join("donor1");
    let donor_git_evidence = dir.path().join("donor/git-evidence.bin");
    let donor_store_objects = dir.path().join("donor/store-objects");
    let prior_receipt = donor.join("receipt.bin");
    m8_evidence::build_evidence(&BuildOptions {
        v1_proof: &v1,
        git_evidence: &donor_git_evidence,
        object_source: Some(&donor_store_objects),
        output_dir: &donor1,
        epoch: 1,
        tree_size: 2,
        evaluation_time: 150,
        self_contained: false,
        cut_sizes: &[1],
        prior_receipts: &[prior_receipt.as_path()],
    });
    let donor = donor1;
    let substituted = dir.path().join("substituted");
    m8_evidence::build_substituted(&SubstituteOptions {
        v1_proof: &v1,
        base_descriptor: &base.join("descriptor.bin"),
        base_reconciliation: &base.join("reconciliation.bin"),
        donor_request: &donor.join("request.bin"),
        donor_receipt: &donor.join("receipt.bin"),
        source_objects: &base.join("objects"),
        output_dir: &substituted,
        evaluation_time: 150,
    });
    let mismatch = verify_proof(
        &substituted.join("proof.ocp"),
        Some(&substituted.join("objects")),
        &base_signer_anchors,
        Some(&substituted.join("trust-anchors.bin")),
    );
    assert_eq!(mismatch.exit_code, 1, "{mismatch:?}");
    assert!(mismatch.stdout.is_empty(), "{mismatch:?}");
    let text = String::from_utf8_lossy(&mismatch.stderr);
    assert!(
        text.contains("\"code\":\"ERR_PCC_WITNESS_MISMATCH\""),
        "{text}"
    );
}

#[test]
fn m8_protected_refuses_forged_signatures_and_missing_trust_anchors() {
    let dir = TestDir::new("m8-protected-crypto-refusals");
    let (v1, artifact, trust_anchors) = prepare_case_shared(&dir, "forged", true);
    let unrelated_anchors = prepare_signer_anchors(&dir, "other");

    // 1. Missing --trust-anchors / --repo must fail closed and not create output.
    let no_anchors_out = dir.path().join("no-anchors.ocp");
    let missing_anchors = pqvcs_cli::run_in_process(
        dir.path(),
        [
            OsString::from("proof"),
            OsString::from("protect"),
            v1.as_os_str().to_os_string(),
            OsString::from("--descriptor"),
            artifact.join("descriptor.bin").into_os_string(),
            OsString::from("--reconciliation"),
            artifact.join("reconciliation.bin").into_os_string(),
            OsString::from("--witness-trust-anchors"),
            artifact.join("trust-anchors.bin").into_os_string(),
            OsString::from("--evaluation-time"),
            OsString::from("150"),
            OsString::from("--output"),
            no_anchors_out.as_os_str().to_os_string(),
        ],
    );
    assert_ne!(missing_anchors.exit_code, 0);
    assert!(!no_anchors_out.exists());

    // 2. Empty trust-anchors directory must fail closed and not create output.
    let empty_anchors = dir.path().join("empty-anchors");
    fs::create_dir(&empty_anchors).unwrap();
    let empty_out = dir.path().join("empty-anchors.ocp");
    let empty_res = compose_with_ord(&v1, &artifact, &empty_anchors, &empty_out, false);
    assert_ne!(empty_res.exit_code, 0);
    assert!(!empty_out.exists());

    // 3. Unrelated trust anchors must refuse the signature and not create output.
    let wrong_out = dir.path().join("wrong-anchors.ocp");
    let wrong_res = compose_with_ord(&v1, &artifact, &unrelated_anchors, &wrong_out, false);
    assert_ne!(wrong_res.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&wrong_res.stderr).contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
        "stderr: {}",
        String::from_utf8_lossy(&wrong_res.stderr)
    );
    assert!(!wrong_out.exists());

    // 4. Forged v1 proof with zeroed Authorization.signature.bytes (record kind 6, field 12)
    //    and recomputed structural digests must be refused and write no output file.
    let mut envelope = change_proof::decode(&fs::read(&v1).unwrap()).unwrap();
    {
        let auth = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Authorization)
            .unwrap();
        let sig = auth.fields.iter_mut().find(|field| field.id == 12).unwrap();
        let len = match &sig.value {
            PccValue::Bytes(bytes) => bytes.len(),
            other => panic!("expected bytes signature, got {other:?}"),
        };
        assert!(len > 0);
        sig.value = PccValue::Bytes(vec![0u8; len]);
    }
    let digests = change_proof::recompute_proof_digests(&envelope, None).unwrap();
    {
        let auth = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Authorization)
            .unwrap();
        auth.fields
            .iter_mut()
            .find(|field| field.id == 16)
            .unwrap()
            .value = PccValue::Bytes(digests.authorization.to_vec());
    }
    {
        let result = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Result)
            .unwrap();
        result
            .fields
            .iter_mut()
            .find(|field| field.id == 10)
            .unwrap()
            .value = PccValue::Bytes(digests.authorization.to_vec());
    }
    let forged_bytes = change_proof::encode(&envelope).unwrap();
    let mut envelope = change_proof::decode(&forged_bytes).unwrap();
    let env_digest = change_proof::projected_envelope_digest(&envelope).unwrap();
    {
        let result = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Result)
            .unwrap();
        result
            .fields
            .iter_mut()
            .find(|field| field.id == 6)
            .unwrap()
            .value = PccValue::Bytes(env_digest.to_vec());
    }
    let forged_v1 = dir.path().join("forged-v1.ocp");
    fs::write(&forged_v1, change_proof::encode(&envelope).unwrap()).unwrap();

    let forged_out = dir.path().join("forged-protected-v2.ocp");
    let forged_res = compose_with_ord(&forged_v1, &artifact, &trust_anchors, &forged_out, false);
    assert_ne!(forged_res.exit_code, 0);
    let stderr = String::from_utf8_lossy(&forged_res.stderr);
    assert!(
        stderr.contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
        "expected signature refusal in stderr, got: {stderr}"
    );
    assert!(
        !forged_out.exists(),
        "forged proof must not create output file"
    );
}

#[test]
fn proof_protect_exits_zero_on_broken_pipe() {
    let dir = TestDir::new("m8-protect-broken-pipe");
    let (v1, artifact, trust_anchors) = prepare_case_shared(&dir, "pipe", true);
    let out_path = dir.path().join("protected-pipe.ocp");

    let mut child = Command::new(binary())
        .args(["proof", "protect"])
        .arg(&v1)
        .arg("--descriptor")
        .arg(artifact.join("descriptor.bin"))
        .arg("--reconciliation")
        .arg(artifact.join("reconciliation.bin"))
        .arg("--evaluation-time")
        .arg("150")
        .arg("--trust-anchors")
        .arg(&trust_anchors)
        .arg("--witness-trust-anchors")
        .arg(artifact.join("trust-anchors.bin"))
        .arg("-o")
        .arg(&out_path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected clean exit on BrokenPipe for proof protect, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("panic"),
        "unexpected panic on BrokenPipe: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out_path.exists(), "protected proof should still be written");
}

#[test]
fn proof_protect_and_verify_handle_object_root_above_4096_unrelated_objects() {
    let dir = TestDir::new("m8-protect-verify-over-4096");
    let (v1, artifact, trust_anchors) = prepare_case_shared(&dir, "over-4096", false);
    let objects_dir = artifact.join("objects");
    for idx in 0..4_150usize {
        fs::write(objects_dir.join(format!("unrelated-{idx:05}")), b"u").unwrap();
    }

    let protected_path = dir.path().join("protected-over-4096.ocp");
    let protect_out = compose_with_ord(&v1, &artifact, &trust_anchors, &protected_path, true);
    assert_eq!(
        protect_out.exit_code,
        0,
        "ord proof protect failed on >4096 object root: stdout={} stderr={}",
        String::from_utf8_lossy(&protect_out.stdout),
        String::from_utf8_lossy(&protect_out.stderr)
    );
    assert!(protected_path.exists());

    let witness_anchors = artifact.join("trust-anchors.bin");
    let verify_ok = verify_proof(
        &protected_path,
        Some(&objects_dir),
        &trust_anchors,
        Some(&witness_anchors),
    );
    assert_eq!(
        verify_ok.exit_code,
        0,
        "ord proof verify failed on >4096 object root: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_ok.stdout),
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&verify_ok.stdout).contains("\"accepted\":true"));

    // Remove one required external witness object while keeping >4,096 unrelated files;
    // verify must return exit 3 (Incomplete) and protect must fail with incomplete evidence
    // rather than hitting a file-count budget error.
    let descriptor_bytes = fs::read(artifact.join("descriptor.bin")).unwrap();
    let descriptor =
        pqvcs_wire_proofs::protected_proof::WitnessEvidenceDescriptor::decode(&descriptor_bytes)
            .unwrap();
    let required_id = descriptor
        .required_external_objects()
        .into_iter()
        .next()
        .expect("external witness descriptor should reference at least one external object");
    fs::remove_file(objects_dir.join(hex::encode(&required_id))).unwrap();

    let verify_missing = verify_proof(
        &protected_path,
        Some(&objects_dir),
        &trust_anchors,
        Some(&witness_anchors),
    );
    assert_eq!(
        verify_missing.exit_code,
        3,
        "ord proof verify should exit 3 (Incomplete) on missing object with >4096 unrelated files: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_missing.stdout),
        String::from_utf8_lossy(&verify_missing.stderr)
    );
    let missing_stderr = String::from_utf8_lossy(&verify_missing.stderr);
    assert!(
        missing_stderr.contains("\"code\":\"ERR_PCC_MISSING_OBJECT\""),
        "expected ERR_PCC_MISSING_OBJECT, got: {missing_stderr}"
    );
    assert!(
        !missing_stderr.contains("file count exceeds budget"),
        "must not hit file count budget: {missing_stderr}"
    );

    let protect_missing_out = dir.path().join("protected-missing.ocp");
    let protect_missing =
        compose_with_ord(&v1, &artifact, &trust_anchors, &protect_missing_out, true);
    assert_ne!(protect_missing.exit_code, 0);
    let protect_missing_stderr = String::from_utf8_lossy(&protect_missing.stderr);
    assert!(
        protect_missing_stderr.contains("incomplete evidence"),
        "expected incomplete evidence error from proof protect, got: {protect_missing_stderr}"
    );
    assert!(
        !protect_missing_stderr.contains("file count exceeds budget"),
        "must not hit file count budget: {protect_missing_stderr}"
    );
}
