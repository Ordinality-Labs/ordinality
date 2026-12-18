//! M6-3.1 frozen export extraction and disconnected proof replay scenarios.
//!
//! The positive replay uses a proof produced by the real `ord proof create`
//! command in a disposable repository, retains and exports it through the
//! sans-I/O hosted archive reducer, then verifies the extracted bytes in fresh
//! `ord proof verify` subprocesses. Every timestamp is synthetic logical service
//! time; no test sleeps or uses wall-clock evidence time.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_server_core::change_proof::{
    decode as decode_change_proof, encode as encode_change_proof, object_closure_roots, sha384,
    PccValue, RecordKind,
};
use pqvcs_server_core::hosted_archive::{
    decode_export_package, ArchiveObjectInput, ArchiveObjectKind, ArchiveReceipt, ExportArtifact,
    HostedArchiveError, HostedArchiveService, ProofSetInput,
};
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_core::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};
use pqvcs_server_sim::SimArchiveStore;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) struct TestDir(PathBuf);

impl TestDir {
    pub(crate) fn new(name: &str) -> Self {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("pqvcs-m6-export-{name}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        make_writable(self.path());
        let _ = fs::remove_dir_all(self.path());
    }
}

fn make_writable(path: &Path) {
    if !path.exists() {
        return;
    }
    if path.is_dir() {
        for entry in fs::read_dir(path).into_iter().flatten().flatten() {
            make_writable(&entry.path());
        }
    }
    let mut permissions = match fs::metadata(path) {
        Ok(metadata) => metadata.permissions(),
        Err(_) => return,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(if path.is_dir() { 0o755 } else { 0o644 });
    }
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    let _ = fs::set_permissions(path, permissions);
}

pub(crate) fn make_read_only(path: &Path) {
    if path.is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            make_read_only(&entry.unwrap().path());
        }
    }
    let mut permissions = fs::metadata(path).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(if path.is_dir() { 0o555 } else { 0o444 });
    }
    #[cfg(not(unix))]
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions).unwrap();
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit((byte >> 4) as u32, 16).unwrap());
        out.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap());
    }
    out
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn target_debug() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    for ancestor in exe.ancestors().skip(1) {
        if ancestor.file_name().is_some_and(|name| name == "debug") {
            return ancestor.to_path_buf();
        }
    }
    workspace_root().join("target/debug")
}

pub(crate) fn ord_binary() -> PathBuf {
    if let Some(path) =
        std::env::var_os("NEXTEST_BIN_EXE_ord").or_else(|| std::env::var_os("CARGO_BIN_EXE_ord"))
    {
        return PathBuf::from(path);
    }
    let binary = target_debug().join(if cfg!(windows) { "ord.exe" } else { "ord" });
    if !binary.is_file() {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
        let status = Command::new(cargo)
            .args(["build", "--locked", "-p", "pqvcs-cli"])
            .current_dir(workspace_root())
            .status()
            .unwrap();
        assert!(status.success(), "cargo build -p pqvcs-cli failed");
    }
    assert!(
        binary.is_file(),
        "ord binary is missing at {}",
        binary.display()
    );
    binary
}

pub(crate) struct ProducedProof {
    pub(crate) proof_bytes: Vec<u8>,
    pub(crate) objects: Vec<ArchiveObjectInput>,
    pub(crate) trust_anchors: Vec<(String, Vec<u8>)>,
    pub(crate) original_verify_stdout: Vec<u8>,
    pub(crate) create_stdout: Vec<u8>,
    pub(crate) stderr_bytes: Vec<u8>,
    pub(crate) ord_invocations: usize,
}

pub(crate) fn collect_trust_anchors(work: &Path) -> Vec<(String, Vec<u8>)> {
    let signers_dir = work.join(".sor").join("signers");
    let mut anchors = Vec::new();
    for entry in fs::read_dir(&signers_dir)
        .unwrap_or_else(|error| panic!("read signers dir {}: {error}", signers_dir.display()))
    {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let bytes = fs::read(&path).unwrap();
            anchors.push((name, bytes));
        }
    }
    anchors.sort_by(|left, right| left.0.cmp(&right.0));
    assert!(
        !anchors.is_empty(),
        "initialized repository must contain at least one public key trust anchor"
    );
    anchors
}

pub(crate) fn materialize_trust_anchors(anchors: &[(String, Vec<u8>)], directory: &Path) {
    fs::create_dir_all(directory).unwrap();
    for (name, bytes) in anchors {
        fs::write(directory.join(name), bytes).unwrap();
    }
    make_read_only(directory);
}

fn ord_in(work: &Path, keys: &Path, sign_keys: &Path, args: &[&str]) -> Output {
    Command::new(ord_binary())
        .args(args)
        .current_dir(work)
        .env("PQVCS_KEY_DIR", keys)
        .env("PQVCS_SIGN_KEY_DIR", sign_keys)
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .output()
        .unwrap()
}

fn proof_path(output: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(output)
        .unwrap()
        .get("proof_path")
        .and_then(serde_json::Value::as_str)
        .unwrap()
        .to_owned()
}

fn evidence_object(
    name: &str,
    kind: ArchiveObjectKind,
    class: EvidenceClass,
    bytes: &[u8],
    in_declared_closure: bool,
) -> ArchiveObjectInput {
    ArchiveObjectInput {
        name: name.to_owned(),
        kind,
        class,
        object_id: sha384(bytes),
        bytes: bytes.to_vec(),
        in_declared_closure,
    }
}

pub(crate) fn archive_objects_for_proof(
    work: &Path,
    proof_bytes: &[u8],
) -> Vec<ArchiveObjectInput> {
    let mut source = SliceBundleBytes::new(proof_bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).unwrap();
    let roots = object_closure_roots(&bundle.envelope);
    assert!(
        !roots.is_empty(),
        "generated proof must declare external object closure roots"
    );

    let mut objects = Vec::new();
    for object_id in &roots {
        let hex = hex_bytes(object_id);
        let store_path = work
            .join(".sor/objects/sha384")
            .join(&hex[..2])
            .join(&hex[2..]);
        let bytes = fs::read(&store_path).unwrap_or_else(|error| {
            panic!("read closure object {}: {error}", store_path.display())
        });
        assert_eq!(sha384(&bytes), *object_id, "store object digest mismatch");
        objects.push(evidence_object(
            &format!("objects/{hex}"),
            ArchiveObjectKind::Dependency,
            EvidenceClass::DependencyObjects,
            &bytes,
            true,
        ));
    }

    if let Some(policy) = bundle
        .envelope
        .record(RecordKind::Policy)
        .and_then(|record| record.bytes(4))
        .filter(|bytes| !bytes.is_empty())
    {
        objects.push(evidence_object(
            "evidence/canonical-policy.bin",
            ArchiveObjectKind::Policy,
            EvidenceClass::PolicyReleases,
            policy,
            false,
        ));
    }
    if let Some(receipt) = bundle
        .envelope
        .record(RecordKind::Publication)
        .and_then(|record| record.bytes(8))
        .filter(|bytes| !bytes.is_empty())
    {
        objects.push(evidence_object(
            "evidence/publication-receipt.bin",
            ArchiveObjectKind::WitnessEvidence,
            EvidenceClass::WitnessEvidence,
            receipt,
            false,
        ));
    }
    objects.sort_by(|left, right| left.name.cmp(&right.name));
    objects
}

pub(crate) fn produce_real_proof() -> ProducedProof {
    let dir = TestDir::new("producer");
    let work = dir.path().join("work");
    let keys = dir.path().join("device-keys");
    let sign_keys = dir.path().join("sign-keys");
    for path in [&work, &keys, &sign_keys] {
        fs::create_dir_all(path).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [&keys, &sign_keys] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    let init = ord_in(&work, &keys, &sign_keys, &["init", "--no-git"]);
    assert!(
        init.status.success(),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let python = std::env::var("PYTHON").unwrap_or_else(|_| {
        if cfg!(windows) {
            "python".to_owned()
        } else {
            "python3".to_owned()
        }
    });
    let ord_arg = ord_binary().to_string_lossy().into_owned();
    let create = ord_in(
        &work,
        &keys,
        &sign_keys,
        &[
            "agent",
            "--name",
            "m6-export",
            "--",
            &python,
            "-c",
            "import pathlib, subprocess, sys; pathlib.Path('change.txt').write_bytes(b'retained replay object\\n'); sys.exit(subprocess.call([sys.argv[1], 'proof', 'create', '--json']))",
            &ord_arg,
        ],
    );
    assert!(
        create.status.success(),
        "ord proof create failed: {}{}",
        String::from_utf8_lossy(&create.stdout),
        String::from_utf8_lossy(&create.stderr)
    );
    let proof_relative = proof_path(&create.stdout);
    let proof_bytes = fs::read(work.join(&proof_relative)).unwrap();
    let trust_anchors = collect_trust_anchors(&work);
    let signers_dir = work.join(".sor").join("signers");
    let signers_arg = signers_dir.to_string_lossy().into_owned();
    let original_verify = ord_in(
        &work,
        &keys,
        &sign_keys,
        &[
            "proof",
            "verify",
            &proof_relative,
            "--trust-anchor",
            &signers_arg,
            "--json",
        ],
    );
    assert!(
        original_verify.status.success(),
        "original ord proof verify failed: {}{}",
        String::from_utf8_lossy(&original_verify.stdout),
        String::from_utf8_lossy(&original_verify.stderr)
    );
    let objects = archive_objects_for_proof(&work, &proof_bytes);
    let mut stderr_bytes = init.stderr;
    stderr_bytes.extend_from_slice(&create.stderr);
    stderr_bytes.extend_from_slice(&original_verify.stderr);
    ProducedProof {
        proof_bytes,
        objects,
        trust_anchors,
        original_verify_stdout: original_verify.stdout,
        create_stdout: create.stdout,
        stderr_bytes,
        ord_invocations: 3,
    }
}

fn digest(fill: u8) -> [u8; 48] {
    [fill; 48]
}

fn repository(repo: u8) -> HostedRepositoryIdentity {
    HostedRepositoryIdentity::new(
        [repo; 16],
        1,
        b"sha384".to_vec(),
        b"pqvcs-profile-strict-v1".to_vec(),
    )
    .unwrap()
}

fn scope(team: u8, repo: u8) -> HostedScope {
    HostedScope::new(
        [team; 16],
        repository(repo),
        [team.wrapping_add(30); 16],
        [repo.wrapping_add(60); 16],
        b"refs/heads/main".to_vec(),
    )
    .unwrap()
}

const ADMIN_A: [u8; 16] = [10; 16];
const CLIENT_A1: [u8; 16] = [11; 16];
const FIXTURE_RETENTION_MS: u64 = 1_209_600_000;
const FIXTURE_CANCELLATION_EXPORT_MS: u64 = 300_000;
const SVC_ARCHIVE_INTAKE_MS: u64 = 10_000;
const SVC_CANCEL_MS: u64 = 20_000;

struct ArchiveFixture {
    scopes: HostedScopeService,
    alpha: HostedScope,
    admin: HostedCaller,
    client: HostedCaller,
}

fn archive_fixture() -> ArchiveFixture {
    let alpha = scope(1, 2);
    let preview = EnrollmentPreview::new(
        alpha.clone(),
        digest(41),
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::WitnessSubmitter,
            HostedGrant::EvidenceWriter,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
            HostedGrant::Reviewer,
            HostedGrant::RetentionAdministrator,
            HostedGrant::AuditReader,
        ]),
        TransferChoices::none()
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::WitnessOperations)
            .with(TransferKind::EvidenceRetention)
            .with(TransferKind::ReviewSharing),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::AcwEvidence,
            EvidenceClass::WitnessEvidence,
            EvidenceClass::DependencyObjects,
            EvidenceClass::RefusalReports,
            EvidenceClass::ReviewEvents,
            EvidenceClass::ServiceAuditMetadata,
        ]),
        RetentionTerms {
            retention_ms: FIXTURE_RETENTION_MS,
            cancellation_export_ms: FIXTURE_CANCELLATION_EXPORT_MS,
        },
        digest(42),
    )
    .unwrap();
    let admin = HostedCaller::enrolled(alpha.team_id, ADMIN_A);
    let client = HostedCaller::enrolled(alpha.team_id, CLIENT_A1);
    let initial = vec![
        (
            ADMIN_A,
            BTreeSet::from([
                HostedGrant::EnrolledReader,
                HostedGrant::RetentionAdministrator,
                HostedGrant::AuditReader,
            ]),
        ),
        (
            CLIENT_A1,
            BTreeSet::from([
                HostedGrant::EnrolledReader,
                HostedGrant::EvidenceWriter,
                HostedGrant::EvidenceReader,
                HostedGrant::Exporter,
            ]),
        ),
    ];
    let mut scopes = HostedScopeService::new();
    assert!(matches!(
        scopes
            .enroll(
                &HostedRequestId::new(b"alpha-enroll".to_vec()).unwrap(),
                preview,
                initial,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    ArchiveFixture {
        scopes,
        alpha,
        admin,
        client,
    }
}

fn request(text: &str) -> HostedRequestId {
    HostedRequestId::new(text.as_bytes().to_vec()).unwrap()
}

fn proof_input(scope: &HostedScope, produced: &ProducedProof) -> ProofSetInput {
    ProofSetInput {
        scope: scope.clone(),
        target: b"refs/strict/main".to_vec(),
        proof_name: "change.ocp".to_owned(),
        proof_bytes: produced.proof_bytes.clone(),
        objects: produced.objects.clone(),
        evaluation_time_ms: None,
        object_roots: vec!["objects".to_owned()],
    }
}

fn retain_proof(
    archive: &mut HostedArchiveService,
    fixture: &ArchiveFixture,
    store: &mut SimArchiveStore,
    input: &ProofSetInput,
) -> ArchiveReceipt {
    match archive
        .retain_proof_set(
            fixture.client,
            &request("retain-exported-proof"),
            input,
            SVC_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            store,
        )
        .unwrap()
    {
        HostOutcome::Accepted(receipt) => receipt,
        other => panic!("expected archive acceptance, got {other:?}"),
    }
}

struct RetainedExport {
    artifact: ExportArtifact,
    input: ProofSetInput,
    receipt: ArchiveReceipt,
    trust_anchors: Vec<(String, Vec<u8>)>,
    original_verify_stdout: Vec<u8>,
}

fn retain_and_export() -> RetainedExport {
    let fixture = archive_fixture();
    let produced = produce_real_proof();
    let input = proof_input(&fixture.alpha, &produced);
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let receipt = retain_proof(&mut archive, &fixture, &mut store, &input);
    let selected = BTreeSet::from([receipt.proof_id]);
    let created = archive
        .create_export(
            fixture.client,
            &request("export-retained-proof"),
            &fixture.alpha,
            &selected,
            SVC_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(artifact) = created else {
        panic!("expected export acceptance, got {created:?}");
    };
    RetainedExport {
        artifact,
        input,
        receipt,
        trust_anchors: produced.trust_anchors,
        original_verify_stdout: produced.original_verify_stdout,
    }
}

pub(crate) fn materialize_export(artifact: &ExportArtifact, directory: &Path) {
    let decoded = decode_export_package(&artifact.bytes).unwrap();
    assert_eq!(decoded.proof_sets.len(), 1);
    for object in &decoded.proof_sets[0].objects {
        let path = directory.join(&object.name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &object.bytes).unwrap();
    }
}

pub(crate) fn inventory_mismatches(artifact: &ExportArtifact, directory: &Path) -> Vec<String> {
    let decoded = decode_export_package(&artifact.bytes).unwrap();
    let mut mismatches = Vec::new();
    for object in &decoded.proof_sets[0].objects {
        let path = directory.join(&object.name);
        match fs::read(&path) {
            Ok(bytes) if bytes == object.bytes && sha384(&bytes) == object.object_id => {}
            _ => mismatches.push(object.name.clone()),
        }
    }
    mismatches
}

pub(crate) fn snapshot(directory: &Path) -> BTreeMap<String, Option<(u64, [u8; 48])>> {
    fn collect(directory: &Path, base: &Path, out: &mut BTreeMap<String, Option<(u64, [u8; 48])>>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let relative = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if path.is_dir() {
                out.insert(format!("{relative}/"), None);
                collect(&path, base, out);
            } else {
                let bytes = fs::read(&path).unwrap();
                out.insert(relative, Some((bytes.len() as u64, sha384(&bytes))));
            }
        }
    }
    let mut out = BTreeMap::new();
    collect(directory, directory, &mut out);
    out
}

pub(crate) fn verify_in(directory: &Path, object_root: bool, trust_anchor: &Path) -> Output {
    let mut command = Command::new(ord_binary());
    command
        .args(["proof", "verify", "change.ocp"])
        .arg("--trust-anchor")
        .arg(trust_anchor)
        .current_dir(directory)
        .env_remove("PQVCS_KEY_DIR")
        .env_remove("PQVCS_SIGN_KEY_DIR")
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY");
    if object_root {
        command.args(["--object-root", "objects"]);
    }
    command.arg("--json").output().unwrap()
}

fn set_proof_bytes(
    envelope: &mut pqvcs_server_core::change_proof::ProofEnvelope,
    kind: RecordKind,
    field_id: u64,
    bytes: Vec<u8>,
) {
    let field = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == kind)
        .and_then(|record| record.fields.iter_mut().find(|field| field.id == field_id))
        .unwrap();
    field.value = PccValue::Bytes(bytes);
}

fn mutated_embedded_evidence(proof_bytes: &[u8], kind: RecordKind, field_id: u64) -> Vec<u8> {
    let mut envelope = decode_change_proof(proof_bytes).unwrap();
    let mut bytes = envelope
        .record(kind)
        .and_then(|record| record.bytes(field_id))
        .unwrap()
        .to_vec();
    bytes[0] ^= 1;
    set_proof_bytes(&mut envelope, kind, field_id, bytes);
    let provisional = encode_change_proof(&envelope).unwrap();
    let transport_digest = decode_change_proof(&provisional).unwrap().transport_digest;
    set_proof_bytes(
        &mut envelope,
        RecordKind::Result,
        6,
        transport_digest.to_vec(),
    );
    encode_change_proof(&envelope).unwrap()
}

#[test]
fn m6_export_positive_replays_frozen_export_disconnected_without_writes() {
    let retained = retain_and_export();
    assert_eq!(retained.input.object_roots, vec!["objects".to_owned()]);
    assert_eq!(
        retained.artifact.receipt.proof_ids,
        vec![retained.receipt.proof_id]
    );
    let decoded = decode_export_package(&retained.artifact.bytes).unwrap();
    let proof_set = &decoded.proof_sets[0];
    assert_eq!(proof_set.proof_id, retained.receipt.proof_id);
    assert!(proof_set
        .objects
        .iter()
        .any(|object| object.kind == ArchiveObjectKind::Proof && object.name == "change.ocp"));
    assert!(proof_set
        .objects
        .iter()
        .any(|object| object.kind == ArchiveObjectKind::Policy));
    assert!(proof_set
        .objects
        .iter()
        .any(|object| object.kind == ArchiveObjectKind::WitnessEvidence));
    assert!(proof_set
        .objects
        .iter()
        .any(|object| object.kind == ArchiveObjectKind::Dependency));

    let replay = TestDir::new("positive-replay");
    let anchors = TestDir::new("positive-trust-anchors");
    materialize_trust_anchors(&retained.trust_anchors, anchors.path());
    materialize_export(&retained.artifact, replay.path());
    assert!(inventory_mismatches(&retained.artifact, replay.path()).is_empty());
    make_read_only(replay.path());
    let before = snapshot(replay.path());
    let self_contained = verify_in(replay.path(), false, anchors.path());
    assert!(
        self_contained.status.success(),
        "self-contained verifier failed: {}{}",
        String::from_utf8_lossy(&self_contained.stdout),
        String::from_utf8_lossy(&self_contained.stderr)
    );
    let with_objects = verify_in(replay.path(), true, anchors.path());
    assert!(
        with_objects.status.success(),
        "object-root verifier failed: {}{}",
        String::from_utf8_lossy(&with_objects.stdout),
        String::from_utf8_lossy(&with_objects.stderr)
    );
    assert_eq!(self_contained.status.code(), with_objects.status.code());
    assert_eq!(with_objects.status.code(), Some(0));
    assert_eq!(self_contained.stdout, with_objects.stdout);
    assert_eq!(with_objects.stdout, retained.original_verify_stdout);
    let json: serde_json::Value = serde_json::from_slice(&with_objects.stdout).unwrap();
    assert_eq!(json["schema"], "pqvcs/proof-verify-result/v1");
    assert_eq!(json["accepted"], true);
    assert_eq!(json["code"], "OK");
    assert_eq!(snapshot(replay.path()), before);
}

#[test]
fn m6_export_missing_or_mutated_object_is_incomplete_in_disconnected_replay() {
    for mutate in [false, true] {
        let retained = retain_and_export();
        let replay = TestDir::new(if mutate {
            "mutated-object-replay"
        } else {
            "missing-object-replay"
        });
        materialize_export(&retained.artifact, replay.path());
        let objects = replay.path().join("objects");
        let victim = fs::read_dir(&objects)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        if mutate {
            let mut bytes = fs::read(&victim).unwrap();
            bytes[0] ^= 1;
            fs::write(&victim, bytes).unwrap();
        } else {
            fs::remove_file(&victim).unwrap();
        }
        assert_eq!(
            inventory_mismatches(&retained.artifact, replay.path()).len(),
            1,
            "inventory comparison must identify exactly the missing or mutated entry"
        );
        let victim_hex = victim.file_name().unwrap().to_string_lossy().into_owned();
        let anchors = TestDir::new("object-replay-trust-anchors");
        materialize_trust_anchors(&retained.trust_anchors, anchors.path());
        let output = verify_in(replay.path(), true, anchors.path());
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected incomplete exit 2: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("pqvcs/proof-incomplete/v1"), "{text}");
        assert!(text.contains("\"accepted\":false"), "{text}");
        assert!(
            text.contains("ERR_PCC_MISSING_OBJECT"),
            "incomplete output must carry ERR_PCC_MISSING_OBJECT: {text}"
        );
        assert!(
            text.contains(&victim_hex),
            "missing dependencies must name the missing object {victim_hex}: {text}"
        );
    }
}

#[test]
fn m6_export_mutated_embedded_policy_or_witness_evidence_is_refused() {
    for (kind, field_id, expected_code) in [
        (RecordKind::Policy, 4, "ERR_PCC_POLICY_MISMATCH"),
        (RecordKind::Publication, 8, "ERR_PCC_PUBLICATION_MISMATCH"),
    ] {
        let retained = retain_and_export();
        let replay = TestDir::new("mutated-evidence-replay");
        materialize_export(&retained.artifact, replay.path());
        let original = retained.input.proof_bytes;
        let mutated = mutated_embedded_evidence(&original, kind, field_id);
        fs::write(replay.path().join("change.ocp"), mutated).unwrap();
        let anchors = TestDir::new("mutated-evidence-trust-anchors");
        materialize_trust_anchors(&retained.trust_anchors, anchors.path());
        let output = verify_in(replay.path(), true, anchors.path());
        assert_eq!(
            output.status.code(),
            Some(1),
            "expected refusal exit 1: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("pqvcs/proof-refusal/v1"), "{text}");
        assert!(text.contains(expected_code), "{text}");
        assert!(text.contains("\"accepted\":false"), "{text}");
    }
}

#[test]
fn m6_export_refuses_incomplete_inventory_and_unsafe_portable_names_before_storage() {
    let fixture = archive_fixture();
    let produced = produce_real_proof();

    let mut missing = proof_input(&fixture.alpha, &produced);
    let index = missing
        .objects
        .iter()
        .position(|object| object.kind == ArchiveObjectKind::Dependency)
        .unwrap();
    missing.objects.remove(index);
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let error = archive
        .retain_proof_set(
            fixture.client,
            &request("incomplete-inventory"),
            &missing,
            SVC_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap_err();
    assert!(matches!(error, HostedArchiveError::ProofIncomplete));
    assert_eq!(store.counts().stage, 0);

    let overlong_segment = format!("objects/{}.bin", "x".repeat(256));
    for (case, unsafe_name) in [
        ("escape", "../outside.bin".to_owned()),
        ("absolute", "/absolute.bin".to_owned()),
        ("empty-segment", "objects//double.bin".to_owned()),
        ("dot-segment", "objects/./dot.bin".to_owned()),
        ("dotdot-segment", "objects/../dotdot.bin".to_owned()),
        ("overlong-segment", overlong_segment),
    ] {
        let mut unsafe_input = proof_input(&fixture.alpha, &produced);
        let index = unsafe_input
            .objects
            .iter()
            .position(|object| object.kind == ArchiveObjectKind::Dependency)
            .unwrap();
        unsafe_input.objects[index].name = unsafe_name;
        unsafe_input
            .objects
            .sort_by(|left, right| left.name.cmp(&right.name));
        let error = archive
            .retain_proof_set(
                fixture.client,
                &request(&format!("unsafe-name-{case}")),
                &unsafe_input,
                SVC_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap_err();
        assert!(
            matches!(error, HostedArchiveError::MalformedInput(_)),
            "unsafe name case {case} must be malformed input, got {error:?}"
        );
    }

    for (case, duplicate_name) in [
        ("duplicate-proof-name", "change.ocp".to_owned()),
        ("case-conflicting-name", "CHANGE.OCP".to_owned()),
    ] {
        let mut duplicate_input = proof_input(&fixture.alpha, &produced);
        let index = duplicate_input
            .objects
            .iter()
            .position(|object| object.kind == ArchiveObjectKind::Dependency)
            .unwrap();
        duplicate_input.objects[index].name = duplicate_name;
        duplicate_input
            .objects
            .sort_by(|left, right| left.name.cmp(&right.name));
        let error = archive
            .retain_proof_set(
                fixture.client,
                &request(&format!("duplicate-name-{case}")),
                &duplicate_input,
                SVC_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap_err();
        assert!(
            matches!(error, HostedArchiveError::MalformedInput(_)),
            "duplicate name case {case} must be malformed input, got {error:?}"
        );
    }
    assert_eq!(store.counts().stage, 0);
}

#[test]
fn m6_export_refuses_oversized_selection_before_freeze() {
    let fixture = archive_fixture();
    let mut archive = HostedArchiveService::new();
    let mut selected = BTreeSet::new();
    for index in 0..33_u8 {
        let mut proof_id = [0_u8; 48];
        proof_id[0] = index;
        selected.insert(proof_id);
    }
    let error = archive
        .create_export(
            fixture.client,
            &request("export-oversized-selection"),
            &fixture.alpha,
            &selected,
            SVC_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
        )
        .unwrap_err();
    assert!(
        matches!(error, HostedArchiveError::ResourceLimit(_)),
        "33 selected proofs must hit the resource limit before any lookup, got {error:?}"
    );
}

#[test]
fn m6_export_cancellation_cutoff_is_inclusive_then_denies_late_export() {
    let fixture = archive_fixture();
    let produced = produce_real_proof();
    let input = proof_input(&fixture.alpha, &produced);
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let receipt = retain_proof(&mut archive, &fixture, &mut store, &input);
    let cancelled = archive
        .cancel_service(
            fixture.admin,
            &fixture.alpha,
            SVC_CANCEL_MS,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancellation) = cancelled else {
        panic!("expected cancellation acceptance, got {cancelled:?}");
    };
    assert_eq!(
        cancellation.export_cutoff_ms,
        SVC_CANCEL_MS + FIXTURE_CANCELLATION_EXPORT_MS
    );

    let selected = BTreeSet::from([receipt.proof_id]);
    let at_cutoff = archive
        .create_export(
            fixture.client,
            &request("export-at-cutoff"),
            &fixture.alpha,
            &selected,
            cancellation.export_cutoff_ms,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(at_cutoff, HostOutcome::Accepted(_)));
    let download_at_cutoff = archive.download_export(
        fixture.client,
        &fixture.alpha,
        &request("export-at-cutoff"),
        cancellation.export_cutoff_ms,
        &fixture.scopes,
    );
    assert!(matches!(download_at_cutoff, HostOutcome::InertRetry(_)));

    let late = archive
        .create_export(
            fixture.client,
            &request("export-after-cutoff"),
            &fixture.alpha,
            &selected,
            cancellation.export_cutoff_ms + 1,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(late, HostOutcome::DenyScope));
    let late_download = archive.download_export(
        fixture.client,
        &fixture.alpha,
        &request("export-at-cutoff"),
        cancellation.export_cutoff_ms + 1,
        &fixture.scopes,
    );
    assert!(matches!(late_download, HostOutcome::DenyScope));
}
