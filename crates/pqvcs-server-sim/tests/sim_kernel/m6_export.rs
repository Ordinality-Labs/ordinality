//! M6-3.1 frozen export extraction and disconnected proof replay scenarios.
//!
//! The positive replay uses a proof produced by the real `ord proof create`
//! command in a disposable repository, retains and exports it through the
//! sans-I/O hosted archive reducer, then verifies the extracted bytes in fresh
//! `ord proof verify` subprocesses. Every timestamp is synthetic logical service
//! time; no test sleeps or uses wall-clock evidence time.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};

use crate::common::m6_signed_proof::{
    load_repo_signer_keys, scope_from_proof, trust_anchors_from_signer_keys,
};
use pqvcs_server_hosted::hosted_archive::{
    decode_export_package, ArchiveObjectInput, ArchiveObjectKind, ArchiveReceipt, ExportArtifact,
    HostedArchiveError, HostedArchiveService, ProofSetInput,
};
use pqvcs_server_hosted::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs::change_proof::{
    decode as decode_change_proof, encode as encode_change_proof, object_closure_roots, sha384,
    PccValue, ProofTrustAnchors, RecordKind,
};
use pqvcs_server_proofs::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};
use pqvcs_server_sim::SimArchiveStore;
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedScope, RetentionTerms, TransferChoices,
    TransferKind,
};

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

fn unhex_bytes(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn unhex_digest(text: &str) -> Option<[u8; 48]> {
    unhex_bytes(text)?.try_into().ok()
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn target_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR").filter(|value| !value.is_empty()) {
        return PathBuf::from(dir);
    }
    workspace_root().join("target")
}

fn target_tmp_dir() -> PathBuf {
    target_dir().join("tmp")
}

fn m6_cache_dir() -> PathBuf {
    target_tmp_dir().join("m6-cache")
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("cache");
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}-{seq}", std::process::id()));
    let write_result = (|| -> std::io::Result<()> {
        fs::write(&tmp_path, bytes)?;
        match fs::rename(&tmp_path, path) {
            Ok(()) => Ok(()),
            Err(err) if cfg!(windows) && err.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(path);
                fs::rename(&tmp_path, path)
            }
            Err(err) => Err(err),
        }
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

fn target_debug() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    for ancestor in exe.ancestors().skip(1) {
        if ancestor.file_name().is_some_and(|name| name == "debug") {
            return ancestor.to_path_buf();
        }
    }
    target_dir().join("debug")
}

pub(crate) fn ord_binary() -> PathBuf {
    static BUILD_MUTEX: Mutex<()> = Mutex::new(());

    if let Some(path) =
        std::env::var_os("NEXTEST_BIN_EXE_ord").or_else(|| std::env::var_os("CARGO_BIN_EXE_ord"))
    {
        return PathBuf::from(path);
    }
    let binary = target_debug().join(if cfg!(windows) { "ord.exe" } else { "ord" });
    if !binary.is_file() {
        let _in_process_guard = BUILD_MUTEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let tmp_dir = target_tmp_dir();
        fs::create_dir_all(&tmp_dir).unwrap();
        let lock_path = tmp_dir.join("ord-build.lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap_or_else(|error| {
                panic!(
                    "failed to open ord build lock {}: {error}",
                    lock_path.display()
                )
            });
        lock_file.lock().unwrap_or_else(|error| {
            panic!(
                "failed to acquire ord build lock {}: {error}",
                lock_path.display()
            )
        });
        if !binary.is_file() {
            let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
            let status = Command::new(cargo)
                .args(["build", "--locked", "-p", "pqvcs-cli"])
                .current_dir(workspace_root())
                .status()
                .unwrap();
            assert!(status.success(), "cargo build -p pqvcs-cli failed");
        }
        let _ = lock_file.unlock();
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
    pub(crate) trust_anchors: ProofTrustAnchors,
    pub(crate) original_verify_stdout: Vec<u8>,
    pub(crate) create_stdout: Vec<u8>,
    pub(crate) stderr_bytes: Vec<u8>,
    pub(crate) ord_invocations: usize,
}

fn ord_in(work: &Path, keys: &Path, sign_keys: &Path, args: &[&str]) -> Output {
    crate::common::hosted::ord_in(&ord_binary(), work, keys, sign_keys, args)
}

use crate::common::hosted::{python_executable, run_git, scope};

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
            .join(".ord/objects/sha384")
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

const PRODUCED_PROOF_CACHE_VERSION: u32 = 1;

type SignerKeyPairs = Vec<(Vec<u8>, Vec<u8>)>;

fn produce_real_proof_with_signer_keys() -> (ProducedProof, SignerKeyPairs) {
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
    run_git(&work, &["init", "--quiet", "--template=", "-b", "main"]);
    run_git(&work, &["config", "user.name", "Ordinality M6 Export"]);
    run_git(&work, &["config", "user.email", "m6-export@ord.invalid"]);
    let init = ord_in(&work, &keys, &sign_keys, &["init", "--git"]);
    assert!(
        init.status.success(),
        "ord init --git failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(work.join("change.txt"), b"retained replay object\n").unwrap();
    let create = ord_in(&work, &keys, &sign_keys, &["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "ord proof create failed: {}{}",
        String::from_utf8_lossy(&create.stdout),
        String::from_utf8_lossy(&create.stderr)
    );
    let proof_relative = proof_path(&create.stdout);
    let proof_bytes = fs::read(work.join(&proof_relative)).unwrap();
    let original_verify = ord_in(
        &work,
        &keys,
        &sign_keys,
        &["proof", "verify", &proof_relative, "--json"],
    );
    assert!(
        original_verify.status.success(),
        "original ord proof verify failed: {}{}",
        String::from_utf8_lossy(&original_verify.stdout),
        String::from_utf8_lossy(&original_verify.stderr)
    );
    let objects = archive_objects_for_proof(&work, &proof_bytes);
    let signer_keys = load_repo_signer_keys(&work);
    let trust_anchors = trust_anchors_from_signer_keys(&signer_keys, true).expect("trust anchors");
    let mut stderr_bytes = init.stderr;
    stderr_bytes.extend_from_slice(&create.stderr);
    stderr_bytes.extend_from_slice(&original_verify.stderr);
    (
        ProducedProof {
            proof_bytes,
            objects,
            trust_anchors,
            original_verify_stdout: original_verify.stdout,
            create_stdout: create.stdout,
            stderr_bytes,
            ord_invocations: 3,
        },
        signer_keys,
    )
}

fn produced_proof_cache_path(cache_dir: &Path, ord_sha384_hex: &str) -> PathBuf {
    cache_dir.join(format!(
        "produced-proof-v{PRODUCED_PROOF_CACHE_VERSION}-{ord_sha384_hex}.json"
    ))
}

fn serialize_produced_proof_cache(
    ord_sha384_hex: &str,
    produced: &ProducedProof,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let objects = produced
        .objects
        .iter()
        .map(|object| {
            serde_json::json!({
                "name": object.name,
                "kind": object.kind.code(),
                "class": object.class.code(),
                "object_id": hex_bytes(&object.object_id),
                "bytes": hex_bytes(&object.bytes),
                "in_declared_closure": object.in_declared_closure,
            })
        })
        .collect::<Vec<_>>();
    let keys = signer_keys
        .iter()
        .map(|(alg, encoded)| {
            serde_json::json!({
                "alg": hex_bytes(alg),
                "public_key": hex_bytes(encoded),
            })
        })
        .collect::<Vec<_>>();
    serde_json::to_vec(&serde_json::json!({
        "version": PRODUCED_PROOF_CACHE_VERSION,
        "ord_sha384": ord_sha384_hex,
        "proof_bytes": hex_bytes(&produced.proof_bytes),
        "objects": objects,
        "signer_keys": keys,
        "original_verify_stdout": hex_bytes(&produced.original_verify_stdout),
        "create_stdout": hex_bytes(&produced.create_stdout),
        "stderr_bytes": hex_bytes(&produced.stderr_bytes),
        "ord_invocations": produced.ord_invocations,
    }))
    .unwrap()
}

fn deserialize_produced_proof_cache(
    bytes: &[u8],
    expected_ord_sha384_hex: &str,
) -> Option<ProducedProof> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let version = value.get("version")?.as_u64()?;
    if version != u64::from(PRODUCED_PROOF_CACHE_VERSION) {
        return None;
    }
    if value.get("ord_sha384")?.as_str()? != expected_ord_sha384_hex {
        return None;
    }
    let proof_bytes = unhex_bytes(value.get("proof_bytes")?.as_str()?)?;
    let raw_objects = value.get("objects")?.as_array()?;
    let mut objects = Vec::with_capacity(raw_objects.len());
    for entry in raw_objects {
        let name = entry.get("name")?.as_str()?.to_owned();
        let kind = ArchiveObjectKind::from_code(entry.get("kind")?.as_u64()?)?;
        let class = EvidenceClass::from_code(entry.get("class")?.as_u64()?, 0).ok()?;
        let object_id = unhex_digest(entry.get("object_id")?.as_str()?)?;
        let bytes = unhex_bytes(entry.get("bytes")?.as_str()?)?;
        if sha384(&bytes) != object_id {
            return None;
        }
        let in_declared_closure = entry.get("in_declared_closure")?.as_bool()?;
        objects.push(ArchiveObjectInput {
            name,
            kind,
            class,
            object_id,
            bytes,
            in_declared_closure,
        });
    }
    let raw_keys = value.get("signer_keys")?.as_array()?;
    let mut signer_keys = Vec::with_capacity(raw_keys.len());
    for entry in raw_keys {
        let alg = unhex_bytes(entry.get("alg")?.as_str()?)?;
        let public_key = unhex_bytes(entry.get("public_key")?.as_str()?)?;
        signer_keys.push((alg, public_key));
    }
    let trust_anchors = trust_anchors_from_signer_keys(&signer_keys, true)?;
    let original_verify_stdout = unhex_bytes(value.get("original_verify_stdout")?.as_str()?)?;
    let create_stdout = unhex_bytes(value.get("create_stdout")?.as_str()?)?;
    let stderr_bytes = unhex_bytes(value.get("stderr_bytes")?.as_str()?)?;
    let ord_invocations = usize::try_from(value.get("ord_invocations")?.as_u64()?).ok()?;
    Some(ProducedProof {
        proof_bytes,
        objects,
        trust_anchors,
        original_verify_stdout,
        create_stdout,
        stderr_bytes,
        ord_invocations,
    })
}

fn load_or_produce_real_proof_in<F>(
    cache_dir: &Path,
    ord_sha384_hex: &str,
    produce: F,
) -> ProducedProof
where
    F: FnOnce() -> (ProducedProof, SignerKeyPairs),
{
    let cache_path = produced_proof_cache_path(cache_dir, ord_sha384_hex);
    if let Ok(bytes) = fs::read(&cache_path) {
        if let Some(cached) = deserialize_produced_proof_cache(&bytes, ord_sha384_hex) {
            return cached;
        }
    }
    let (produced, signer_keys) = produce();
    let encoded = serialize_produced_proof_cache(ord_sha384_hex, &produced, &signer_keys);
    let _ = atomic_write_file(&cache_path, &encoded);
    produced
}

fn file_fingerprint(path: &Path) -> std::io::Result<serde_json::Value> {
    let meta = fs::metadata(path)?;
    let modified = meta
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok());
    let mtime_secs = modified.map(|d| d.as_secs());
    let mtime_nanos = modified.map(|d| d.subsec_nanos());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(serde_json::json!({
            "path": path.to_string_lossy(),
            "len": meta.len(),
            "mtime_secs": mtime_secs,
            "mtime_nanos": mtime_nanos,
            "dev": meta.dev(),
            "ino": meta.ino(),
            "ctime": meta.ctime(),
            "ctime_nsec": meta.ctime_nsec(),
        }))
    }
    #[cfg(not(unix))]
    {
        Ok(serde_json::json!({
            "path": path.to_string_lossy(),
            "len": meta.len(),
            "mtime_secs": mtime_secs,
            "mtime_nanos": mtime_nanos,
        }))
    }
}

fn ord_binary_sha384_hex_in(cache_dir: &Path, binary: &Path) -> String {
    let fingerprint = file_fingerprint(binary).ok();
    let sidecar_path = cache_dir.join(format!(
        "ord-binary-digest-v{PRODUCED_PROOF_CACHE_VERSION}.json"
    ));
    if let (Some(expected_fp), Ok(bytes)) = (&fingerprint, fs::read(&sidecar_path)) {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
            if value.get("version").and_then(serde_json::Value::as_u64)
                == Some(u64::from(PRODUCED_PROOF_CACHE_VERSION))
                && value.get("fingerprint") == Some(expected_fp)
            {
                if let Some(digest) = value.get("sha384").and_then(serde_json::Value::as_str) {
                    if unhex_digest(digest).is_some() {
                        return digest.to_owned();
                    }
                }
            }
        }
    }
    let bytes = fs::read(binary)
        .unwrap_or_else(|error| panic!("failed to read ord binary {}: {error}", binary.display()));
    let digest = hex_bytes(&sha384(&bytes));
    if let Some(fp) = fingerprint {
        let encoded = serde_json::to_vec(&serde_json::json!({
            "version": PRODUCED_PROOF_CACHE_VERSION,
            "fingerprint": fp,
            "sha384": digest,
        }))
        .unwrap();
        let _ = atomic_write_file(&sidecar_path, &encoded);
    }
    digest
}

fn ord_binary_sha384_hex() -> String {
    let binary = ord_binary();
    ord_binary_sha384_hex_in(&m6_cache_dir(), &binary)
}

pub(crate) fn cached_real_proof() -> &'static ProducedProof {
    static PROOF: LazyLock<ProducedProof> = LazyLock::new(|| {
        let ord_digest = ord_binary_sha384_hex();
        load_or_produce_real_proof_in(
            &m6_cache_dir(),
            &ord_digest,
            produce_real_proof_with_signer_keys,
        )
    });
    &PROOF
}

fn digest(fill: u8) -> [u8; 48] {
    [fill; 48]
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

fn archive_fixture_for(produced: Option<&ProducedProof>) -> ArchiveFixture {
    let alpha = match produced {
        Some(produced) => scope_from_proof([1; 16], &produced.proof_bytes),
        None => scope(1, 2),
    };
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
    if let Some(produced) = produced {
        scopes
            .set_proof_trust_anchors(&alpha, produced.trust_anchors.clone())
            .unwrap();
    }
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
        target: scope.target.clone(),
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
    original_verify_stdout: Vec<u8>,
}

fn retain_and_export() -> RetainedExport {
    let produced = cached_real_proof();
    let fixture = archive_fixture_for(Some(produced));
    let input = proof_input(&fixture.alpha, produced);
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
            &mut store,
        )
        .unwrap();
    let HostOutcome::Accepted(artifact) = created else {
        panic!("expected export acceptance, got {created:?}");
    };
    RetainedExport {
        artifact,
        input,
        receipt,
        original_verify_stdout: produced.original_verify_stdout.clone(),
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

pub(crate) fn executable_on_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|directory| directory.join(name))
        .find(|candidate| candidate.is_file())
}

pub(crate) fn offline_runner_setting() -> Option<String> {
    std::env::var("ORD_M6_OFFLINE_RUNNER")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            std::env::var("ORD_M5_OFFLINE_RUNNER")
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
}

fn split_windows_command_line(command_line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut in_quotes = false;
    let mut pending_backslashes = 0usize;
    for char in command_line.chars() {
        if char == '\\' {
            pending_backslashes += 1;
            continue;
        }
        if char == '"' {
            for _ in 0..pending_backslashes / 2 {
                current.push('\\');
            }
            if pending_backslashes % 2 == 1 {
                current.push('"');
            } else {
                in_quotes = !in_quotes;
            }
            started = true;
            pending_backslashes = 0;
            continue;
        }
        if pending_backslashes != 0 {
            for _ in 0..pending_backslashes {
                current.push('\\');
            }
            pending_backslashes = 0;
        }
        if matches!(char, ' ' | '\t') && !in_quotes {
            if started || !current.is_empty() {
                args.push(std::mem::take(&mut current));
                started = false;
            }
            continue;
        }
        current.push(char);
        started = true;
    }
    if pending_backslashes != 0 {
        for _ in 0..pending_backslashes {
            current.push('\\');
        }
    }
    if started || !current.is_empty() {
        args.push(current);
    }
    args
}

fn split_posix_command_line(command_line: &str) -> Vec<String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Quote {
        None,
        Single,
        Double,
    }

    let mut args = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut quote = Quote::None;
    let mut chars = command_line.chars();
    while let Some(char) = chars.next() {
        match quote {
            Quote::Single => {
                if char == '\'' {
                    quote = Quote::None;
                } else {
                    current.push(char);
                }
                started = true;
            }
            Quote::Double => {
                if char == '"' {
                    quote = Quote::None;
                } else if char == '\\' {
                    match chars.next() {
                        Some(next @ ('"' | '\\' | '$' | '`')) => current.push(next),
                        Some(next) => {
                            current.push('\\');
                            current.push(next);
                        }
                        None => {
                            panic!("ERR_M6_OFFLINE_RUNNER: unterminated escape in offline runner")
                        }
                    }
                } else {
                    current.push(char);
                }
                started = true;
            }
            Quote::None => {
                if char.is_whitespace() {
                    if started {
                        args.push(std::mem::take(&mut current));
                        started = false;
                    }
                } else if char == '\'' {
                    quote = Quote::Single;
                    started = true;
                } else if char == '"' {
                    quote = Quote::Double;
                    started = true;
                } else if char == '\\' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                        started = true;
                    } else {
                        panic!("ERR_M6_OFFLINE_RUNNER: unterminated escape in offline runner");
                    }
                } else {
                    current.push(char);
                    started = true;
                }
            }
        }
    }
    if quote != Quote::None {
        panic!("ERR_M6_OFFLINE_RUNNER: unterminated quote in offline runner");
    }
    if started {
        args.push(current);
    }
    args
}

fn split_offline_runner(command_line: &str) -> Vec<String> {
    if cfg!(windows) {
        split_windows_command_line(command_line)
    } else {
        split_posix_command_line(command_line)
    }
}

const LINUX_READ_ONLY_BOOTSTRAP: &str = r#"
import os
import subprocess
import sys

if len(sys.argv) < 4 or sys.argv[2] != "--":
    sys.exit(64)
mount_program = sys.argv[1]
child_command = sys.argv[3:]
if not child_command:
    sys.exit(64)
root = os.getcwd()

def mount(args):
    proc = subprocess.run([mount_program, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        sys.exit(70)

mount(["--make-rprivate", "/"])
mount(["--bind", root, root])
mount(["-o", "remount,bind,ro", root])
os.chdir(root)
os.execvp(child_command[0], child_command)
"#;

type LinuxUnshareCandidate = Option<(Vec<String>, &'static str)>;

fn probe_linux_unshare_candidate() -> LinuxUnshareCandidate {
    let unshare = executable_on_path("unshare")?;
    let mount = executable_on_path("mount")?;
    for (label, namespace_args) in [
        (
            "linux-unshare-user-net",
            vec!["--user", "--map-root-user", "--net", "--mount"],
        ),
        ("linux-unshare-net", vec!["--net", "--mount"]),
    ] {
        let bootstrap = [
            python_executable(),
            "-c".to_owned(),
            LINUX_READ_ONLY_BOOTSTRAP.to_owned(),
            mount.to_string_lossy().into_owned(),
            "--".to_owned(),
        ];
        let probe = Command::new(&unshare)
            .args(&namespace_args)
            .args(&bootstrap)
            .arg(python_executable())
            .arg("-c")
            .arg("pass")
            .output();
        if probe.is_ok_and(|output| output.status.success()) {
            let mut prefix = vec![unshare.to_string_lossy().into_owned()];
            prefix.extend(namespace_args.into_iter().map(str::to_owned));
            prefix.extend(bootstrap);
            return Some((prefix, label));
        }
    }
    None
}

const LINUX_UNSHARE_CACHE_VERSION: u32 = 1;

fn resolve_executable_path(program: &str) -> String {
    let path = Path::new(program);
    if path.components().count() > 1 || path.is_absolute() {
        program.to_owned()
    } else {
        executable_on_path(program)
            .map(|resolved| resolved.to_string_lossy().into_owned())
            .unwrap_or_else(|| program.to_owned())
    }
}

fn linux_unshare_cache_key_for(
    unshare: Option<&Path>,
    mount: Option<&Path>,
    python: &str,
    python_resolved: &str,
    bootstrap_sha384_hex: &str,
) -> String {
    let key_payload = serde_json::to_vec(&serde_json::json!({
        "version": LINUX_UNSHARE_CACHE_VERSION,
        "unshare": unshare.map(|path| path.to_string_lossy().into_owned()),
        "mount": mount.map(|path| path.to_string_lossy().into_owned()),
        "python": python,
        "python_resolved": python_resolved,
        "bootstrap_sha384": bootstrap_sha384_hex,
    }))
    .unwrap();
    hex_bytes(&sha384(&key_payload))
}

fn current_linux_unshare_cache_key() -> String {
    let unshare = executable_on_path("unshare");
    let mount = executable_on_path("mount");
    let python = python_executable();
    let python_resolved = resolve_executable_path(&python);
    let bootstrap_sha384_hex = hex_bytes(&sha384(LINUX_READ_ONLY_BOOTSTRAP.as_bytes()));
    linux_unshare_cache_key_for(
        unshare.as_deref(),
        mount.as_deref(),
        &python,
        &python_resolved,
        &bootstrap_sha384_hex,
    )
}

fn linux_unshare_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "linux-unshare-v{LINUX_UNSHARE_CACHE_VERSION}-{cache_key}.json"
    ))
}

fn static_linux_unshare_label(label: &str) -> Option<&'static str> {
    match label {
        "linux-unshare-user-net" => Some("linux-unshare-user-net"),
        "linux-unshare-net" => Some("linux-unshare-net"),
        _ => None,
    }
}

fn serialize_linux_unshare_cache(cache_key: &str, candidate: &LinuxUnshareCandidate) -> Vec<u8> {
    let candidate_json = match candidate {
        Some((prefix, label)) => serde_json::json!({
            "prefix": prefix,
            "label": label,
        }),
        None => serde_json::Value::Null,
    };
    serde_json::to_vec(&serde_json::json!({
        "version": LINUX_UNSHARE_CACHE_VERSION,
        "cache_key": cache_key,
        "candidate": candidate_json,
    }))
    .unwrap()
}

fn deserialize_linux_unshare_cache(
    bytes: &[u8],
    expected_key: &str,
) -> Option<LinuxUnshareCandidate> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let version = value.get("version")?.as_u64()?;
    if version != u64::from(LINUX_UNSHARE_CACHE_VERSION) {
        return None;
    }
    if value.get("cache_key")?.as_str()? != expected_key {
        return None;
    }
    let candidate = value.get("candidate")?;
    if candidate.is_null() {
        return Some(None);
    }
    let prefix = candidate
        .get("prefix")?
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    if prefix.is_empty() {
        return None;
    }
    let label = static_linux_unshare_label(candidate.get("label")?.as_str()?)?;
    Some(Some((prefix, label)))
}

fn load_or_probe_linux_unshare_candidate_in<F>(
    cache_dir: &Path,
    cache_key: &str,
    probe: F,
) -> LinuxUnshareCandidate
where
    F: FnOnce() -> LinuxUnshareCandidate,
{
    let cache_path = linux_unshare_cache_path(cache_dir, cache_key);
    if let Ok(bytes) = fs::read(&cache_path) {
        if let Some(cached) = deserialize_linux_unshare_cache(&bytes, cache_key) {
            return cached;
        }
    }
    let probed = probe();
    let encoded = serialize_linux_unshare_cache(cache_key, &probed);
    let _ = atomic_write_file(&cache_path, &encoded);
    probed
}

fn cached_linux_unshare_candidate_with<F>(
    cache: &OnceLock<LinuxUnshareCandidate>,
    probe: F,
) -> LinuxUnshareCandidate
where
    F: FnOnce() -> LinuxUnshareCandidate,
{
    cache.get_or_init(probe).clone()
}

fn linux_unshare_candidate() -> LinuxUnshareCandidate {
    static CACHED_CANDIDATE: OnceLock<LinuxUnshareCandidate> = OnceLock::new();
    cached_linux_unshare_candidate_with(&CACHED_CANDIDATE, || {
        let key = current_linux_unshare_cache_key();
        load_or_probe_linux_unshare_candidate_in(
            &m6_cache_dir(),
            &key,
            probe_linux_unshare_candidate,
        )
    })
}

fn resolve_offline_prefix_with<F>(
    offline_runner: Option<String>,
    is_linux: bool,
    linux_candidate: F,
) -> (Vec<String>, &'static str)
where
    F: FnOnce() -> LinuxUnshareCandidate,
{
    if let Some(runner) = offline_runner {
        let prefix = split_offline_runner(&runner);
        if prefix.is_empty() {
            panic!(
                "ERR_M6_OFFLINE_RUNNER_EMPTY: offline runner did not contain an executable command"
            );
        }
        let label = if runner.to_ascii_lowercase().contains("m7-offline.py") {
            "m7-offline-runner"
        } else {
            "caller-supplied"
        };
        (prefix, label)
    } else if is_linux {
        linux_candidate().unwrap_or_else(|| {
            panic!(
                "ERR_M6_OFFLINE_ISOLATION_UNAVAILABLE: Linux network isolation with unshare is required"
            )
        })
    } else {
        panic!(
            "ERR_M6_OFFLINE_ISOLATION_UNAVAILABLE: no strong network-isolation runner is available; set ORD_M6_OFFLINE_RUNNER"
        )
    }
}

pub(crate) fn verify_in_isolated(directory: &Path, object_root: bool) -> (Output, String, String) {
    let mut verifier_command = vec![ord_binary().to_string_lossy().into_owned()];
    verifier_command.extend(
        ["proof", "verify", "change.ocp"]
            .into_iter()
            .map(str::to_owned),
    );
    if object_root {
        verifier_command.extend(["--object-root", "objects"].into_iter().map(str::to_owned));
    }
    verifier_command.push("--json".to_owned());

    let (prefix, label) = resolve_offline_prefix_with(
        offline_runner_setting(),
        cfg!(target_os = "linux"),
        linux_unshare_candidate,
    );

    let command_display = prefix
        .iter()
        .chain(verifier_command.iter())
        .map(|part| {
            if part.chars().any(char::is_whitespace) {
                format!("\"{}\"", part.replace('"', "\\\""))
            } else {
                part.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");

    let mut command = Command::new(&prefix[0]);
    command
        .args(prefix.iter().skip(1))
        .args(&verifier_command)
        .current_dir(directory)
        .env_remove("PQVCS_KEY_DIR")
        .env_remove("PQVCS_SIGN_KEY_DIR")
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY");
    let output = command.output().unwrap_or_else(|error| {
        panic!(
            "ERR_M6_OFFLINE_ISOLATION_UNAVAILABLE: offline runner {} could not start: {error}",
            prefix[0]
        )
    });
    (output, label.to_owned(), command_display)
}

pub(crate) fn verify_in(directory: &Path, object_root: bool) -> Output {
    verify_in_isolated(directory, object_root).0
}

#[test]
fn m7_offline_runner_command_line_parsing() {
    assert_eq!(
        split_windows_command_line(r#"python "C:\tools\m7-offline.py" run"#),
        ["python", r"C:\tools\m7-offline.py", "run"]
    );
    assert_eq!(
        split_windows_command_line(r#""C:\Program Files\isolate.exe" --net"#),
        [r"C:\Program Files\isolate.exe", "--net"]
    );
    assert_eq!(
        split_posix_command_line("python3 '/opt/m7 offline.py' run"),
        ["python3", "/opt/m7 offline.py", "run"]
    );
}

#[test]
fn linux_unshare_candidate_cache_probes_once_for_some_and_none() {
    let some_cache = OnceLock::new();
    let mut some_probes = 0usize;
    let first = cached_linux_unshare_candidate_with(&some_cache, || {
        some_probes += 1;
        Some((
            vec!["/usr/bin/unshare".to_owned(), "--net".to_owned()],
            "linux-unshare-net",
        ))
    });
    let second = cached_linux_unshare_candidate_with(&some_cache, || {
        some_probes += 1;
        panic!("probe closure must not run after cache is populated");
    });
    assert_eq!(some_probes, 1);
    assert_eq!(
        first,
        Some((
            vec!["/usr/bin/unshare".to_owned(), "--net".to_owned()],
            "linux-unshare-net",
        ))
    );
    assert_eq!(second, first);

    let none_cache = OnceLock::new();
    let mut none_probes = 0usize;
    assert_eq!(
        cached_linux_unshare_candidate_with(&none_cache, || {
            none_probes += 1;
            None
        }),
        None
    );
    assert_eq!(
        cached_linux_unshare_candidate_with(&none_cache, || {
            none_probes += 1;
            panic!("failed probe result must stay cached as None");
        }),
        None
    );
    assert_eq!(none_probes, 1);
}

#[test]
fn offline_prefix_resolution_bypasses_probe_cache_for_explicit_runner() {
    let mut probe_calls = 0usize;
    let (m7_prefix, m7_label) = resolve_offline_prefix_with(
        Some("python3 /opt/m7-offline.py run".to_owned()),
        true,
        || {
            probe_calls += 1;
            None
        },
    );
    assert_eq!(m7_prefix, vec!["python3", "/opt/m7-offline.py", "run"]);
    assert_eq!(m7_label, "m7-offline-runner");

    let (custom_prefix, custom_label) =
        resolve_offline_prefix_with(Some("custom-isolate --net".to_owned()), true, || {
            probe_calls += 1;
            None
        });
    assert_eq!(custom_prefix, vec!["custom-isolate", "--net"]);
    assert_eq!(custom_label, "caller-supplied");
    assert_eq!(probe_calls, 0);
}

#[test]
fn offline_prefix_resolution_fails_closed_when_cached_linux_probe_is_none() {
    let cache = OnceLock::new();
    let probes = AtomicU64::new(0);
    for _ in 0..2 {
        let error = std::panic::catch_unwind(|| {
            resolve_offline_prefix_with(None, true, || {
                cached_linux_unshare_candidate_with(&cache, || {
                    probes.fetch_add(1, Ordering::Relaxed);
                    None
                })
            })
        })
        .expect_err("failed Linux unshare probe must fail closed");
        let message = error
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| error.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(
            message.contains("ERR_M6_OFFLINE_ISOLATION_UNAVAILABLE"),
            "unexpected panic message: {message}"
        );
    }
    assert_eq!(probes.load(Ordering::Relaxed), 1);
}

#[test]
fn linux_unshare_disk_cache_persists_some_and_none_and_recovers_from_corruption() {
    let dir = TestDir::new("linux-unshare-disk-cache");
    let key_some = linux_unshare_cache_key_for(
        Some(Path::new("/usr/bin/unshare")),
        Some(Path::new("/usr/bin/mount")),
        "python3",
        "/usr/bin/python3",
        "bootstrap-hash-a",
    );
    let key_none = linux_unshare_cache_key_for(
        Some(Path::new("/usr/bin/unshare")),
        Some(Path::new("/usr/bin/mount")),
        "python3",
        "/usr/bin/python3",
        "bootstrap-hash-b",
    );
    assert_ne!(key_some, key_none);

    let mut some_probes = 0usize;
    let expected = Some((
        vec!["/usr/bin/unshare".to_owned(), "--net".to_owned()],
        "linux-unshare-net",
    ));
    let first = load_or_probe_linux_unshare_candidate_in(dir.path(), &key_some, || {
        some_probes += 1;
        expected.clone()
    });
    assert_eq!(first, expected);
    assert_eq!(some_probes, 1);

    let second = load_or_probe_linux_unshare_candidate_in(dir.path(), &key_some, || {
        some_probes += 1;
        panic!("disk cache hit must not re-run probe");
    });
    assert_eq!(second, expected);
    assert_eq!(some_probes, 1);

    // Corrupt the cache file and verify fallback + atomic overwrite.
    let some_path = linux_unshare_cache_path(dir.path(), &key_some);
    fs::write(&some_path, b"{not valid json").unwrap();
    let recovered = load_or_probe_linux_unshare_candidate_in(dir.path(), &key_some, || {
        some_probes += 1;
        expected.clone()
    });
    assert_eq!(recovered, expected);
    assert_eq!(some_probes, 2);
    let after_recovery = load_or_probe_linux_unshare_candidate_in(dir.path(), &key_some, || {
        panic!("repaired cache file must be reused");
    });
    assert_eq!(after_recovery, expected);

    // Negative probe caching (None) persists across reads.
    let mut none_probes = 0usize;
    assert_eq!(
        load_or_probe_linux_unshare_candidate_in(dir.path(), &key_none, || {
            none_probes += 1;
            None
        }),
        None
    );
    assert_eq!(
        load_or_probe_linux_unshare_candidate_in(dir.path(), &key_none, || {
            none_probes += 1;
            panic!("negative probe must stay cached as None");
        }),
        None
    );
    assert_eq!(none_probes, 1);
}

#[test]
fn produced_proof_disk_cache_round_trips_recovers_from_corruption_and_invalidates_on_digest_change()
{
    let dir = TestDir::new("produced-proof-disk-cache");
    let digest_a = hex_bytes(&sha384(b"ord-binary-v1"));
    let digest_b = hex_bytes(&sha384(b"ord-binary-v2"));

    let mut produce_calls = 0usize;
    let first = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        produce_calls += 1;
        produce_real_proof_with_signer_keys()
    });
    assert_eq!(produce_calls, 1);

    let second = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        produce_calls += 1;
        panic!("warm ProducedProof disk cache must not re-run producer");
    });
    assert_eq!(produce_calls, 1);
    assert_eq!(second.proof_bytes, first.proof_bytes);
    assert_eq!(second.objects, first.objects);
    assert_eq!(second.original_verify_stdout, first.original_verify_stdout);
    assert_eq!(second.create_stdout, first.create_stdout);
    assert_eq!(second.stderr_bytes, first.stderr_bytes);
    assert_eq!(second.ord_invocations, first.ord_invocations);

    // Corrupt entry triggers regeneration and atomic overwrite.
    let path_a = produced_proof_cache_path(dir.path(), &digest_a);
    fs::write(&path_a, b"corrupt-cache-bytes").unwrap();
    let recovered = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        produce_calls += 1;
        produce_real_proof_with_signer_keys()
    });
    assert_eq!(produce_calls, 2);
    let reused = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        panic!("repaired ProducedProof cache entry must be reused");
    });
    assert_eq!(reused.proof_bytes, recovered.proof_bytes);

    // Different ord binary digest misses cache and writes a new entry.
    let rebuilt = load_or_produce_real_proof_in(dir.path(), &digest_b, || {
        produce_calls += 1;
        produce_real_proof_with_signer_keys()
    });
    assert_eq!(produce_calls, 3);
    assert!(!rebuilt.proof_bytes.is_empty());
    assert!(produced_proof_cache_path(dir.path(), &digest_b).is_file());

    // Verify ord_binary_sha384_hex_in caches unchanged binary and invalidates on rebuild.
    let fake_ord = dir.path().join("fake-ord");
    fs::write(&fake_ord, b"ord-v1").unwrap();
    let hash_v1 = ord_binary_sha384_hex_in(dir.path(), &fake_ord);
    assert_eq!(hash_v1, hex_bytes(&sha384(b"ord-v1")));
    assert_eq!(ord_binary_sha384_hex_in(dir.path(), &fake_ord), hash_v1);
    fs::write(&fake_ord, b"ord-v2-rebuilt").unwrap();
    let hash_v2 = ord_binary_sha384_hex_in(dir.path(), &fake_ord);
    assert_eq!(hash_v2, hex_bytes(&sha384(b"ord-v2-rebuilt")));
    assert_ne!(hash_v1, hash_v2);
}

fn set_proof_bytes(
    envelope: &mut pqvcs_server_proofs::change_proof::ProofEnvelope,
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
    materialize_export(&retained.artifact, replay.path());
    assert!(inventory_mismatches(&retained.artifact, replay.path()).is_empty());
    make_read_only(replay.path());
    let before = snapshot(replay.path());
    let self_contained = verify_in(replay.path(), false);
    assert!(
        self_contained.status.success(),
        "self-contained verifier failed: {}{}",
        String::from_utf8_lossy(&self_contained.stdout),
        String::from_utf8_lossy(&self_contained.stderr)
    );
    let with_objects = verify_in(replay.path(), true);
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
    let retained = retain_and_export();
    for mutate in [false, true] {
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
        let output = verify_in(replay.path(), true);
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
    let retained = retain_and_export();
    for (kind, field_id, expected_code) in [
        (RecordKind::Policy, 4, "ERR_PCC_POLICY_MISMATCH"),
        (RecordKind::Publication, 8, "ERR_PCC_PUBLICATION_MISMATCH"),
    ] {
        let replay = TestDir::new("mutated-evidence-replay");
        materialize_export(&retained.artifact, replay.path());
        let mutated = mutated_embedded_evidence(&retained.input.proof_bytes, kind, field_id);
        fs::write(replay.path().join("change.ocp"), mutated).unwrap();
        let output = verify_in(replay.path(), true);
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
    let produced = cached_real_proof();
    let fixture = archive_fixture_for(Some(produced));

    let mut missing = proof_input(&fixture.alpha, produced);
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
        let mut unsafe_input = proof_input(&fixture.alpha, produced);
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
        let mut duplicate_input = proof_input(&fixture.alpha, produced);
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
    let fixture = archive_fixture_for(None);
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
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
            &mut store,
        )
        .unwrap_err();
    assert!(
        matches!(error, HostedArchiveError::ResourceLimit(_)),
        "33 selected proofs must hit the resource limit before any lookup, got {error:?}"
    );
}

#[test]
fn m6_export_cancellation_preserves_frozen_export_through_inclusive_cutoff() {
    let produced = cached_real_proof();
    let fixture = archive_fixture_for(Some(produced));
    let input = proof_input(&fixture.alpha, produced);
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let receipt = retain_proof(&mut archive, &fixture, &mut store, &input);
    let selected = BTreeSet::from([receipt.proof_id]);
    let export_request = request("export-before-cancellation");
    let before_cancel = archive
        .create_export(
            fixture.client,
            &export_request,
            &fixture.alpha,
            &selected,
            SVC_CANCEL_MS - 1,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    let HostOutcome::Accepted(frozen_artifact) = before_cancel else {
        panic!("pre-cancellation export must be accepted: {before_cancel:?}");
    };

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

    let new_export_at_cutoff = archive
        .create_export(
            fixture.client,
            &request("new-export-after-cancellation"),
            &fixture.alpha,
            &selected,
            cancellation.export_cutoff_ms,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(new_export_at_cutoff, HostOutcome::DenyScope));

    let download_at_cutoff = archive.download_export(
        fixture.client,
        &fixture.alpha,
        &export_request,
        cancellation.export_cutoff_ms,
        &fixture.scopes,
        &mut store,
    );
    let HostOutcome::InertRetry(downloaded_at_cutoff) = download_at_cutoff else {
        panic!("frozen export at cutoff must download: {download_at_cutoff:?}");
    };
    assert_eq!(downloaded_at_cutoff.bytes, frozen_artifact.bytes);

    let late = archive
        .create_export(
            fixture.client,
            &request("export-after-cutoff"),
            &fixture.alpha,
            &selected,
            cancellation.export_cutoff_ms + 1,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(late, HostOutcome::DenyScope));
    let late_download = archive.download_export(
        fixture.client,
        &fixture.alpha,
        &export_request,
        cancellation.export_cutoff_ms + 1,
        &fixture.scopes,
        &mut store,
    );
    assert!(matches!(late_download, HostOutcome::DenyScope));
}
