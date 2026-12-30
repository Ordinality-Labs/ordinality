//! Cross-process disk caches for M6 test fixtures and Linux offline isolation probes.

use std::fs;
use std::path::{Path, PathBuf};

use crate::m6_export::{hex_bytes, ord_binary, workspace_root, ProducedProof};
use pqvcs_server_hosted::hosted_archive::{ArchiveObjectInput, ArchiveObjectKind};
use pqvcs_server_proofs::change_proof::{
    decode as decode_change_proof, object_closure_roots, sha384, RecordKind, W_NOT_BEFORE,
};
use pqvcs_server_proofs::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};
use pqvcs_server_sim_test_support::m6_signed_proof::trust_anchors_from_signer_keys;
use pqvcs_server_sim_test_support::m6_signed_proof_cache::{
    atomic_write_file, unhex_digest, BinaryCacheReader, BinaryCacheWriter,
};
pub(crate) use pqvcs_server_sim_test_support::m6_signed_proof_cache::{
    m6_cache_dir, SignerKeyPairs,
};
use pqvcs_wire::hosted_enrollment::EvidenceClass;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinuxIsolationMode {
    UserNetMount,
    NetMount,
}

impl LinuxIsolationMode {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::UserNetMount => "linux-unshare-user-net",
            Self::NetMount => "linux-unshare-net",
        }
    }

    pub(crate) fn from_label(label: &str) -> Option<Self> {
        match label {
            "linux-unshare-user-net" => Some(Self::UserNetMount),
            "linux-unshare-net" => Some(Self::NetMount),
            _ => None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) const fn uses_user_namespace(self) -> bool {
        matches!(self, Self::UserNetMount)
    }

    #[cfg(target_os = "linux")]
    pub(crate) const fn display_prefix(self) -> &'static str {
        match self {
            Self::UserNetMount => "pre_exec[unshare(USER|NET|NS)+ro-bind]",
            Self::NetMount => "pre_exec[unshare(NET|NS)+ro-bind]",
        }
    }
}

pub(crate) type LinuxUnshareCandidate = Option<LinuxIsolationMode>;

pub(crate) struct PilotProduction {
    pub(crate) produced: ProducedProof,
    pub(crate) positive_create: serde_json::Value,
    pub(crate) refusal: serde_json::Value,
    pub(crate) refusal_bytes: Vec<u8>,
    pub(crate) agent_wrapper_exit_code: i32,
    pub(crate) negative_exit_code: i32,
    pub(crate) verify_exit_code: i32,
}

const PRODUCED_PROOF_CACHE_VERSION: u32 = 3;
const LINUX_UNSHARE_CACHE_VERSION: u32 = 2;
const PILOT_PRODUCTION_CACHE_VERSION: u32 = 2;
const LOCAL_BASELINE_CACHE_VERSION: u32 = 2;
const PRODUCED_PROOF_CACHE_MAGIC: [u8; 4] = *b"OM6P";
const PILOT_PRODUCTION_CACHE_MAGIC: [u8; 4] = *b"OM6L";
const LOCAL_BASELINE_CACHE_MAGIC: [u8; 4] = *b"OM6B";
pub(crate) const LOCAL_BASELINE_SUMMARY_FILE: &str = "m6-local-baseline-summary.json";

pub(crate) fn warrant_eval_time(proof_bytes: &[u8]) -> Option<String> {
    let envelope = decode_change_proof(proof_bytes).ok()?;
    let warrant = envelope.record(RecordKind::Warrant)?;
    (warrant.bool(1) == Some(true)).then(|| warrant.uint(W_NOT_BEFORE))??;
    warrant.uint(W_NOT_BEFORE).map(|ms| ms.to_string())
}

pub(crate) fn evidence_object(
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
        let raw = fs::read(&store_path).unwrap_or_else(|error| {
            panic!("read closure object {}: {error}", store_path.display())
        });
        let bytes = pqvcs_kernel_store::decode_loose_sha384_bytes(object_id, raw)
            .expect("decode loose closure object");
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

pub(crate) fn copy_tree(source: &Path, target: &Path) {
    fs::create_dir_all(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let destination = target.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), &destination).unwrap();
            let mut permissions = fs::metadata(&destination).unwrap().permissions();
            #[cfg(not(unix))]
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                permissions.set_mode(0o644);
            }
            fs::set_permissions(destination, permissions).unwrap();
        }
    }
}

pub(crate) fn remove_first_object_root_file(directory: &Path) {
    let object = fs::read_dir(directory.join("objects"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::remove_file(object).unwrap();
}

pub(crate) fn alter_first_object_root_file(directory: &Path) {
    let object = fs::read_dir(directory.join("objects"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut bytes = fs::read(&object).unwrap();
    bytes[0] ^= 1;
    fs::write(object, bytes).unwrap();
}

pub(crate) fn collect_signer_files(repo: &Path) -> Vec<(String, Vec<u8>)> {
    let signers_dir = repo.join(".ord/signers");
    let mut files = Vec::new();
    for entry in fs::read_dir(&signers_dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_file() {
            files.push((
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(&path).unwrap(),
            ));
        }
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    files
}

pub(crate) fn write_signer_files(files: &[(String, Vec<u8>)], directory: &Path) {
    fs::create_dir_all(directory).unwrap();
    for (name, bytes) in files {
        fs::write(directory.join(name), bytes).unwrap();
    }
}

pub(crate) fn target_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR").filter(|value| !value.is_empty()) {
        return PathBuf::from(dir);
    }
    workspace_root().join("target")
}

pub(crate) fn target_tmp_dir() -> PathBuf {
    target_dir().join("tmp")
}

pub(crate) fn produced_proof_cache_path(cache_dir: &Path, ord_sha384_hex: &str) -> PathBuf {
    cache_dir.join(format!(
        "produced-proof-v{PRODUCED_PROOF_CACHE_VERSION}-{ord_sha384_hex}.bin"
    ))
}

fn serialize_produced_proof_fields(
    writer: &mut BinaryCacheWriter,
    produced: &ProducedProof,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
) {
    writer.write_bytes(&produced.proof_bytes);
    writer.write_archive_objects(&produced.objects);
    writer.write_signer_keys(signer_keys);
    writer.write_len(produced.signer_files.len());
    for (name, bytes) in &produced.signer_files {
        writer.write_str(name);
        writer.write_bytes(bytes);
    }
    writer.write_bytes(&produced.original_verify_stdout);
    writer.write_bytes(&produced.create_stdout);
    writer.write_bytes(&produced.stderr_bytes);
    writer.write_u64(u64::try_from(produced.ord_invocations).expect("ord_invocations fits in u64"));
}

fn deserialize_produced_proof_fields(reader: &mut BinaryCacheReader<'_>) -> Option<ProducedProof> {
    let proof_bytes = reader.read_bytes_vec()?;
    let objects = reader.read_archive_objects()?;
    let signer_keys = reader.read_signer_keys()?;
    let trust_anchors = trust_anchors_from_signer_keys(&signer_keys, true)?;
    let signer_file_count = reader.read_len()?;
    let mut signer_files = Vec::with_capacity(signer_file_count.min(reader.remaining()));
    for _ in 0..signer_file_count {
        let name = reader.read_str()?.to_owned();
        let bytes = reader.read_bytes_vec()?;
        signer_files.push((name, bytes));
    }
    let original_verify_stdout = reader.read_bytes_vec()?;
    let create_stdout = reader.read_bytes_vec()?;
    let stderr_bytes = reader.read_bytes_vec()?;
    let ord_invocations = usize::try_from(reader.read_u64()?).ok()?;
    Some(ProducedProof {
        proof_bytes,
        objects,
        trust_anchors,
        signer_files,
        original_verify_stdout,
        create_stdout,
        stderr_bytes,
        ord_invocations,
    })
}

fn serialize_produced_proof_cache(
    ord_sha384_hex: &str,
    produced: &ProducedProof,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let mut writer =
        BinaryCacheWriter::with_header(PRODUCED_PROOF_CACHE_MAGIC, PRODUCED_PROOF_CACHE_VERSION);
    writer.write_str(ord_sha384_hex);
    serialize_produced_proof_fields(&mut writer, produced, signer_keys);
    writer.finish()
}

fn deserialize_produced_proof_cache(
    bytes: &[u8],
    expected_ord_sha384_hex: &str,
) -> Option<ProducedProof> {
    let mut reader = BinaryCacheReader::with_header(
        bytes,
        PRODUCED_PROOF_CACHE_MAGIC,
        PRODUCED_PROOF_CACHE_VERSION,
    )?;
    if reader.read_str()? != expected_ord_sha384_hex {
        return None;
    }
    let produced = deserialize_produced_proof_fields(&mut reader)?;
    reader.finish()?;
    Some(produced)
}

pub(crate) fn load_or_produce_real_proof_in<F>(
    cache_dir: &Path,
    ord_sha384_hex: &str,
    produce: F,
) -> ProducedProof
where
    F: FnOnce() -> (ProducedProof, SignerKeyPairs),
{
    let cache_path = produced_proof_cache_path(cache_dir, ord_sha384_hex);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) = deserialize_produced_proof_cache(&bytes, ord_sha384_hex)
    {
        return cached;
    }
    let (produced, signer_keys) = produce();
    let encoded = serialize_produced_proof_cache(ord_sha384_hex, &produced, &signer_keys);
    let _ = atomic_write_file(&cache_path, &encoded);
    produced
}

pub(crate) fn pilot_production_cache_key(
    ord_sha384_hex: &str,
    agent_helper_sha384_hex: &str,
) -> String {
    let payload = serde_json::to_vec(&serde_json::json!({
        "version": PILOT_PRODUCTION_CACHE_VERSION,
        "ord_sha384": ord_sha384_hex,
        "agent_helper_sha384": agent_helper_sha384_hex,
    }))
    .unwrap();
    hex_bytes(&sha384(&payload))
}

pub(crate) fn pilot_production_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "pilot-production-v{PILOT_PRODUCTION_CACHE_VERSION}-{cache_key}.bin"
    ))
}

fn serialize_pilot_production_cache(
    cache_key: &str,
    ord_sha384_hex: &str,
    agent_helper_sha384_hex: &str,
    pilot: &PilotProduction,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let mut writer = BinaryCacheWriter::with_header(
        PILOT_PRODUCTION_CACHE_MAGIC,
        PILOT_PRODUCTION_CACHE_VERSION,
    );
    writer.write_str(cache_key);
    writer.write_str(ord_sha384_hex);
    writer.write_str(agent_helper_sha384_hex);
    serialize_produced_proof_fields(&mut writer, &pilot.produced, signer_keys);
    writer.write_bytes(&pilot.refusal_bytes);
    writer.write_i32(pilot.agent_wrapper_exit_code);
    writer.write_i32(pilot.negative_exit_code);
    writer.write_i32(pilot.verify_exit_code);
    writer.finish()
}

fn deserialize_pilot_production_cache(
    bytes: &[u8],
    expected_cache_key: &str,
    expected_ord_sha384_hex: &str,
    expected_agent_helper_sha384_hex: &str,
) -> Option<PilotProduction> {
    let mut reader = BinaryCacheReader::with_header(
        bytes,
        PILOT_PRODUCTION_CACHE_MAGIC,
        PILOT_PRODUCTION_CACHE_VERSION,
    )?;
    if reader.read_str()? != expected_cache_key {
        return None;
    }
    if reader.read_str()? != expected_ord_sha384_hex {
        return None;
    }
    if reader.read_str()? != expected_agent_helper_sha384_hex {
        return None;
    }
    let produced = deserialize_produced_proof_fields(&mut reader)?;
    let refusal_bytes = reader.read_bytes_vec()?;
    let agent_wrapper_exit_code = reader.read_i32()?;
    let negative_exit_code = reader.read_i32()?;
    let verify_exit_code = reader.read_i32()?;
    reader.finish()?;
    let positive_create: serde_json::Value =
        serde_json::from_slice(&produced.create_stdout).ok()?;
    if !positive_create.is_object() {
        return None;
    }
    let refusal: serde_json::Value = serde_json::from_slice(&refusal_bytes).ok()?;
    if !refusal.is_object() {
        return None;
    }
    Some(PilotProduction {
        produced,
        positive_create,
        refusal,
        refusal_bytes,
        agent_wrapper_exit_code,
        negative_exit_code,
        verify_exit_code,
    })
}

pub(crate) fn load_or_produce_pilot_production_in<F>(
    cache_dir: &Path,
    ord_sha384_hex: &str,
    agent_helper_sha384_hex: &str,
    produce: F,
) -> PilotProduction
where
    F: FnOnce() -> (PilotProduction, SignerKeyPairs),
{
    let cache_key = pilot_production_cache_key(ord_sha384_hex, agent_helper_sha384_hex);
    let cache_path = pilot_production_cache_path(cache_dir, &cache_key);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) = deserialize_pilot_production_cache(
            &bytes,
            &cache_key,
            ord_sha384_hex,
            agent_helper_sha384_hex,
        )
    {
        return cached;
    }
    let (pilot, signer_keys) = produce();
    let encoded = serialize_pilot_production_cache(
        &cache_key,
        ord_sha384_hex,
        agent_helper_sha384_hex,
        &pilot,
        &signer_keys,
    );
    let _ = atomic_write_file(&cache_path, &encoded);
    pilot
}

pub(crate) fn load_or_produce_pilot_production<F>(agent_helper: &str, produce: F) -> PilotProduction
where
    F: FnOnce() -> (PilotProduction, SignerKeyPairs),
{
    let ord_digest = ord_binary_sha384_hex();
    let helper_digest = hex_bytes(&sha384(agent_helper.as_bytes()));
    load_or_produce_pilot_production_in(&m6_cache_dir(), &ord_digest, &helper_digest, produce)
}

pub(crate) fn file_sha384_hex(path: &Path) -> String {
    let bytes =
        fs::read(path).unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    hex_bytes(&sha384(&bytes))
}

pub(crate) struct LocalBaselineCacheInputs<'a> {
    pub(crate) ord_sha384: &'a str,
    pub(crate) local_baseline_py_sha384: &'a str,
    pub(crate) demo_contract_py_sha384: &'a str,
    pub(crate) harness_common_py_sha384: &'a str,
    pub(crate) offline_runner: Option<&'a str>,
}

pub(crate) fn local_baseline_cache_key(inputs: &LocalBaselineCacheInputs<'_>) -> String {
    let payload = serde_json::to_vec(&serde_json::json!({
        "version": LOCAL_BASELINE_CACHE_VERSION,
        "ord_sha384": inputs.ord_sha384,
        "local_baseline_py_sha384": inputs.local_baseline_py_sha384,
        "demo_contract_py_sha384": inputs.demo_contract_py_sha384,
        "harness_common_py_sha384": inputs.harness_common_py_sha384,
        "offline_runner": inputs.offline_runner,
    }))
    .unwrap();
    hex_bytes(&sha384(&payload))
}

pub(crate) fn local_baseline_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "local-baseline-v{LOCAL_BASELINE_CACHE_VERSION}-{cache_key}.bin"
    ))
}

fn serialize_local_baseline_cache(
    cache_key: &str,
    inputs: &LocalBaselineCacheInputs<'_>,
    summary_bytes: &[u8],
) -> Vec<u8> {
    let mut writer =
        BinaryCacheWriter::with_header(LOCAL_BASELINE_CACHE_MAGIC, LOCAL_BASELINE_CACHE_VERSION);
    writer.write_str(cache_key);
    writer.write_str(inputs.ord_sha384);
    writer.write_str(inputs.local_baseline_py_sha384);
    writer.write_str(inputs.demo_contract_py_sha384);
    writer.write_str(inputs.harness_common_py_sha384);
    writer.write_opt_str(inputs.offline_runner);
    writer.write_fixed(&sha384(summary_bytes));
    writer.write_bytes(summary_bytes);
    writer.finish()
}

fn deserialize_local_baseline_cache(
    bytes: &[u8],
    expected_cache_key: &str,
    expected_inputs: &LocalBaselineCacheInputs<'_>,
) -> Option<(serde_json::Value, Vec<u8>)> {
    let mut reader = BinaryCacheReader::with_header(
        bytes,
        LOCAL_BASELINE_CACHE_MAGIC,
        LOCAL_BASELINE_CACHE_VERSION,
    )?;
    if reader.read_str()? != expected_cache_key {
        return None;
    }
    if reader.read_str()? != expected_inputs.ord_sha384 {
        return None;
    }
    if reader.read_str()? != expected_inputs.local_baseline_py_sha384 {
        return None;
    }
    if reader.read_str()? != expected_inputs.demo_contract_py_sha384 {
        return None;
    }
    if reader.read_str()? != expected_inputs.harness_common_py_sha384 {
        return None;
    }
    if reader.read_opt_str()? != expected_inputs.offline_runner {
        return None;
    }
    let expected_summary_digest = reader.read_fixed::<48>()?;
    let summary_bytes = reader.read_bytes_vec()?;
    reader.finish()?;
    if sha384(&summary_bytes) != expected_summary_digest {
        return None;
    }
    let summary: serde_json::Value = serde_json::from_slice(&summary_bytes).ok()?;
    if !summary.is_object() {
        return None;
    }
    Some((summary, summary_bytes))
}

pub(crate) fn load_or_run_local_baseline_in<F>(
    cache_dir: &Path,
    archive_dir: &Path,
    inputs: &LocalBaselineCacheInputs<'_>,
    produce: F,
) -> serde_json::Value
where
    F: FnOnce() -> (serde_json::Value, Vec<u8>),
{
    let cache_key = local_baseline_cache_key(inputs);
    let cache_path = local_baseline_cache_path(cache_dir, &cache_key);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some((summary, summary_bytes)) =
            deserialize_local_baseline_cache(&bytes, &cache_key, inputs)
    {
        fs::create_dir_all(archive_dir).unwrap_or_else(|error| {
            panic!(
                "failed to create baseline archive directory {}: {error}",
                archive_dir.display()
            )
        });
        let summary_path = archive_dir.join(LOCAL_BASELINE_SUMMARY_FILE);
        fs::write(&summary_path, &summary_bytes).unwrap_or_else(|error| {
            panic!(
                "failed to materialize cached baseline summary {}: {error}",
                summary_path.display()
            )
        });
        return summary;
    }
    let (summary, summary_bytes) = produce();
    let encoded = serialize_local_baseline_cache(&cache_key, inputs, &summary_bytes);
    let _ = atomic_write_file(&cache_path, &encoded);
    summary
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

pub(crate) fn ord_binary_sha384_hex_in(cache_dir: &Path, binary: &Path) -> String {
    let fingerprint = file_fingerprint(binary).ok();
    let sidecar_path = cache_dir.join(format!(
        "ord-binary-digest-v{PRODUCED_PROOF_CACHE_VERSION}.json"
    ));
    if let (Some(expected_fp), Ok(bytes)) = (&fingerprint, fs::read(&sidecar_path))
        && let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && value.get("version").and_then(serde_json::Value::as_u64)
            == Some(u64::from(PRODUCED_PROOF_CACHE_VERSION))
        && value.get("fingerprint") == Some(expected_fp)
        && let Some(digest) = value.get("sha384").and_then(serde_json::Value::as_str)
        && unhex_digest(digest).is_some()
    {
        return digest.to_owned();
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

pub(crate) fn ord_binary_sha384_hex() -> String {
    let binary = ord_binary();
    ord_binary_sha384_hex_in(&m6_cache_dir(), &binary)
}

pub(crate) fn linux_unshare_cache_key_for(euid: u32, egid: u32, os_release: &str) -> String {
    let key_payload = serde_json::to_vec(&serde_json::json!({
        "version": LINUX_UNSHARE_CACHE_VERSION,
        "backend": "linux-pre-exec-syscalls",
        "euid": euid,
        "egid": egid,
        "os_release": os_release,
    }))
    .unwrap();
    hex_bytes(&sha384(&key_payload))
}

pub(crate) fn current_linux_unshare_cache_key() -> String {
    #[cfg(target_os = "linux")]
    {
        let (euid, egid, os_release) = crate::m6_linux_isolation::current_linux_probe_identity();
        linux_unshare_cache_key_for(euid, egid, &os_release)
    }
    #[cfg(not(target_os = "linux"))]
    {
        linux_unshare_cache_key_for(0, 0, "non-linux")
    }
}

pub(crate) fn linux_unshare_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "linux-unshare-v{LINUX_UNSHARE_CACHE_VERSION}-{cache_key}.json"
    ))
}

fn serialize_linux_unshare_cache(cache_key: &str, candidate: &LinuxUnshareCandidate) -> Vec<u8> {
    let mode_json = match candidate {
        Some(mode) => serde_json::Value::String(mode.label().to_owned()),
        None => serde_json::Value::Null,
    };
    serde_json::to_vec(&serde_json::json!({
        "version": LINUX_UNSHARE_CACHE_VERSION,
        "cache_key": cache_key,
        "mode": mode_json,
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
    let mode_val = value.get("mode")?;
    if mode_val.is_null() {
        return Some(None);
    }
    let mode = LinuxIsolationMode::from_label(mode_val.as_str()?)?;
    Some(Some(mode))
}

pub(crate) fn load_or_probe_linux_unshare_candidate_in<F>(
    cache_dir: &Path,
    cache_key: &str,
    probe: F,
) -> LinuxUnshareCandidate
where
    F: FnOnce() -> LinuxUnshareCandidate,
{
    let cache_path = linux_unshare_cache_path(cache_dir, cache_key);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) = deserialize_linux_unshare_cache(&bytes, cache_key)
    {
        return cached;
    }
    let probed = probe();
    let encoded = serialize_linux_unshare_cache(cache_key, &probed);
    let _ = atomic_write_file(&cache_path, &encoded);
    probed
}

/// Validates that `signers` resolves inside the staged working `directory`
/// (after canonicalizing symlinks and platform path aliases such as Windows
/// 8.3 short paths) and returns the relative path argument for `--trust-anchors`.
pub(crate) fn resolve_staged_trust_anchors(
    directory: &Path,
    signers: &Path,
) -> Result<String, String> {
    let canonical_dir = fs::canonicalize(directory).map_err(|err| {
        format!(
            "failed to canonicalize staged directory {}: {err}",
            directory.display()
        )
    })?;
    let candidate = if signers.is_absolute() {
        signers.to_path_buf()
    } else {
        directory.join(signers)
    };
    let canonical_signers = fs::canonicalize(&candidate).map_err(|err| {
        format!(
            "failed to canonicalize trust-anchors path {}: {err}",
            signers.display()
        )
    })?;
    let relative = canonical_signers
        .strip_prefix(&canonical_dir)
        .map_err(|_| {
            format!(
                "trust-anchors path is outside the staged working directory: {} (staged root: {})",
                signers.display(),
                directory.display()
            )
        })?;
    if relative.as_os_str().is_empty() {
        Ok(".".to_owned())
    } else {
        Ok(relative.to_string_lossy().into_owned())
    }
}

pub(crate) fn staged_trust_anchors_arg(directory: &Path, signers: &Path) -> String {
    resolve_staged_trust_anchors(directory, signers).unwrap_or_else(|err| panic!("{err}"))
}
