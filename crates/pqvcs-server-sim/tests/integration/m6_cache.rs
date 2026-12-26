//! Cross-process disk caches for M6 test fixtures and Linux offline isolation probes.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::common::hosted::python_executable;
use crate::common::m6_signed_proof::{
    trust_anchors_from_signer_keys, SignedM6Proof, POSITIVE_PROOF,
};
use crate::common::test_keys::{TEST_ONLY_STRICT_M6_AGENT_KEY, TEST_ONLY_STRICT_M6_DEVICE_KEY};
use crate::m6_export::{
    executable_on_path, hex_bytes, ord_binary, workspace_root, ProducedProof,
    LINUX_READ_ONLY_BOOTSTRAP,
};
use pqvcs_server_hosted::hosted_archive::{ArchiveObjectInput, ArchiveObjectKind};
use pqvcs_server_proofs::change_proof::{
    decode as decode_change_proof, object_closure_roots, sha384, RecordKind, W_NOT_BEFORE,
};
use pqvcs_server_proofs::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};
use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedScope};

static CACHE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) type SignerKeyPairs = Vec<(Vec<u8>, Vec<u8>)>;
pub(crate) type LinuxUnshareCandidate = Option<(Vec<String>, &'static str)>;

const PRODUCED_PROOF_CACHE_VERSION: u32 = 2;
const SIGNED_PROOF_CACHE_VERSION: u32 = 1;
const LINUX_UNSHARE_CACHE_VERSION: u32 = 1;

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

pub(crate) fn warrant_eval_time(proof_bytes: &[u8]) -> Option<String> {
    let envelope = decode_change_proof(proof_bytes).ok()?;
    let warrant = envelope.record(RecordKind::Warrant)?;
    (warrant.bool(1) == Some(true)).then(|| warrant.uint(W_NOT_BEFORE))??;
    warrant.uint(W_NOT_BEFORE).map(|ms| ms.to_string())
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

pub(crate) fn m6_cache_dir() -> PathBuf {
    target_tmp_dir().join("m6-cache")
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("cache");
    let seq = CACHE_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}-{seq}", std::process::id()));
    let write_result = (|| -> std::io::Result<()> {
        fs::write(&tmp_path, bytes)?;
        #[allow(clippy::disallowed_methods)]
        match fs::rename(&tmp_path, path) {
            Ok(()) => Ok(()),
            Err(err) if cfg!(windows) && err.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(path);
                #[allow(clippy::disallowed_methods)]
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
    let signer_files = produced
        .signer_files
        .iter()
        .map(|(name, bytes)| {
            serde_json::json!({
                "name": name,
                "bytes": hex_bytes(bytes),
            })
        })
        .collect::<Vec<_>>();
    serde_json::to_vec(&serde_json::json!({
        "version": PRODUCED_PROOF_CACHE_VERSION,
        "ord_sha384": ord_sha384_hex,
        "proof_bytes": hex_bytes(&produced.proof_bytes),
        "objects": objects,
        "signer_keys": keys,
        "signer_files": signer_files,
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
    let raw_signer_files = value.get("signer_files")?.as_array()?;
    let mut signer_files = Vec::with_capacity(raw_signer_files.len());
    for entry in raw_signer_files {
        let name = entry.get("name")?.as_str()?.to_owned();
        let bytes = unhex_bytes(entry.get("bytes")?.as_str()?)?;
        signer_files.push((name, bytes));
    }
    let original_verify_stdout = unhex_bytes(value.get("original_verify_stdout")?.as_str()?)?;
    let create_stdout = unhex_bytes(value.get("create_stdout")?.as_str()?)?;
    let stderr_bytes = unhex_bytes(value.get("stderr_bytes")?.as_str()?)?;
    let ord_invocations = usize::try_from(value.get("ord_invocations")?.as_u64()?).ok()?;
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

fn signed_proof_cache_key_for(
    positive_proof: &[u8],
    device_key: &str,
    agent_key: &str,
    scope: &HostedScope,
    not_before: u64,
    expiry: u64,
) -> String {
    let encoded_scope = scope.encode_vec().expect("encode hosted scope");
    let mut payload = Vec::new();
    payload.extend_from_slice(&SIGNED_PROOF_CACHE_VERSION.to_be_bytes());
    for chunk in [
        positive_proof,
        device_key.as_bytes(),
        agent_key.as_bytes(),
        encoded_scope.as_slice(),
    ] {
        payload.extend_from_slice(&u64::try_from(chunk.len()).unwrap().to_be_bytes());
        payload.extend_from_slice(chunk);
    }
    payload.extend_from_slice(&not_before.to_be_bytes());
    payload.extend_from_slice(&expiry.to_be_bytes());
    hex_bytes(&sha384(&payload))
}

pub(crate) fn signed_proof_cache_key(scope: &HostedScope, not_before: u64, expiry: u64) -> String {
    signed_proof_cache_key_for(
        POSITIVE_PROOF,
        TEST_ONLY_STRICT_M6_DEVICE_KEY,
        TEST_ONLY_STRICT_M6_AGENT_KEY,
        scope,
        not_before,
        expiry,
    )
}

fn signed_proof_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "signed-proof-v{SIGNED_PROOF_CACHE_VERSION}-{cache_key}.json"
    ))
}

fn serialize_signed_proof_cache(
    cache_key: &str,
    signed: &SignedM6Proof,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let closure_objects = signed
        .closure_objects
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
    let encoded_scope = signed.scope.encode_vec().expect("encode hosted scope");
    serde_json::to_vec(&serde_json::json!({
        "version": SIGNED_PROOF_CACHE_VERSION,
        "cache_key": cache_key,
        "scope": hex_bytes(&encoded_scope),
        "proof_bytes": hex_bytes(&signed.proof_bytes),
        "closure_objects": closure_objects,
        "signer_keys": keys,
        "not_before": signed.not_before,
        "expiry": signed.expiry,
    }))
    .unwrap()
}

fn deserialize_signed_proof_cache(
    bytes: &[u8],
    expected_key: &str,
    scope: &HostedScope,
    expected_not_before: u64,
    expected_expiry: u64,
) -> Option<SignedM6Proof> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let version = value.get("version")?.as_u64()?;
    if version != u64::from(SIGNED_PROOF_CACHE_VERSION) {
        return None;
    }
    if value.get("cache_key")?.as_str()? != expected_key {
        return None;
    }
    let expected_scope = scope.encode_vec().ok()?;
    if unhex_bytes(value.get("scope")?.as_str()?)? != expected_scope {
        return None;
    }
    let not_before = value.get("not_before")?.as_u64()?;
    let expiry = value.get("expiry")?.as_u64()?;
    if not_before != expected_not_before || expiry != expected_expiry {
        return None;
    }
    let proof_bytes = unhex_bytes(value.get("proof_bytes")?.as_str()?)?;
    let raw_objects = value.get("closure_objects")?.as_array()?;
    let mut closure_objects = Vec::with_capacity(raw_objects.len());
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
        closure_objects.push(ArchiveObjectInput {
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
    let trust_anchors = trust_anchors_from_signer_keys(&signer_keys, false)?;
    Some(SignedM6Proof {
        proof_bytes,
        trust_anchors,
        scope: scope.clone(),
        closure_objects,
        not_before,
        expiry,
    })
}

pub(crate) fn load_or_build_signed_proof_in<F>(
    cache_dir: &Path,
    cache_key: &str,
    scope: &HostedScope,
    not_before: u64,
    expiry: u64,
    build: F,
) -> SignedM6Proof
where
    F: FnOnce() -> (SignedM6Proof, SignerKeyPairs),
{
    let cache_path = signed_proof_cache_path(cache_dir, cache_key);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) =
            deserialize_signed_proof_cache(&bytes, cache_key, scope, not_before, expiry)
    {
        return cached;
    }
    let (signed, signer_keys) = build();
    let encoded = serialize_signed_proof_cache(cache_key, &signed, &signer_keys);
    let _ = atomic_write_file(&cache_path, &encoded);
    signed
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

pub(crate) fn current_linux_unshare_cache_key() -> String {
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

#[test]
fn linux_unshare_disk_cache_persists_some_and_none_and_recovers_from_corruption() {
    let dir = crate::m6_export::TestDir::new("linux-unshare-disk-cache");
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
    let dir = crate::m6_export::TestDir::new("produced-proof-disk-cache");
    let digest_a = hex_bytes(&sha384(b"ord-binary-v1"));
    let digest_b = hex_bytes(&sha384(b"ord-binary-v2"));

    let mut produce_calls = 0usize;
    let first = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        produce_calls += 1;
        crate::m6_export::produce_real_proof_with_signer_keys()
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
        crate::m6_export::produce_real_proof_with_signer_keys()
    });
    assert_eq!(produce_calls, 2);
    let reused = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        panic!("repaired ProducedProof cache entry must be reused");
    });
    assert_eq!(reused.proof_bytes, recovered.proof_bytes);

    // Different ord binary digest misses cache and writes a new entry.
    let rebuilt = load_or_produce_real_proof_in(dir.path(), &digest_b, || {
        produce_calls += 1;
        crate::m6_export::produce_real_proof_with_signer_keys()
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

#[test]
fn signed_proof_disk_cache_round_trips_recovers_from_corruption_and_invalidates_on_key_change() {
    let dir = crate::m6_export::TestDir::new("signed-proof-disk-cache");
    let scope = crate::common::m6_signed_proof::scope_from_proof([0x41; 16], POSITIVE_PROOF);
    let other_scope = crate::common::m6_signed_proof::scope_from_proof([0x42; 16], POSITIVE_PROOF);
    let key_a = signed_proof_cache_key(&scope, 100, 200);
    let key_b = signed_proof_cache_key(&scope, 100, 201);
    let key_other_scope = signed_proof_cache_key(&other_scope, 100, 200);
    assert_ne!(key_a, key_b);
    assert_ne!(key_a, key_other_scope);

    let mut builds = 0usize;
    let first = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        crate::common::m6_signed_proof::build_signed_agent_proof_for_scope(&scope, 100, 200)
    });
    assert_eq!(builds, 1);

    let second = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        panic!("warm SignedM6Proof disk cache must not re-run ML-DSA-87 builder");
    });
    assert_eq!(builds, 1);
    assert_eq!(second.proof_bytes, first.proof_bytes);
    assert_eq!(second.closure_objects, first.closure_objects);
    assert_eq!(second.scope, first.scope);
    assert_eq!(second.not_before, first.not_before);
    assert_eq!(second.expiry, first.expiry);

    // Corrupt JSON triggers rebuild and atomic overwrite.
    let path_a = signed_proof_cache_path(dir.path(), &key_a);
    fs::write(&path_a, b"{corrupt-signed-proof-cache").unwrap();
    let recovered = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        crate::common::m6_signed_proof::build_signed_agent_proof_for_scope(&scope, 100, 200)
    });
    assert_eq!(builds, 2);

    // Tampered closure object bytes fail SHA-384 integrity check and trigger rebuild.
    let mut tampered: serde_json::Value =
        serde_json::from_slice(&fs::read(&path_a).unwrap()).unwrap();
    tampered["closure_objects"][0]["bytes"] = serde_json::json!(hex_bytes(b"tampered-bytes"));
    fs::write(&path_a, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let after_tamper = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        crate::common::m6_signed_proof::build_signed_agent_proof_for_scope(&scope, 100, 200)
    });
    assert_eq!(builds, 3);
    assert_eq!(after_tamper.closure_objects, recovered.closure_objects);

    // Repaired cache entry is reused on next read.
    let reused = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        panic!("repaired SignedM6Proof cache entry must be reused");
    });
    assert_eq!(reused.proof_bytes, after_tamper.proof_bytes);

    // Distinct cache key misses and writes a separate file.
    let _other = load_or_build_signed_proof_in(dir.path(), &key_b, &scope, 100, 201, || {
        builds += 1;
        crate::common::m6_signed_proof::build_signed_agent_proof_for_scope(&scope, 100, 201)
    });
    assert_eq!(builds, 4);
    assert!(signed_proof_cache_path(dir.path(), &key_b).is_file());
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

#[test]
fn staged_trust_anchors_containment_and_escape_protection() {
    let root = crate::m6_export::TestDir::new("staged-anchors-root");
    let signers = root.path().join("signers");
    let nested = root.path().join("nested").join("signers");
    fs::create_dir_all(&signers).unwrap();
    fs::create_dir_all(&nested).unwrap();

    // Absolute and relative paths inside the staged working directory normalize to relative args.
    assert_eq!(
        resolve_staged_trust_anchors(root.path(), &signers).unwrap(),
        "signers"
    );
    assert_eq!(
        resolve_staged_trust_anchors(root.path(), Path::new("signers")).unwrap(),
        "signers"
    );
    assert_eq!(
        resolve_staged_trust_anchors(root.path(), root.path()).unwrap(),
        "."
    );
    assert_eq!(
        resolve_staged_trust_anchors(root.path(), &nested).unwrap(),
        Path::new("nested").join("signers").to_string_lossy()
    );

    // Sibling directory outside the staged working directory must fail closed.
    let outside = crate::m6_export::TestDir::new("staged-anchors-outside");
    let err = resolve_staged_trust_anchors(root.path(), outside.path()).unwrap_err();
    assert!(
        err.contains("outside the staged working directory"),
        "unexpected error: {err}"
    );

    // Parent traversal escaping the staged working directory must fail closed.
    let sibling_name = outside.path().file_name().unwrap();
    let traversal = Path::new("..").join(sibling_name);
    let err = resolve_staged_trust_anchors(root.path(), &traversal).unwrap_err();
    assert!(
        err.contains("outside the staged working directory"),
        "unexpected traversal error: {err}"
    );

    // Symlink inside the staged directory pointing outside must fail closed.
    #[cfg(unix)]
    {
        let link = root.path().join("escape-signers");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        let err = resolve_staged_trust_anchors(root.path(), &link).unwrap_err();
        assert!(
            err.contains("outside the staged working directory"),
            "unexpected symlink escape error: {err}"
        );
    }
}
