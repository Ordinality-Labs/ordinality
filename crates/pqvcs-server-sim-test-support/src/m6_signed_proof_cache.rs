//! Cross-process disk cache for `SignedM6Proof` fixtures.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

use crate::encoding::hex;
use crate::m6_signed_proof::{trust_anchors_from_signer_keys, SignedM6Proof, POSITIVE_PROOF};
use crate::test_keys::{TEST_ONLY_STRICT_M6_AGENT_KEY, TEST_ONLY_STRICT_M6_DEVICE_KEY};
use pqvcs_server_hosted::hosted_archive::{ArchiveObjectInput, ArchiveObjectKind};
use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedScope};
use pqvcs_wire::rec_codec::Reader;

static CACHE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub type SignerKeyPairs = Vec<(Vec<u8>, Vec<u8>)>;

const SIGNED_PROOF_CACHE_VERSION: u32 = 3;
const SIGNED_PROOF_CACHE_MAGIC: [u8; 4] = *b"OM6S";
const DISTINCT_PROOF_CACHE_VERSION: u32 = 1;
const DISTINCT_PROOF_CACHE_MAGIC: [u8; 4] = *b"OM6D";

#[derive(Clone)]
pub struct CachedSignedM6Proof {
    pub signed: SignedM6Proof,
    pub alpha_scope: HostedScope,
    pub beta_scope: HostedScope,
}

pub struct BinaryCacheWriter {
    buf: Vec<u8>,
}

impl BinaryCacheWriter {
    pub fn with_header(magic: [u8; 4], version: u32) -> Self {
        let mut writer = Self {
            buf: Vec::with_capacity(256),
        };
        writer.buf.extend_from_slice(&magic);
        writer.write_u32(version);
        writer
    }

    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub fn write_bool(&mut self, value: bool) {
        self.write_u8(u8::from(value));
    }

    pub fn write_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_i32(&mut self, value: i32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_len(&mut self, len: usize) {
        let len = u32::try_from(len).expect("binary cache length fits in u32");
        self.write_u32(len);
    }

    pub fn write_fixed<const N: usize>(&mut self, bytes: &[u8; N]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_len(bytes.len());
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_str(&mut self, text: &str) {
        self.write_bytes(text.as_bytes());
    }

    pub fn write_opt_str(&mut self, text: Option<&str>) {
        match text {
            None => self.write_u8(0),
            Some(value) => {
                self.write_u8(1);
                self.write_str(value);
            }
        }
    }

    pub fn write_archive_objects(&mut self, objects: &[ArchiveObjectInput]) {
        self.write_len(objects.len());
        for object in objects {
            self.write_str(&object.name);
            self.write_u64(object.kind.code());
            self.write_u64(object.class.code());
            self.write_fixed(&object.object_id);
            self.write_bytes(&object.bytes);
            self.write_bool(object.in_declared_closure);
        }
    }

    pub fn write_signer_keys(&mut self, signer_keys: &[(Vec<u8>, Vec<u8>)]) {
        self.write_len(signer_keys.len());
        for (alg, encoded) in signer_keys {
            self.write_bytes(alg);
            self.write_bytes(encoded);
        }
    }

    pub fn finish(mut self) -> Vec<u8> {
        let checksum = crc32c::crc32c(&self.buf);
        self.write_u32(checksum);
        self.buf
    }
}

pub struct BinaryCacheReader<'a> {
    rest: &'a [u8],
}

impl<'a> BinaryCacheReader<'a> {
    pub fn with_header(
        bytes: &'a [u8],
        expected_magic: [u8; 4],
        expected_version: u32,
    ) -> Option<Self> {
        let payload_len = bytes.len().checked_sub(4)?;
        let (payload, trailer) = bytes.split_at_checked(payload_len)?;
        let expected_checksum = u32::from_le_bytes(trailer.try_into().ok()?);
        if crc32c::crc32c(payload) != expected_checksum {
            return None;
        }
        let mut reader = Self { rest: payload };
        if reader.read_fixed::<4>()? != expected_magic {
            return None;
        }
        if reader.read_u32()? != expected_version {
            return None;
        }
        Some(reader)
    }

    pub fn remaining(&self) -> usize {
        self.rest.len()
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.rest.split_at_checked(len)?;
        self.rest = tail;
        Some(head)
    }

    pub fn read_fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub fn read_u8(&mut self) -> Option<u8> {
        Some(self.read_fixed::<1>()?[0])
    }

    pub fn read_bool(&mut self) -> Option<bool> {
        match self.read_u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub fn read_u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    pub fn read_i32(&mut self) -> Option<i32> {
        Some(i32::from_le_bytes(self.read_fixed::<4>()?))
    }

    pub fn read_u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    pub fn read_len(&mut self) -> Option<usize> {
        usize::try_from(self.read_u32()?).ok()
    }

    pub fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.read_len()?;
        self.take(len)
    }

    pub fn read_bytes_vec(&mut self) -> Option<Vec<u8>> {
        Some(self.read_bytes()?.to_vec())
    }

    pub fn read_str(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.read_bytes()?).ok()
    }

    pub fn read_opt_str(&mut self) -> Option<Option<&'a str>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => Some(Some(self.read_str()?)),
            _ => None,
        }
    }

    pub fn read_archive_objects(&mut self) -> Option<Vec<ArchiveObjectInput>> {
        let count = self.read_len()?;
        let mut objects = Vec::with_capacity(count.min(self.remaining()));
        for _ in 0..count {
            let name = self.read_str()?.to_owned();
            let kind = ArchiveObjectKind::from_code(self.read_u64()?)?;
            let class = EvidenceClass::from_code(self.read_u64()?, 0).ok()?;
            let object_id = self.read_fixed::<48>()?;
            let bytes = self.read_bytes_vec()?;
            let in_declared_closure = self.read_bool()?;
            objects.push(ArchiveObjectInput {
                name,
                kind,
                class,
                object_id,
                bytes,
                in_declared_closure,
            });
        }
        Some(objects)
    }

    pub fn read_signer_keys(&mut self) -> Option<SignerKeyPairs> {
        let count = self.read_len()?;
        let mut signer_keys = Vec::with_capacity(count.min(self.remaining()));
        for _ in 0..count {
            let alg = self.read_bytes_vec()?;
            let public_key = self.read_bytes_vec()?;
            signer_keys.push((alg, public_key));
        }
        Some(signer_keys)
    }

    pub fn finish(self) -> Option<()> {
        self.rest.is_empty().then_some(())
    }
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

pub fn unhex_digest(text: &str) -> Option<[u8; 48]> {
    unhex_bytes(text)?.try_into().ok()
}

fn target_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR").filter(|value| !value.is_empty()) {
        return PathBuf::from(dir);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate parent directory")
        .parent()
        .expect("workspace root directory")
        .join("target")
}

pub fn m6_cache_dir() -> PathBuf {
    target_dir().join("tmp").join("m6-cache")
}

pub fn atomic_write_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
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

fn mix_fingerprint(mut state: (u32, u32), chunk: &[u8]) -> (u32, u32) {
    let len_bytes = u64::try_from(chunk.len())
        .expect("chunk length fits in u64")
        .to_le_bytes();
    state.0 = crc32c::crc32c_append(state.0, &len_bytes);
    state.0 = crc32c::crc32c_append(state.0, chunk);
    state.1 = crc32c::crc32c_append(state.1 ^ 0xa5a5_5a5a, chunk);
    state.1 = crc32c::crc32c_append(state.1, &len_bytes);
    state
}

fn finish_fingerprint(state: (u32, u32)) -> String {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&state.0.to_le_bytes());
    out[4..].copy_from_slice(&state.1.to_le_bytes());
    hex(&out)
}

fn base_signed_proof_inputs_state() -> (u32, u32) {
    static BASE_STATE: LazyLock<(u32, u32)> = LazyLock::new(|| {
        let mut state = (0x1d0f_4c3d, 0x9e37_79b9);
        state = mix_fingerprint(state, &SIGNED_PROOF_CACHE_VERSION.to_be_bytes());
        state = mix_fingerprint(state, POSITIVE_PROOF);
        state = mix_fingerprint(state, TEST_ONLY_STRICT_M6_DEVICE_KEY.as_bytes());
        state = mix_fingerprint(state, TEST_ONLY_STRICT_M6_AGENT_KEY.as_bytes());
        state
    });
    *BASE_STATE
}

fn signed_proof_cache_key_for_state(
    mut state: (u32, u32),
    scope: &HostedScope,
    not_before: u64,
    expiry: u64,
) -> String {
    let encoded_scope = scope.encode_vec().expect("encode hosted scope");
    state = mix_fingerprint(state, b"scope-only");
    state = mix_fingerprint(state, &encoded_scope);
    state = mix_fingerprint(state, &not_before.to_be_bytes());
    state = mix_fingerprint(state, &expiry.to_be_bytes());
    finish_fingerprint(state)
}

pub fn signed_proof_cache_key(scope: &HostedScope, not_before: u64, expiry: u64) -> String {
    signed_proof_cache_key_for_state(base_signed_proof_inputs_state(), scope, not_before, expiry)
}

pub fn default_alpha_proof_cache_key(not_before: u64, expiry: u64) -> String {
    let mut state = base_signed_proof_inputs_state();
    state = mix_fingerprint(state, b"alpha-beta-scopes-v3");
    state = mix_fingerprint(state, &[1u8; 16]);
    state = mix_fingerprint(state, &[3u8; 16]);
    state = mix_fingerprint(state, &not_before.to_be_bytes());
    state = mix_fingerprint(state, &expiry.to_be_bytes());
    finish_fingerprint(state)
}

pub fn signed_proof_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "signed-proof-v{SIGNED_PROOF_CACHE_VERSION}-{cache_key}.bin"
    ))
}

fn decode_hosted_scope(bytes: &[u8]) -> Option<HostedScope> {
    let mut reader = Reader::new(bytes);
    let scope = HostedScope::decode(&mut reader).ok()?;
    reader.finish().ok()?;
    Some(scope)
}

fn serialize_signed_proof_cache(
    cache_key: &str,
    signed: &SignedM6Proof,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
    extra_scopes: Option<(&HostedScope, &HostedScope)>,
) -> Vec<u8> {
    let encoded_scope = signed.scope.encode_vec().expect("encode hosted scope");
    let mut writer =
        BinaryCacheWriter::with_header(SIGNED_PROOF_CACHE_MAGIC, SIGNED_PROOF_CACHE_VERSION);
    writer.write_str(cache_key);
    writer.write_bytes(&encoded_scope);
    writer.write_u64(signed.not_before);
    writer.write_u64(signed.expiry);
    writer.write_bytes(&signed.proof_bytes);
    writer.write_archive_objects(&signed.closure_objects);
    writer.write_signer_keys(signer_keys);
    match extra_scopes {
        None => writer.write_bool(false),
        Some((alpha_scope, beta_scope)) => {
            writer.write_bool(true);
            writer.write_bytes(&alpha_scope.encode_vec().expect("encode alpha scope"));
            writer.write_bytes(&beta_scope.encode_vec().expect("encode beta scope"));
        }
    }
    writer.finish()
}

fn deserialize_signed_proof_cache(
    bytes: &[u8],
    expected_key: &str,
    expected_scope: Option<&HostedScope>,
    expected_not_before: u64,
    expected_expiry: u64,
) -> Option<(SignedM6Proof, Option<(HostedScope, HostedScope)>)> {
    let mut reader = BinaryCacheReader::with_header(
        bytes,
        SIGNED_PROOF_CACHE_MAGIC,
        SIGNED_PROOF_CACHE_VERSION,
    )?;
    if reader.read_str()? != expected_key {
        return None;
    }
    let scope_bytes = reader.read_bytes()?;
    let scope = match expected_scope {
        Some(expected) => {
            let expected_bytes = expected.encode_vec().ok()?;
            if scope_bytes != expected_bytes.as_slice() {
                return None;
            }
            expected.clone()
        }
        None => decode_hosted_scope(scope_bytes)?,
    };
    let not_before = reader.read_u64()?;
    let expiry = reader.read_u64()?;
    if not_before != expected_not_before || expiry != expected_expiry {
        return None;
    }
    let proof_bytes = reader.read_bytes_vec()?;
    let closure_objects = reader.read_archive_objects()?;
    let signer_keys = reader.read_signer_keys()?;
    let extra_scopes = if reader.read_bool()? {
        let alpha_scope = decode_hosted_scope(reader.read_bytes()?)?;
        let beta_scope = decode_hosted_scope(reader.read_bytes()?)?;
        Some((alpha_scope, beta_scope))
    } else {
        None
    };
    reader.finish()?;
    let trust_anchors = trust_anchors_from_signer_keys(&signer_keys, false)?;
    Some((
        SignedM6Proof {
            proof_bytes,
            trust_anchors,
            scope,
            closure_objects,
            not_before,
            expiry,
        },
        extra_scopes,
    ))
}

pub fn load_or_build_signed_proof_in<F>(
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
        && let Some((cached, _)) =
            deserialize_signed_proof_cache(&bytes, cache_key, Some(scope), not_before, expiry)
    {
        return cached;
    }
    let (signed, signer_keys) = build();
    let encoded = serialize_signed_proof_cache(cache_key, &signed, &signer_keys, None);
    let _ = atomic_write_file(&cache_path, &encoded);
    signed
}

pub fn load_or_build_signed_proof_with_scopes_in<F>(
    cache_dir: &Path,
    cache_key: &str,
    not_before: u64,
    expiry: u64,
    build: F,
) -> CachedSignedM6Proof
where
    F: FnOnce() -> (CachedSignedM6Proof, SignerKeyPairs),
{
    let cache_path = signed_proof_cache_path(cache_dir, cache_key);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some((signed, Some((alpha_scope, beta_scope)))) =
            deserialize_signed_proof_cache(&bytes, cache_key, None, not_before, expiry)
    {
        return CachedSignedM6Proof {
            signed,
            alpha_scope,
            beta_scope,
        };
    }
    let (bundle, signer_keys) = build();
    let encoded = serialize_signed_proof_cache(
        cache_key,
        &bundle.signed,
        &signer_keys,
        Some((&bundle.alpha_scope, &bundle.beta_scope)),
    );
    let _ = atomic_write_file(&cache_path, &encoded);
    bundle
}

pub fn distinct_proof_cache_path(cache_dir: &Path, base_cache_key: &str, seed: u32) -> PathBuf {
    cache_dir.join(format!(
        "distinct-proof-v{DISTINCT_PROOF_CACHE_VERSION}-{base_cache_key}-seed-{seed}.bin"
    ))
}

fn serialize_distinct_proof_cache(base_cache_key: &str, seed: u32, proof_bytes: &[u8]) -> Vec<u8> {
    let mut writer =
        BinaryCacheWriter::with_header(DISTINCT_PROOF_CACHE_MAGIC, DISTINCT_PROOF_CACHE_VERSION);
    writer.write_str(base_cache_key);
    writer.write_u32(seed);
    writer.write_bytes(proof_bytes);
    writer.finish()
}

fn deserialize_distinct_proof_cache(
    bytes: &[u8],
    expected_base_key: &str,
    expected_seed: u32,
) -> Option<Vec<u8>> {
    let mut reader = BinaryCacheReader::with_header(
        bytes,
        DISTINCT_PROOF_CACHE_MAGIC,
        DISTINCT_PROOF_CACHE_VERSION,
    )?;
    if reader.read_str()? != expected_base_key {
        return None;
    }
    if reader.read_u32()? != expected_seed {
        return None;
    }
    let proof_bytes = reader.read_bytes_vec()?;
    reader.finish()?;
    Some(proof_bytes)
}

pub fn derive_distinct_proof_bytes(
    mut envelope: pqvcs_server_proofs::change_proof::ProofEnvelope,
    seed: u32,
) -> Vec<u8> {
    use pqvcs_server_proofs::change_proof::{
        canonical_envelope_prefix, encode, publication_digest, sha384, PccValue, RecordKind,
    };
    let publication = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Publication)
        .expect("publication record");
    let mut marker = [0x42u8; 32];
    marker[..4].copy_from_slice(&seed.to_be_bytes());
    for field in &mut publication.fields {
        if field.id == 4 {
            field.value = PccValue::Bytes(marker.to_vec());
        }
    }
    let digest = publication_digest(publication).expect("recomputed publication digest");
    for field in &mut publication.fields {
        if field.id == 14 {
            field.value = PccValue::Bytes(digest.to_vec());
        }
    }
    let transport_digest = sha384(&canonical_envelope_prefix(&envelope).expect("canonical prefix"));
    let result = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
        .expect("result record");
    for field in &mut result.fields {
        if field.id == 6 {
            field.value = PccValue::Bytes(transport_digest.to_vec());
        }
    }
    encode(&envelope).expect("distinct fixture encodes")
}

pub fn load_or_build_distinct_proof_in<F>(
    cache_dir: &Path,
    base_cache_key: &str,
    seed: u32,
    build: F,
) -> Vec<u8>
where
    F: FnOnce() -> Vec<u8>,
{
    let cache_path = distinct_proof_cache_path(cache_dir, base_cache_key, seed);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) = deserialize_distinct_proof_cache(&bytes, base_cache_key, seed)
    {
        return cached;
    }
    let proof_bytes = build();
    let encoded = serialize_distinct_proof_cache(base_cache_key, seed, &proof_bytes);
    let _ = atomic_write_file(&cache_path, &encoded);
    proof_bytes
}
