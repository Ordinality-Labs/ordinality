//! Cross-process disk cache for `SignedM6Proof` fixtures.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::encoding::hex;
use crate::m6_signed_proof::{trust_anchors_from_signer_keys, SignedM6Proof, POSITIVE_PROOF};
use crate::test_keys::{TEST_ONLY_STRICT_M6_AGENT_KEY, TEST_ONLY_STRICT_M6_DEVICE_KEY};
use pqvcs_server_hosted::hosted_archive::{ArchiveObjectInput, ArchiveObjectKind};
use pqvcs_server_proofs::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedScope};

static CACHE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub type SignerKeyPairs = Vec<(Vec<u8>, Vec<u8>)>;

const SIGNED_PROOF_CACHE_VERSION: u32 = 2;
const SIGNED_PROOF_CACHE_MAGIC: &[u8; 8] = b"ORDM6SP\0";

pub struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    pub fn new(magic: &[u8; 8], version: u32) -> Self {
        let mut buf = Vec::with_capacity(12);
        buf.extend_from_slice(magic);
        buf.extend_from_slice(&version.to_le_bytes());
        Self { buf }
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
        self.write_u32(u32::try_from(len).expect("binary cache length fits in u32"));
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_len(bytes.len());
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_fixed<const N: usize>(&mut self, bytes: &[u8; N]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_str(&mut self, text: &str) {
        self.write_bytes(text.as_bytes());
    }

    pub fn write_opt_str(&mut self, text: Option<&str>) {
        match text {
            Some(s) => {
                self.write_bool(true);
                self.write_str(s);
            }
            None => self.write_bool(false),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

pub struct BinReader<'a> {
    bytes: &'a [u8],
}

impl<'a> BinReader<'a> {
    pub fn new(bytes: &'a [u8], expected_magic: &[u8; 8], expected_version: u32) -> Option<Self> {
        let mut reader = Self { bytes };
        if reader.take(expected_magic.len())? != expected_magic {
            return None;
        }
        if reader.read_u32()? != expected_version {
            return None;
        }
        Some(reader)
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.bytes.split_at_checked(len)?;
        self.bytes = tail;
        Some(head)
    }

    pub fn read_u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    pub fn read_bool(&mut self) -> Option<bool> {
        match self.read_u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub fn read_u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    pub fn read_i32(&mut self) -> Option<i32> {
        Some(i32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    pub fn read_u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    pub fn read_len(&mut self) -> Option<usize> {
        usize::try_from(self.read_u32()?).ok()
    }

    pub fn read_count(&mut self, min_entry_bytes: usize) -> Option<usize> {
        let count = self.read_len()?;
        let min_bytes = count.checked_mul(min_entry_bytes)?;
        if min_bytes > self.bytes.len() {
            return None;
        }
        Some(count)
    }

    pub fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.read_len()?;
        self.take(len)
    }

    pub fn read_fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub fn read_str(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.read_bytes()?).ok()
    }

    pub fn read_opt_str(&mut self) -> Option<Option<&'a str>> {
        if self.read_bool()? {
            Some(Some(self.read_str()?))
        } else {
            Some(None)
        }
    }

    pub fn finish(self) -> Option<()> {
        self.bytes.is_empty().then_some(())
    }
}

pub fn write_archive_objects(writer: &mut BinWriter, objects: &[ArchiveObjectInput]) {
    writer.write_len(objects.len());
    for object in objects {
        writer.write_str(&object.name);
        writer.write_u64(object.kind.code());
        writer.write_u64(object.class.code());
        writer.write_fixed(&object.object_id);
        writer.write_bytes(&object.bytes);
        writer.write_bool(object.in_declared_closure);
    }
}

pub fn read_archive_objects(reader: &mut BinReader<'_>) -> Option<Vec<ArchiveObjectInput>> {
    // Minimum encoded size per entry: 4 (name len) + 8 (kind) + 8 (class) + 48 (digest) + 4 (bytes len) + 1 (bool).
    let count = reader.read_count(73)?;
    let mut objects = Vec::with_capacity(count);
    for _ in 0..count {
        let name = reader.read_str()?.to_owned();
        let kind = ArchiveObjectKind::from_code(reader.read_u64()?)?;
        let class = EvidenceClass::from_code(reader.read_u64()?, 0).ok()?;
        let object_id = reader.read_fixed::<48>()?;
        let bytes = reader.read_bytes()?.to_vec();
        if sha384(&bytes) != object_id {
            return None;
        }
        let in_declared_closure = reader.read_bool()?;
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

pub fn write_signer_keys(writer: &mut BinWriter, signer_keys: &[(Vec<u8>, Vec<u8>)]) {
    writer.write_len(signer_keys.len());
    for (alg, encoded) in signer_keys {
        writer.write_bytes(alg);
        writer.write_bytes(encoded);
    }
}

pub fn read_signer_keys(reader: &mut BinReader<'_>) -> Option<SignerKeyPairs> {
    // Minimum encoded size per entry: 4 (alg len) + 4 (key len).
    let count = reader.read_count(8)?;
    let mut signer_keys = Vec::with_capacity(count);
    for _ in 0..count {
        let alg = reader.read_bytes()?.to_vec();
        let public_key = reader.read_bytes()?.to_vec();
        signer_keys.push((alg, public_key));
    }
    Some(signer_keys)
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
    hex(&sha384(&payload))
}

pub fn signed_proof_cache_key(scope: &HostedScope, not_before: u64, expiry: u64) -> String {
    signed_proof_cache_key_for(
        POSITIVE_PROOF,
        TEST_ONLY_STRICT_M6_DEVICE_KEY,
        TEST_ONLY_STRICT_M6_AGENT_KEY,
        scope,
        not_before,
        expiry,
    )
}

pub fn signed_proof_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "signed-proof-v{SIGNED_PROOF_CACHE_VERSION}-{cache_key}.bin"
    ))
}

fn serialize_signed_proof_cache(
    cache_key: &str,
    signed: &SignedM6Proof,
    signer_keys: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let encoded_scope = signed.scope.encode_vec().expect("encode hosted scope");
    let mut writer = BinWriter::new(SIGNED_PROOF_CACHE_MAGIC, SIGNED_PROOF_CACHE_VERSION);
    writer.write_str(cache_key);
    writer.write_bytes(&encoded_scope);
    writer.write_u64(signed.not_before);
    writer.write_u64(signed.expiry);
    writer.write_bytes(&signed.proof_bytes);
    write_archive_objects(&mut writer, &signed.closure_objects);
    write_signer_keys(&mut writer, signer_keys);
    writer.into_bytes()
}

fn deserialize_signed_proof_cache(
    bytes: &[u8],
    expected_key: &str,
    scope: &HostedScope,
    expected_not_before: u64,
    expected_expiry: u64,
) -> Option<SignedM6Proof> {
    let mut reader = BinReader::new(bytes, SIGNED_PROOF_CACHE_MAGIC, SIGNED_PROOF_CACHE_VERSION)?;
    if reader.read_str()? != expected_key {
        return None;
    }
    let expected_scope = scope.encode_vec().ok()?;
    if reader.read_bytes()? != expected_scope.as_slice() {
        return None;
    }
    let not_before = reader.read_u64()?;
    let expiry = reader.read_u64()?;
    if not_before != expected_not_before || expiry != expected_expiry {
        return None;
    }
    let proof_bytes = reader.read_bytes()?.to_vec();
    let closure_objects = read_archive_objects(&mut reader)?;
    let signer_keys = read_signer_keys(&mut reader)?;
    reader.finish()?;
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
