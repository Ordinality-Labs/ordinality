//! Pure-Rust OpenSSH `SSHSIG` v1 signing, verification, and `openssh-key-v1`
//! Ed25519 key serialization/parsing (`#![forbid(unsafe_code)]`).
//!
//! Produces standard `-----BEGIN SSH SIGNATURE-----` blocks compatible with
//! `ssh-keygen -Y verify`, `git verify-commit`, GitHub, and GitLab commit
//! signature verification badges.

use std::path::Path;

#[cfg(test)]
use pqvcs_kernel::crypto::jws::random_bytes;
use pqvcs_kernel::crypto::jws::{sha256_digest, sha512_digest, verify_ed25519, Ed25519SigningKey};
use zeroize::Zeroizing;

use crate::base64::{decode_standard_whitespace, encode_standard, encode_standard_wrapped};

const SSHSIG_MAGIC: &[u8] = b"SSHSIG";
const SSHSIG_VERSION: u32 = 1;
const SSHSIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const SSHSIG_END: &str = "-----END SSH SIGNATURE-----";
const OPENSSH_KEY_BEGIN: &str = concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----");
const OPENSSH_KEY_END: &str = concat!("-----END OPENSSH ", "PRIVATE KEY-----");
const OPENSSH_AUTH_MAGIC: &[u8] = b"openssh-key-v1\0";
const KEY_TYPE_ED25519: &str = "ssh-ed25519";

/// Parsed OpenSSH `SSHSIG` v1 signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedSshSig {
    /// Raw 32-byte Ed25519 public key.
    pub(crate) pubkey: [u8; 32],
    /// OpenSSH public key blob (`string("ssh-ed25519") || string(pubkey)`).
    pub(crate) pubkey_blob: Vec<u8>,
    /// Signature namespace (e.g. `"git"`).
    pub(crate) namespace: String,
    /// Hash algorithm name (`"sha512"` or `"sha256"`).
    pub(crate) hash_alg: String,
    /// Raw 64-byte Ed25519 signature.
    pub(crate) signature: [u8; 64],
}

/// One parsed entry from an OpenSSH `allowed_signers` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AllowedSigner {
    /// Comma-separated principal pattern(s) (first column).
    pub(crate) principals: Vec<String>,
    /// Optional comma-separated allowed namespaces from `namespaces="..."`.
    pub(crate) namespaces: Option<Vec<String>>,
    /// Raw 32-byte Ed25519 public key.
    pub(crate) pubkey: [u8; 32],
}

fn push_ssh_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    push_ssh_u32(out, len);
    out.extend_from_slice(data);
}

fn read_ssh_u32(input: &[u8]) -> Result<(u32, &[u8]), String> {
    let head = input
        .get(..4)
        .ok_or_else(|| "unexpected EOF reading SSH uint32".to_owned())?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(head);
    let rest = input.get(4..).unwrap_or_default();
    Ok((u32::from_be_bytes(arr), rest))
}

fn read_ssh_string(input: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let (len_u32, rest) = read_ssh_u32(input)?;
    let len = usize::try_from(len_u32).map_err(|_| "SSH string length overflow".to_owned())?;
    let val = rest
        .get(..len)
        .ok_or_else(|| "truncated SSH string".to_owned())?;
    let tail = rest.get(len..).unwrap_or_default();
    Ok((val, tail))
}

/// Encodes an Ed25519 public key into its OpenSSH wire blob.
pub(crate) fn encode_ed25519_pubkey_blob(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(51);
    push_ssh_string(&mut out, KEY_TYPE_ED25519.as_bytes());
    push_ssh_string(&mut out, pubkey);
    out
}

/// Parses an OpenSSH `ssh-ed25519` wire public key blob into the 32-byte key.
pub(crate) fn parse_ed25519_pubkey_blob(blob: &[u8]) -> Result<[u8; 32], String> {
    let (ktype, rest) = read_ssh_string(blob)?;
    if ktype != KEY_TYPE_ED25519.as_bytes() {
        return Err(format!(
            "unsupported SSH key type '{}' (expected {KEY_TYPE_ED25519})",
            String::from_utf8_lossy(ktype)
        ));
    }
    let (pk, tail) = read_ssh_string(rest)?;
    if !tail.is_empty() || pk.len() != 32 {
        return Err("malformed ssh-ed25519 public key blob".to_owned());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(pk);
    Ok(out)
}

/// Formats an OpenSSH `.pub` line (`ssh-ed25519 <base64> <comment>\n`).
#[cfg(test)]
pub(crate) fn format_openssh_pubkey_line(pubkey: &[u8; 32], comment: &str) -> String {
    let blob = encode_ed25519_pubkey_blob(pubkey);
    let b64 = encode_standard(&blob);
    if comment.is_empty() {
        format!("{KEY_TYPE_ED25519} {b64}\n")
    } else {
        format!("{KEY_TYPE_ED25519} {b64} {comment}\n")
    }
}

/// Computes the OpenSSH `SHA256:<base64-no-pad>` fingerprint of a public key blob.
pub(crate) fn ssh_fingerprint_sha256(pubkey_blob: &[u8]) -> String {
    let digest = sha256_digest(pubkey_blob);
    let b64 = encode_standard(&digest);
    format!("SHA256:{}", b64.trim_end_matches('='))
}

/// Serializes an [`Ed25519SigningKey`] in standard unencrypted OpenSSH
/// `openssh-key-v1` PEM format (`OPENSSH PRIVATE KEY` armor).
#[cfg(test)]
pub(crate) fn encode_openssh_ed25519_private_key(
    key: &Ed25519SigningKey,
    comment: &str,
) -> Result<Zeroizing<String>, String> {
    let pubkey = key.public_key_bytes();
    let pubkey_blob = encode_ed25519_pubkey_blob(&pubkey);
    let mut check_bytes = [0u8; 4];
    random_bytes(&mut check_bytes).map_err(|_| "failed to generate OpenSSH checkint".to_owned())?;
    let checkint = u32::from_be_bytes(check_bytes);

    let mut priv_sec = Zeroizing::new(Vec::with_capacity(160));
    push_ssh_u32(&mut priv_sec, checkint);
    push_ssh_u32(&mut priv_sec, checkint);
    push_ssh_string(&mut priv_sec, KEY_TYPE_ED25519.as_bytes());
    push_ssh_string(&mut priv_sec, &pubkey);
    let mut seed_and_pub = Zeroizing::new([0u8; 64]);
    seed_and_pub[..32].copy_from_slice(key.seed());
    seed_and_pub[32..].copy_from_slice(&pubkey);
    push_ssh_string(&mut priv_sec, seed_and_pub.as_slice());
    push_ssh_string(&mut priv_sec, comment.as_bytes());
    let mut pad = 1u8;
    while priv_sec.len() % 8 != 0 {
        priv_sec.push(pad);
        pad = pad.wrapping_add(1);
    }

    let mut blob = Zeroizing::new(Vec::with_capacity(256));
    blob.extend_from_slice(OPENSSH_AUTH_MAGIC);
    push_ssh_string(&mut blob, b"none"); // ciphername
    push_ssh_string(&mut blob, b"none"); // kdfname
    push_ssh_string(&mut blob, b""); // kdfoptions
    push_ssh_u32(&mut blob, 1); // num keys
    push_ssh_string(&mut blob, &pubkey_blob);
    push_ssh_string(&mut blob, &priv_sec);

    let body = encode_standard_wrapped(&blob, 70);
    Ok(Zeroizing::new(format!(
        "{OPENSSH_KEY_BEGIN}\n{body}\n{OPENSSH_KEY_END}\n"
    )))
}

/// Parses an unencrypted OpenSSH `openssh-key-v1` Ed25519 private key PEM.
pub(crate) fn parse_openssh_ed25519_private_key(pem: &str) -> Result<Ed25519SigningKey, String> {
    let mut in_block = false;
    let mut b64 = String::new();
    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if !in_block {
            if line == OPENSSH_KEY_BEGIN {
                in_block = true;
            }
            continue;
        }
        if line == OPENSSH_KEY_END {
            break;
        }
        b64.push_str(line);
    }
    if !in_block || b64.is_empty() {
        return Err("missing OPENSSH PRIVATE KEY PEM block".to_owned());
    }
    let blob = Zeroizing::new(
        decode_standard_whitespace(&b64)
            .map_err(|e| format!("invalid OPENSSH PRIVATE KEY base64: {e}"))?,
    );
    if !blob.starts_with(OPENSSH_AUTH_MAGIC) {
        return Err("invalid openssh-key-v1 magic header".to_owned());
    }
    let rest = blob.get(OPENSSH_AUTH_MAGIC.len()..).unwrap_or_default();
    let (cipher, rest) = read_ssh_string(rest)?;
    let (kdf, rest) = read_ssh_string(rest)?;
    let (_kdf_opts, rest) = read_ssh_string(rest)?;
    if cipher != b"none" || kdf != b"none" {
        return Err(
            "passphrase-encrypted OpenSSH private keys are not supported directly; use an unencrypted key or ssh-agent"
                .to_owned(),
        );
    }
    let (num_keys, rest) = read_ssh_u32(rest)?;
    if num_keys < 1 {
        return Err("OpenSSH private key file contains zero keys".to_owned());
    }
    let (_pubkey_blob, rest) = read_ssh_string(rest)?;
    let (priv_sec, _) = read_ssh_string(rest)?;

    let (check1, rest) = read_ssh_u32(priv_sec)?;
    let (check2, rest) = read_ssh_u32(rest)?;
    if check1 != check2 {
        return Err("OpenSSH private key checkint mismatch".to_owned());
    }
    let (ktype, rest) = read_ssh_string(rest)?;
    if ktype != KEY_TYPE_ED25519.as_bytes() {
        return Err(format!(
            "unsupported OpenSSH private key type '{}' (expected {KEY_TYPE_ED25519})",
            String::from_utf8_lossy(ktype)
        ));
    }
    let (_pk_bytes, rest) = read_ssh_string(rest)?;
    let (priv_bytes, _) = read_ssh_string(rest)?;
    let seed_slice = priv_bytes
        .get(..32)
        .ok_or_else(|| "truncated Ed25519 private key seed".to_owned())?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(seed_slice);
    Ed25519SigningKey::from_seed(&seed).map_err(|_| "invalid Ed25519 private key seed".to_owned())
}

/// Loads an OpenSSH Ed25519 private key from `path`.
pub(crate) fn load_openssh_ed25519_private_key(path: &Path) -> Result<Ed25519SigningKey, String> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read SSH key '{}': {e}", path.display()))?,
    );
    parse_openssh_ed25519_private_key(&text)
}

fn build_sshsig_signed_data(
    namespace: &str,
    hash_alg: &str,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let digest: Vec<u8> = match hash_alg {
        "sha512" => sha512_digest(payload).to_vec(),
        "sha256" => sha256_digest(payload).to_vec(),
        other => {
            return Err(format!(
                "unsupported SSHSIG hash algorithm '{other}' (expected sha512 or sha256)"
            ));
        }
    };
    let mut out = Vec::with_capacity(
        SSHSIG_MAGIC
            .len()
            .saturating_add(namespace.len())
            .saturating_add(hash_alg.len())
            .saturating_add(digest.len())
            .saturating_add(24),
    );
    out.extend_from_slice(SSHSIG_MAGIC);
    push_ssh_string(&mut out, namespace.as_bytes());
    push_ssh_string(&mut out, b""); // reserved
    push_ssh_string(&mut out, hash_alg.as_bytes());
    push_ssh_string(&mut out, &digest);
    Ok(out)
}

/// Signs `payload` under `namespace` (e.g. `"git"`) using `key` and returns the
/// armored `-----BEGIN SSH SIGNATURE-----` block (SSHSIG v1, SHA-512).
pub(crate) fn sign_sshsig(
    key: &Ed25519SigningKey,
    namespace: &str,
    payload: &[u8],
) -> Result<String, String> {
    let hash_alg = "sha512";
    let signed_data = build_sshsig_signed_data(namespace, hash_alg, payload)?;
    let raw_sig = key.sign(&signed_data);
    let pubkey = key.public_key_bytes();
    let pubkey_blob = encode_ed25519_pubkey_blob(&pubkey);

    let mut sig_blob = Vec::with_capacity(83);
    push_ssh_string(&mut sig_blob, KEY_TYPE_ED25519.as_bytes());
    push_ssh_string(&mut sig_blob, &raw_sig);

    let mut blob = Vec::with_capacity(256);
    blob.extend_from_slice(SSHSIG_MAGIC);
    push_ssh_u32(&mut blob, SSHSIG_VERSION);
    push_ssh_string(&mut blob, &pubkey_blob);
    push_ssh_string(&mut blob, namespace.as_bytes());
    push_ssh_string(&mut blob, b""); // reserved
    push_ssh_string(&mut blob, hash_alg.as_bytes());
    push_ssh_string(&mut blob, &sig_blob);

    let body = encode_standard_wrapped(&blob, 70);
    Ok(format!("{SSHSIG_BEGIN}\n{body}\n{SSHSIG_END}\n"))
}

/// Parses an armored `-----BEGIN SSH SIGNATURE-----` block.
pub(crate) fn parse_sshsig(armored: &str) -> Result<ParsedSshSig, String> {
    let mut in_block = false;
    let mut b64 = String::new();
    for raw_line in armored.lines() {
        let line = raw_line.trim();
        if !in_block {
            if line == SSHSIG_BEGIN {
                in_block = true;
            }
            continue;
        }
        if line == SSHSIG_END {
            break;
        }
        b64.push_str(line);
    }
    if !in_block || b64.is_empty() {
        return Err("missing SSH SIGNATURE armor block".to_owned());
    }
    let blob =
        decode_standard_whitespace(&b64).map_err(|e| format!("invalid SSHSIG base64: {e}"))?;
    if !blob.starts_with(SSHSIG_MAGIC) {
        return Err("invalid SSHSIG magic prefix".to_owned());
    }
    let rest = blob.get(SSHSIG_MAGIC.len()..).unwrap_or_default();
    let (version, rest) = read_ssh_u32(rest)?;
    if version != SSHSIG_VERSION {
        return Err(format!("unsupported SSHSIG version {version}"));
    }
    let (pubkey_blob, rest) = read_ssh_string(rest)?;
    let pubkey = parse_ed25519_pubkey_blob(pubkey_blob)?;
    let (ns_bytes, rest) = read_ssh_string(rest)?;
    let namespace = std::str::from_utf8(ns_bytes)
        .map_err(|_| "SSHSIG namespace is not valid UTF-8".to_owned())?
        .to_owned();
    let (_reserved, rest) = read_ssh_string(rest)?;
    let (hash_bytes, rest) = read_ssh_string(rest)?;
    let hash_alg = std::str::from_utf8(hash_bytes)
        .map_err(|_| "SSHSIG hash_algorithm is not valid UTF-8".to_owned())?
        .to_owned();
    let (sig_blob, tail) = read_ssh_string(rest)?;
    if !tail.is_empty() {
        return Err("trailing bytes in SSHSIG blob".to_owned());
    }
    let (sig_type, sig_rest) = read_ssh_string(sig_blob)?;
    if sig_type != KEY_TYPE_ED25519.as_bytes() {
        return Err(format!(
            "unsupported SSHSIG signature type '{}'",
            String::from_utf8_lossy(sig_type)
        ));
    }
    let (sig_raw, sig_tail) = read_ssh_string(sig_rest)?;
    if !sig_tail.is_empty() || sig_raw.len() != 64 {
        return Err("malformed Ed25519 signature in SSHSIG".to_owned());
    }
    let mut signature = [0u8; 64];
    signature.copy_from_slice(sig_raw);

    Ok(ParsedSshSig {
        pubkey,
        pubkey_blob: pubkey_blob.to_vec(),
        namespace,
        hash_alg,
        signature,
    })
}

/// Cryptographically verifies a parsed `SSHSIG` against `expected_namespace` and `payload`.
pub(crate) fn verify_sshsig(
    parsed: &ParsedSshSig,
    expected_namespace: &str,
    payload: &[u8],
) -> Result<(), String> {
    if parsed.namespace != expected_namespace {
        return Err(format!(
            "SSHSIG namespace mismatch: expected '{expected_namespace}', got '{}'",
            parsed.namespace
        ));
    }
    let signed_data = build_sshsig_signed_data(&parsed.namespace, &parsed.hash_alg, payload)?;
    verify_ed25519(&parsed.pubkey, &signed_data, &parsed.signature)
        .map_err(|_| "SSHSIG Ed25519 signature verification failed".to_owned())
}

/// Parses an OpenSSH `allowed_signers` file.
pub(crate) fn parse_allowed_signers(text: &str) -> Vec<AllowedSigner> {
    let mut entries = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(principals_col) = parts.next() else {
            continue;
        };
        let principals: Vec<String> = principals_col
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if principals.is_empty() {
            continue;
        }
        let Some(second) = parts.next() else {
            continue;
        };
        let (namespaces, key_type, key_b64) = if second == KEY_TYPE_ED25519 {
            let Some(b64) = parts.next() else {
                continue;
            };
            (None, second, b64)
        } else {
            // Options column (e.g. `namespaces="git"`), followed by key type and base64 key.
            let ns = extract_namespaces_option(second);
            let Some(ktype) = parts.next() else {
                continue;
            };
            let Some(b64) = parts.next() else {
                continue;
            };
            (ns, ktype, b64)
        };
        if key_type != KEY_TYPE_ED25519 {
            continue;
        }
        let Ok(blob) = decode_standard_whitespace(key_b64) else {
            continue;
        };
        let Ok(pubkey) = parse_ed25519_pubkey_blob(&blob) else {
            continue;
        };
        entries.push(AllowedSigner {
            principals,
            namespaces,
            pubkey,
        });
    }
    entries
}

fn extract_namespaces_option(opts: &str) -> Option<Vec<String>> {
    for part in opts.split(',') {
        if let Some(rest) = part.strip_prefix("namespaces=") {
            let unquoted = rest.trim_matches('"');
            let items: Vec<String> = unquoted
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if !items.is_empty() {
                return Some(items);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{parse_sshsig, sign_sshsig, verify_sshsig, Ed25519SigningKey};

    #[test]
    fn openssh_key_and_sshsig_round_trip() {
        let key = Ed25519SigningKey::generate().unwrap();
        let pem = super::encode_openssh_ed25519_private_key(&key, "test@example.com").unwrap();
        let parsed_key = super::parse_openssh_ed25519_private_key(&pem).unwrap();
        assert_eq!(parsed_key.public_key_bytes(), key.public_key_bytes());
        let sig = sign_sshsig(&parsed_key, "git", b"commit payload\n").unwrap();
        let parsed_sig = parse_sshsig(&sig).unwrap();
        verify_sshsig(&parsed_sig, "git", b"commit payload\n").unwrap();
        assert!(verify_sshsig(&parsed_sig, "git", b"tampered\n").is_err());
        assert!(verify_sshsig(&parsed_sig, "file", b"commit payload\n").is_err());
    }

    #[test]
    fn allowed_signers_parses_with_and_without_namespaces() {
        let key = Ed25519SigningKey::generate().unwrap();
        let pub_line = super::format_openssh_pubkey_line(&key.public_key_bytes(), "");
        let content = format!(
            "# comment\nalice@example.com namespaces=\"git\" {pub_line}bob@example.com {pub_line}"
        );
        let parsed = super::parse_allowed_signers(&content);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].principals, vec!["alice@example.com"]);
        assert_eq!(
            parsed[0].namespaces.as_deref(),
            Some(&["git".to_owned()][..])
        );
        assert_eq!(parsed[1].principals, vec!["bob@example.com"]);
        assert_eq!(parsed[1].namespaces, None);
    }
}
