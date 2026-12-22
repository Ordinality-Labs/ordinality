//! Shared encoding, hashing, and key-serialization helpers for `pqvcs-server-sim` tests.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash as _, Hasher as _};

use aws_lc_rs::digest;
use pqvcs_kernel::crypto::KeyPair;

pub fn base64_encode(bytes: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let value = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(value >> 18) as usize & 63]);
        out.push(ALPHABET[(value >> 12) as usize & 63]);
        out.push(if chunk.len() > 1 {
            ALPHABET[(value >> 6) as usize & 63]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[value as usize & 63]
        } else {
            b'='
        });
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

pub fn sha384_array(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

pub fn native_digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    let alg = match algorithm {
        b"sha384" => &digest::SHA384,
        b"sha512" => &digest::SHA512,
        _ => return None,
    };
    Some(digest::digest(alg, bytes).as_ref().to_vec())
}

pub fn sha256_hex(bytes: &[u8]) -> &'static str {
    let digest = digest::digest(&digest::SHA256, bytes);
    Box::leak(hex(digest.as_ref()).into_boxed_str())
}

pub fn hash64(seed: u64, bytes: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    seed.hash(&mut hasher);
    bytes.hash(&mut hasher);
    hasher.finish()
}

pub fn deterministic_native_digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    let width = match algorithm {
        b"sha384" => 48,
        b"sha512" => 64,
        _ => return None,
    };
    let mut out = Vec::with_capacity(width);
    let mut round = 0u64;
    while out.len() < width {
        out.extend_from_slice(&hash64(round, bytes).to_be_bytes());
        round = round.wrapping_add(1);
    }
    out.truncate(width);
    Some(out)
}

pub fn typed_keypair(key: &KeyPair) -> Vec<u8> {
    let mut out = Vec::new();
    for bytes in [key.alg().id(), key.public().encode().as_slice()] {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    out
}
