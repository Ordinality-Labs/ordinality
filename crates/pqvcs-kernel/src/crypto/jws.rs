//! Offline JWS (RFC 7515) signature verification helpers for OIDC JWTs.
//!
//! All cryptographic verification goes through `aws-lc-rs`, keeping the
//! trust-crate crypto boundary intact.

use aws_lc_rs::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED,
    RSA_PKCS1_2048_8192_SHA256,
};

use crate::error::SigError;

/// Maximum RSA modulus length supported (8192 bits = 1024 bytes).
const MAX_RSA_MODULUS_LEN: usize = 1024;
/// Minimum RSA modulus length supported (2048 bits = 256 bytes).
const MIN_RSA_MODULUS_LEN: usize = 256;
/// P-256 coordinate length in bytes.
const P256_COORD_LEN: usize = 32;
/// P-384 coordinate length in bytes.
const P384_COORD_LEN: usize = 48;

/// Verifies an `RS256` (RSA PKCS#1 v1.5 with SHA-256) JWS signature using raw
/// big-endian RSA public key components `n` (modulus) and `e` (exponent).
pub fn verify_jws_rs256(
    n: &[u8],
    e: &[u8],
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    if n.len() < MIN_RSA_MODULUS_LEN || n.len() > MAX_RSA_MODULUS_LEN || e.is_empty() {
        return Err(SigError::Malformed);
    }
    let pk = RsaPublicKeyComponents { n, e };
    pk.verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, signature)
        .map_err(|_| SigError::Malformed)
}

/// Verifies an `ES256` (ECDSA P-256 with SHA-256, fixed-width `r || s`) JWS
/// signature using raw big-endian coordinates `x` and `y`.
pub fn verify_jws_es256(
    x: &[u8],
    y: &[u8],
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    if x.len() != P256_COORD_LEN || y.len() != P256_COORD_LEN || signature.len() != 64 {
        return Err(SigError::Malformed);
    }
    let mut point = [0u8; 1 + P256_COORD_LEN * 2];
    if let Some(first) = point.first_mut() {
        *first = 0x04;
    }
    if let Some(dst) = point.get_mut(1..=P256_COORD_LEN) {
        dst.copy_from_slice(x);
    }
    if let Some(dst) = point.get_mut(1 + P256_COORD_LEN..) {
        dst.copy_from_slice(y);
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
        .verify(signing_input, signature)
        .map_err(|_| SigError::EcdsaFailed)
}

/// Verifies an `ES384` (ECDSA P-384 with SHA-384, fixed-width `r || s`) JWS
/// signature using raw big-endian coordinates `x` and `y`.
pub fn verify_jws_es384(
    x: &[u8],
    y: &[u8],
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    if x.len() != P384_COORD_LEN || y.len() != P384_COORD_LEN || signature.len() != 96 {
        return Err(SigError::Malformed);
    }
    let mut point = [0u8; 1 + P384_COORD_LEN * 2];
    if let Some(first) = point.first_mut() {
        *first = 0x04;
    }
    if let Some(dst) = point.get_mut(1..=P384_COORD_LEN) {
        dst.copy_from_slice(x);
    }
    if let Some(dst) = point.get_mut(1 + P384_COORD_LEN..) {
        dst.copy_from_slice(y);
    }
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &point)
        .verify(signing_input, signature)
        .map_err(|_| SigError::EcdsaFailed)
}
