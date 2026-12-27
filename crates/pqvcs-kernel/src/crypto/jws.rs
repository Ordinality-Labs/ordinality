//! Offline JWS (RFC 7515) signature verification helpers for OIDC JWTs.
//!
//! All cryptographic verification goes through `aws-lc-rs`, keeping the
//! trust-crate crypto boundary intact.

use aws_lc_rs::digest::{digest, SHA256, SHA384, SHA512};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair as AwsKeyPair, RsaKeyPair, RsaPublicKeyComponents, UnparsedPublicKey,
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_ASN1,
    ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_2048_8192_SHA512, RSA_PKCS1_SHA256,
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

/// Computes a SHA-256 digest via `aws-lc-rs` (used for RFC 3161 / CMS message
/// imprints and signed-attribute digests).
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, data).as_ref());
    out
}

/// Computes a SHA-384 digest via `aws-lc-rs`.
pub fn sha384_digest(data: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out.copy_from_slice(digest(&SHA384, data).as_ref());
    out
}

/// Computes a SHA-512 digest via `aws-lc-rs`.
pub fn sha512_digest(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(digest(&SHA512, data).as_ref());
    out
}

/// Verifies an RSA PKCS#1 v1.5 signature with SHA-384 using big-endian `(n, e)`.
pub fn verify_rsa_pkcs1_sha384(
    n: &[u8],
    e: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    if n.len() < MIN_RSA_MODULUS_LEN || n.len() > MAX_RSA_MODULUS_LEN || e.is_empty() {
        return Err(SigError::Malformed);
    }
    let pk = RsaPublicKeyComponents { n, e };
    pk.verify(&RSA_PKCS1_2048_8192_SHA384, message, signature)
        .map_err(|_| SigError::Malformed)
}

/// Verifies an RSA PKCS#1 v1.5 signature with SHA-512 using big-endian `(n, e)`.
pub fn verify_rsa_pkcs1_sha512(
    n: &[u8],
    e: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    if n.len() < MIN_RSA_MODULUS_LEN || n.len() > MAX_RSA_MODULUS_LEN || e.is_empty() {
        return Err(SigError::Malformed);
    }
    let pk = RsaPublicKeyComponents { n, e };
    pk.verify(&RSA_PKCS1_2048_8192_SHA512, message, signature)
        .map_err(|_| SigError::Malformed)
}

/// Verifies a DER-encoded (ASN.1) ECDSA P-256 SHA-256 signature using an
/// uncompressed SEC1 point (`0x04 || x || y`).
pub fn verify_ecdsa_p256_sha256_asn1(
    uncompressed_point: &[u8],
    message: &[u8],
    der_signature: &[u8],
) -> Result<(), SigError> {
    if uncompressed_point.len() != 1 + P256_COORD_LEN * 2
        || uncompressed_point.first() != Some(&0x04)
    {
        return Err(SigError::Malformed);
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, uncompressed_point)
        .verify(message, der_signature)
        .map_err(|_| SigError::EcdsaFailed)
}

/// Verifies a DER-encoded (ASN.1) ECDSA P-384 SHA-384 signature using an
/// uncompressed SEC1 point (`0x04 || x || y`).
pub fn verify_ecdsa_p384_sha384_asn1(
    uncompressed_point: &[u8],
    message: &[u8],
    der_signature: &[u8],
) -> Result<(), SigError> {
    if uncompressed_point.len() != 1 + P384_COORD_LEN * 2
        || uncompressed_point.first() != Some(&0x04)
    {
        return Err(SigError::Malformed);
    }
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, uncompressed_point)
        .verify(message, der_signature)
        .map_err(|_| SigError::EcdsaFailed)
}

/// Computes an HMAC-SHA256 tag via `aws-lc-rs` (used for AWS SigV4 request signing).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Signs `signing_input` using RS256 (RSA PKCS#1 v1.5 with SHA-256) from a
/// PKCS#8 DER RSA private key (used for GCP service-account OAuth2 JWT assertions).
pub fn sign_jws_rs256_pkcs8(pkcs8_der: &[u8], signing_input: &[u8]) -> Result<Vec<u8>, SigError> {
    let key_pair = RsaKeyPair::from_pkcs8(pkcs8_der).map_err(|_| SigError::Malformed)?;
    let rng = SystemRandom::new();
    let mut sig = vec![0u8; key_pair.public_modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, signing_input, &mut sig)
        .map_err(|_| SigError::Malformed)?;
    Ok(sig)
}

/// Verifies a raw 64-byte Ed25519 signature against a 32-byte Ed25519 public key
/// (used for OpenSSH `SSHSIG` and Rekor Ed25519 checkpoint verification).
pub fn verify_ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), SigError> {
    if public_key.len() != 32 || signature.len() != 64 {
        return Err(SigError::Malformed);
    }
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(message, signature)
        .map_err(|_| SigError::Malformed)
}

/// Ed25519 signing key backed by `aws-lc-rs` (used for forge-compatible OpenSSH
/// `SSHSIG` commit signatures).
pub struct Ed25519SigningKey {
    seed: zeroize::Zeroizing<[u8; 32]>,
    pair: Ed25519KeyPair,
}

impl std::fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("public_key_len", &32)
            .finish()
    }
}

impl Ed25519SigningKey {
    /// Generates a fresh Ed25519 signing key using `aws-lc-rs` `SystemRandom`.
    pub fn generate() -> Result<Self, SigError> {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        random_bytes(seed.as_mut())?;
        Self::from_seed(&seed)
    }

    /// Reconstructs an Ed25519 signing key from its 32-byte private seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, SigError> {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| SigError::Malformed)?;
        Ok(Self {
            seed: zeroize::Zeroizing::new(*seed),
            pair,
        })
    }

    /// Returns the 32-byte private seed (for OpenSSH key serialization).
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Returns the 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.pair.public_key().as_ref());
        out
    }

    /// Signs `message` and returns the 64-byte Ed25519 signature.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let sig = self.pair.sign(message);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }
}

/// Fills `out` with cryptographically secure random bytes from `aws-lc-rs`.
pub fn random_bytes(out: &mut [u8]) -> Result<(), SigError> {
    let rng = SystemRandom::new();
    rng.fill(out).map_err(|_| SigError::Malformed)
}
