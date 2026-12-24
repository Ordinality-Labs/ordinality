//! Exportable keys and the Secret_Key format (signing on-ramp, Requirement 2).
//!
//! A Secret_Key is the canonical record `pqvcs/secretkey/v1` holding, in order,
//! the algorithm ID the key is bound to, the private key and the Key_ID. The
//! private key follows RFC 10073 section 4.2: the 32-byte ML-DSA-87 seed, then
//! for composite keys the fixed 64-byte RFC 5915 `ECPrivateKey`
//! `30 3e 02 01 01 04 30 ‖ scalar(48) ‖ a0 07 06 05 2b 81 04 00 22`. Its text
//! form, Secret_Key_Text, is [`SECRET_KEY_TEXT_PREFIX`] and the lowercase hex
//! of the encoding.
//!
//! Only [`KeyPair::generate_exportable`] makes keys that can be exported;
//! [`KeyPair::generate`] and [`KeyPair::generate_composite`] keep theirs inside
//! AWS-LC (Requirement 2.10). The ECDSA scalar comes from AWS-LC's
//! `as_be_bytes`, never from our own code (`docs/spike-onramp-keys.md`).
//!
//! **Private-key memory (Requirement 2.11).** Every buffer here that holds
//! private bytes is a [`Zeroizing`] value created at its final size: the seed,
//! the private key, the encoding (through [`Encoder::with_capacity`], and
//! returned by [`SecretKey::encode`] still as a `Zeroizing` value), the text,
//! and the decoded bytes in [`SecretKey::from_text`]. For that reason
//! `SecretKey` has its own `encode` and `decode` instead of implementing
//! [`Canonical`](crate::encoding::Canonical), whose `encode` returns a plain
//! `Vec<u8>`.
//!
// shortcut: AWS-LC's internal key copies, the OS environment block, pipe
// buffers, swap, core dumps and terminal scrollback after --print-secret are
// not cleared by us; upgrade with the M2 OS keystore.

use std::fmt;

use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P384_SHA384_ASN1_SIGNING};
use zeroize::Zeroizing;

use super::backend::default_backend;
use super::keys::{
    default_composite_algorithm, EcdsaPrivate, KeyId, KeyPair, MlDsaPrivate, Profile, SigAlgorithm,
    MLDSA_SEED_LEN,
};
use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};

/// The fixed start of every Secret_Key_Text (Requirement 2.4).
pub const SECRET_KEY_TEXT_PREFIX: &str = "pqvcs-secret-key-v1:";

/// The bytes before the scalar in the 64-byte RFC 5915 form: SEQUENCE (62
/// bytes), INTEGER 1, OCTET STRING (48 bytes).
const ECDSA_FORM_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
/// The bytes after the scalar: `[0]` with the `secp384r1` OID, no public key.
const ECDSA_FORM_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
/// ECDSA P-384 scalar length.
const ECDSA_SCALAR_LEN: usize = 48;
/// The whole 64-byte RFC 5915 form.
const ECDSA_FORM_LEN: usize = 64;
/// The P-384 group order n (SEC 2, section 2.5.1), big-endian.
const P384_ORDER: [u8; ECDSA_SCALAR_LEN] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
    0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, //
    0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// Longest Secret_Key encoding (an interim-bound composite key), so text
/// longer than twice this is refused before anything is allocated.
const MAX_ENCODED_LEN: usize = 214;

/// The private key length for `alg`: 96 bytes composite, 32 bytes strict.
fn private_len(alg: SigAlgorithm) -> usize {
    if alg.is_composite() {
        MLDSA_SEED_LEN.saturating_add(ECDSA_FORM_LEN)
    } else {
        MLDSA_SEED_LEN
    }
}

/// The exact Secret_Key encoding length for `alg`: 203 bytes for an RFC-bound
/// composite key, 214 interim-bound, 120 strict.
fn encoded_len(alg: SigAlgorithm) -> usize {
    let tag = DomainTag::SECRET_KEY.name().len().saturating_add(1);
    let field = |n: usize| n.saturating_add(4);
    tag.saturating_add(field(alg.id().len()))
        .saturating_add(field(private_len(alg)))
        .saturating_add(field(KeyId::LEN))
}

const ERR_ECDSA_FORM: &str = "ECDSA private key is not the 64-byte RFC 5915 form";
const ERR_ECDSA_SCALAR: &str = "ECDSA private key is 0 or not below the P-384 group order";

/// Checks that `form` is exactly the 64-byte RFC 5915 form with a scalar `s`,
/// `0 < s < n` (Requirement 2.12). This runs before AWS-LC sees the bytes,
/// because `EcdsaKeyPair::from_private_key_der` also accepts PKCS#8, trailing
/// bytes and shorter scalars, which would give one key several encodings.
fn check_ecdsa_form(form: &[u8]) -> Result<(), &'static str> {
    let scalar = form
        .strip_prefix(ECDSA_FORM_PREFIX.as_slice())
        .and_then(|rest| rest.strip_suffix(ECDSA_FORM_SUFFIX.as_slice()))
        .filter(|scalar| scalar.len() == ECDSA_SCALAR_LEN)
        .ok_or(ERR_ECDSA_FORM)?;
    // Equal-length big-endian byte strings compare like the numbers they hold.
    if scalar.iter().all(|&b| b == 0) || scalar >= P384_ORDER.as_slice() {
        return Err(ERR_ECDSA_SCALAR);
    }
    Ok(())
}

/// Private key bytes, cleared when dropped. `Debug` prints nothing of them.
struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// A copy of `b` in a buffer of exactly its length.
    fn copy_of(b: &[u8]) -> Self {
        let mut v = Zeroizing::new(Vec::with_capacity(b.len()));
        v.extend_from_slice(b);
        Self(v)
    }

    fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// A Secret_Key_Text, cleared when dropped. `Debug` prints nothing of it, and
/// it has no `Display`.
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    /// The text: [`SECRET_KEY_TEXT_PREFIX`] and lowercase hex, no line ending.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText(<redacted>)")
    }
}

/// An exported private key bound to one algorithm (Requirement 2).
///
/// Made only by [`KeyPair::generate_exportable`] or by decoding. `Debug`
/// prints only the Key_ID (Requirement 2.9).
pub struct SecretKey {
    alg: SigAlgorithm,
    private: SecretBytes,
    key_id: KeyId,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.alg == other.alg
            && self.key_id == other.key_id
            && self.private.as_slice() == other.private.as_slice()
    }
}

impl Eq for SecretKey {}

impl SecretKey {
    /// The algorithm the key is bound to.
    pub fn alg(&self) -> SigAlgorithm {
        self.alg
    }

    /// The Key_ID the record carries.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// Rebuilds the key pair with exactly the algorithm binding this key names,
    /// never another one (Requirements 2.5, 2.7).
    ///
    /// - [`KernelError::ContextUnavailable`] for an RFC-bound key in a build
    ///   without the ML-DSA context-string capability.
    /// - [`KernelError::SecretKey`] if the ECDSA part is not the exact 64-byte
    ///   form with `0 < scalar < n`, AWS-LC rejects a part, or the rebuilt
    ///   key's Key_ID differs from the stored one.
    pub fn key_pair(&self) -> Result<KeyPair, KernelError> {
        if self.alg == SigAlgorithm::CompositeMlDsa87EcdsaP384
            && !default_backend().supports_context()
        {
            return Err(KernelError::ContextUnavailable);
        }
        let bad_length = KernelError::SecretKey("private key has the wrong length");
        if self.private.as_slice().len() != private_len(self.alg) {
            return Err(bad_length);
        }
        let (seed, ecdsa_form) = self
            .private
            .as_slice()
            .split_at_checked(MLDSA_SEED_LEN)
            .ok_or(bad_length)?;
        let seed: &[u8; MLDSA_SEED_LEN] = seed
            .try_into()
            .map_err(|_| KernelError::SecretKey("private key has the wrong length"))?;
        let mldsa = MlDsaPrivate::from_seed(seed)
            .map_err(|_| KernelError::SecretKey("ML-DSA-87 seed rejected"))?;
        let ecdsa = if self.alg.is_composite() {
            check_ecdsa_form(ecdsa_form).map_err(KernelError::SecretKey)?;
            Some(
                EcdsaPrivate::from_private_key_der(ecdsa_form)
                    .map_err(|_| KernelError::SecretKey("ECDSA P-384 private key rejected"))?,
            )
        } else {
            None
        };
        let pair = KeyPair::from_parts(self.alg, mldsa, ecdsa)
            .map_err(|_| KernelError::SecretKey("private key does not match its algorithm"))?;
        if pair.key_id() != self.key_id {
            return Err(KernelError::SecretKey(
                "Key_ID does not match the private key",
            ));
        }
        Ok(pair)
    }

    /// The Secret_Key_Text: [`SECRET_KEY_TEXT_PREFIX`] and the lowercase hex
    /// of the encoding, built in one buffer of exact size (Requirement 2.4).
    pub fn to_text(&self) -> Result<SecretText, KernelError> {
        let encoded = self.encode()?;
        let prefix = SECRET_KEY_TEXT_PREFIX.as_bytes();
        let len = encoded
            .len()
            .checked_mul(2)
            .and_then(|n| n.checked_add(prefix.len()))
            .ok_or(KernelError::SecretKey("secret key too long"))?;
        let mut buf = Zeroizing::new(vec![0u8; len]);
        let (head, tail) = buf
            .split_at_mut_checked(prefix.len())
            .ok_or(KernelError::SecretKey("secret key too long"))?;
        head.copy_from_slice(prefix);
        hex::encode_to_slice(encoded.as_slice(), tail)
            .map_err(|_| KernelError::SecretKey("secret key encoding failed"))?;
        match String::from_utf8(std::mem::take(&mut *buf)) {
            Ok(text) => Ok(SecretText(Zeroizing::new(text))),
            Err(e) => {
                // Unreachable (hex is ASCII); clear the bytes anyway.
                drop(Zeroizing::new(e.into_bytes()));
                Err(KernelError::SecretKey("secret key encoding failed"))
            }
        }
    }

    /// Parses and decodes a Secret_Key_Text without expanding its key pair.
    ///
    /// Accepts exactly [`SECRET_KEY_TEXT_PREFIX`], lowercase hex digits, and at
    /// most one trailing `\n` or `\r\n`, then validates the canonical record
    /// framing and field shapes with [`decode`](Self::decode). Decoded bytes
    /// are held in a [`Zeroizing`] buffer and cleared on drop.
    fn decode_from_text(text: &str) -> Result<Self, KernelError> {
        let rest = text
            .strip_prefix(SECRET_KEY_TEXT_PREFIX)
            .ok_or(KernelError::SecretKey("not a secret key text"))?;
        let digits = rest
            .strip_suffix("\r\n")
            .or_else(|| rest.strip_suffix('\n'))
            .unwrap_or(rest);
        let max_digits = MAX_ENCODED_LEN.saturating_mul(2);
        if digits.is_empty() || digits.len() > max_digits || !digits.len().is_multiple_of(2) {
            return Err(KernelError::SecretKey(
                "secret key text has the wrong length",
            ));
        }
        if !digits
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(KernelError::SecretKey(
                "secret key text is not lowercase hexadecimal",
            ));
        }
        let n = digits.len().checked_div(2).unwrap_or(0);
        let mut bytes = Zeroizing::new(vec![0u8; n]);
        hex::decode_to_slice(digits, bytes.as_mut_slice())
            .map_err(|_| KernelError::SecretKey("secret key text is not lowercase hexadecimal"))?;
        Self::decode(bytes.as_slice()).map_err(secret_decode_error)
    }

    /// Loads only the stored [`KeyId`] and [`SigAlgorithm`] from a
    /// Secret_Key_Text without expanding the cryptographic key pair.
    ///
    /// Performs the same text framing, lowercase hex, record decoding, RFC 5915
    /// ECDSA form/scalar checks, and [`KernelError::ContextUnavailable`] check
    /// as [`from_text_with_key_pair`](Self::from_text_with_key_pair), while
    /// skipping ML-DSA-87 / ECDSA-P384 keypair expansion and cryptographic
    /// `Key_ID` re-derivation. Decoded secret bytes are zeroized before return.
    pub fn from_text_metadata(text: &str) -> Result<(KeyId, SigAlgorithm), KernelError> {
        let key = Self::decode_from_text(text)?;
        if key.alg == SigAlgorithm::CompositeMlDsa87EcdsaP384
            && !default_backend().supports_context()
        {
            return Err(KernelError::ContextUnavailable);
        }
        Ok((key.key_id, key.alg))
    }

    /// Loads a Secret_Key_Text and returns both the decoded [`SecretKey`] and
    /// its validated [`KeyPair`] (Requirements 2.5 to 2.7, 2.12).
    ///
    /// Accepts exactly [`SECRET_KEY_TEXT_PREFIX`], lowercase hex digits, and at
    /// most one trailing `\n` or `\r\n`. Then decodes the record and rebuilds
    /// the key pair with [`key_pair`](Self::key_pair), which checks the
    /// Key_ID. Every failure is [`KernelError::SecretKey`] with a fixed
    /// message, except [`KernelError::ContextUnavailable`] for an RFC-bound
    /// key in an Interim_Build.
    pub fn from_text_with_key_pair(text: &str) -> Result<(Self, KeyPair), KernelError> {
        let key = Self::decode_from_text(text)?;
        let pair = key.key_pair()?;
        Ok((key, pair))
    }

    /// Loads a Secret_Key_Text (Requirements 2.5 to 2.7, 2.12).
    ///
    /// Accepts exactly [`SECRET_KEY_TEXT_PREFIX`], lowercase hex digits, and at
    /// most one trailing `\n` or `\r\n`. Then decodes the record and rebuilds
    /// the key pair with [`key_pair`](Self::key_pair), which checks the
    /// Key_ID. Every failure is [`KernelError::SecretKey`] with a fixed
    /// message, except [`KernelError::ContextUnavailable`] for an RFC-bound
    /// key in an Interim_Build.
    pub fn from_text(text: &str) -> Result<Self, KernelError> {
        let (key, _pair) = Self::from_text_with_key_pair(text)?;
        Ok(key)
    }

    /// The canonical bytes (Requirement 2.2), in a buffer of exact size that
    /// is cleared on drop (Requirement 2.11).
    ///
    /// `SecretKey` does not implement [`Canonical`](crate::encoding::Canonical):
    /// its `encode` returns a plain `Vec<u8>`, which would leave the private
    /// key in memory after the caller drops it. This method and
    /// [`decode`](Self::decode) have the same names and bytes, so only the
    /// return type differs (decisions log, 2026-12-06).
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, KernelError> {
        let mut e = Encoder::with_capacity(Self::TAG, encoded_len(self.alg));
        e.bytes(self.alg.id());
        e.bytes(self.private.as_slice());
        e.bytes(self.key_id.as_bytes());
        // shortcut: on an overflow error Encoder drops its buffer uncleared;
        // impossible here, as every field has a fixed size far below u32::MAX.
        Ok(Zeroizing::new(e.finish()?))
    }
}

/// A fixed secret-key message for a decoding failure; never the input.
fn secret_decode_error(e: DecodeError) -> KernelError {
    KernelError::SecretKey(match e {
        DecodeError::InvalidValue { field } => field,
        DecodeError::UnknownRecord { .. } => "not a secret key record",
        _ => "malformed secret key record",
    })
}

impl SecretKey {
    /// The record's domain tag, `pqvcs/secretkey/v1`.
    pub const TAG: DomainTag = DomainTag::SECRET_KEY;

    /// Decodes the record and checks each field's form: a known algorithm ID,
    /// a private key of that algorithm's length whose ECDSA part is the exact
    /// 64-byte form with `0 < scalar < n`, and a 48-byte Key_ID. It does not
    /// rebuild the key; [`SecretKey::key_pair`] does. Like
    /// `Canonical::decode`, it rejects any other tag, truncated input and
    /// trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let alg = SigAlgorithm::from_id(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "secret key algorithm",
        })?;
        let private = d.bytes()?;
        if private.len() != private_len(alg) {
            return Err(DecodeError::InvalidValue {
                field: "secret key private key length",
            });
        }
        if alg.is_composite() {
            let form = private.get(MLDSA_SEED_LEN..).unwrap_or_default();
            check_ecdsa_form(form).map_err(|field| DecodeError::InvalidValue { field })?;
        }
        let key_id = KeyId::from_slice(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "secret key Key_ID",
        })?;
        d.finish()?;
        Ok(Self {
            alg,
            private: SecretBytes::copy_of(private),
            key_id,
        })
    }
}

impl KeyPair {
    /// Generates a fresh key pair for `profile` together with its Secret_Key
    /// (Requirement 2.1). Default_Profile keys are bound to
    /// [`default_composite_algorithm`].
    ///
    /// The ML-DSA-87 seed comes from AWS-LC's random generator and is kept;
    /// the ECDSA P-384 key is generated by AWS-LC and its scalar exported with
    /// `as_be_bytes`. The returned pair is the one the Secret_Key loads into.
    pub fn generate_exportable(profile: Profile) -> Result<(KeyPair, SecretKey), KernelError> {
        let alg = match profile {
            Profile::Default => default_composite_algorithm(),
            Profile::Strict => SigAlgorithm::MlDsa87,
        };
        let mut seed = Zeroizing::new([0u8; MLDSA_SEED_LEN]);
        aws_lc_rs::rand::fill(seed.as_mut_slice())
            .map_err(|_| KernelError::InvalidParams("random number generation failed"))?;
        let mldsa = MlDsaPrivate::from_seed(&seed)?;
        let mut private = Zeroizing::new(Vec::with_capacity(private_len(alg)));
        private.extend_from_slice(seed.as_slice());
        let ecdsa = if alg.is_composite() {
            let key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING)
                .map_err(|_| KernelError::InvalidParams("ECDSA P-384 key generation failed"))?;
            // A Buffer that AWS-LC zeroizes on drop, always 48 bytes for P-384.
            let scalar = key
                .private_key()
                .as_be_bytes()
                .map_err(|_| KernelError::InvalidParams("ECDSA P-384 key export failed"))?;
            if scalar.as_ref().len() != ECDSA_SCALAR_LEN {
                return Err(KernelError::InvalidParams("ECDSA P-384 key export failed"));
            }
            private.extend_from_slice(&ECDSA_FORM_PREFIX);
            private.extend_from_slice(scalar.as_ref());
            private.extend_from_slice(&ECDSA_FORM_SUFFIX);
            Some(EcdsaPrivate::from_key(key)?)
        } else {
            None
        };
        if alg.is_composite() {
            let ecdsa_form = private
                .as_slice()
                .get(MLDSA_SEED_LEN..)
                .ok_or(KernelError::SecretKey("private key has the wrong length"))?;
            check_ecdsa_form(ecdsa_form).map_err(KernelError::SecretKey)?;
        }
        let generated = KeyPair::from_parts(alg, mldsa, ecdsa)?;
        let secret = SecretKey {
            alg,
            private: SecretBytes(private),
            key_id: generated.key_id(),
        };
        Ok((generated, secret))
    }
}

#[cfg(test)]
mod backend_tests {
    use super::*;
    use crate::crypto::{verify_signature, PublicKey};

    /// RFC 10073 Appendix E `pk` and `sk` for the composite and the ML-DSA-87 cases.
    fn rfc(file: &str) -> (Vec<u8>, Vec<u8>) {
        let text = match file {
            "composite" => include_str!("../../vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt"),
            _ => include_str!("../../vectors/rfc10073/id-ml-dsa-87.txt"),
        };
        let field = |name: &str| {
            let line = text
                .lines()
                .find(|l| l.split_once(" = ").map(|(k, _)| k) == Some(name))
                .unwrap();
            hex::decode(line.split_once(" = ").unwrap().1).unwrap()
        };
        (field("pk"), field("sk"))
    }

    /// A Secret_Key encoding written field by field.
    fn encoding(alg_id: &[u8], private: &[u8], key_id: &[u8]) -> Vec<u8> {
        let mut e = Encoder::new(DomainTag::SECRET_KEY);
        e.bytes(alg_id);
        e.bytes(private);
        e.bytes(key_id);
        e.finish().unwrap()
    }

    fn text_of(encoded: &[u8]) -> String {
        format!("{SECRET_KEY_TEXT_PREFIX}{}", hex::encode(encoded))
    }

    /// The RFC composite key bound to `alg`, with its correct Key_ID.
    fn rfc_composite_encoding(alg: SigAlgorithm) -> Vec<u8> {
        let (pk, sk) = rfc("composite");
        let key_id = PublicKey::from_encoded(alg, &pk).unwrap().key_id();
        encoding(alg.id(), &sk, key_id.as_bytes())
    }

    fn form(scalar: &[u8]) -> Vec<u8> {
        [&ECDSA_FORM_PREFIX[..], scalar, &ECDSA_FORM_SUFFIX[..]].concat()
    }

    fn is_secret_key_error<T: fmt::Debug>(r: Result<T, KernelError>) -> bool {
        matches!(r, Err(KernelError::SecretKey(_)))
    }

    #[test]
    fn exportable_keys_round_trip_and_sign() {
        for profile in Profile::ALL {
            let (pair, secret) = KeyPair::generate_exportable(profile).unwrap();
            assert_eq!(pair.profile(), profile);
            assert_eq!(secret.alg(), pair.alg());
            assert_eq!(secret.key_id(), pair.key_id());
            let text = secret.to_text().unwrap();
            assert!(text.as_str().starts_with(SECRET_KEY_TEXT_PREFIX));
            assert_eq!(
                text.as_str().len(),
                SECRET_KEY_TEXT_PREFIX.len() + 2 * encoded_len(pair.alg())
            );
            let loaded = SecretKey::from_text(text.as_str()).unwrap();
            assert_eq!(loaded, secret);
            assert_eq!(
                SecretKey::decode(&secret.encode().unwrap()).unwrap(),
                secret
            );
            let again = loaded.key_pair().unwrap();
            assert_eq!(again.key_id(), pair.key_id());
            assert_eq!(again.public(), pair.public());
            let sig = again.sign(b"payload").unwrap();
            verify_signature(pair.public(), b"payload", &sig).unwrap();
        }
        let (a, _) = KeyPair::generate_exportable(Profile::Default).unwrap();
        let (b, _) = KeyPair::generate_exportable(Profile::Default).unwrap();
        assert_ne!(a.key_id(), b.key_id());
        assert_eq!(a.alg(), default_composite_algorithm());
    }

    #[test]
    fn encoder_capacity_equals_output_length_for_each_algorithm() {
        assert_eq!(encoded_len(SigAlgorithm::CompositeMlDsa87EcdsaP384), 203);
        assert_eq!(encoded_len(SigAlgorithm::InterimMlDsa87EcdsaP384), 214);
        assert_eq!(encoded_len(SigAlgorithm::MlDsa87), 120);
        assert_eq!(
            MAX_ENCODED_LEN,
            encoded_len(SigAlgorithm::InterimMlDsa87EcdsaP384)
        );
        let (_, strict_sk) = rfc("strict");
        let strict_pk = PublicKey::strict(&rfc("strict").0).unwrap();
        let keys = [
            rfc_composite_encoding(SigAlgorithm::CompositeMlDsa87EcdsaP384),
            rfc_composite_encoding(SigAlgorithm::InterimMlDsa87EcdsaP384),
            encoding(b"ML-DSA-87", &strict_sk, strict_pk.key_id().as_bytes()),
        ];
        for bytes in keys {
            let key = SecretKey::decode(&bytes).unwrap();
            let encoded = key.encode().unwrap();
            assert_eq!(encoded.as_slice(), bytes.as_slice());
            assert_eq!(encoded.len(), encoded_len(key.alg()));
            assert_eq!(encoded.capacity(), encoded.len(), "{:?}", key.alg());
            let text = key.to_text().unwrap();
            assert_eq!(text.0.capacity(), text.0.len());
            assert_eq!(text.as_str(), text_of(&bytes));
            assert_eq!(key.private.0.capacity(), key.private.0.len());
        }
        let (_, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
        assert_eq!(secret.private.0.capacity(), 96);
        assert_eq!(secret.private.0.len(), 96);
    }

    #[test]
    fn one_trailing_line_ending_is_accepted_and_nothing_else() {
        let (_, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        let text = secret.to_text().unwrap();
        let t = text.as_str();
        for ok in [t.to_owned(), format!("{t}\n"), format!("{t}\r\n")] {
            assert_eq!(SecretKey::from_text(&ok).unwrap(), secret);
        }
        let upper = format!(
            "{SECRET_KEY_TEXT_PREFIX}{}",
            t[SECRET_KEY_TEXT_PREFIX.len()..].to_uppercase()
        );
        for bad in [
            format!("{t}\n\n"),
            format!("{t}\r\n\r\n"),
            format!("{t}\n\r\n"),
            format!("{t}\r"),
            format!("{t} "),
            format!(" {t}"),
            format!("\n{t}"),
            t.replacen("v1:", "v2:", 1),
            t.replacen("pqvcs", "PQVCS", 1),
            t[..t.len() - 1].to_owned(),
            t[..t.len() - 2].to_owned(),
            format!("{t}00"),
            upper,
            SECRET_KEY_TEXT_PREFIX.to_owned(),
            format!("{SECRET_KEY_TEXT_PREFIX}\n"),
            String::new(),
            format!(
                "{SECRET_KEY_TEXT_PREFIX}{}",
                "00".repeat(MAX_ENCODED_LEN + 1)
            ),
        ] {
            assert!(is_secret_key_error(SecretKey::from_text(&bad)), "{bad:?}");
        }
    }

    #[test]
    fn rfc_appendix_e_private_keys_load() {
        let (pk, _) = rfc("composite");
        let rfc_text = text_of(&rfc_composite_encoding(
            SigAlgorithm::CompositeMlDsa87EcdsaP384,
        ));
        let loaded = SecretKey::from_text(&rfc_text);
        if cfg!(feature = "mldsa-context") {
            let pair = loaded.unwrap().key_pair().unwrap();
            assert_eq!(pair.public().encode(), pk);
            assert_eq!(pair.alg(), SigAlgorithm::CompositeMlDsa87EcdsaP384);
        } else {
            // Requirement 2.7: refused, not rebuilt under another binding.
            assert!(matches!(loaded, Err(KernelError::ContextUnavailable)));
            let decoded = SecretKey::decode(&rfc_composite_encoding(
                SigAlgorithm::CompositeMlDsa87EcdsaP384,
            ))
            .unwrap();
            assert!(matches!(
                decoded.key_pair(),
                Err(KernelError::ContextUnavailable)
            ));
        }
        // The same bytes bound to the interim ID load in both builds.
        let interim_text = text_of(&rfc_composite_encoding(
            SigAlgorithm::InterimMlDsa87EcdsaP384,
        ));
        let pair = SecretKey::from_text(&interim_text)
            .unwrap()
            .key_pair()
            .unwrap();
        assert_eq!(pair.public().encode(), pk);
        assert_eq!(pair.alg(), SigAlgorithm::InterimMlDsa87EcdsaP384);

        let (pk, sk) = rfc("strict");
        let key_id = PublicKey::strict(&pk).unwrap().key_id();
        let text = text_of(&encoding(b"ML-DSA-87", &sk, key_id.as_bytes()));
        let pair = SecretKey::from_text(&text).unwrap().key_pair().unwrap();
        assert_eq!(pair.public().encode(), pk);
    }

    #[test]
    fn scalars_0_n_and_above_n_are_rejected() {
        let (_, sk) = rfc("composite");
        let seed = &sk[..MLDSA_SEED_LEN];
        let alg = SigAlgorithm::InterimMlDsa87EcdsaP384;
        let mut n_plus_1 = P384_ORDER;
        n_plus_1[47] += 1;
        let mut n_minus_1 = P384_ORDER;
        n_minus_1[47] -= 1;
        for scalar in [[0u8; 48], P384_ORDER, n_plus_1, [0xff; 48]] {
            let der = form(&scalar);
            assert_eq!(check_ecdsa_form(&der), Err(ERR_ECDSA_SCALAR));
            // AWS-LC rejects the same values.
            assert!(EcdsaPrivate::from_private_key_der(&der).is_err());
            let bytes = encoding(alg.id(), &[seed, &der].concat(), &[0; 48]);
            assert_eq!(
                SecretKey::decode(&bytes).err(),
                Some(DecodeError::InvalidValue {
                    field: ERR_ECDSA_SCALAR
                })
            );
            assert!(is_secret_key_error(SecretKey::from_text(&text_of(&bytes))));
        }
        let mut one = [0u8; 48];
        one[47] = 1;
        for scalar in [one, n_minus_1] {
            assert_eq!(check_ecdsa_form(&form(&scalar)), Ok(()));
            assert!(EcdsaPrivate::from_private_key_der(&form(&scalar)).is_ok());
        }
    }

    #[test]
    fn other_ecdsa_encodings_are_rejected_before_aws_lc_sees_them() {
        let (_, sk) = rfc("composite");
        let (seed, der) = sk.split_at(MLDSA_SEED_LEN);
        assert_eq!(check_ecdsa_form(der), Ok(()));
        let scalar = &der[7..55];
        let key = EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, der).unwrap();
        let pkcs8 = key.to_pkcs8v1().unwrap();
        // A generated key's as_der() includes publicKey. (A key loaded from the
        // 64-byte form keeps AWS-LC's no-public-key flag and writes it back.)
        let generated = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap();
        let with_public = aws_lc_rs::encoding::AsDer::as_der(&generated.private_key()).unwrap();
        assert_eq!(
            aws_lc_rs::encoding::AsDer::as_der(&key.private_key())
                .unwrap()
                .as_ref(),
            der
        );
        let mut short = vec![0x30, 0x3d, 0x02, 0x01, 0x01, 0x04, 0x2f];
        short.extend_from_slice(&scalar[1..]);
        short.extend_from_slice(&ECDSA_FORM_SUFFIX);
        let mut wrong_prefix = der.to_vec();
        wrong_prefix[0] = 0x31;
        let mut wrong_curve = der.to_vec();
        *wrong_curve.last_mut().unwrap() = 0x23;
        let accepted_by_aws_lc = [
            pkcs8.as_ref().to_vec(),
            with_public.as_ref().to_vec(),
            [der, &[0]].concat(),
            short,
        ];
        for other in &accepted_by_aws_lc {
            // AWS-LC would load each of these (spike finding 5) ...
            assert!(EcdsaPrivate::from_private_key_der(other).is_ok());
            // ... but the kernel refuses them first.
            assert_eq!(check_ecdsa_form(other), Err(ERR_ECDSA_FORM));
        }
        for other in accepted_by_aws_lc
            .iter()
            .chain([&wrong_prefix, &wrong_curve])
        {
            let private = [seed, other.as_slice()].concat();
            let bytes = encoding(
                SigAlgorithm::InterimMlDsa87EcdsaP384.id(),
                &private,
                &[0; 48],
            );
            assert!(SecretKey::decode(&bytes).is_err());
            assert!(is_secret_key_error(SecretKey::from_text(&text_of(&bytes))));
            // key_pair checks the form itself too, before from_private_key_der.
            let built = SecretKey {
                alg: SigAlgorithm::InterimMlDsa87EcdsaP384,
                private: SecretBytes::copy_of(&private),
                key_id: KeyId([0; 48]),
            };
            assert!(is_secret_key_error(built.key_pair()));
        }
        // A 96-byte private key whose ECDSA part differs from the form in one byte.
        let mut bad = der.to_vec();
        bad[1] = 0x3f;
        let built = SecretKey {
            alg: SigAlgorithm::InterimMlDsa87EcdsaP384,
            private: SecretBytes::copy_of(&[seed, &bad].concat()),
            key_id: KeyId([0; 48]),
        };
        assert!(matches!(
            built.key_pair(),
            Err(KernelError::SecretKey(ERR_ECDSA_FORM))
        ));
    }

    #[test]
    fn wrong_fields_and_key_id_mismatch_are_rejected() {
        let good = rfc_composite_encoding(SigAlgorithm::InterimMlDsa87EcdsaP384);
        let key = SecretKey::decode(&good).unwrap();
        let alg = key.alg().id();
        let private = key.private.as_slice().to_vec();
        let key_id = key.key_id().0;
        let mut other_id = key_id;
        other_id[0] ^= 1;
        let mut other_seed = private.clone();
        other_seed[0] ^= 1;
        let cases = [
            encoding(alg, &private, &other_id),
            encoding(alg, &other_seed, &key_id),
            encoding(b"ECDSA-P384", &private, &key_id),
            encoding(alg, &private[..95], &key_id),
            encoding(b"ML-DSA-87", &private, &key_id),
            encoding(alg, &private, &key_id[..47]),
            [good.as_slice(), &[0]].concat(),
            good[..good.len() - 1].to_vec(),
            [b"pqvcs/secretkey/v2\0".as_slice(), &good[19..]].concat(),
        ];
        for bytes in cases {
            assert!(is_secret_key_error(SecretKey::from_text(&text_of(&bytes))));
        }
        // A strict key with the private key of a composite one, and the reverse.
        let (_, strict_sk) = rfc("strict");
        let bytes = encoding(alg, &strict_sk, &key_id);
        assert!(SecretKey::decode(&bytes).is_err());
    }

    #[test]
    fn debug_and_errors_never_show_private_bytes() {
        let (pair, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
        let private = secret.private.as_slice().to_vec();
        let text = secret.to_text().unwrap();
        let secrets: Vec<String> = [
            &private[..],
            &private[..MLDSA_SEED_LEN],
            &private[MLDSA_SEED_LEN + 7..MLDSA_SEED_LEN + 55],
        ]
        .iter()
        .flat_map(|b| [hex::encode(b), hex::encode_upper(b), format!("{b:?}")])
        .chain([text.as_str()[SECRET_KEY_TEXT_PREFIX.len()..].to_owned()])
        .collect();
        let check = |shown: &str| {
            for s in &secrets {
                assert!(!shown.contains(s.as_str()), "{shown}");
            }
        };
        check(&format!("{secret:?}"));
        assert_eq!(
            format!("{secret:?}"),
            format!("SecretKey {{ key_id: {:?} }}", secret.key_id())
        );
        check(&format!("{text:?}"));
        assert_eq!(format!("{text:?}"), "SecretText(<redacted>)");
        check(&format!("{:?}", secret.private));
        assert_eq!(format!("{:?}", secret.private), "SecretBytes(<redacted>)");
        check(&format!("{pair:?}"));
        // The component private keys rebuilt from these exact bytes print
        // only their public component Key_IDs (Requirements 2.9, 14.3).
        let (seed, ecdsa_form) = private.split_at(MLDSA_SEED_LEN);
        let mldsa = MlDsaPrivate::from_seed(seed.try_into().unwrap()).unwrap();
        let ecdsa = EcdsaPrivate::from_private_key_der(ecdsa_form).unwrap();
        let (mldsa_shown, ecdsa_shown) = (format!("{mldsa:?}"), format!("{ecdsa:?}"));
        check(&mldsa_shown);
        check(&ecdsa_shown);
        assert!(
            mldsa_shown.starts_with("MlDsaPrivate { key_id: "),
            "{mldsa_shown}"
        );
        assert!(
            ecdsa_shown.starts_with("EcdsaPrivate { key_id: "),
            "{ecdsa_shown}"
        );
        check(&format!("{:?}", pair.mldsa_private()));
        check(&format!("{:?}", pair.ecdsa_private()));

        // Every failing load of text derived from the real secret.
        let t = text.as_str();
        let mut id_changed = secret.encode().unwrap();
        *id_changed.last_mut().unwrap() ^= 1;
        let mut bad_inputs = vec![
            format!("{t}\n\n"),
            t.to_uppercase(),
            t.replacen("v1:", "v0:", 1),
            t[..t.len() - 1].to_owned(),
            format!("{t}zz"),
            text_of(&id_changed),
        ];
        for i in [25, 100, 300] {
            let mut b = t.as_bytes().to_vec();
            b[i] = if b[i] == b'0' { b'1' } else { b'0' };
            bad_inputs.push(String::from_utf8(b).unwrap());
        }
        for bad in bad_inputs {
            let err = SecretKey::from_text(&bad).unwrap_err();
            assert!(matches!(err, KernelError::SecretKey(_)), "{err:?}");
            check(&format!("{err}"));
            check(&format!("{err:?}"));
        }
    }

    #[test]
    fn from_text_with_key_pair_matches_from_text_and_validates() {
        for profile in Profile::ALL {
            let (generated, secret) = KeyPair::generate_exportable(profile).unwrap();
            let rebuilt = secret.key_pair().unwrap();
            assert_eq!(rebuilt.alg(), generated.alg());
            assert_eq!(rebuilt.profile(), generated.profile());
            assert_eq!(rebuilt.key_id(), generated.key_id());
            assert_eq!(rebuilt.public(), generated.public());

            let text = secret.to_text().unwrap();
            let (loaded_secret, loaded_pair) =
                SecretKey::from_text_with_key_pair(text.as_str()).unwrap();
            assert_eq!(loaded_secret, secret);
            assert_eq!(loaded_pair.alg(), generated.alg());
            assert_eq!(loaded_pair.key_id(), generated.key_id());
            assert_eq!(loaded_pair.public(), generated.public());

            let sig_generated = generated.sign(b"round-trip").unwrap();
            verify_signature(loaded_pair.public(), b"round-trip", &sig_generated).unwrap();
            let sig_loaded = loaded_pair.sign(b"round-trip").unwrap();
            verify_signature(generated.public(), b"round-trip", &sig_loaded).unwrap();
        }

        // Corrupt text and mismatched Key_ID are rejected identically.
        let (_, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
        let mut id_changed = secret.encode().unwrap();
        *id_changed.last_mut().unwrap() ^= 1;
        for bad in [
            "not-a-key".to_owned(),
            format!("{SECRET_KEY_TEXT_PREFIX}zz"),
            text_of(&id_changed),
        ] {
            assert!(is_secret_key_error(SecretKey::from_text_with_key_pair(
                &bad
            )));
        }

        // An RFC-bound composite key returns ContextUnavailable in an interim build.
        let rfc_text = text_of(&rfc_composite_encoding(
            SigAlgorithm::CompositeMlDsa87EcdsaP384,
        ));
        let loaded = SecretKey::from_text_with_key_pair(&rfc_text);
        if cfg!(feature = "mldsa-context") {
            let (key, pair) = loaded.unwrap();
            assert_eq!(key.alg(), SigAlgorithm::CompositeMlDsa87EcdsaP384);
            assert_eq!(pair.alg(), SigAlgorithm::CompositeMlDsa87EcdsaP384);
            assert_eq!(pair.key_id(), key.key_id());
        } else {
            assert!(matches!(loaded, Err(KernelError::ContextUnavailable)));
        }
    }

    #[test]
    fn from_text_metadata_validates_framing_without_expanding_key_pair() {
        // Valid default and strict keys, with and without one trailing line ending.
        for profile in Profile::ALL {
            let (pair, secret) = KeyPair::generate_exportable(profile).unwrap();
            let text = secret.to_text().unwrap();
            let t = text.as_str();
            for ok in [t.to_owned(), format!("{t}\n"), format!("{t}\r\n")] {
                let (key_id, alg) = SecretKey::from_text_metadata(&ok).unwrap();
                assert_eq!(key_id, pair.key_id());
                assert_eq!(alg, pair.alg());
            }
        }

        // Malformed text framing and invalid records are rejected.
        let (_, strict_secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        let strict_text = strict_secret.to_text().unwrap();
        let t = strict_text.as_str();
        let upper = format!(
            "{SECRET_KEY_TEXT_PREFIX}{}",
            t[SECRET_KEY_TEXT_PREFIX.len()..].to_uppercase()
        );
        let good = rfc_composite_encoding(SigAlgorithm::InterimMlDsa87EcdsaP384);
        let good_key = SecretKey::decode(&good).unwrap();
        let bad_tag = [b"pqvcs/secretkey/v2\0".as_slice(), &good[19..]].concat();
        for bad in [
            String::new(),
            SECRET_KEY_TEXT_PREFIX.to_owned(),
            format!("{SECRET_KEY_TEXT_PREFIX}\n"),
            format!("{t}\n\n"),
            format!("{t}\r"),
            format!("{t} "),
            format!(" {t}"),
            t.replacen("v1:", "v2:", 1),
            t[..t.len() - 1].to_owned(),
            format!("{t}00"),
            upper,
            format!(
                "{SECRET_KEY_TEXT_PREFIX}{}",
                "00".repeat(MAX_ENCODED_LEN + 1)
            ),
            text_of(&bad_tag),
            text_of(&encoding(
                b"ECDSA-P384",
                good_key.private.as_slice(),
                good_key.key_id().as_bytes(),
            )),
            text_of(&encoding(
                good_key.alg().id(),
                &good_key.private.as_slice()[..95],
                good_key.key_id().as_bytes(),
            )),
            text_of(&[good.as_slice(), &[0]].concat()),
        ] {
            assert!(
                is_secret_key_error(SecretKey::from_text_metadata(&bad)),
                "{bad:?}"
            );
        }

        // Bad ECDSA scalars and non-canonical RFC 5915 forms are rejected.
        let (_, sk) = rfc("composite");
        let seed = &sk[..MLDSA_SEED_LEN];
        let alg = SigAlgorithm::InterimMlDsa87EcdsaP384;
        let mut n_plus_1 = P384_ORDER;
        n_plus_1[47] += 1;
        for scalar in [[0u8; 48], P384_ORDER, n_plus_1, [0xff; 48]] {
            let der = form(&scalar);
            let bytes = encoding(alg.id(), &[seed, &der].concat(), &[0; 48]);
            assert!(is_secret_key_error(SecretKey::from_text_metadata(
                &text_of(&bytes)
            )));
        }

        // ContextUnavailable is preserved for RFC-bound composite keys.
        let rfc_bytes = rfc_composite_encoding(SigAlgorithm::CompositeMlDsa87EcdsaP384);
        let expected_rfc_id = SecretKey::decode(&rfc_bytes).unwrap().key_id();
        let rfc_text = text_of(&rfc_bytes);
        let rfc_loaded = SecretKey::from_text_metadata(&rfc_text);
        if cfg!(feature = "mldsa-context") {
            assert_eq!(
                rfc_loaded.unwrap(),
                (expected_rfc_id, SigAlgorithm::CompositeMlDsa87EcdsaP384)
            );
        } else {
            assert!(matches!(rfc_loaded, Err(KernelError::ContextUnavailable)));
        }

        // Valid framing with a tampered Key_ID succeeds in metadata-only mode
        // (since cryptographic derivation is skipped), while full loading rejects it.
        let mut tampered_id = good_key.key_id().0;
        tampered_id[0] ^= 1;
        let tampered_text = text_of(&encoding(
            good_key.alg().id(),
            good_key.private.as_slice(),
            &tampered_id,
        ));
        assert_eq!(
            SecretKey::from_text_metadata(&tampered_text).unwrap(),
            (KeyId(tampered_id), good_key.alg())
        );
        assert!(is_secret_key_error(SecretKey::from_text_with_key_pair(
            &tampered_text
        )));
    }
}
