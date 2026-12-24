//! ML-DSA-87 with FIPS 204 context strings, called through `aws-lc-sys`
//! (decision E2, Cargo feature `mldsa-context`).
//!
//! `aws-lc-rs` 1.19.0 signs ML-DSA with an empty context only. AWS-LC itself
//! (5.12.0, bundled by `aws-lc-sys` 0.47.0) accepts a context string through
//! `EVP_PKEY_CTX_set1_signature_context_string` on the `EVP_DigestSign` /
//! `EVP_DigestVerify` path. This module wraps exactly those calls.
//!
//! Private keys are generated inside AWS-LC and stay there: this module never
//! reads private key bytes back out, and `Debug` shows only public data. Only
//! keys made by `KeyPair::generate_exportable` keep their seed, and only
//! inside a `SecretKey`; this module rebuilds them with [`MlDsa87CtxKey::from_seed`].
//!
//! This is the only module in the kernel allowed to use `unsafe`.

#![allow(unsafe_code)]

use std::cell::RefCell;
use std::fmt;
use std::ptr::{self, NonNull};
use std::sync::Once;

use aws_lc_sys as sys;

use crate::error::{KernelError, SigError};

/// ML-DSA-87 public key length (FIPS 204, Table 2).
pub(crate) const PUBLIC_KEY_LEN: usize = 2592;
/// ML-DSA-87 signature length (FIPS 204, Table 2).
pub(crate) const SIGNATURE_LEN: usize = 4627;
/// ML-DSA seed length (FIPS 204, Algorithm 1).
pub(crate) const SEED_LEN: usize = 32;
/// Maximum context string length (FIPS 204, Algorithm 2).
pub(crate) const MAX_CONTEXT_LEN: usize = 255;

fn init() {
    static INIT: Once = Once::new();
    // SAFETY: CRYPTO_library_init takes no arguments, is idempotent, and is
    // what aws-lc-rs itself calls before using the library.
    INIT.call_once(|| unsafe { sys::CRYPTO_library_init() });
}

/// Clears AWS-LC's thread-local error queue after a failed call, so a stale
/// error can't be misattributed to a later, unrelated operation.
fn clear_errors() {
    // SAFETY: ERR_clear_error only touches the calling thread's error queue.
    unsafe { sys::ERR_clear_error() }
}

/// Owned `EVP_PKEY`, freed on drop.
struct Pkey(NonNull<sys::EVP_PKEY>);

impl Drop for Pkey {
    fn drop(&mut self) {
        // SAFETY: we own one reference to this EVP_PKEY.
        unsafe { sys::EVP_PKEY_free(self.0.as_ptr()) }
    }
}

// SAFETY: an EVP_PKEY is immutable after construction here; every sign or
// verify call uses its own thread-local or caller-owned EVP_MD_CTX, so
// concurrent use from several threads is safe. aws-lc-rs relies on the same
// property for PqdsaKeyPair.
unsafe impl Send for Pkey {}
// SAFETY: see the Send impl above.
unsafe impl Sync for Pkey {}

/// Owned `EVP_PKEY_CTX`, freed on drop.
struct PkeyCtx(NonNull<sys::EVP_PKEY_CTX>);

impl Drop for PkeyCtx {
    fn drop(&mut self) {
        // SAFETY: we own this EVP_PKEY_CTX.
        unsafe { sys::EVP_PKEY_CTX_free(self.0.as_ptr()) }
    }
}

/// Owned `EVP_MD_CTX`, freed on drop. It also owns the `EVP_PKEY_CTX` that
/// `EVP_DigestSignInit` / `EVP_DigestVerifyInit` attach to it.
struct MdCtx(NonNull<sys::EVP_MD_CTX>);

impl MdCtx {
    fn new() -> Option<Self> {
        // SAFETY: EVP_MD_CTX_new has no preconditions; NULL means failure.
        NonNull::new(unsafe { sys::EVP_MD_CTX_new() }).map(Self)
    }

    fn reset(&mut self) -> bool {
        // SAFETY: we own this live EVP_MD_CTX; EVP_MD_CTX_reset clears any
        // prior EVP_PKEY_CTX and context string so it can be reused cleanly.
        unsafe { sys::EVP_MD_CTX_reset(self.0.as_ptr()) == 1 }
    }
}

impl Drop for MdCtx {
    fn drop(&mut self) {
        // SAFETY: we own this EVP_MD_CTX.
        unsafe { sys::EVP_MD_CTX_free(self.0.as_ptr()) }
    }
}

thread_local! {
    /// Per-thread reusable `EVP_MD_CTX` for ML-DSA-87 signing.
    ///
    /// Reset before and after every sign call so no `EVP_PKEY` reference or
    /// context string lingers between calls.
    static SIGN_MD_CTX: RefCell<Option<MdCtx>> = const { RefCell::new(None) };
}

/// Reusable per-worker verification context wrapping an owned `EVP_MD_CTX`.
pub(crate) struct MlDsa87VerifyCtx {
    md: MdCtx,
}

impl fmt::Debug for MlDsa87VerifyCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87VerifyCtx").finish_non_exhaustive()
    }
}

impl MlDsa87VerifyCtx {
    /// Allocates a new AWS-LC `EVP_MD_CTX` for repeated ML-DSA-87 verifications.
    pub(crate) fn new() -> Result<Self, SigError> {
        init();
        let md = MdCtx::new().ok_or(SigError::Malformed)?;
        Ok(Self { md })
    }
}

/// A parsed, immutable ML-DSA-87 public key held inside AWS-LC (`Send + Sync`).
pub(crate) struct MlDsa87PublicKey {
    pkey: Pkey,
}

impl fmt::Debug for MlDsa87PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87PublicKey").finish_non_exhaustive()
    }
}

impl MlDsa87PublicKey {
    /// Parses a raw 2,592-byte ML-DSA-87 public key into an immutable `EVP_PKEY`.
    pub(crate) fn from_raw(public_key: &[u8]) -> Result<Self, SigError> {
        if public_key.len() != PUBLIC_KEY_LEN {
            return Err(SigError::Malformed);
        }
        init();
        // SAFETY: `public_key` is readable for its length; AWS-LC copies it.
        let raw = unsafe {
            sys::EVP_PKEY_pqdsa_new_raw_public_key(
                sys::NID_MLDSA87,
                public_key.as_ptr(),
                public_key.len(),
            )
        };
        let Some(pkey) = NonNull::new(raw).map(Pkey) else {
            clear_errors();
            return Err(SigError::Malformed);
        };
        Ok(Self { pkey })
    }

    /// Verifies an ML-DSA-87 signature (pure, FIPS 204 Algorithm 3) under
    /// context `ctx`, reusing `verify_ctx`'s `EVP_MD_CTX`.
    pub(crate) fn verify_with_ctx(
        &self,
        verify_ctx: &mut MlDsa87VerifyCtx,
        msg: &[u8],
        sig: &[u8],
        ctx: &[u8],
    ) -> Result<(), SigError> {
        if sig.len() != SIGNATURE_LEN || ctx.len() > MAX_CONTEXT_LEN {
            return Err(SigError::Malformed);
        }
        if !verify_ctx.md.reset() {
            clear_errors();
            return Err(SigError::Malformed);
        }
        let mut pctx: *mut sys::EVP_PKEY_CTX = ptr::null_mut();
        // SAFETY: `verify_ctx.md` and `self.pkey` are live; a NULL digest
        // selects pure ML-DSA. `pctx` is owned by `verify_ctx.md`. `sig` and
        // `msg` are readable for their lengths.
        let ok = unsafe {
            sys::EVP_DigestVerifyInit(
                verify_ctx.md.0.as_ptr(),
                &mut pctx,
                ptr::null(),
                ptr::null_mut(),
                self.pkey.0.as_ptr(),
            ) == 1
                && !pctx.is_null()
                && set_context(pctx, ctx)
                && sys::EVP_DigestVerify(
                    verify_ctx.md.0.as_ptr(),
                    sig.as_ptr(),
                    sig.len(),
                    msg.as_ptr(),
                    msg.len(),
                ) == 1
        };
        if ok {
            Ok(())
        } else {
            clear_errors();
            Err(SigError::MlDsaFailed)
        }
    }
}

fn raw_public_key(pkey: &Pkey) -> Option<Vec<u8>> {
    let mut out = vec![0u8; PUBLIC_KEY_LEN];
    let mut len = out.len();
    // SAFETY: `out` is writable for `len` bytes; AWS-LC writes at most `len`
    // bytes and stores the written length in `len`.
    let ok =
        unsafe { sys::EVP_PKEY_get_raw_public_key(pkey.0.as_ptr(), out.as_mut_ptr(), &mut len) };
    if ok != 1 || len != PUBLIC_KEY_LEN {
        clear_errors();
        return None;
    }
    Some(out)
}

/// Attaches a context string to the operation configured on `pctx`.
/// An empty context is the FIPS 204 default and needs no call.
fn set_context(pctx: *mut sys::EVP_PKEY_CTX, ctx: &[u8]) -> bool {
    if ctx.is_empty() {
        return true;
    }
    // SAFETY: `pctx` is the non-null EVP_PKEY_CTX returned by Digest*Init and
    // `ctx` is readable for `ctx.len()` bytes. AWS-LC copies the bytes.
    unsafe { sys::EVP_PKEY_CTX_set1_signature_context_string(pctx, ctx.as_ptr(), ctx.len()) == 1 }
}

/// An ML-DSA-87 private key held inside AWS-LC.
pub(crate) struct MlDsa87CtxKey {
    pkey: Pkey,
    public: Vec<u8>,
}

impl fmt::Debug for MlDsa87CtxKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The public component Key_ID only (Requirement 14.3).
        let key_id = super::keys::component_key_id(
            super::keys::SigAlgorithmComponent::MlDsa87,
            &self.public,
        );
        f.debug_struct("MlDsa87CtxKey")
            .field("key_id", &key_id)
            .finish()
    }
}

impl MlDsa87CtxKey {
    /// Generates a fresh ML-DSA-87 key pair inside AWS-LC.
    pub(crate) fn generate() -> Result<Self, KernelError> {
        init();
        // SAFETY: EVP_PKEY_CTX_new_id with a valid key type and a NULL engine.
        let ctx =
            NonNull::new(unsafe { sys::EVP_PKEY_CTX_new_id(sys::EVP_PKEY_PQDSA, ptr::null_mut()) })
                .map(PkeyCtx)
                .ok_or(KernelError::InvalidParams(
                    "ML-DSA-87 key generation context",
                ))?;
        let mut out: *mut sys::EVP_PKEY = ptr::null_mut();
        // SAFETY: `ctx` is a live EVP_PKEY_CTX; `out` receives a new EVP_PKEY
        // that we take ownership of below.
        let ok = unsafe {
            sys::EVP_PKEY_keygen_init(ctx.0.as_ptr()) == 1
                && sys::EVP_PKEY_CTX_pqdsa_set_params(ctx.0.as_ptr(), sys::NID_MLDSA87) == 1
                && sys::EVP_PKEY_keygen(ctx.0.as_ptr(), &mut out) == 1
        };
        let pkey = NonNull::new(out).map(Pkey);
        match (ok, pkey) {
            (true, Some(pkey)) => Self::from_pkey(pkey),
            _ => {
                clear_errors();
                Err(KernelError::InvalidParams(
                    "ML-DSA-87 key generation failed",
                ))
            }
        }
    }

    /// Rebuilds a key from its FIPS 204 seed (FIPS 204 KeyGen): exportable
    /// keys and known-answer tests.
    pub(crate) fn from_seed(seed: &[u8; SEED_LEN]) -> Result<Self, KernelError> {
        init();
        // SAFETY: `seed` is readable for SEED_LEN bytes; AWS-LC copies it.
        let raw = unsafe {
            sys::EVP_PKEY_pqdsa_new_raw_private_key(sys::NID_MLDSA87, seed.as_ptr(), seed.len())
        };
        match NonNull::new(raw).map(Pkey) {
            Some(pkey) => Self::from_pkey(pkey),
            None => {
                clear_errors();
                Err(KernelError::InvalidParams("ML-DSA-87 seed rejected"))
            }
        }
    }

    fn from_pkey(pkey: Pkey) -> Result<Self, KernelError> {
        let public = raw_public_key(&pkey).ok_or(KernelError::InvalidParams(
            "ML-DSA-87 public key export failed",
        ))?;
        Ok(Self { pkey, public })
    }

    /// The raw ML-DSA-87 public key (2,592 bytes).
    pub(crate) fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Signs `msg` with ML-DSA-87 (pure, FIPS 204 Algorithm 2) under context `ctx`.
    pub(crate) fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, KernelError> {
        let mut sig = vec![0u8; SIGNATURE_LEN];
        self.sign_into(msg, ctx, &mut sig)?;
        Ok(sig)
    }

    /// Signs `msg` with ML-DSA-87 (pure, FIPS 204 Algorithm 2) under context
    /// `ctx`, writing the 4,627-byte signature directly into `out`.
    pub(crate) fn sign_into(
        &self,
        msg: &[u8],
        ctx: &[u8],
        out: &mut [u8],
    ) -> Result<(), KernelError> {
        if ctx.len() > MAX_CONTEXT_LEN {
            return Err(KernelError::InvalidParams(
                "ML-DSA context longer than 255 bytes",
            ));
        }
        if out.len() != SIGNATURE_LEN {
            return Err(KernelError::InvalidParams(
                "ML-DSA-87 signature buffer has the wrong length",
            ));
        }
        let cached = SIGN_MD_CTX.try_with(|cell| {
            let Ok(mut slot) = cell.try_borrow_mut() else {
                return None;
            };
            let mut md = match slot.take() {
                Some(md) => md,
                None => {
                    let Some(md) = MdCtx::new() else {
                        clear_errors();
                        return Some(Err(KernelError::InvalidParams("ML-DSA signing context")));
                    };
                    md
                }
            };
            if !md.reset() {
                clear_errors();
                return Some(Err(KernelError::InvalidParams("ML-DSA signing context")));
            }
            let res = self.sign_with_md(&mut md, msg, ctx, out);
            if !md.reset() {
                clear_errors();
                return Some(Err(KernelError::InvalidParams("ML-DSA signing context")));
            }
            *slot = Some(md);
            Some(res)
        });
        match cached {
            Ok(Some(res)) => res,
            Ok(None) | Err(_) => {
                let mut md = MdCtx::new().ok_or_else(|| {
                    clear_errors();
                    KernelError::InvalidParams("ML-DSA signing context")
                })?;
                self.sign_with_md(&mut md, msg, ctx, out)
            }
        }
    }

    fn sign_with_md(
        &self,
        md: &mut MdCtx,
        msg: &[u8],
        ctx: &[u8],
        out: &mut [u8],
    ) -> Result<(), KernelError> {
        let mut pctx: *mut sys::EVP_PKEY_CTX = ptr::null_mut();
        let mut len = out.len();
        // SAFETY: `md` and `self.pkey` are live. A NULL digest selects pure
        // ML-DSA. `pctx` is owned by `md`. `out` is writable for `len` bytes.
        let ok = unsafe {
            sys::EVP_DigestSignInit(
                md.0.as_ptr(),
                &mut pctx,
                ptr::null(),
                ptr::null_mut(),
                self.pkey.0.as_ptr(),
            ) == 1
                && !pctx.is_null()
                && set_context(pctx, ctx)
                && sys::EVP_DigestSign(
                    md.0.as_ptr(),
                    out.as_mut_ptr(),
                    &mut len,
                    msg.as_ptr(),
                    msg.len(),
                ) == 1
        };
        if !ok || len != SIGNATURE_LEN {
            clear_errors();
            return Err(KernelError::InvalidParams("ML-DSA-87 signing failed"));
        }
        Ok(())
    }
}

/// Verifies an ML-DSA-87 signature (pure, FIPS 204 Algorithm 3) under context `ctx`.
///
/// Returns `Malformed` for wrong-length or unparsable inputs and `MlDsaFailed`
/// when the signature does not verify.
pub(crate) fn verify(
    public_key: &[u8],
    msg: &[u8],
    sig: &[u8],
    ctx: &[u8],
) -> Result<(), SigError> {
    if sig.len() != SIGNATURE_LEN || ctx.len() > MAX_CONTEXT_LEN {
        return Err(SigError::Malformed);
    }
    let pkey = MlDsa87PublicKey::from_raw(public_key)?;
    let mut verify_ctx = MlDsa87VerifyCtx::new()?;
    pkey.verify_with_ctx(&mut verify_ctx, msg, sig, ctx)
}

#[cfg(test)]
mod tests {
    //! Spike E2 tests: the context-string path against RFC 10073 Appendix E.

    use super::*;
    use aws_lc_rs::digest;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P384_SHA384_ASN1,
        ECDSA_P384_SHA384_ASN1_SIGNING,
    };

    const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
    const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

    struct Vector {
        m: Vec<u8>,
        ctx: Vec<u8>,
        pk: Vec<u8>,
        sk: Vec<u8>,
        s: Vec<u8>,
        s_with_context: Vec<u8>,
    }

    fn parse(text: &str) -> Vector {
        let field = |name: &str| -> Vec<u8> {
            let line = text
                .lines()
                .find(|l| l.split_once(" = ").map(|(k, _)| k) == Some(name))
                .unwrap_or_else(|| panic!("vector field {name} missing"));
            hex::decode(line.split_once(" = ").unwrap().1).unwrap()
        };
        Vector {
            m: field("m"),
            ctx: field("ctx"),
            pk: field("pk"),
            sk: field("sk"),
            s: field("s"),
            s_with_context: field("sWithContext"),
        }
    }

    fn mldsa87_vector() -> Vector {
        parse(include_str!("../../vectors/rfc10073/id-ml-dsa-87.txt"))
    }

    fn composite_vector() -> Vector {
        parse(include_str!(
            "../../vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt"
        ))
    }

    /// RFC 10073 section 3.2: M' = Prefix || Label || len(ctx) || ctx || SHA-512(M).
    fn m_prime(msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(PREFIX);
        out.extend_from_slice(LABEL);
        out.push(u8::try_from(ctx.len()).unwrap());
        out.extend_from_slice(ctx);
        out.extend_from_slice(digest::digest(&digest::SHA512, msg).as_ref());
        out
    }

    /// RFC 10073 section 3.3, verification of one composite signature.
    fn verify_composite(
        pk: &[u8],
        msg: &[u8],
        sig: &[u8],
        ctx: &[u8],
        mldsa_ctx: &[u8],
    ) -> Result<(), SigError> {
        let (mldsa_pk, ecdsa_pk) = pk.split_at(PUBLIC_KEY_LEN);
        if sig.len() <= SIGNATURE_LEN {
            return Err(SigError::Malformed);
        }
        let (mldsa_sig, ecdsa_sig) = sig.split_at(SIGNATURE_LEN);
        let mp = m_prime(msg, ctx);
        verify(mldsa_pk, &mp, mldsa_sig, mldsa_ctx)?;
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ecdsa_pk)
            .verify(&mp, ecdsa_sig)
            .map_err(|_| SigError::EcdsaFailed)
    }

    #[test]
    fn vector_sizes_match_rfc() {
        let v = composite_vector();
        assert_eq!(v.pk.len(), 2689);
        assert_eq!(
            v.pk.get(PUBLIC_KEY_LEN),
            Some(&0x04),
            "ECDSA point must be uncompressed"
        );
        assert_eq!(v.s.len(), 4730);
        assert_eq!(v.sk.len(), 96);
        assert_eq!(v.m, b"The quick brown fox jumps over the lazy dog.");
    }

    #[test]
    fn standalone_mldsa87_vectors_verify_with_context() {
        let v = mldsa87_vector();
        verify(&v.pk, &v.m, &v.s, b"").expect("empty-context signature");
        verify(&v.pk, &v.m, &v.s_with_context, &v.ctx).expect("signature with context");
        // Wrong context must fail: proves the context string is really applied.
        assert_eq!(
            verify(&v.pk, &v.m, &v.s_with_context, b""),
            Err(SigError::MlDsaFailed)
        );
        assert_eq!(
            verify(&v.pk, &v.m, &v.s, &v.ctx),
            Err(SigError::MlDsaFailed)
        );
    }

    #[test]
    fn standalone_mldsa87_seed_reproduces_public_key() {
        let v = mldsa87_vector();
        let seed: [u8; SEED_LEN] = v.sk.as_slice().try_into().unwrap();
        let key = MlDsa87CtxKey::from_seed(&seed).unwrap();
        assert_eq!(key.public_key(), v.pk.as_slice());
    }

    #[test]
    fn composite_vectors_verify_with_rfc_label_context() {
        let v = composite_vector();
        verify_composite(&v.pk, &v.m, &v.s, b"", LABEL).expect("s (empty application ctx)");
        verify_composite(&v.pk, &v.m, &v.s_with_context, &v.ctx, LABEL).expect("sWithContext");
    }

    #[test]
    fn composite_vectors_fail_without_mldsa_context() {
        // This is what the interim algorithm does. It is not RFC 10073 compatible,
        // which is why it must carry a different algorithm ID.
        let v = composite_vector();
        assert_eq!(
            verify_composite(&v.pk, &v.m, &v.s, b"", b""),
            Err(SigError::MlDsaFailed)
        );
    }

    #[test]
    fn composite_tampering_is_rejected() {
        let v = composite_vector();
        let mut bad_mldsa = v.s.clone();
        bad_mldsa[10] ^= 1;
        assert_eq!(
            verify_composite(&v.pk, &v.m, &bad_mldsa, b"", LABEL),
            Err(SigError::MlDsaFailed)
        );
        let mut bad_ecdsa = v.s.clone();
        let last = bad_ecdsa.len() - 1;
        bad_ecdsa[last] ^= 1;
        assert_eq!(
            verify_composite(&v.pk, &v.m, &bad_ecdsa, b"", LABEL),
            Err(SigError::EcdsaFailed)
        );
        assert!(verify_composite(&v.pk, b"another message", &v.s, b"", LABEL).is_err());
    }

    #[test]
    fn composite_private_key_signs_verifiable_signatures() {
        // RFC 10073 Appendix E test 3: load sk, sign, verify with pk.
        let v = composite_vector();
        let (seed, trad_sk) = v.sk.split_at(SEED_LEN);
        let mldsa = MlDsa87CtxKey::from_seed(seed.try_into().unwrap()).unwrap();
        assert_eq!(mldsa.public_key(), &v.pk[..PUBLIC_KEY_LEN]);
        let ecdsa =
            EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, trad_sk).unwrap();
        assert_eq!(ecdsa.public_key().as_ref(), &v.pk[PUBLIC_KEY_LEN..]);

        let mp = m_prime(&v.m, b"");
        let mut sig = mldsa.sign(&mp, LABEL).unwrap();
        sig.extend_from_slice(ecdsa.sign(&SystemRandom::new(), &mp).unwrap().as_ref());
        verify_composite(&v.pk, &v.m, &sig, b"", LABEL).expect("fresh composite signature");
    }

    #[test]
    fn generated_keys_round_trip_with_and_without_context() {
        let key = MlDsa87CtxKey::generate().unwrap();
        assert_eq!(key.public_key().len(), PUBLIC_KEY_LEN);
        for ctx in [&b""[..], LABEL, &[0xAB; MAX_CONTEXT_LEN][..]] {
            let sig = key.sign(b"payload", ctx).unwrap();
            assert_eq!(sig.len(), SIGNATURE_LEN);
            verify(key.public_key(), b"payload", &sig, ctx).unwrap();
            assert!(verify(key.public_key(), b"payloaD", &sig, ctx).is_err());
        }
        assert!(key.sign(b"payload", &[0; MAX_CONTEXT_LEN + 1]).is_err());
    }

    #[test]
    fn context_path_interoperates_with_aws_lc_rs_pure_mldsa() {
        // Empty context through aws-lc-sys must equal aws-lc-rs's pure ML-DSA.
        use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_87, ML_DSA_87_SIGNING};
        let rs_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let mut sig = vec![0u8; SIGNATURE_LEN];
        rs_key.sign(b"msg", &mut sig).unwrap();
        verify(rs_key.public_key().as_ref(), b"msg", &sig, b"").unwrap();
        UnparsedPublicKey::new(&ML_DSA_87, rs_key.public_key().as_ref())
            .verify(b"msg", &sig)
            .unwrap();

        // aws-lc-rs's pure ML-DSA-87 verifies the RFC's empty-context vector
        // and rejects the context one.
        let v = mldsa87_vector();
        UnparsedPublicKey::new(&ML_DSA_87, &v.pk)
            .verify(&v.m, &v.s)
            .unwrap();
        assert!(UnparsedPublicKey::new(&ML_DSA_87, &v.pk)
            .verify(&v.m, &v.s_with_context)
            .is_err());

        let ctx_key = MlDsa87CtxKey::generate().unwrap();
        let sig = ctx_key.sign(b"msg", b"").unwrap();
        UnparsedPublicKey::new(&ML_DSA_87, ctx_key.public_key())
            .verify(b"msg", &sig)
            .unwrap();
    }

    #[test]
    fn malformed_inputs_are_rejected_without_panicking() {
        assert_eq!(
            verify(&[], b"m", &[0; SIGNATURE_LEN], b""),
            Err(SigError::Malformed)
        );
        assert_eq!(
            verify(&[0; PUBLIC_KEY_LEN], b"m", &[], b""),
            Err(SigError::Malformed)
        );
        assert_eq!(
            verify(&[0; PUBLIC_KEY_LEN], b"m", &[0; SIGNATURE_LEN], &[0; 256]),
            Err(SigError::Malformed)
        );
        assert!(verify(&[0; PUBLIC_KEY_LEN], b"m", &[0; SIGNATURE_LEN], b"").is_err());
    }

    #[test]
    fn parsed_public_key_and_verify_ctx_reuse_across_contexts_and_failures() {
        let v = mldsa87_vector();
        let parsed = MlDsa87PublicKey::from_raw(&v.pk).unwrap();
        let mut ctx = MlDsa87VerifyCtx::new().unwrap();

        // Non-empty context, then empty context, then failure, then valid again.
        parsed
            .verify_with_ctx(&mut ctx, &v.m, &v.s_with_context, &v.ctx)
            .unwrap();
        parsed.verify_with_ctx(&mut ctx, &v.m, &v.s, b"").unwrap();
        assert_eq!(
            parsed.verify_with_ctx(&mut ctx, &v.m, &v.s_with_context, b""),
            Err(SigError::MlDsaFailed)
        );
        assert_eq!(
            parsed.verify_with_ctx(&mut ctx, &v.m, &v.s, &v.ctx),
            Err(SigError::MlDsaFailed)
        );
        parsed
            .verify_with_ctx(&mut ctx, &v.m, &v.s_with_context, &v.ctx)
            .unwrap();
        parsed.verify_with_ctx(&mut ctx, &v.m, &v.s, b"").unwrap();
    }

    #[test]
    fn debug_shows_no_private_material() {
        let key = MlDsa87CtxKey::generate().unwrap();
        let shown = format!("{key:?}");
        let key_id = crate::crypto::component_key_id(
            crate::crypto::SigAlgorithmComponent::MlDsa87,
            key.public_key(),
        );
        assert_eq!(shown, format!("MlDsa87CtxKey {{ key_id: {key_id:?} }}"));
    }

    #[test]
    fn thread_local_sign_ctx_reuses_cleanly_across_contexts_keys_and_errors() {
        let key_a = MlDsa87CtxKey::generate().unwrap();
        let key_b = MlDsa87CtxKey::generate().unwrap();
        let mut buf = vec![0u8; SIGNATURE_LEN];

        // Non-empty context, then empty context, then overlong context error,
        // then wrong-length buffer error, then a different key with a max-length context.
        key_a.sign_into(b"msg-1", LABEL, &mut buf).unwrap();
        verify(key_a.public_key(), b"msg-1", &buf, LABEL).unwrap();
        assert_eq!(
            verify(key_a.public_key(), b"msg-1", &buf, b""),
            Err(SigError::MlDsaFailed)
        );

        key_a.sign_into(b"msg-2", b"", &mut buf).unwrap();
        verify(key_a.public_key(), b"msg-2", &buf, b"").unwrap();
        assert_eq!(
            verify(key_a.public_key(), b"msg-2", &buf, LABEL),
            Err(SigError::MlDsaFailed)
        );

        assert!(matches!(
            key_a.sign_into(b"msg-err", &[0u8; MAX_CONTEXT_LEN + 1], &mut buf),
            Err(KernelError::InvalidParams(_))
        ));
        assert!(matches!(
            key_a.sign_into(b"msg-err", LABEL, &mut buf[..SIGNATURE_LEN - 1]),
            Err(KernelError::InvalidParams(_))
        ));

        let max_ctx = [0xCD; MAX_CONTEXT_LEN];
        key_b.sign_into(b"msg-3", &max_ctx, &mut buf).unwrap();
        verify(key_b.public_key(), b"msg-3", &buf, &max_ctx).unwrap();
        assert_eq!(
            verify(key_a.public_key(), b"msg-3", &buf, &max_ctx),
            Err(SigError::MlDsaFailed)
        );

        // Re-entrancy fallback when SIGN_MD_CTX is already mutably borrowed.
        SIGN_MD_CTX.with(|cell| {
            let _borrow = cell.borrow_mut();
            key_a.sign_into(b"msg-reentrant", LABEL, &mut buf).unwrap();
        });
        verify(key_a.public_key(), b"msg-reentrant", &buf, LABEL).unwrap();
    }
}
