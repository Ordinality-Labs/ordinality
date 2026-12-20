//! Shared crate-internal unit test helpers for `pqvcs-server-core`.

#![allow(dead_code)]

use aws_lc_rs::digest;

use crate::detector_provider_adapter::{AdapterFileInput, AdapterScanInput};
use crate::field_wire::{ErrorLabelCode, FieldWireError, RepoCtx};
use crate::group_boundary::Tuple;
use crate::hard_authorization::PolicyScope;
use crate::http_request::Ctx as HttpRequestCtx;
use crate::rec_codec::{put_b, Ctx as RecCtx, HashAlg, TypedId};
use crate::request_index::RequestScope;
use crate::wire::{ALG_COMPOSITE_RFC, ALG_STRICT, PROFILE_DEFAULT_ID, PROFILE_STRICT_ID};

/// Encodes a big-endian `u64` wire scalar (`U`).
pub(crate) fn u(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

/// Encodes a `u32` big-endian length prefix (`N`) from `usize`.
pub(crate) fn test_n(value: usize) -> Vec<u8> {
    u32::try_from(value).unwrap().to_be_bytes().to_vec()
}

/// Encodes length-prefixed bytes (`B`).
pub(crate) fn b(x: &[u8]) -> Vec<u8> {
    [(x.len() as u32).to_be_bytes().to_vec(), x.to_vec()].concat()
}

/// Encodes bytes with an explicit (possibly mismatched) `u32` length prefix.
pub(crate) fn b_len(len: u32, bytes: &[u8]) -> Vec<u8> {
    [len.to_be_bytes().to_vec(), bytes.to_vec()].concat()
}

/// Encodes a 16-byte length-prefixed identifier (`D`).
pub(crate) fn d(fill: u8) -> Vec<u8> {
    b(&[fill; 16])
}

/// Encodes a 48-byte length-prefixed key ID (`K`).
pub(crate) fn k(fill: u8) -> Vec<u8> {
    b(&[fill; 48])
}

/// Encodes a SHA-384 typed ID (`ID`).
pub(crate) fn id384(fill: u8) -> Vec<u8> {
    [b(b"sha384"), b(&[fill; 48])].concat()
}

/// Encodes a SHA-512 typed ID (`ID`).
pub(crate) fn id512(fill: u8) -> Vec<u8> {
    [b(b"sha512"), b(&[fill; 64])].concat()
}

/// Encodes a length-prefixed list of already-encoded items.
pub(crate) fn list(items: &[Vec<u8>]) -> Vec<u8> {
    [(items.len() as u32).to_be_bytes().to_vec(), items.concat()].concat()
}

/// Encodes a list with an explicit (possibly mismatched) `u32` count prefix.
pub(crate) fn list_count(count: u32, items: &[Vec<u8>]) -> Vec<u8> {
    [count.to_be_bytes().to_vec(), items.concat()].concat()
}

/// Builds a 48-byte operation ID filled with `fill`.
pub(crate) fn op(fill: u8) -> Vec<u8> {
    vec![fill; 48]
}

/// Strict signed header with one `Key_ID` filled with `fill`.
pub(crate) fn sh_strict(fill: u8) -> Vec<u8> {
    [b(PROFILE_STRICT_ID), b(ALG_STRICT), list(&[k(fill)])].concat()
}

/// Composite signed header with two `Key_ID`s (`fill` and `fill.wrapping_add(1)`).
pub(crate) fn sh_composite(fill: u8) -> Vec<u8> {
    [
        b(PROFILE_DEFAULT_ID),
        b(ALG_COMPOSITE_RFC),
        list(&[k(fill), k(fill.wrapping_add(1))]),
    ]
    .concat()
}

/// Overwrites a big-endian `u32` at byte offset `at`.
pub(crate) fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

/// Overwrites a big-endian `u64` at byte offset `at`.
pub(crate) fn write_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
}

/// Constructs a field-tagged [`FieldWireError`].
pub(crate) const fn wire_error<L: ErrorLabelCode>(
    label: L,
    field: &'static str,
    offset: usize,
) -> FieldWireError<L> {
    FieldWireError::new(label, field, offset)
}

/// A record laid out as named fields so a test can change one field and ask
/// where it starts.
#[derive(Debug, Clone)]
pub(crate) struct Parts(pub(crate) Vec<(&'static str, Vec<u8>)>);

impl Parts {
    pub(crate) fn bytes(&self) -> Vec<u8> {
        self.0.iter().flat_map(|(_, v)| v.clone()).collect()
    }

    pub(crate) fn at(&self, name: &str) -> usize {
        let mut at = 0;
        for (part, bytes) in &self.0 {
            if *part == name {
                return at;
            }
            at += bytes.len();
        }
        panic!("unknown test part {name}");
    }

    pub(crate) fn with(&self, name: &str, v: Vec<u8>) -> Parts {
        let mut p = self.clone();
        let mut found = false;
        for (part, bytes) in &mut p.0 {
            if *part == name {
                *bytes = v.clone();
                found = true;
            }
        }
        assert!(found, "unknown test part {name}");
        p
    }
}

/// Named-field wire-record builder used by wire-v2 unit tests to mutate one
/// field and compute exact field/scalar/content byte offsets.
#[derive(Debug, Clone)]
pub(crate) struct Rec(pub(crate) Vec<(&'static str, Vec<u8>)>);

impl Rec {
    pub(crate) fn bytes(&self) -> Vec<u8> {
        self.0.iter().flat_map(|(_, v)| v.clone()).collect()
    }

    pub(crate) fn off(&self, name: &str) -> usize {
        let mut at = 0;
        for (n, v) in &self.0 {
            if *n == name {
                return at;
            }
            at += v.len();
        }
        panic!("no field {name}");
    }

    pub(crate) fn with(&self, name: &str, value: Vec<u8>) -> Rec {
        let mut out = self.clone();
        out.0.iter_mut().find(|(n, _)| *n == name).expect("field").1 = value;
        out
    }

    /// Offset of the last byte of a `U` field.
    pub(crate) fn u_at(&self, name: &str) -> usize {
        self.off(name) + 7
    }

    /// Offset of the first content byte of a `B`/`D`/`K` field.
    pub(crate) fn b_at(&self, name: &str) -> usize {
        self.off(name) + 4
    }
}

/// Builds a SHA-384 [`TypedId`] whose 48-byte digest is filled with `fill`.
pub(crate) fn typed_id_sha384(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

/// Computes the SHA-384 digest of `bytes` as a `Vec<u8>`.
pub(crate) fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

/// Computes the SHA-384 digest of `bytes` as a 48-byte array.
pub(crate) fn sha384_array(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Encodes a synthetic strict ML-DSA-87 public key (`B("ML-DSA-87") || B([fill; 2592])`).
pub(crate) fn strict_pk(fill: u8) -> Vec<u8> {
    let mut out = Vec::new();
    put_b(&mut out, b"ML-DSA-87").unwrap();
    put_b(&mut out, &vec![fill; 2_592]).unwrap();
    out
}

/// Builds the standard test [`PolicyScope`] (`domain = [1; 16], repo = Some([2; 16]), epoch = 7`).
pub(crate) fn policy_scope() -> PolicyScope {
    PolicyScope {
        domain: [1; 16],
        repo: Some([2; 16]),
        epoch: 7,
    }
}

/// Builds a [`Tuple`] with a 48-byte root filled with `fill`.
pub(crate) fn tuple(count: u64, end: u64, fill: u8) -> Tuple {
    Tuple {
        count,
        end,
        root: vec![fill; 48],
    }
}

/// Builds a [`RequestScope`] from a starting byte `fill`.
pub(crate) fn request_scope(fill: u8) -> RequestScope {
    RequestScope::new(
        [fill; 16],
        [fill.wrapping_add(1); 16],
        [fill.wrapping_add(2); 16],
    )
}

/// Builds the standard test [`HttpRequestCtx`] (`domain = [1; 16]`, ..., `policy_epoch = 7`).
pub(crate) fn http_request_ctx() -> HttpRequestCtx {
    HttpRequestCtx {
        domain: [1; 16],
        journal: [2; 16],
        repo: Some([3; 16]),
        target_log: [4; 16],
        policy_epoch: 7,
    }
}

/// Builds the standard test [`RecCtx`] (`domain = [1; 16]`, ..., `policy_epoch = 7`).
pub(crate) fn rec_ctx() -> RecCtx {
    RecCtx {
        domain: [1; 16],
        journal: [2; 16],
        repo: Some([3; 16]),
        target_log: [4; 16],
        policy_epoch: 7,
    }
}

/// Builds the standard test [`RepoCtx`] (`domain = [1; 16]`, ..., `policy_epoch = 7`).
pub(crate) fn repo_ctx() -> RepoCtx {
    RepoCtx {
        domain: [1; 16],
        journal: [2; 16],
        repo: [3; 16],
        target_log: [4; 16],
        policy_epoch: 7,
    }
}

/// Leaks `bytes` into a `'static` single-chunk [`AdapterFileInput`].
pub(crate) fn leaked_file(path: &'static [u8], bytes: &[u8]) -> AdapterFileInput<'static> {
    let bytes: &'static [u8] = Box::leak(bytes.to_vec().into_boxed_slice());
    let chunks: &'static [&[u8]] = Box::leak(vec![bytes].into_boxed_slice());
    AdapterFileInput { path, chunks }
}

/// Builds a standard [`AdapterScanInput`] for detector tests using [`policy_scope`].
pub(crate) fn scan_input(files: Vec<AdapterFileInput<'static>>) -> AdapterScanInput<'static> {
    let scope = policy_scope();
    AdapterScanInput {
        scan_context: RecCtx {
            domain: scope.domain,
            journal: [9; 16],
            repo: scope.repo,
            target_log: [10; 16],
            policy_epoch: scope.epoch,
        },
        candidate: typed_id_sha384(8),
        policy_scope: scope,
        files,
    }
}
