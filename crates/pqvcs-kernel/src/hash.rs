//! Hash algorithms and Object_IDs (Requirement 2).
//!
//! All hashing goes through `aws_lc_rs::digest`. SHA-3 is not supported (decision E8).

use std::fmt;
use std::io::{self, Read};

use aws_lc_rs::digest;

use crate::encoding::{Canonical, Decoder, Encoder};
use crate::error::{DecodeError, KernelError};

/// A supported hash algorithm. SHA-3 is deliberately absent (decision E8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HashAlgorithm {
    /// SHA-384, the default (Requirement 2.5).
    #[default]
    Sha384,
    /// SHA-512, selectable per repository (Requirement 2.6).
    Sha512,
}

impl HashAlgorithm {
    /// Every supported algorithm.
    pub const ALL: [Self; 2] = [Self::Sha384, Self::Sha512];

    /// The algorithm name used in rendered and encoded Object_IDs.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    /// The algorithm with this exact name, if it is supported.
    pub fn from_name(name: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name().as_bytes() == name)
    }

    fn aws_lc(&self) -> &'static digest::Algorithm {
        match self {
            Self::Sha384 => &digest::SHA384,
            Self::Sha512 => &digest::SHA512,
        }
    }

    /// The digest of `data`.
    pub fn digest(&self, data: &[u8]) -> Vec<u8> {
        digest::digest(self.aws_lc(), data).as_ref().to_vec()
    }

    /// The digest of `slices` concatenated in order, without allocating a combined buffer.
    pub fn digest_slices(&self, slices: &[&[u8]]) -> Vec<u8> {
        let mut ctx = digest::Context::new(self.aws_lc());
        for slice in slices {
            ctx.update(slice);
        }
        ctx.finish().as_ref().to_vec()
    }

    /// The digest length in bytes: 48 for SHA-384, 64 for SHA-512.
    #[allow(clippy::len_without_is_empty)] // a digest length is never zero
    pub fn len(&self) -> usize {
        self.aws_lc().output_len()
    }

    /// The all-zero hash of [`len`](Self::len) bytes (Requirements 9.2, 12.2).
    pub fn zero(&self) -> Vec<u8> {
        vec![0; self.len()]
    }

    /// The digest of everything `r` yields, and the number of bytes read
    /// (on-ramp Requirements 5.1, 5.4, 5.5).
    ///
    /// Reads in chunks of [`DIGEST_READ_CHUNK`] bytes, so memory use doesn't
    /// grow with the input. [`io::ErrorKind::Interrupted`] is retried; any other
    /// read error is returned. The digest is of the bytes alone, with no domain
    /// tag or length prefix.
    pub fn digest_reader(&self, r: &mut dyn Read) -> io::Result<(Vec<u8>, u64)> {
        let (mut digests, total) = digests_reader(&[*self], r)?;
        let digest = digests
            .pop()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no digest computed"))?;
        Ok((digest, total))
    }
}

/// The digests of everything `r` yields under each of `algs`, in one read of
/// the input, and the number of bytes read. Same reading rules as
/// [`HashAlgorithm::digest_reader`].
pub(crate) fn digests_reader(
    algs: &[HashAlgorithm],
    r: &mut dyn Read,
) -> io::Result<(Vec<Vec<u8>>, u64)> {
    let mut ctxs: Vec<digest::Context> = algs
        .iter()
        .map(|a| digest::Context::new(a.aws_lc()))
        .collect();
    let mut buf = vec![0u8; DIGEST_READ_CHUNK];
    let mut total: u64 = 0;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        // A reader that claims more bytes than the buffer holds is broken.
        let chunk = buf.get(..n).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "reader returned too many bytes")
        })?;
        for ctx in &mut ctxs {
            ctx.update(chunk);
        }
        total = u64::try_from(n)
            .ok()
            .and_then(|n| total.checked_add(n))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "input too long"))?;
    }
    let digests = ctxs
        .into_iter()
        .map(|ctx| ctx.finish().as_ref().to_vec())
        .collect();
    Ok((digests, total))
}

/// The read size of [`HashAlgorithm::digest_reader`]: 64 KiB.
pub const DIGEST_READ_CHUNK: usize = 64 * 1024;

/// An algorithm-tagged object identifier, rendered as `algorithm:hexdigest`.
///
/// The digest always has the algorithm's length.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ObjectId {
    pub(crate) alg: HashAlgorithm,
    pub(crate) digest: Vec<u8>,
}

impl ObjectId {
    /// Smallest encoded size of an Object_ID: two empty byte strings.
    /// Used as the minimum item size when decoding lists of Object_IDs.
    pub const MIN_ENCODED_LEN: usize = 2 * Decoder::MIN_BYTES_LEN;

    /// The Object_ID of `obj`: `alg` applied to its canonical encoding, which
    /// starts with its domain tag (Requirement 2.3).
    pub fn of<T: Canonical>(alg: HashAlgorithm, obj: &T) -> Result<Self, KernelError> {
        Ok(Self::of_encoded(alg, &obj.encode()?))
    }

    /// The Object_ID of already-encoded canonical bytes.
    pub fn of_encoded(alg: HashAlgorithm, encoded: &[u8]) -> Self {
        Self {
            alg,
            digest: alg.digest(encoded),
        }
    }

    /// The Object_ID of already-encoded canonical bytes split across `slices`,
    /// hashed in order without allocating a contiguous buffer.
    pub fn of_encoded_slices(alg: HashAlgorithm, slices: &[&[u8]]) -> Self {
        Self {
            alg,
            digest: alg.digest_slices(slices),
        }
    }

    /// An Object_ID from a raw digest, which must have the algorithm's length.
    pub fn from_digest(alg: HashAlgorithm, digest: &[u8]) -> Result<Self, KernelError> {
        if digest.len() == alg.len() {
            Ok(Self {
                alg,
                digest: digest.to_vec(),
            })
        } else {
            Err(KernelError::InvalidParams(
                "digest length does not match the hash algorithm",
            ))
        }
    }

    /// The hash algorithm.
    pub fn alg(&self) -> HashAlgorithm {
        self.alg
    }

    /// The raw digest.
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// The text form: algorithm name, a colon and the lowercase hex digest (Requirement 2.4).
    pub fn render(&self) -> String {
        self.to_string()
    }

    /// Parses the text form produced by [`render`](Self::render).
    ///
    /// - [`KernelError::UnsupportedAlgorithm`] if the name before the first
    ///   colon is not `sha384` or `sha512` (Requirement 2.7).
    /// - [`DecodeError::InvalidValue`] if there is no colon, or the digest is
    ///   not lowercase hex of the algorithm's length.
    pub fn parse(s: &str) -> Result<Self, KernelError> {
        let (name, hex_digest) = s.split_once(':').ok_or(DecodeError::InvalidValue {
            field: "object id separator",
        })?;
        let alg = HashAlgorithm::from_name(name.as_bytes())
            .ok_or_else(|| KernelError::UnsupportedAlgorithm(name.to_owned()))?;
        let bad_digest = DecodeError::InvalidValue {
            field: "object id digest",
        };
        // Only the rendered form is accepted, so every ID has one spelling.
        if hex_digest.len() != alg.len().saturating_mul(2)
            || !hex_digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(bad_digest.into());
        }
        let digest = hex::decode(hex_digest).map_err(|_| bad_digest)?;
        Ok(Self { alg, digest })
    }

    /// Writes the canonical form: algorithm name (bytes), then raw digest (bytes).
    pub fn encode_into(&self, e: &mut Encoder) {
        e.bytes(self.alg.name().as_bytes());
        e.bytes(&self.digest);
    }

    /// Reads the canonical form written by [`encode_into`](Self::encode_into).
    ///
    /// An unsupported algorithm name or a digest of the wrong length is
    /// [`DecodeError::InvalidValue`].
    pub fn decode_from(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let alg = HashAlgorithm::from_name(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "object id algorithm",
        })?;
        let digest = d.bytes()?;
        if digest.len() != alg.len() {
            return Err(DecodeError::InvalidValue {
                field: "object id digest",
            });
        }
        Ok(Self {
            alg,
            digest: digest.to_vec(),
        })
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.alg.name(), hex::encode(&self.digest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::DomainTag;

    // FIPS 180-2 appendix examples for "abc".
    const SHA384_ABC: &str = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
                              8086072ba1e7cc2358baeca134c825a7";
    const SHA512_ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                              2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

    /// `sha384sum` and `sha512sum` (GNU coreutils) output for fixed inputs.
    /// `pattern` is 196,609 bytes (three 64 KiB chunks and one byte) with
    /// byte `i` equal to `i % 251`.
    const SUMS: [(&str, &str, &str); 3] = [
        (
            "empty",
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da\
             274edebfe76f65fbd51ad2f14898b95b",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        ),
        ("abc", SHA384_ABC, SHA512_ABC),
        (
            "pattern",
            "ae3e67ad1e709b3a851ad6ffc750983803e5cea50e9e2215c418bd7a1557bf99\
             7af911e6b9bbd3dfae05cb90487803c5",
            "170d52ee209d728750326fb810dc25e91ea9a1d0d7c6dc1c3b38f642032c5d7f\
             4cabdfa35b248f7b2b35723b309be6eac1bf29d72ce3ca2fa7751f31faba1c50",
        ),
    ];

    fn sum_input(name: &str) -> Vec<u8> {
        match name {
            "empty" => Vec::new(),
            "abc" => b"abc".to_vec(),
            _ => (0..196_609u32).map(|i| (i % 251) as u8).collect(),
        }
    }

    #[test]
    fn digest_reader_matches_sha384sum_and_sha512sum() {
        for (name, sha384, sha512) in SUMS {
            let input = sum_input(name);
            for (alg, expected) in [
                (HashAlgorithm::Sha384, sha384),
                (HashAlgorithm::Sha512, sha512),
            ] {
                let (d, n) = alg.digest_reader(&mut input.as_slice()).unwrap();
                assert_eq!(hex::encode(&d), expected, "{name} {alg:?}");
                assert_eq!(n, input.len() as u64);
                assert_eq!(alg.digest(&input), d);
            }
        }
    }

    /// Returns one byte per read, with an `Interrupted` error before each one,
    /// then fails with `fail` if set.
    struct Awkward<'a> {
        data: &'a [u8],
        interrupt_next: bool,
        fail: Option<io::ErrorKind>,
    }

    impl Read for Awkward<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.interrupt_next {
                self.interrupt_next = false;
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.interrupt_next = true;
            match self.data.split_first() {
                Some((b, rest)) => {
                    buf[0] = *b;
                    self.data = rest;
                    Ok(1)
                }
                None => match self.fail {
                    Some(kind) => Err(kind.into()),
                    None => Ok(0),
                },
            }
        }
    }

    #[test]
    fn digest_reader_retries_interrupted_reads_and_returns_other_errors() {
        let mut r = Awkward {
            data: b"abc",
            interrupt_next: true,
            fail: None,
        };
        let (d, n) = HashAlgorithm::Sha384.digest_reader(&mut r).unwrap();
        assert_eq!((hex::encode(d), n), (SHA384_ABC.to_owned(), 3));

        let mut r = Awkward {
            data: b"abc",
            interrupt_next: false,
            fail: Some(io::ErrorKind::PermissionDenied),
        };
        let err = HashAlgorithm::Sha512.digest_reader(&mut r).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn sha384_is_the_default() {
        assert_eq!(HashAlgorithm::default(), HashAlgorithm::Sha384);
    }

    #[test]
    fn digests_match_fips_180_examples() {
        assert_eq!(
            hex::encode(HashAlgorithm::Sha384.digest(b"abc")),
            SHA384_ABC
        );
        assert_eq!(
            hex::encode(HashAlgorithm::Sha512.digest(b"abc")),
            SHA512_ABC
        );
    }

    #[test]
    fn lengths_names_and_zero_hashes() {
        assert_eq!(HashAlgorithm::Sha384.len(), 48);
        assert_eq!(HashAlgorithm::Sha512.len(), 64);
        for alg in HashAlgorithm::ALL {
            assert_eq!(alg.digest(b"").len(), alg.len());
            assert_eq!(alg.zero(), vec![0; alg.len()]);
            assert_eq!(HashAlgorithm::from_name(alg.name().as_bytes()), Some(alg));
        }
        assert_eq!(HashAlgorithm::from_name(b"SHA384"), None);
        assert_eq!(HashAlgorithm::from_name(b"sha3-384"), None);
    }

    #[test]
    fn render_and_parse() {
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"abc");
        assert_eq!(id.render(), format!("sha384:{SHA384_ABC}"));
        assert_eq!(ObjectId::parse(&id.render()).unwrap(), id);
        let id = ObjectId::of_encoded(HashAlgorithm::Sha512, b"abc");
        assert_eq!(id.render(), format!("sha512:{SHA512_ABC}"));
        assert_eq!(ObjectId::parse(&id.render()).unwrap(), id);
    }

    #[test]
    fn parse_rejects_other_algorithms() {
        for s in [
            format!("sha256:{}", "00".repeat(32)),
            format!("sha3-384:{}", "00".repeat(48)),
            format!("SHA384:{}", "00".repeat(48)),
            format!(":{}", "00".repeat(48)),
            "md5:zz".to_owned(),
        ] {
            assert!(
                matches!(
                    ObjectId::parse(&s),
                    Err(KernelError::UnsupportedAlgorithm(_))
                ),
                "{s}"
            );
        }
    }

    #[test]
    fn parse_rejects_malformed_digests() {
        let upper = format!("sha384:{}", SHA384_ABC.to_uppercase());
        let short = format!("sha384:{}", &SHA384_ABC[..94]);
        let odd = format!("sha384:{}0", SHA384_ABC);
        let wrong_len = format!("sha512:{SHA384_ABC}");
        let not_hex = format!("sha384:{}", "zz".repeat(48));
        for s in [
            upper.as_str(),
            &short,
            &odd,
            &wrong_len,
            &not_hex,
            "sha384",
            "",
        ] {
            assert!(
                matches!(
                    ObjectId::parse(s),
                    Err(KernelError::Decode(DecodeError::InvalidValue { .. }))
                ),
                "{s}"
            );
        }
    }

    #[test]
    fn from_digest_checks_length() {
        assert!(ObjectId::from_digest(HashAlgorithm::Sha384, &[0; 48]).is_ok());
        assert!(ObjectId::from_digest(HashAlgorithm::Sha384, &[0; 64]).is_err());
        assert!(ObjectId::from_digest(HashAlgorithm::Sha512, &[0; 64]).is_ok());
    }

    #[test]
    fn canonical_form_is_two_byte_strings() {
        let id = ObjectId::from_digest(HashAlgorithm::Sha384, &[7; 48]).unwrap();
        let mut e = Encoder::new(DomainTag::BLOB);
        id.encode_into(&mut e);
        let out = e.finish().unwrap();
        let expected = [
            b"pqvcs/blob/v1\0".as_slice(),
            &[0, 0, 0, 6],
            b"sha384",
            &[0, 0, 0, 48],
            &[7; 48],
        ]
        .concat();
        assert_eq!(out, expected);
        let mut d = Decoder::new(&out, DomainTag::BLOB).unwrap();
        assert_eq!(ObjectId::decode_from(&mut d).unwrap(), id);
        d.finish().unwrap();
    }

    #[test]
    fn digest_slices_matches_contiguous_digest() {
        let pattern = sum_input("pattern");
        let cases: [&[&[u8]]; 5] = [
            &[],
            &[b""],
            &[b"abc"],
            &[b"a", b"", b"bc"],
            &[&pattern[..19], &pattern[19..65_536], &pattern[65_536..]],
        ];
        for alg in HashAlgorithm::ALL {
            for slices in cases {
                let contiguous: Vec<u8> = slices.iter().flat_map(|s| s.iter().copied()).collect();
                assert_eq!(alg.digest_slices(slices), alg.digest(&contiguous));
                assert_eq!(
                    ObjectId::of_encoded_slices(alg, slices),
                    ObjectId::of_encoded(alg, &contiguous)
                );
            }
        }
    }

    #[test]
    fn decode_rejects_unknown_algorithm_and_wrong_length() {
        for (name, len) in [(&b"sha256"[..], 32usize), (b"sha384", 47), (b"sha512", 48)] {
            let mut e = Encoder::new(DomainTag::BLOB);
            e.bytes(name);
            e.bytes(&vec![0; len]);
            let out = e.finish().unwrap();
            let mut d = Decoder::new(&out, DomainTag::BLOB).unwrap();
            assert!(matches!(
                ObjectId::decode_from(&mut d),
                Err(DecodeError::InvalidValue { .. })
            ));
        }
    }
}
