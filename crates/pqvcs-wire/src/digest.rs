//! Base SHA-384 and domain-separated digest primitives shared by wire and proof codecs.

use aws_lc_rs::digest;

/// SHA-384 digest bytes used across wire and proof envelopes.
pub type Digest384 = [u8; 48];

/// Domain-separation prefix for canonical policy evidence digests (`DigestDomain::Policy`).
pub const POLICY_DIGEST_PREFIX: &[u8] = b"pqvcs/change-proof/policy-digest/v1\0";

/// Computes plain SHA-384.
///
/// This is used where M5 inherits an existing transport-digest definition,
/// such as capsule bytes and the envelope trailer.
pub fn sha384(bytes: &[u8]) -> Digest384 {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Computes a domain-separated SHA-384 digest over `prefix || preimage`.
pub fn domain_separated_sha384(prefix: &[u8], preimage: &[u8]) -> Digest384 {
    let mut input = Vec::with_capacity(prefix.len().saturating_add(preimage.len()));
    input.extend_from_slice(prefix);
    input.extend_from_slice(preimage);
    sha384(&input)
}

/// Computes the canonical domain-separated digest of exact canonical policy bytes.
pub fn canonical_policy_digest(policy_bytes: &[u8]) -> Digest384 {
    domain_separated_sha384(POLICY_DIGEST_PREFIX, policy_bytes)
}

#[cfg(test)]
mod tests {
    use super::{canonical_policy_digest, domain_separated_sha384, sha384, POLICY_DIGEST_PREFIX};
    use crate::id::hex_lower;

    #[test]
    fn sha384_matches_empty_rfc_vector() {
        assert_eq!(
            hex_lower(&sha384(b"")),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
    }

    #[test]
    fn canonical_policy_digest_matches_prefixed_sha384() {
        let policy = b"policy-bytes";
        let mut expected_preimage = Vec::new();
        expected_preimage.extend_from_slice(POLICY_DIGEST_PREFIX);
        expected_preimage.extend_from_slice(policy);
        assert_eq!(canonical_policy_digest(policy), sha384(&expected_preimage));
        assert_eq!(
            canonical_policy_digest(policy),
            domain_separated_sha384(POLICY_DIGEST_PREFIX, policy)
        );
    }
}
