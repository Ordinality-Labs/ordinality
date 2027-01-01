//! Fast deterministic `crc32c`-based `NativeDigest` for the 65,537-entry
//! floor-chain boundary test.

use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_identity::identity_replay::NativeDigest;
use pqvcs_server_proofs::floor_custody::{
    deny_entry_digest_into, FloorPrefixValidator, FloorQuorum,
};
use pqvcs_server_proofs::intake_fence::DenyEntry;

/// Deterministic non-cryptographic `NativeDigest` backed by `crc32c`, scoped to
/// the `MAX_FLOOR_CHAIN_ENTRIES + 1` boundary test so all other tests keep real
/// SHA-384 coverage via `AwsLcNativeDigest`.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FastBoundaryNativeDigest;

impl FastBoundaryNativeDigest {
    fn width(algorithm: &[u8]) -> Option<usize> {
        match algorithm {
            b"sha384" => Some(48),
            b"sha512" => Some(64),
            _ => None,
        }
    }

    fn write_digest(bytes: &[u8], dest: &mut [u8]) {
        let lo = crc32c::crc32c(bytes);
        let hi = crc32c::crc32c_append(lo ^ 0xa5a5_5a5a, &(bytes.len() as u64).to_be_bytes());
        let mut header = [0u8; 8];
        header[..4].copy_from_slice(&lo.to_be_bytes());
        header[4..].copy_from_slice(&hi.to_be_bytes());
        dest.fill(0);
        dest[..8].copy_from_slice(&header);
    }
}

impl NativeDigest for FastBoundaryNativeDigest {
    fn digest(&self, algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        let width = Self::width(algorithm)?;
        let mut out = vec![0u8; width];
        Self::write_digest(bytes, &mut out);
        Some(out)
    }

    fn digest_into(&self, algorithm: &[u8], bytes: &[u8], out: &mut [u8]) -> Option<usize> {
        let width = Self::width(algorithm)?;
        let dest = out.get_mut(..width)?;
        Self::write_digest(bytes, dest);
        Some(width)
    }
}

pub(super) fn chain_with_digester<D: NativeDigest + ?Sized>(
    len: usize,
    digester: &D,
) -> Vec<DenyEntry> {
    let mut entries = Vec::with_capacity(len);
    let mut encode_buf = Vec::with_capacity(256);
    for index in 0..len {
        let fence = index as u64;
        let prev_hash = entries
            .last()
            .map(|entry| {
                deny_entry_digest_into(digester, HashAlg::Sha384, entry, &mut encode_buf)
                    .expect("digest")
            })
            .unwrap_or_default();
        entries.push(super::base_entry(fence, prev_hash, index as u8));
    }
    entries
}

fn advance_entry_in_place(entry: &mut DenyEntry, fence: u64, marker: u8) {
    let count = fence.saturating_add(1);
    entry.fence = fence;
    entry.old_count = count;
    entry.old_end = 16u64.saturating_add(count.saturating_mul(8));
    entry.old_root.fill(marker.saturating_add(1));
    entry.account = [0xa0u8.saturating_add(marker); 16];
    entry.issuer = [0xc0u8.saturating_add(marker); 16];
    entry.target = [0xb0u8.saturating_add(marker); 16];
    entry.stop_payload[1] = marker;
    entry.packages[0].signer = [marker; 48];
    entry.packages[0].signature[1] = marker;
}

pub(super) fn stream_validate_chain<D: NativeDigest + ?Sized>(
    len: usize,
    quorum: &FloorQuorum,
    digester: &D,
) -> u64 {
    assert!(len > 0, "chain length must be positive");
    let mut validator = FloorPrefixValidator::new(quorum).expect("quorum");
    let mut entry = super::base_entry(0, Vec::with_capacity(quorum.native_hash.width()), 0);

    for index in 0..len {
        if index > 0 {
            let prev_digest = validator.last_digest().expect("previous entry digest");
            entry.prev_hash.clear();
            entry.prev_hash.extend_from_slice(prev_digest);
            advance_entry_in_place(&mut entry, index as u64, index as u8);
        }
        validator
            .push(&entry, digester)
            .expect("long-lived chain stays valid");
    }
    validator.finish().expect("long-lived chain stays valid");
    entry.fence
}

#[test]
fn fast_boundary_digest_matches_stack_and_rejects_invalid_inputs() {
    for (alg, width) in [(b"sha384".as_slice(), 48), (b"sha512".as_slice(), 64)] {
        let heap = FastBoundaryNativeDigest
            .digest(alg, b"floor-entry")
            .expect("supported algorithm");
        assert_eq!(heap.len(), width);

        let mut stack = [0u8; 64];
        let written = FastBoundaryNativeDigest
            .digest_into(alg, b"floor-entry", &mut stack)
            .expect("fits in 64-byte stack buffer");
        assert_eq!(written, width);
        assert_eq!(&stack[..written], heap.as_slice());

        let mut too_small = vec![0u8; width - 1];
        assert_eq!(
            FastBoundaryNativeDigest.digest_into(alg, b"floor-entry", &mut too_small),
            None
        );
    }

    assert_eq!(
        FastBoundaryNativeDigest.digest(b"sha256", b"floor-entry"),
        None
    );
    let mut stack = [0u8; 64];
    assert_eq!(
        FastBoundaryNativeDigest.digest_into(b"sha256", b"floor-entry", &mut stack),
        None
    );
}
