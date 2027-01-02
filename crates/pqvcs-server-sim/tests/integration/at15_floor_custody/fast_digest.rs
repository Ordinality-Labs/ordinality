//! Fast deterministic inline `NativeDigest` for the 65,537-entry
//! floor-chain boundary test.

use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_identity::identity_replay::NativeDigest;
use pqvcs_server_proofs::floor_custody::{
    deny_entry_digest_into, FloorPrefixValidator, FloorQuorum,
};
use pqvcs_server_proofs::intake_fence::DenyEntry;

/// Deterministic non-cryptographic inline `NativeDigest`, scoped to the
/// `MAX_FLOOR_CHAIN_ENTRIES + 1` boundary test so all other tests keep real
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
        let mut h0: u128 = 0x243f_6a88_85a3_08d3_1319_8a2e_0370_7344 ^ (bytes.len() as u128);
        let mut h1: u128 = 0xa409_3822_299f_31d0_082e_fa98_ec4e_6c89;
        let mut h2: u128 = 0x4528_21e6_38d0_1377_be54_66cf_34e9_0c6c;
        let mut h3: u128 = 0xc0ac_29b7_c97c_50dd_3f84_d5b5_b547_0917;

        let (mut chunks, rem) = bytes.as_chunks::<16>();
        while let [c0, c1, c2, c3, c4, c5, c6, c7, rest @ ..] = chunks {
            h0 ^= u128::from_le_bytes(*c0);
            h1 ^= u128::from_le_bytes(*c1);
            h2 ^= u128::from_le_bytes(*c2);
            h3 ^= u128::from_le_bytes(*c3);
            h0 ^= h0 << 13;
            h1 ^= h1 >> 7;
            h2 ^= h2 << 17;
            h3 ^= h3 >> 23;
            h0 ^= u128::from_le_bytes(*c4);
            h1 ^= u128::from_le_bytes(*c5);
            h2 ^= u128::from_le_bytes(*c6);
            h3 ^= u128::from_le_bytes(*c7);
            chunks = rest;
        }
        match chunks {
            [] => {}
            [c0] => {
                h0 ^= u128::from_le_bytes(*c0);
            }
            [c0, c1] => {
                h0 ^= u128::from_le_bytes(*c0);
                h1 ^= u128::from_le_bytes(*c1);
            }
            [c0, c1, c2] => {
                h0 ^= u128::from_le_bytes(*c0);
                h1 ^= u128::from_le_bytes(*c1);
                h2 ^= u128::from_le_bytes(*c2);
            }
            mut rest => {
                while let [c, next @ ..] = rest {
                    h0 ^= u128::from_le_bytes(*c);
                    h0 ^= h0 << 13;
                    rest = next;
                }
            }
        }
        if !rem.is_empty() {
            if bytes.len() >= 16 {
                let start = bytes.len() - 16;
                if let Some(tail_slice) = bytes.get(start..)
                    && let Some(last) = tail_slice.first_chunk::<16>()
                {
                    h3 ^= u128::from_le_bytes(*last);
                }
            } else {
                let mut tail = 0u128;
                let mut shift = 0u32;
                for &byte in rem {
                    tail |= (byte as u128) << shift;
                    shift += 8;
                }
                h3 ^= tail;
            }
        }

        let mixed = (h0 ^ (h1 << 7)) ^ (h2 ^ (h3 >> 11));
        let mut out = (mixed as u64) ^ ((mixed >> 64) as u64);
        out = (out ^ (out >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        out = (out ^ (out >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        out ^= out >> 31;

        let [b0, b1, b2, b3, b4, b5, b6, b7] = out.to_be_bytes();
        if dest.len() == 48
            && let Some([d0, d1, d2, d3, d4, d5, d6, d7, tail @ ..]) = dest.first_chunk_mut::<48>()
        {
            *d0 = b0;
            *d1 = b1;
            *d2 = b2;
            *d3 = b3;
            *d4 = b4;
            *d5 = b5;
            *d6 = b6;
            *d7 = b7;
            *tail = [0u8; 40];
        } else if dest.len() == 64
            && let Some([d0, d1, d2, d3, d4, d5, d6, d7, tail @ ..]) = dest.first_chunk_mut::<64>()
        {
            *d0 = b0;
            *d1 = b1;
            *d2 = b2;
            *d3 = b3;
            *d4 = b4;
            *d5 = b5;
            *d6 = b6;
            *d7 = b7;
            *tail = [0u8; 56];
        }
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

        let mut stack = [0xeeu8; 64];
        let written = FastBoundaryNativeDigest
            .digest_into(alg, b"floor-entry", &mut stack)
            .expect("fits in 64-byte stack buffer");
        assert_eq!(written, width);
        assert_eq!(&stack[..written], heap.as_slice());

        let other = FastBoundaryNativeDigest
            .digest(alg, b"floor-entry-2")
            .expect("supported algorithm");
        assert_ne!(other, heap);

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
