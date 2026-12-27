use pqvcs_server_foundation::wire::{WireError, WireErrorKind};
use pqvcs_server_ops_core::envelope_v2::NativeHash;

// Feature: m4-server-core, Property AT-C01/AT-09: group descriptor and HWM codec
use pqvcs_server_ops_core::group_boundary::{
    accept_boundary, check_chain, crc32c, Descriptor, Hwm, StorageRole, Tuple, HWM_MAGIC,
    MIN_FRAME_BYTES,
};
use pqvcs_wire_test_support::wire as e;

const SHA384: NativeHash = NativeHash::Sha384;
const SHA512: NativeHash = NativeHash::Sha512;
const INV: WireErrorKind = WireErrorKind::InvalidValue;

fn empty(role: StorageRole, hash: NativeHash) -> Hwm {
    Hwm {
        tuple: Tuple {
            count: 0,
            end: role.header_len(),
            root: vec![0; hash.width()],
        },
    }
}

fn tuple(count: u64, end: u64, fill: u8) -> Tuple {
    Tuple {
        count,
        end,
        root: vec![fill; 48],
    }
}

fn descriptor() -> Descriptor {
    Descriptor {
        old: tuple(1, 120, 0x01),
        new: tuple(3, 260, 0x02),
        deny_generation: 4,
    }
}

fn descriptor_bytes() -> Vec<u8> {
    // Independent encoder from the table: fields in order, then the CRC.
    let mut v = b"GRP1".to_vec();
    v.extend(e::u(1));
    v.extend(e::u(120));
    v.extend(e::b(&[0x01; 48]));
    v.extend(e::u(3));
    v.extend(e::u(260));
    v.extend(e::b(&[0x02; 48]));
    v.extend(e::u(4));
    let crc = crc32c(&v);
    v.extend(crc.to_be_bytes());
    v
}

#[test]
fn crc32c_known_answer() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c(b""), 0);
}

#[test]
fn crc32c_helpers_match_reference_and_known_vectors() {
    fn reference_crc32c(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for byte in data {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                let mask = 0u32.wrapping_sub(crc & 1);
                crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            }
        }
        !crc
    }

    let assert_both = |payload: &[u8], expected: u32| {
        assert_eq!(crc32c(payload), expected);
    };

    assert_both(b"123456789", 0xE306_9283);
    assert_both(b"", 0);
    assert_both(
        &[
            0x50, 0x51, 0x56, 0x43, 0x53, 0x4c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ],
        0xcb02_7352,
    );
    assert_both(
        &[
            0x50, 0x51, 0x56, 0x43, 0x53, 0x4c, 0x4f, 0x47, 0x00, 0x00, 0x01, 0x00, 0x00,
        ],
        0x09eb_ef87,
    );

    let buf: Vec<u8> = (0..4096usize)
        .map(|i| ((i.wrapping_mul(131)).wrapping_add(i >> 3) & 0xFF) as u8)
        .collect();
    for len in (0..=129).chain([255, 256, 257, 511, 512, 1023, 1024, 4096]) {
        let slice = &buf[..len];
        assert_both(slice, reference_crc32c(slice));
    }
    // Unaligned offsets and non-word lengths.
    for offset in 1..=7 {
        for len in [0, 1, 3, 7, 8, 9, 15, 16, 31, 63, 64, 65, 257, 1025] {
            let slice = &buf[offset..offset + len];
            assert_both(slice, reference_crc32c(slice));
        }
    }
}

#[test]
fn empty_hwm_goldens_for_both_roles_and_widths() {
    // Design "Server header and HWM": golden CRCs for the empty tuple.
    let cases = [
        (StorageRole::A, SHA384, 0xb48d_b298u32, 72usize),
        (StorageRole::A, SHA512, 0xca55_980f, 88),
        (StorageRole::B, SHA384, 0x730b_0c9a, 72),
        (StorageRole::B, SHA512, 0x2b1a_e617, 88),
    ];
    for (role, hash, crc, len) in cases {
        let bytes = empty(role, hash).encode(role, hash).expect("encodes");
        assert_eq!(bytes.len(), len);
        assert_eq!(&bytes[..4], HWM_MAGIC);
        assert_eq!(bytes[len - 4..].to_vec(), crc.to_be_bytes().to_vec());
        assert_eq!(Hwm::decode(&bytes, role, hash), Ok(empty(role, hash)));
    }
    // A role mismatch is a wrong end offset, not a silent downgrade.
    let a = empty(StorageRole::A, SHA384)
        .encode(StorageRole::A, SHA384)
        .expect("encodes");
    let err = Hwm::decode(&a, StorageRole::B, SHA384).expect_err("wrong role");
    assert_eq!((err.kind, err.offset), (INV, 19));
}

#[test]
fn real_hwm_round_trips_and_mutants_report_positions() {
    let hwm = Hwm {
        tuple: tuple(1, 100, 0x33),
    };
    let bytes = hwm.encode(StorageRole::A, SHA384).expect("encodes");
    assert_eq!(Hwm::decode(&bytes, StorageRole::A, SHA384), Ok(hwm.clone()));
    let refuse = |b: &[u8]| {
        let e = Hwm::decode(b, StorageRole::A, SHA384).expect_err("refused");
        (e.kind, e.offset)
    };
    // Flip a root byte: only the CRC catches it, at the CRC's first byte.
    let mut m = bytes.clone();
    m[25] ^= 1;
    assert_eq!(refuse(&m), (INV, 68));
    // Bad magic and an older version byte.
    let mut m = bytes.clone();
    m[3] = 2;
    assert_eq!(refuse(&m), (WireErrorKind::UnknownRecord, 0));
    // Mark below the last complete frame: end < Hdr + 8 * count.
    let low = Hwm {
        tuple: tuple(3, 30, 0x33),
    };
    assert!(low.encode(StorageRole::A, SHA384).is_err());
    let mut m = bytes.clone();
    m[12..20].copy_from_slice(&15u64.to_be_bytes());
    let crc = crc32c(&m[..68]);
    m[68..].copy_from_slice(&crc.to_be_bytes());
    assert_eq!(refuse(&m), (INV, 19));
    // Non-empty mark with a zero root.
    let mut m = bytes.clone();
    m[20..68].fill(0);
    let crc = crc32c(&m[..68]);
    m[68..].copy_from_slice(&crc.to_be_bytes());
    assert_eq!(refuse(&m), (INV, 20));
    // Every truncation and a trailing byte.
    for len in 0..bytes.len() {
        let e = Hwm::decode(&bytes[..len], StorageRole::A, SHA384).expect_err("short");
        assert!(
            matches!(
                e.kind,
                WireErrorKind::Truncated | WireErrorKind::UnknownRecord
            ),
            "len {len}: {e}"
        );
    }
    let mut m = bytes.clone();
    m.push(0);
    assert_eq!(refuse(&m), (WireErrorKind::TrailingBytes, 72));
    // A SHA-512 mark is 88 bytes and does not fit a SHA-384 log.
    let wide = Hwm {
        tuple: Tuple {
            count: 1,
            end: 100,
            root: vec![9; 64],
        },
    };
    let wide_bytes = wide.encode(StorageRole::A, SHA512).expect("encodes");
    assert_eq!(wide_bytes.len(), 88);
    assert_eq!(refuse(&wide_bytes).0, WireErrorKind::TrailingBytes);
}

#[test]
fn descriptor_round_trips_against_an_independent_encoder() {
    let bytes = descriptor_bytes();
    assert_eq!(
        descriptor().encode(StorageRole::A, SHA384),
        Ok(bytes.clone())
    );
    assert_eq!(
        Descriptor::decode(&bytes, StorageRole::A, SHA384),
        Ok(descriptor())
    );
    // First group from empty: oldRoot is H zero bytes.
    let first = Descriptor {
        old: Tuple {
            count: 0,
            end: 16,
            root: vec![0; 48],
        },
        new: tuple(1, 100, 0x05),
        deny_generation: 0,
    };
    let b = first.encode(StorageRole::A, SHA384).expect("encodes");
    assert_eq!(Descriptor::decode(&b, StorageRole::A, SHA384), Ok(first));
}

#[test]
fn descriptor_mutants_report_exact_positions() {
    let refuse = |b: &[u8]| {
        let e = Descriptor::decode(b, StorageRole::A, SHA384).expect_err("refused");
        (e.kind, e.offset)
    };
    let good = descriptor_bytes();
    // Offsets: magic 0..4, oldCount 4..12, oldEnd 12..20, oldRoot B 20..72,
    // newCount 72..80, newEnd 80..88, newRoot B 88..140, deny 140..148, CRC.
    let with = |at: usize, value: u64| {
        let mut m = good.clone();
        m[at..at + 8].copy_from_slice(&value.to_be_bytes());
        let n = m.len() - 4;
        let crc = crc32c(&m[..n]);
        m[n..].copy_from_slice(&crc.to_be_bytes());
        m
    };
    assert_eq!(
        refuse(&with(72, 1)),
        (WireErrorKind::MonotonicityViolation, 79)
    );
    assert_eq!(
        refuse(&with(80, 120)),
        (WireErrorKind::MonotonicityViolation, 87)
    );
    // Too little room for two new frames.
    assert_eq!(refuse(&with(80, 130)).0, INV);
    // Old end below Hdr + 8 * oldCount.
    assert_eq!(refuse(&with(12, 20)), (INV, 19));
    // CRC mismatch.
    let mut m = good.clone();
    m[151] ^= 1;
    assert_eq!(refuse(&m), (INV, 148));
    // A root of the wrong width.
    let mut m = good.clone();
    m[20..24].copy_from_slice(&47u32.to_be_bytes());
    assert_eq!(refuse(&m), (INV, 24));
    // Magic, trailing byte, truncation.
    let mut m = good.clone();
    m[0] = b'X';
    assert_eq!(refuse(&m), (WireErrorKind::UnknownRecord, 0));
    let mut m = good.clone();
    m.push(0);
    assert_eq!(refuse(&m), (WireErrorKind::TrailingBytes, good.len()));
    for len in 0..good.len() {
        assert!(Descriptor::decode(&good[..len], StorageRole::A, SHA384).is_err());
    }
    // A native-B log refuses an A-shaped empty start.
    let first = Descriptor {
        old: Tuple {
            count: 0,
            end: 16,
            root: vec![0; 48],
        },
        new: tuple(1, 100, 0x05),
        deny_generation: 0,
    };
    let b = first.encode(StorageRole::A, SHA384).expect("encodes");
    assert!(Descriptor::decode(&b, StorageRole::B, SHA384).is_err());
    assert!(first.encode(StorageRole::B, SHA384).is_err());
}

#[test]
fn chain_requires_matching_triples_and_monotone_deny_generation() {
    let a = descriptor();
    let b = Descriptor {
        old: a.new.clone(),
        new: tuple(5, 400, 0x03),
        deny_generation: 4,
    };
    assert_eq!(check_chain(&a, &b), Ok(()));
    let mut gap = b.clone();
    gap.old.end += 1;
    assert_eq!(
        check_chain(&a, &gap).expect_err("gap").kind,
        WireErrorKind::ScopeMismatch
    );
    let mut back = b.clone();
    back.deny_generation = 3;
    assert_eq!(
        check_chain(&a, &back).expect_err("back").kind,
        WireErrorKind::MonotonicityViolation
    );
}

#[test]
fn frames_without_an_installed_matching_hwm_and_descriptor_are_not_accepted() {
    let d = descriptor();
    let hwm = Hwm {
        tuple: d.new.clone(),
    };
    assert_eq!(accept_boundary(Some(&hwm), Some(&d), 4), Ok(&hwm.tuple));
    let kind = |r: Result<&Tuple, WireError>| r.expect_err("refused").kind;
    let s = WireErrorKind::ScopeMismatch;
    // Two complete frames after the mark, but no HWM or no descriptor.
    assert_eq!(kind(accept_boundary(None, Some(&d), 4)), s);
    assert_eq!(kind(accept_boundary(Some(&hwm), None, 4)), s);
    // An HWM that names a different tuple, or another deny generation.
    let other = Hwm {
        tuple: tuple(3, 261, 0x02),
    };
    assert_eq!(kind(accept_boundary(Some(&other), Some(&d), 4)), s);
    assert_eq!(kind(accept_boundary(Some(&hwm), Some(&d), 5)), s);
}

#[test]
fn tuple_validate_shape_matches_hwm_encode_across_roles_and_hashes() {
    for role in [StorageRole::A, StorageRole::B] {
        let hdr = role.header_len();
        let other_hdr = match role {
            StorageRole::A => StorageRole::B.header_len(),
            StorageRole::B => StorageRole::A.header_len(),
        };
        for hash in [SHA384, SHA512] {
            let w = hash.width();
            let zero_root = vec![0u8; w];
            let nonzero_root = vec![0x42u8; w];
            let cases = [
                // Valid empty tuple.
                (
                    "valid empty",
                    Tuple {
                        count: 0,
                        end: hdr,
                        root: zero_root.clone(),
                    },
                    true,
                ),
                // Valid non-empty tuple at exact minimum end and above.
                (
                    "valid non-empty min",
                    Tuple {
                        count: 1,
                        end: hdr + MIN_FRAME_BYTES,
                        root: nonzero_root.clone(),
                    },
                    true,
                ),
                (
                    "valid non-empty larger",
                    Tuple {
                        count: 5,
                        end: hdr + 5 * MIN_FRAME_BYTES + 128,
                        root: nonzero_root.clone(),
                    },
                    true,
                ),
                // Wrong-width root (short, long, empty).
                (
                    "short root",
                    Tuple {
                        count: 1,
                        end: hdr + MIN_FRAME_BYTES,
                        root: vec![0x42; w - 1],
                    },
                    false,
                ),
                (
                    "long root",
                    Tuple {
                        count: 1,
                        end: hdr + MIN_FRAME_BYTES,
                        root: vec![0x42; w + 1],
                    },
                    false,
                ),
                (
                    "empty root bytes",
                    Tuple {
                        count: 0,
                        end: hdr,
                        root: Vec::new(),
                    },
                    false,
                ),
                // Zero non-empty root.
                (
                    "zero non-empty root",
                    Tuple {
                        count: 1,
                        end: hdr + MIN_FRAME_BYTES,
                        root: zero_root.clone(),
                    },
                    false,
                ),
                // Non-zero empty root.
                (
                    "non-zero empty root",
                    Tuple {
                        count: 0,
                        end: hdr,
                        root: nonzero_root.clone(),
                    },
                    false,
                ),
                // Wrong header offset (empty and non-empty).
                (
                    "empty wrong role header",
                    Tuple {
                        count: 0,
                        end: other_hdr,
                        root: zero_root.clone(),
                    },
                    false,
                ),
                (
                    "empty end zero",
                    Tuple {
                        count: 0,
                        end: 0,
                        root: zero_root.clone(),
                    },
                    false,
                ),
                (
                    "non-empty end below minimum",
                    Tuple {
                        count: 2,
                        end: hdr + 2 * MIN_FRAME_BYTES - 1,
                        root: nonzero_root.clone(),
                    },
                    false,
                ),
                // Overflowing end computation: count * 8 overflows or count * 8 + hdr overflows.
                (
                    "overflow mul",
                    Tuple {
                        count: u64::MAX,
                        end: u64::MAX,
                        root: nonzero_root.clone(),
                    },
                    false,
                ),
                (
                    "overflow add",
                    Tuple {
                        count: u64::MAX / MIN_FRAME_BYTES,
                        end: u64::MAX,
                        root: nonzero_root.clone(),
                    },
                    false,
                ),
            ];

            for (label, t, expected_ok) in cases {
                let via_shape = t.validate_shape(role, hash);
                let via_parts = Tuple::validate_shape_parts(t.count, t.end, &t.root, role, hash);
                let via_hwm = Hwm { tuple: t }.encode(role, hash);
                assert_eq!(
                    via_shape.is_ok(),
                    expected_ok,
                    "{label} ({role:?}, {hash:?})"
                );
                assert_eq!(via_parts, via_shape, "{label} ({role:?}, {hash:?})");
                assert_eq!(
                    via_shape.is_ok(),
                    via_hwm.is_ok(),
                    "{label} ({role:?}, {hash:?})"
                );
                assert_eq!(
                    via_shape.err(),
                    via_hwm.err(),
                    "{label} error parity ({role:?}, {hash:?})"
                );
            }
        }
    }
}
