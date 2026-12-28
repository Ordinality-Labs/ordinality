use super::{decode_canonical, encode_standard, encode_standard_bytes};

#[test]
fn rfc4648_test_vectors() {
    let vectors: &[(&[u8], &str)] = &[
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ];
    for &(raw, encoded) in vectors {
        assert_eq!(encode_standard(raw), encoded);
        assert_eq!(encode_standard_bytes(raw), encoded.as_bytes());
        if encoded.is_empty() {
            assert_eq!(decode_canonical(encoded), None);
        } else {
            assert_eq!(decode_canonical(encoded).as_deref(), Some(raw));
        }
    }
}

#[test]
fn decode_canonical_rejects_empty_and_bad_lengths() {
    assert_eq!(decode_canonical(""), None);
    assert_eq!(decode_canonical("A"), None);
    assert_eq!(decode_canonical("AA"), None);
    assert_eq!(decode_canonical("AAA"), None);
    assert_eq!(decode_canonical("AAAAA"), None);
}

#[test]
fn decode_canonical_rejects_invalid_padding_and_alphabet() {
    // Non-final padding
    assert_eq!(decode_canonical("Zg==Zm9v"), None);
    assert_eq!(decode_canonical("Zm8=Zm9v"), None);
    // More than two padding bytes or misplaced padding
    assert_eq!(decode_canonical("===="), None);
    assert_eq!(decode_canonical("A==="), None);
    assert_eq!(decode_canonical("AA=A"), None);
    assert_eq!(decode_canonical("=AAA"), None);
    assert_eq!(decode_canonical("A=AA"), None);
    // Invalid alphabet characters (whitespace, URL-safe, symbols, non-ASCII)
    assert_eq!(decode_canonical("Zm9\n"), None);
    assert_eq!(decode_canonical("Zm9 "), None);
    assert_eq!(decode_canonical("Zm-v"), None);
    assert_eq!(decode_canonical("Zm_v"), None);
    assert_eq!(decode_canonical("Zm9!"), None);
}

#[test]
fn decode_canonical_rejects_nonzero_trailing_bits() {
    // Two-padding case: low 4 bits of second sextet must be zero.
    assert_eq!(decode_canonical("AA=="), Some(vec![0x00]));
    assert_eq!(decode_canonical("AB=="), None);
    assert_eq!(decode_canonical("AP=="), None);
    assert_eq!(decode_canonical("Zh=="), None);

    // One-padding case: low 2 bits of third sextet must be zero.
    assert_eq!(decode_canonical("AAA="), Some(vec![0x00, 0x00]));
    assert_eq!(decode_canonical("AAB="), None);
    assert_eq!(decode_canonical("AAC="), None);
    assert_eq!(decode_canonical("AAD="), None);
    assert_eq!(decode_canonical("AAE="), Some(vec![0x00, 0x01]));
    assert_eq!(decode_canonical("Zm9="), None);
}

#[test]
fn round_trip_equivalence_across_lengths_and_byte_values() {
    // Covers all 256 byte values and all remainder classes (0, 1, 2 mod 3).
    let all_bytes: Vec<u8> = (0u8..=255).collect();
    for len in 1..=all_bytes.len() {
        let slice = &all_bytes[..len];
        let encoded_str = encode_standard(slice);
        let encoded_bytes = encode_standard_bytes(slice);
        assert_eq!(encoded_str.as_bytes(), encoded_bytes.as_slice());
        assert_eq!(decode_canonical(&encoded_str).as_deref(), Some(slice));
    }
}
