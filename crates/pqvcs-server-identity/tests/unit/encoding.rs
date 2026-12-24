use pqvcs_server_identity::encoding::{push_len_prefixed, push_len_prefixed_saturating, push_u64};

#[test]
fn push_len_prefixed_saturating_encodes_big_endian_length_and_payload() {
    let mut out = Vec::new();
    push_len_prefixed_saturating(&mut out, b"");
    push_len_prefixed_saturating(&mut out, b"abc");
    assert_eq!(out, vec![0, 0, 0, 0, 0, 0, 0, 3, b'a', b'b', b'c']);
}

#[test]
fn push_len_prefixed_matches_saturating_for_in_range_slices() {
    let mut fallible = Vec::new();
    let mut saturating = Vec::new();
    push_len_prefixed(&mut fallible, b"payload").expect("in-range slice succeeds");
    push_len_prefixed_saturating(&mut saturating, b"payload");
    assert_eq!(fallible, saturating);
}

#[test]
fn push_u64_encodes_big_endian_bytes() {
    let mut out = Vec::new();
    push_u64(&mut out, 0x0102_0304_0506_0708);
    assert_eq!(out, vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
}
