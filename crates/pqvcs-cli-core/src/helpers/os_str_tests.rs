use std::ffi::OsStr;

use super::{os_bytes, os_str_from_bytes};

#[test]
fn os_bytes_and_os_str_from_bytes_roundtrip_valid_utf8() {
    for sample in ["", "plain-ascii.txt", "caf\u{00e9}/\u{1f680}.rs"] {
        let os = OsStr::new(sample);
        let bytes = os_bytes(os).expect("valid UTF-8 OsStr must convert to bytes");
        assert_eq!(bytes, sample.as_bytes());
        let roundtripped =
            os_str_from_bytes(&bytes).expect("valid UTF-8 bytes must convert to OsStr");
        assert_eq!(roundtripped, os);
    }
}

#[cfg(unix)]
#[test]
fn os_bytes_and_os_str_from_bytes_roundtrip_arbitrary_unix_bytes() {
    let raw = b"non-utf8-\xff\xfe-name";
    let os = os_str_from_bytes(raw).expect("Unix accepts arbitrary non-UTF-8 bytes");
    assert_eq!(os_bytes(os).as_deref(), Some(raw.as_slice()));
}

#[cfg(not(unix))]
#[test]
fn os_str_from_bytes_rejects_invalid_utf8_on_non_unix() {
    assert_eq!(os_str_from_bytes(b"non-utf8-\xff\xfe-name"), None);
}
