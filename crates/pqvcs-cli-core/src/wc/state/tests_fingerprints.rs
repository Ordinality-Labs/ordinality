use super::{
    Canonical, DecodeError, Entry, EntryKind, HashAlgorithm, ObjectId, PathState, WcFingerprint,
    WcRecord, WcState,
};

fn entry(kind: EntryKind, byte: u8) -> Entry {
    Entry {
        kind,
        target: ObjectId::from_digest(HashAlgorithm::Sha384, &[byte; 48]).unwrap(),
    }
}

fn invalid_field(bytes: &[u8]) -> &'static str {
    match WcState::decode(bytes) {
        Err(DecodeError::InvalidValue { field }) => field,
        other => panic!("expected InvalidValue, got {other:?}"),
    }
}

#[test]
fn windows_and_mixed_fingerprint_tags_round_trip_and_validate() {
    let mut s = WcState::new(12_000);
    s.records.insert(
        b"a_absent.txt".to_vec(),
        WcRecord {
            state: PathState::Normal(entry(EntryKind::File, 1)),
            size: 10,
            mtime_ns: 1_000_000_000,
            fingerprint: None,
        },
    );
    s.records.insert(
        b"b_unix.txt".to_vec(),
        WcRecord {
            state: PathState::Normal(entry(EntryKind::File, 2)),
            size: 20,
            mtime_ns: 2_000_000_000,
            fingerprint: Some(WcFingerprint::Unix {
                dev: 11,
                ino: 22,
                ctime_ns: 3_000_000_000,
                mode: 0o100755,
            }),
        },
    );
    s.records.insert(
        b"c_windows.txt".to_vec(),
        WcRecord {
            state: PathState::Normal(entry(EntryKind::File, 3)),
            size: 30,
            mtime_ns: 4_000_000_000,
            fingerprint: Some(WcFingerprint::Windows {
                volume_serial: 0xDEAD_BEEF,
                file_index: 0x0001_0002_0003_0004,
                creation_time_ns: 3_500_000_000,
                file_attributes: 0x20,
            }),
        },
    );

    let encoded = s.encode().unwrap();
    assert_eq!(WcState::decode(&encoded).unwrap(), s);

    let mut legacy = s.clone();
    for rec in legacy.records.values_mut() {
        rec.fingerprint = None;
    }
    let legacy_bytes = legacy.encode().unwrap();
    assert_eq!(WcState::decode(&legacy_bytes).unwrap(), legacy);

    // Every strict prefix except the exact v1 boundary must fail.
    for n in 0..encoded.len() {
        if n == legacy_bytes.len() {
            assert_eq!(WcState::decode(&encoded[..n]).unwrap(), legacy);
        } else {
            assert!(WcState::decode(&encoded[..n]).is_err(), "prefix {n}");
        }
    }

    // Unknown fingerprint tag (3) is rejected.
    let mut bad_tag = legacy_bytes.clone();
    bad_tag.extend(3u32.to_be_bytes());
    bad_tag.extend(3u64.to_be_bytes());
    bad_tag.extend(0u64.to_be_bytes());
    bad_tag.extend(0u64.to_be_bytes());
    assert_eq!(invalid_field(&bad_tag), "wc-state fingerprint");

    // Out-of-range u32 volume_serial for Windows tag 2 is rejected.
    let mut bad_vol = legacy_bytes.clone();
    bad_vol.extend(3u32.to_be_bytes());
    bad_vol.extend(0u64.to_be_bytes());
    bad_vol.extend(0u64.to_be_bytes());
    bad_vol.extend(2u64.to_be_bytes());
    bad_vol.extend((u64::from(u32::MAX) + 1).to_be_bytes());
    bad_vol.extend(1u64.to_be_bytes());
    bad_vol.extend(1u64.to_be_bytes());
    bad_vol.extend(0x20u64.to_be_bytes());
    assert_eq!(
        invalid_field(&bad_vol),
        "wc-state fingerprint volume_serial"
    );

    // Out-of-range u32 file_attributes for Windows tag 2 is rejected.
    let mut bad_attrs = legacy_bytes;
    bad_attrs.extend(3u32.to_be_bytes());
    bad_attrs.extend(0u64.to_be_bytes());
    bad_attrs.extend(0u64.to_be_bytes());
    bad_attrs.extend(2u64.to_be_bytes());
    bad_attrs.extend(1u64.to_be_bytes());
    bad_attrs.extend(1u64.to_be_bytes());
    bad_attrs.extend(1u64.to_be_bytes());
    bad_attrs.extend((u64::from(u32::MAX) + 1).to_be_bytes());
    assert_eq!(
        invalid_field(&bad_attrs),
        "wc-state fingerprint file_attributes"
    );
}

#[test]
fn is_fresh_at_fails_closed_for_windows_fingerprint_and_preserves_legacy_fallback() {
    let win_fp = WcFingerprint::Windows {
        volume_serial: 0x1234_5678,
        file_index: 42,
        creation_time_ns: 9_000_000_000,
        file_attributes: 0x20,
    };
    let rec = WcRecord {
        state: PathState::Normal(entry(EntryKind::File, 1)),
        size: 4,
        mtime_ns: 10_000_000_000,
        fingerprint: Some(win_fp),
    };
    let at = |ms| WcState::new(ms);

    // Matching Windows fingerprint requires FAST_PATH_MARGIN_NS (2s).
    assert!(!at(11_999).is_fresh(&rec, 4, rec.mtime_ns, Some(win_fp)));
    assert!(at(12_000).is_fresh(&rec, 4, rec.mtime_ns, Some(win_fp)));

    // Missing current fingerprint fails closed even well past FAST_PATH_MARGIN_NS.
    assert!(!at(12_000).is_fresh(&rec, 4, rec.mtime_ns, None));
    assert!(!at(100_000).is_fresh(&rec, 4, rec.mtime_ns, None));

    // Any Windows fingerprint field change or variant mismatch must fail.
    for altered in [
        WcFingerprint::Windows {
            volume_serial: 0x1234_5679,
            file_index: 42,
            creation_time_ns: 9_000_000_000,
            file_attributes: 0x20,
        },
        WcFingerprint::Windows {
            volume_serial: 0x1234_5678,
            file_index: 43,
            creation_time_ns: 9_000_000_000,
            file_attributes: 0x20,
        },
        WcFingerprint::Windows {
            volume_serial: 0x1234_5678,
            file_index: 42,
            creation_time_ns: 9_000_000_001,
            file_attributes: 0x20,
        },
        WcFingerprint::Windows {
            volume_serial: 0x1234_5678,
            file_index: 42,
            creation_time_ns: 9_000_000_000,
            file_attributes: 0x21,
        },
        WcFingerprint::Unix {
            dev: 1,
            ino: 2,
            ctime_ns: 10_000_000_000,
            mode: 0o100644,
        },
    ] {
        assert!(!at(100_000).is_fresh(&rec, 4, rec.mtime_ns, Some(altered)));
    }

    // Records with no stored fingerprint (symlinks and legacy records) keep
    // FAST_PATH_MARGIN_NS fallback regardless of caller-supplied fingerprint.
    let legacy = WcRecord {
        fingerprint: None,
        ..rec
    };
    assert!(!at(11_999).is_fresh(&legacy, 4, legacy.mtime_ns, None));
    assert!(at(12_000).is_fresh(&legacy, 4, legacy.mtime_ns, None));
    assert!(!at(11_999).is_fresh(&legacy, 4, legacy.mtime_ns, Some(win_fp)));
    assert!(at(12_000).is_fresh(&legacy, 4, legacy.mtime_ns, Some(win_fp)));
}

#[test]
fn may_be_fresh_prechecks_size_mtime_and_settled_margin() {
    let win_fp = WcFingerprint::Windows {
        volume_serial: 7,
        file_index: 99,
        creation_time_ns: 9_000_000_000,
        file_attributes: 0x20,
    };
    let win_rec = WcRecord {
        state: PathState::Normal(entry(EntryKind::File, 1)),
        size: 10,
        mtime_ns: 10_000_000_000,
        fingerprint: Some(win_fp),
    };
    let at = |ms| WcState::new(ms);

    assert!(!at(12_000).may_be_fresh(&win_rec, 11, win_rec.mtime_ns));
    assert!(!at(12_000).may_be_fresh(&win_rec, 10, win_rec.mtime_ns + 1));
    assert!(!at(11_999).may_be_fresh(&win_rec, 10, win_rec.mtime_ns));
    assert!(at(12_000).may_be_fresh(&win_rec, 10, win_rec.mtime_ns));
    assert!(!at(u64::MAX).may_be_fresh(&win_rec, 10, win_rec.mtime_ns));

    let zero_mtime = WcRecord {
        mtime_ns: 0,
        ..win_rec
    };
    assert!(!at(20_000).may_be_fresh(&zero_mtime, 10, 0));

    let unix_subsec = WcRecord {
        state: PathState::Normal(entry(EntryKind::File, 1)),
        size: 10,
        mtime_ns: 10_000_250_000,
        fingerprint: Some(WcFingerprint::Unix {
            dev: 1,
            ino: 2,
            ctime_ns: 10_000_500_000,
            mode: 0o100644,
        }),
    };
    assert!(!at(10_001).may_be_fresh(&unix_subsec, 10, unix_subsec.mtime_ns));
    assert!(at(10_002).may_be_fresh(&unix_subsec, 10, unix_subsec.mtime_ns));
}
