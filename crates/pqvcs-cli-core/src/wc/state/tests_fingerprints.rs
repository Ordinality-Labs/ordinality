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

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("ord-wc-state-fp-{tag}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn is_fresh_path_handles_legacy_matching_mismatched_and_non_regular_paths() {
    let dir = TempDir::new("is-fresh-path");
    let file = dir.0.join("sample.txt");
    std::fs::write(&file, b"abcd").unwrap();
    let meta = std::fs::symlink_metadata(&file).unwrap();
    let mtime = super::mtime_ns(&meta);
    let fp = super::fingerprint_of_path(&file).expect("regular file should have a fingerprint");
    let settled_ms = (mtime / 1_000_000).saturating_add(5_000);
    let unsettled_ms = mtime / 1_000_000;
    let settled = WcState::new(settled_ms);
    let unsettled = WcState::new(unsettled_ms);

    // Legacy record (fingerprint: None) relies on size, mtime, and 2-second margin.
    let legacy = WcRecord {
        state: PathState::Normal(entry(EntryKind::File, 1)),
        size: meta.len(),
        mtime_ns: mtime,
        fingerprint: None,
    };
    assert!(settled.is_fresh_path(&legacy, &file, &meta));
    assert!(!unsettled.is_fresh_path(&legacy, &file, &meta));
    let wrong_size = WcRecord {
        size: meta.len().saturating_add(1),
        ..legacy.clone()
    };
    assert!(!settled.is_fresh_path(&wrong_size, &file, &meta));

    // Matching platform fingerprint is fresh once settled.
    let fingerprinted = WcRecord {
        fingerprint: Some(fp),
        ..legacy.clone()
    };
    assert!(settled.is_fresh_path(&fingerprinted, &file, &meta));
    assert!(!unsettled.is_fresh_path(&fingerprinted, &file, &meta));

    // Mismatched fingerprint fails closed even when size, mtime, and margin match.
    let mismatched_fp = match fp {
        WcFingerprint::Unix {
            dev,
            ino,
            ctime_ns,
            mode,
        } => WcFingerprint::Unix {
            dev,
            ino: ino.wrapping_add(1),
            ctime_ns,
            mode,
        },
        WcFingerprint::Windows {
            volume_serial,
            file_index,
            creation_time_ns,
            file_attributes,
        } => WcFingerprint::Windows {
            volume_serial,
            file_index: file_index.wrapping_add(1),
            creation_time_ns,
            file_attributes,
        },
    };
    let mismatched = WcRecord {
        fingerprint: Some(mismatched_fp),
        ..legacy.clone()
    };
    assert!(!settled.is_fresh_path(&mismatched, &file, &meta));

    // Cross-platform fingerprint variant mismatch also fails closed.
    let wrong_variant = WcRecord {
        fingerprint: Some(match fp {
            WcFingerprint::Unix { .. } => WcFingerprint::Windows {
                volume_serial: 1,
                file_index: 2,
                creation_time_ns: 3,
                file_attributes: 0x20,
            },
            WcFingerprint::Windows { .. } => WcFingerprint::Unix {
                dev: 1,
                ino: 2,
                ctime_ns: 3,
                mode: 0o100644,
            },
        }),
        ..legacy.clone()
    };
    assert!(!settled.is_fresh_path(&wrong_variant, &file, &meta));

    // Non-regular path (directory) fails closed against a fingerprinted file record.
    let subdir = dir.0.join("subdir");
    std::fs::create_dir(&subdir).unwrap();
    let dir_meta = std::fs::symlink_metadata(&subdir).unwrap();
    let dir_sized = WcRecord {
        size: dir_meta.len(),
        mtime_ns: super::mtime_ns(&dir_meta),
        ..fingerprinted.clone()
    };
    let dir_settled = WcState::new((dir_sized.mtime_ns / 1_000_000).saturating_add(5_000));
    assert!(!dir_settled.is_fresh_path(&dir_sized, &subdir, &dir_meta));

    // On Windows, a fingerprinted record must also fail closed when the path
    // vanishes or turns into a non-regular entry between metadata and handle query.
    #[cfg(windows)]
    {
        let missing = dir.0.join("vanished.txt");
        assert!(!settled.is_fresh_path(&fingerprinted, &missing, &meta));
        assert!(!settled.is_fresh_path(&fingerprinted, &subdir, &meta));
    }
}
