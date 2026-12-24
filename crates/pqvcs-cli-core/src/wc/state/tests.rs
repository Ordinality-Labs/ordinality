use super::*;
use crate::ops::test_support::TestDir;

fn id(n: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[n])
}

fn entry(kind: EntryKind, n: u8) -> Entry {
    Entry {
        kind,
        target: id(n),
    }
}

fn rec(state: PathState) -> WcRecord {
    WcRecord {
        state,
        size: 7,
        mtime_ns: 1_000,
        fingerprint: None,
    }
}

/// One record of every state, and both optional shapes.
fn sample() -> WcState {
    let mut s = WcState::new(123);
    let mut put = |p: &str, st| {
        s.records.insert(p.as_bytes().to_vec(), rec(st));
    };
    put("a", PathState::Normal(entry(EntryKind::File, 1)));
    put("b/x", PathState::Normal(entry(EntryKind::Executable, 2)));
    put(
        "c",
        PathState::Unmaterialized {
            entry: entry(EntryKind::Directory, 3),
            reason: reason::KIND_MISMATCH.to_vec(),
        },
    );
    put(
        "d",
        PathState::Pending {
            wanted: Some(entry(EntryKind::File, 4)),
            disk: id(5),
            reason: reason::READ_ONLY.to_vec(),
        },
    );
    put(
        "e",
        PathState::Pending {
            wanted: None,
            disk: id(6),
            reason: reason::IN_USE.to_vec(),
        },
    );
    put("f", PathState::SymlinkAsFile { target: id(7) });
    put(
        "g",
        PathState::ConflictWritten {
            conflict: id(8),
            written: Some(id(9)),
        },
    );
    put(
        "h",
        PathState::ConflictWritten {
            conflict: id(10),
            written: None,
        },
    );
    put("sub", PathState::Normal(entry(EntryKind::Submodule, 11)));
    s
}

#[test]
fn round_trips_every_state() {
    let s = sample();
    let bytes = s.encode().unwrap();
    assert!(bytes.starts_with(b"pqvcs/wcstate/v1\0"));
    assert_eq!(WcState::decode(&bytes).unwrap(), s);
    let empty = WcState::new(0);
    assert_eq!(WcState::decode(&empty.encode().unwrap()).unwrap(), empty);
}

#[test]
fn encoding_matches_the_data_models_row() {
    // Built by hand from design.md, "Data Models", WC_State.
    let mut s = WcState::new(5);
    s.records.insert(
        b"p".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: None,
                disk: id(1),
                reason: b"r".to_vec(),
            },
            size: 2,
            mtime_ns: 3,
            fingerprint: None,
        },
    );
    let mut want = b"pqvcs/wcstate/v1\0".to_vec();
    want.extend(5u64.to_be_bytes());
    want.extend(1u32.to_be_bytes());
    want.extend(1u32.to_be_bytes());
    want.push(b'p');
    want.extend(3u64.to_be_bytes());
    want.extend(0u64.to_be_bytes());
    want.extend(0u32.to_be_bytes()); // absent target
    want.extend(6u32.to_be_bytes());
    want.extend(b"sha384");
    want.extend(48u32.to_be_bytes());
    want.extend(id(1).digest());
    want.extend(2u64.to_be_bytes());
    want.extend(3u64.to_be_bytes());
    want.extend(1u32.to_be_bytes());
    want.push(b'r');
    assert_eq!(s.encode().unwrap(), want);
}

enum RawId {
    Absent,
    Id(ObjectId),
    UnknownAlgorithm,
}

struct RawRecord<'a> {
    path: &'a [u8],
    code: u64,
    kind: u64,
    target: RawId,
    disk: RawId,
    reason: &'a [u8],
}

fn encode_raw_id(e: &mut Encoder, id: &RawId) {
    match id {
        RawId::Absent => e.absent(),
        RawId::Id(id) => id.encode_into(e),
        RawId::UnknownAlgorithm => {
            e.bytes(b"md5");
            e.bytes(b"");
        }
    }
}

fn encode_raw_records(records: &[RawRecord<'_>]) -> Vec<u8> {
    let mut e = Encoder::new(DomainTag::WC_STATE);
    e.u64(1);
    e.list(records, |e, record| {
        e.bytes(record.path);
        e.u64(record.code);
        e.u64(record.kind);
        encode_raw_id(e, &record.target);
        encode_raw_id(e, &record.disk);
        e.u64(7);
        e.u64(1_000);
        e.bytes(record.reason);
    });
    e.finish().unwrap()
}

fn raw_normal(path: &[u8], n: u8) -> RawRecord<'_> {
    RawRecord {
        path,
        code: 1,
        kind: EntryKind::File.code(),
        target: RawId::Id(id(n)),
        disk: RawId::Absent,
        reason: b"",
    }
}

fn invalid_field(bytes: &[u8]) -> &'static str {
    match WcState::decode(bytes).unwrap_err() {
        DecodeError::InvalidValue { field } => field,
        other => panic!("expected an invalid value, got {other:?}"),
    }
}

#[test]
fn decode_rejects_bad_path_order_entry_shapes_and_state_kinds() {
    let out_of_order = encode_raw_records(&[raw_normal(b"b", 1), raw_normal(b"a", 2)]);
    assert_eq!(invalid_field(&out_of_order), "wc-state path order");
    let duplicate = encode_raw_records(&[raw_normal(b"a", 1), raw_normal(b"a", 2)]);
    assert_eq!(invalid_field(&duplicate), "wc-state path order");

    for (name, record) in [
        (
            "kind zero with a target",
            RawRecord {
                kind: 0,
                target: RawId::Id(id(1)),
                ..raw_normal(b"a", 2)
            },
        ),
        (
            "file kind without a target",
            RawRecord {
                target: RawId::Absent,
                ..raw_normal(b"a", 1)
            },
        ),
    ] {
        let bytes = encode_raw_records(&[record]);
        assert_eq!(invalid_field(&bytes), "wc-state entry", "{name}");
    }

    for (name, code, kind, disk, reason) in [
        (
            "symlink-as-file with a file kind",
            4,
            EntryKind::File.code(),
            RawId::Absent,
            &b""[..],
        ),
        (
            "conflict-written with a file kind",
            5,
            EntryKind::File.code(),
            RawId::Absent,
            b"",
        ),
        (
            "pending without disk content",
            3,
            EntryKind::File.code(),
            RawId::Absent,
            b"read-only",
        ),
    ] {
        let record = RawRecord {
            path: b"a",
            code,
            kind,
            target: RawId::Id(id(1)),
            disk,
            reason,
        };
        let bytes = encode_raw_records(&[record]);
        assert_eq!(invalid_field(&bytes), "wc-state record", "{name}");
    }

    let unknown_algorithm = RawRecord {
        target: RawId::UnknownAlgorithm,
        ..raw_normal(b"a", 1)
    };
    let bytes = encode_raw_records(&[unknown_algorithm]);
    assert_eq!(invalid_field(&bytes), "object id algorithm");
}

#[test]
fn rejects_records_that_do_not_fit_their_state() {
    let good = sample().encode().unwrap();
    // Every strict prefix is truncated or malformed, never accepted.
    for n in 0..good.len() {
        assert!(WcState::decode(&good[..n]).is_err(), "prefix {n}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(WcState::decode(&trailing).is_err());

    let one = |state: PathState, path: &[u8]| {
        let mut s = WcState::new(1);
        s.records.insert(path.to_vec(), rec(state));
        s.encode().unwrap()
    };
    let normal = one(PathState::Normal(entry(EntryKind::File, 1)), b"a");
    // State code 9.
    let mut bad = normal.clone();
    let at = b"pqvcs/wcstate/v1\0".len() + 8 + 4 + 4 + 1;
    bad[at + 7] = 9;
    assert!(WcState::decode(&bad).is_err());
    // Normal with a directory kind.
    assert!(WcState::decode(&one(
        PathState::Normal(entry(EntryKind::Directory, 1)),
        b"a"
    ))
    .is_err());
    // A reason on a normal record, or none on an unmaterialized one.
    let mut s = WcState::decode(&normal).unwrap();
    let r = s.records.get_mut(&b"a"[..]).unwrap();
    r.state = PathState::Unmaterialized {
        entry: entry(EntryKind::File, 1),
        reason: vec![],
    };
    assert!(WcState::decode(&s.encode().unwrap()).is_err());
    // Paths with invalid names.
    for p in [&b""[..], b"a//b", b"a/", b".ord", b"x/.."] {
        assert!(WcState::decode(&one(PathState::Normal(entry(EntryKind::File, 1)), p)).is_err());
    }
    // Wrong tag.
    let mut tag = normal;
    tag[6] = b'X';
    assert!(WcState::decode(&tag).is_err());
}

#[test]
fn save_is_atomic_and_load_reads_it_back() {
    let dir = TestDir::new();
    assert_eq!(
        WcState::load_from(&dir.0.join(FILE_NAME)).unwrap(),
        WcState::default()
    );
    let s = sample();
    s.save_to(&dir.0).unwrap();
    assert_eq!(WcState::load_from(&dir.0.join(FILE_NAME)).unwrap(), s);
    // Saving again replaces it and leaves no temporary file.
    let t = WcState::new(9);
    t.save_to(&dir.0).unwrap();
    assert_eq!(WcState::load_from(&dir.0.join(FILE_NAME)).unwrap(), t);
    let names: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [FILE_NAME]);
    // A damaged file is an error, not an empty cache.
    fs::write(dir.0.join(FILE_NAME), b"pqvcs/wcstate/v1\0\x01").unwrap();
    assert!(WcState::load_from(&dir.0.join(FILE_NAME)).is_err());
}

#[test]
fn borrow_based_encode_matches_legacy_encoder_for_all_variants() {
    let s = sample();
    let legacy_encode = |state: &WcState| -> Vec<u8> {
        let mut e = Encoder::new(WcState::TAG);
        e.u64(state.written_ms);
        let records: Vec<(&Vec<u8>, &WcRecord)> = state.records.iter().collect();
        e.list(&records, |e, (path, rec)| {
            e.bytes(path);
            e.u64(rec.state.code());
            let entry = rec.state.entry();
            e.u64(entry.as_ref().map_or(0, |en| en.kind.code()));
            encode_opt_id(e, entry.as_ref().map(|en| &en.target));
            let disk = match &rec.state {
                PathState::Pending { disk, .. } => Some(disk),
                PathState::ConflictWritten { written, .. } => written.as_ref(),
                _ => None,
            };
            encode_opt_id(e, disk);
            e.u64(rec.size);
            e.u64(rec.mtime_ns);
            match &rec.state {
                PathState::Unmaterialized { reason, .. } | PathState::Pending { reason, .. } => {
                    e.bytes(reason);
                }
                _ => e.bytes(b""),
            }
        });
        e.finish().unwrap()
    };
    assert_eq!(s.encode().unwrap(), legacy_encode(&s));
    let empty = WcState::new(0);
    assert_eq!(empty.encode().unwrap(), legacy_encode(&empty));
}

#[test]
fn fast_path_needs_two_seconds_and_a_known_mtime() {
    let r = WcRecord {
        state: PathState::Normal(entry(EntryKind::File, 1)),
        size: 4,
        mtime_ns: 10_000_000_000,
        fingerprint: None,
    };
    let at = |ms| WcState::new(ms);
    assert!(at(12_000).is_fresh(&r, 4, 10_000_000_000));
    assert!(!at(11_999).is_fresh(&r, 4, 10_000_000_000));
    assert!(!at(12_000).is_fresh(&r, 5, 10_000_000_000));
    assert!(!at(12_000).is_fresh(&r, 4, 10_000_000_001));
    let unknown = WcRecord { mtime_ns: 0, ..r };
    assert!(!at(u64::MAX).is_fresh(&unknown, 4, 0));
}

#[test]
fn fingerprints_round_trip_and_reject_malformed_trailers() {
    let mut s = WcState::new(9_000);
    s.records.insert(
        b"a.txt".to_vec(),
        WcRecord {
            state: PathState::Normal(entry(EntryKind::File, 1)),
            size: 42,
            mtime_ns: 1_000_000_000,
            fingerprint: Some(WcFingerprint::Unix {
                dev: 7,
                ino: 99,
                ctime_ns: 2_000_000_000,
                mode: 0o100644,
            }),
        },
    );
    s.records.insert(
        b"link".to_vec(),
        WcRecord {
            state: PathState::Normal(entry(EntryKind::Symlink, 2)),
            size: 5,
            mtime_ns: 1_000_000_000,
            fingerprint: None,
        },
    );

    let encoded = s.encode().unwrap();
    assert_eq!(WcState::decode(&encoded).unwrap(), s);

    // An older v1 encoding without the fingerprint list decodes with None.
    let mut legacy = s.clone();
    for rec in legacy.records.values_mut() {
        rec.fingerprint = None;
    }
    let legacy_bytes = legacy.encode().unwrap();
    let decoded_legacy = WcState::decode(&legacy_bytes).unwrap();
    assert_eq!(decoded_legacy, legacy);

    // Every strict prefix except the exact v1 boundary and any trailing
    // byte must fail.
    for n in 0..encoded.len() {
        if n == legacy_bytes.len() {
            assert_eq!(WcState::decode(&encoded[..n]).unwrap(), legacy);
        } else {
            assert!(WcState::decode(&encoded[..n]).is_err(), "prefix {n}");
        }
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(WcState::decode(&trailing).is_err());

    // Appending an all-None fingerprint list or wrong-length list is rejected.
    let mut all_none = legacy_bytes.clone();
    all_none.extend(2u32.to_be_bytes());
    all_none.extend(0u64.to_be_bytes());
    all_none.extend(0u64.to_be_bytes());
    assert_eq!(invalid_field(&all_none), "wc-state fingerprints");

    let mut wrong_len = legacy_bytes;
    wrong_len.extend(1u32.to_be_bytes());
    wrong_len.extend(1u64.to_be_bytes());
    wrong_len.extend(7u64.to_be_bytes());
    wrong_len.extend(99u64.to_be_bytes());
    wrong_len.extend(2_000_000_000u64.to_be_bytes());
    wrong_len.extend(0o100644u64.to_be_bytes());
    assert_eq!(invalid_field(&wrong_len), "wc-state fingerprints");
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
