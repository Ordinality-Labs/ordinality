//! Golden vector tests for `WC_State` (`pqvcs/wcstate/v1`).

use std::collections::BTreeMap;

use pqvcs_cli::wc::state::{Entry, PathState, WcFingerprint, WcRecord, WcState};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;

struct Case {
    id: String,
    fields: Vec<(String, Vec<u8>)>,
}

impl Case {
    fn one(&self, key: &str) -> &[u8] {
        let mut it = self.fields.iter().filter(|(k, _)| k == key);
        let value = it.next().unwrap_or_else(|| panic!("{}: no {key}", self.id));
        assert!(it.next().is_none(), "{}: {key} repeated", self.id);
        &value.1
    }

    fn u64(&self, key: &str) -> u64 {
        be_u64(self.one(key))
    }
}

fn be_u64(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().expect("8-byte big-endian integer"))
}

fn parse(text: &str) -> Vec<Case> {
    let mut cases: Vec<Case> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').expect("key = value");
        let (key, value) = (key.trim(), value.trim());
        if key == "tcId" {
            cases.push(Case {
                id: value.to_owned(),
                fields: Vec::new(),
            });
        } else {
            let case = cases.last_mut().expect("tcId first");
            case.fields
                .push((key.to_owned(), hex::decode(value).expect("lowercase hex")));
        }
    }
    assert!(!cases.is_empty());
    cases
}

fn opt_object_id(alg: &[u8], digest: &[u8]) -> Option<ObjectId> {
    if alg.is_empty() {
        assert!(digest.is_empty(), "absent object id must have empty digest");
        return None;
    }
    let alg = HashAlgorithm::from_name(alg).expect("known hash algorithm");
    Some(ObjectId::from_digest(alg, digest).expect("valid digest"))
}

fn record_field<'a>(case_id: &str, group: &'a [(String, Vec<u8>)], key: &str) -> &'a [u8] {
    let mut it = group.iter().filter(|(k, _)| k == key);
    let value = it
        .next()
        .unwrap_or_else(|| panic!("{case_id}: record missing {key}"));
    assert!(it.next().is_none(), "{case_id}: record repeated {key}");
    &value.1
}

fn opt_record_field<'a>(
    case_id: &str,
    group: &'a [(String, Vec<u8>)],
    key: &str,
) -> Option<&'a [u8]> {
    let mut it = group.iter().filter(|(k, _)| k == key);
    let value = it.next()?;
    assert!(it.next().is_none(), "{case_id}: record repeated {key}");
    Some(&value.1)
}

fn build_wc_state(case: &Case) -> WcState {
    let mut groups: Vec<&[(String, Vec<u8>)]> = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, (key, _)) in case.fields.iter().enumerate() {
        if key == "path" {
            if let Some(prev) = start {
                groups.push(&case.fields[prev..idx]);
            }
            start = Some(idx);
        } else if matches!(key.as_str(), "encoding" | "sha384" | "sha512")
            && let Some(prev) = start.take()
        {
            groups.push(&case.fields[prev..idx]);
        }
    }
    if let Some(prev) = start {
        groups.push(&case.fields[prev..]);
    }

    let has_fps = groups
        .iter()
        .any(|g| opt_record_field(&case.id, g, "fp_present").is_some());

    let mut records = BTreeMap::new();
    for (i, group) in groups.iter().enumerate() {
        let path = record_field(&case.id, group, "path");
        let state_code = be_u64(record_field(&case.id, group, "state"));
        let kind_code = be_u64(record_field(&case.id, group, "kind"));
        let target = opt_object_id(
            record_field(&case.id, group, "target_alg"),
            record_field(&case.id, group, "target_digest"),
        );
        let disk = opt_object_id(
            record_field(&case.id, group, "disk_alg"),
            record_field(&case.id, group, "disk_digest"),
        );
        let size = be_u64(record_field(&case.id, group, "size"));
        let mtime_ns = be_u64(record_field(&case.id, group, "mtime_ns"));
        let reason = record_field(&case.id, group, "reason").to_vec();

        let entry = match (EntryKind::from_code(kind_code), target) {
            (Some(kind), Some(target)) => Some(Entry { kind, target }),
            (None, None) if kind_code == 0 => None,
            _ => panic!("{}: invalid entry kind/target at index {i}", case.id),
        };
        let state = match state_code {
            1 => PathState::Normal(entry.expect("normal entry")),
            2 => PathState::Unmaterialized {
                entry: entry.expect("unmaterialized entry"),
                reason,
            },
            3 => PathState::Pending {
                wanted: entry,
                disk: disk.expect("pending disk"),
                reason,
            },
            4 => PathState::SymlinkAsFile {
                target: entry.expect("symlink entry").target,
            },
            5 => PathState::ConflictWritten {
                conflict: entry.expect("conflict entry").target,
                written: disk,
            },
            other => panic!("{}: unknown state code {other}", case.id),
        };
        let fingerprint = if has_fps {
            let tag = be_u64(record_field(&case.id, group, "fp_present"));
            match tag {
                0 => {
                    for absent_key in [
                        "fp_dev",
                        "fp_ino",
                        "fp_ctime_ns",
                        "fp_mode",
                        "fp_volume_serial",
                        "fp_file_index",
                        "fp_creation_time_ns",
                        "fp_file_attributes",
                    ] {
                        if let Some(v) = opt_record_field(&case.id, group, absent_key) {
                            assert!(
                                v.is_empty(),
                                "{}: absent {absent_key} must be empty",
                                case.id
                            );
                        }
                    }
                    None
                }
                1 => Some(WcFingerprint::Unix {
                    dev: be_u64(record_field(&case.id, group, "fp_dev")),
                    ino: be_u64(record_field(&case.id, group, "fp_ino")),
                    ctime_ns: be_u64(record_field(&case.id, group, "fp_ctime_ns")),
                    mode: u32::try_from(be_u64(record_field(&case.id, group, "fp_mode")))
                        .expect("u32 fingerprint mode"),
                }),
                2 => Some(WcFingerprint::Windows {
                    volume_serial: u32::try_from(be_u64(record_field(
                        &case.id,
                        group,
                        "fp_volume_serial",
                    )))
                    .expect("u32 fingerprint volume_serial"),
                    file_index: be_u64(record_field(&case.id, group, "fp_file_index")),
                    creation_time_ns: be_u64(record_field(&case.id, group, "fp_creation_time_ns")),
                    file_attributes: u32::try_from(be_u64(record_field(
                        &case.id,
                        group,
                        "fp_file_attributes",
                    )))
                    .expect("u32 fingerprint file_attributes"),
                }),
                other => panic!("{}: unknown fp_present tag {other}", case.id),
            }
        } else {
            None
        };
        records.insert(
            path.to_vec(),
            WcRecord {
                state,
                size,
                mtime_ns,
                fingerprint,
            },
        );
    }

    WcState::from_parts(case.u64("written_ms"), records.into())
}

#[test]
fn wc_state_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/history/wc-state.txt"
    ));
    let mut saw_unix = false;
    let mut saw_windows = false;
    let mut saw_mixed_platform = false;

    for case in &cases {
        let expected_encoding = case.one("encoding");
        let built = build_wc_state(case);

        let has_unix = built
            .records
            .values()
            .any(|r| matches!(r.fingerprint, Some(WcFingerprint::Unix { .. })));
        let has_windows = built
            .records
            .values()
            .any(|r| matches!(r.fingerprint, Some(WcFingerprint::Windows { .. })));
        saw_unix |= has_unix;
        saw_windows |= has_windows;
        saw_mixed_platform |= has_unix && has_windows;

        let decoded = WcState::decode(expected_encoding).expect("decode wc-state vector");
        assert_eq!(decoded, built, "{}: decoded state", case.id);

        let reencoded = decoded.encode().expect("re-encode wc-state");
        assert_eq!(
            hex::encode(&reencoded),
            hex::encode(expected_encoding),
            "{}: encoding",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha384.digest(&reencoded),
            case.one("sha384"),
            "{}: sha384",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha512.digest(&reencoded),
            case.one("sha512"),
            "{}: sha512",
            case.id
        );
    }

    assert!(saw_unix, "wc-state.txt must cover Unix tag 1 fingerprints");
    assert!(
        saw_windows,
        "wc-state.txt must cover Windows tag 2 fingerprints"
    );
    assert!(
        saw_mixed_platform,
        "wc-state.txt must cover mixed Unix/Windows fingerprints"
    );
}

#[test]
fn wc_state_rejects_unknown_fingerprint_tag_and_out_of_range_u32_fields() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/history/wc-state.txt"
    ));
    let win_case = cases
        .iter()
        .find(|c| c.id == "windows-fingerprints")
        .expect("windows-fingerprints case");
    let valid = win_case.one("encoding");

    // In `windows-fingerprints`, the trailing fingerprint section for 2 entries is
    // 4 (list len) + 2 * (5 * 8) = 84 bytes at the end of `valid`.
    let fp_start = valid.len() - 80;

    // Tag 3 must be rejected.
    let mut bad_tag = valid.to_vec();
    bad_tag[fp_start..fp_start + 8].copy_from_slice(&3u64.to_be_bytes());
    assert!(WcState::decode(&bad_tag).is_err(), "tag 3 must be rejected");

    // volume_serial > u32::MAX must be rejected.
    let mut bad_vol = valid.to_vec();
    bad_vol[fp_start + 8..fp_start + 16].copy_from_slice(&(u64::from(u32::MAX) + 1).to_be_bytes());
    assert!(
        WcState::decode(&bad_vol).is_err(),
        "volume_serial > u32::MAX must be rejected"
    );

    // file_attributes > u32::MAX must be rejected.
    let mut bad_attrs = valid.to_vec();
    bad_attrs[fp_start + 32..fp_start + 40]
        .copy_from_slice(&(u64::from(u32::MAX) + 1).to_be_bytes());
    assert!(
        WcState::decode(&bad_attrs).is_err(),
        "file_attributes > u32::MAX must be rejected"
    );
}
