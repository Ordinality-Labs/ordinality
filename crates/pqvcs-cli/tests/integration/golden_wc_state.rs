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

    fn all(&self, key: &str) -> Vec<&[u8]> {
        self.fields
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_slice())
            .collect()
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

fn build_wc_state(case: &Case) -> WcState {
    let paths = case.all("path");
    let states = case.all("state");
    let kinds = case.all("kind");
    let target_algs = case.all("target_alg");
    let target_digests = case.all("target_digest");
    let disk_algs = case.all("disk_alg");
    let disk_digests = case.all("disk_digest");
    let sizes = case.all("size");
    let mtime_nss = case.all("mtime_ns");
    let reasons = case.all("reason");
    let fp_presents = case.all("fp_present");
    let fp_devs = case.all("fp_dev");
    let fp_inos = case.all("fp_ino");
    let fp_ctime_nss = case.all("fp_ctime_ns");
    let fp_modes = case.all("fp_mode");

    let count = paths.len();
    assert_eq!(states.len(), count);
    assert_eq!(kinds.len(), count);
    assert_eq!(target_algs.len(), count);
    assert_eq!(target_digests.len(), count);
    assert_eq!(disk_algs.len(), count);
    assert_eq!(disk_digests.len(), count);
    assert_eq!(sizes.len(), count);
    assert_eq!(mtime_nss.len(), count);
    assert_eq!(reasons.len(), count);
    let has_fp_fields = !fp_presents.is_empty()
        || !fp_devs.is_empty()
        || !fp_inos.is_empty()
        || !fp_ctime_nss.is_empty()
        || !fp_modes.is_empty();
    if has_fp_fields {
        assert_eq!(fp_presents.len(), count);
        assert_eq!(fp_devs.len(), count);
        assert_eq!(fp_inos.len(), count);
        assert_eq!(fp_ctime_nss.len(), count);
        assert_eq!(fp_modes.len(), count);
    }

    let mut records = BTreeMap::new();
    for i in 0..count {
        let kind_code = be_u64(kinds[i]);
        let target = opt_object_id(target_algs[i], target_digests[i]);
        let disk = opt_object_id(disk_algs[i], disk_digests[i]);
        let entry = match (EntryKind::from_code(kind_code), target) {
            (Some(kind), Some(target)) => Some(Entry { kind, target }),
            (None, None) if kind_code == 0 => None,
            _ => panic!("{}: invalid entry kind/target at index {i}", case.id),
        };
        let reason = reasons[i].to_vec();
        let state = match be_u64(states[i]) {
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
        let fingerprint = if has_fp_fields {
            match be_u64(fp_presents[i]) {
                0 => {
                    assert!(
                        fp_devs[i].is_empty()
                            && fp_inos[i].is_empty()
                            && fp_ctime_nss[i].is_empty()
                            && fp_modes[i].is_empty(),
                        "{}: absent fingerprint at index {i} must have empty fields",
                        case.id
                    );
                    None
                }
                1 => {
                    let mode =
                        u32::try_from(be_u64(fp_modes[i])).expect("fingerprint mode fits in u32");
                    Some(WcFingerprint {
                        dev: be_u64(fp_devs[i]),
                        ino: be_u64(fp_inos[i]),
                        ctime_ns: be_u64(fp_ctime_nss[i]),
                        mode,
                    })
                }
                other => panic!("{}: unknown fp_present tag {other} at index {i}", case.id),
            }
        } else {
            None
        };
        records.insert(
            paths[i].to_vec(),
            WcRecord {
                state,
                size: be_u64(sizes[i]),
                mtime_ns: be_u64(mtime_nss[i]),
                fingerprint,
            },
        );
    }

    WcState {
        written_ms: case.u64("written_ms"),
        records,
    }
}

#[test]
fn wc_state_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/history/wc-state.txt"
    ));
    assert_eq!(cases.len(), 3);
    let mut saw_mixed_fingerprints = false;
    for case in &cases {
        let expected_encoding = case.one("encoding");
        let built = build_wc_state(case);
        if built.records.values().any(|r| r.fingerprint.is_some())
            && built.records.values().any(|r| r.fingerprint.is_none())
        {
            saw_mixed_fingerprints = true;
        }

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
    assert!(
        saw_mixed_fingerprints,
        "wc-state.txt must include at least one case with mixed present and absent Unix fingerprints"
    );
}
