//! Golden vector tests for the `WC_State` delta journal
//! (`.ord/wc-state.journal`, `pqvcs/wcjrn/v1\0\0`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli::wc::state::{Entry, PathState, WcFingerprint, WcRecord, WcState, WcStateDelta};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path =
            pqvcs_cli::test_tmp::temp_root().join(format!("ord-golden-jrn-{label}-{pid}-{n}"));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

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

    fn u32(&self, key: &str) -> u32 {
        be_u32(self.one(key))
    }
}

fn be_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().expect("4-byte big-endian integer"))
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

fn field<'a>(case_id: &str, group: &'a [(String, Vec<u8>)], key: &str) -> &'a [u8] {
    let mut it = group.iter().filter(|(k, _)| k == key);
    let value = it
        .next()
        .unwrap_or_else(|| panic!("{case_id}: missing {key}"));
    assert!(it.next().is_none(), "{case_id}: repeated {key}");
    &value.1
}

fn parse_deltas(case: &Case) -> Vec<WcStateDelta> {
    let mut frame_slices: Vec<&[(String, Vec<u8>)]> = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, (key, _)) in case.fields.iter().enumerate() {
        if key == "frame_kind" {
            if let Some(prev) = start {
                frame_slices.push(&case.fields[prev..idx]);
            }
            start = Some(idx);
        } else if matches!(
            key.as_str(),
            "encoding" | "final_encoding" | "sha384" | "sha512"
        ) && let Some(prev) = start.take()
        {
            frame_slices.push(&case.fields[prev..idx]);
        }
    }
    if let Some(prev) = start {
        frame_slices.push(&case.fields[prev..]);
    }

    let mut deltas = Vec::with_capacity(frame_slices.len());
    for slice in frame_slices {
        let kind_bytes = field(&case.id, slice, "frame_kind");
        assert_eq!(
            kind_bytes.len(),
            1,
            "{}: frame_kind must be 1 byte",
            case.id
        );
        let written_ms = be_u64(field(&case.id, slice, "frame_written_ms"));
        match kind_bytes[0] {
            1 => deltas.push(WcStateDelta::TimestampOnly { written_ms }),
            2 => {
                let mut upsert_slices: Vec<&[(String, Vec<u8>)]> = Vec::new();
                let mut u_start: Option<usize> = None;
                let mut deletes = Vec::new();
                for (idx, (key, val)) in slice.iter().enumerate() {
                    if key == "upsert_path" {
                        if let Some(prev) = u_start {
                            upsert_slices.push(&slice[prev..idx]);
                        }
                        u_start = Some(idx);
                    } else if key == "delete_path" {
                        if let Some(prev) = u_start.take() {
                            upsert_slices.push(&slice[prev..idx]);
                        }
                        deletes.push(val.clone());
                    } else if key == "frame_crc32c"
                        && let Some(prev) = u_start.take()
                    {
                        upsert_slices.push(&slice[prev..idx]);
                    }
                }
                if let Some(prev) = u_start {
                    upsert_slices.push(&slice[prev..]);
                }

                let mut upserts = Vec::with_capacity(upsert_slices.len());
                for u in upsert_slices {
                    let path = field(&case.id, u, "upsert_path").to_vec();
                    let state_code = be_u64(field(&case.id, u, "upsert_state"));
                    let kind_code = be_u64(field(&case.id, u, "upsert_kind"));
                    let target = opt_object_id(
                        field(&case.id, u, "upsert_target_alg"),
                        field(&case.id, u, "upsert_target_digest"),
                    );
                    let disk = opt_object_id(
                        field(&case.id, u, "upsert_disk_alg"),
                        field(&case.id, u, "upsert_disk_digest"),
                    );
                    let size = be_u64(field(&case.id, u, "upsert_size"));
                    let mtime_ns = be_u64(field(&case.id, u, "upsert_mtime_ns"));
                    let reason = field(&case.id, u, "upsert_reason").to_vec();
                    let entry = match (EntryKind::from_code(kind_code), target) {
                        (Some(kind), Some(target)) => Some(Entry { kind, target }),
                        (None, None) if kind_code == 0 => None,
                        _ => panic!("{}: invalid upsert entry kind/target", case.id),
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
                    let fp_tag = field(&case.id, u, "upsert_fp_tag");
                    assert_eq!(fp_tag.len(), 1, "{}: upsert_fp_tag must be 1 byte", case.id);
                    let fingerprint = match fp_tag[0] {
                        0 => None,
                        1 => Some(WcFingerprint::Unix {
                            dev: be_u64(field(&case.id, u, "upsert_fp_dev")),
                            ino: be_u64(field(&case.id, u, "upsert_fp_ino")),
                            ctime_ns: be_u64(field(&case.id, u, "upsert_fp_ctime_ns")),
                            mode: be_u32(field(&case.id, u, "upsert_fp_mode")),
                        }),
                        2 => Some(WcFingerprint::Windows {
                            volume_serial: be_u32(field(&case.id, u, "upsert_fp_volume_serial")),
                            file_index: be_u64(field(&case.id, u, "upsert_fp_file_index")),
                            creation_time_ns: be_u64(field(
                                &case.id,
                                u,
                                "upsert_fp_creation_time_ns",
                            )),
                            file_attributes: be_u32(field(
                                &case.id,
                                u,
                                "upsert_fp_file_attributes",
                            )),
                        }),
                        other => panic!("{}: unknown upsert_fp_tag {other}", case.id),
                    };
                    upserts.push((
                        path,
                        WcRecord {
                            state,
                            size,
                            mtime_ns,
                            fingerprint,
                        },
                    ));
                }
                deltas.push(WcStateDelta::Records {
                    written_ms,
                    upserts,
                    deletes,
                });
            }
            other => panic!("{}: unknown frame_kind {other}", case.id),
        }
    }
    deltas
}

#[test]
fn wc_state_journal_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/history/wc-state-journal.txt"
    ));
    assert!(cases.len() >= 2);

    for case in &cases {
        let base_bytes = case.one("base_encoding");
        let expected_journal = case.one("encoding");
        let expected_final =
            WcState::decode(case.one("final_encoding")).expect("decode expected final wc-state");

        // Verify header metadata matches base_encoding.
        assert_eq!(base_bytes.len() as u64, case.u64("base_len"), "{}", case.id);
        assert_eq!(
            WcState::decode(base_bytes).expect("decode base").written_ms,
            case.u64("base_written_ms"),
            "{}",
            case.id
        );
        assert_eq!(
            pqvcs_kernel::crc32c(base_bytes),
            case.u32("base_crc32c"),
            "{}",
            case.id
        );

        // 1. Production encode path: load base, append each delta via save_with_delta_to.
        let dir = TempDir::new(&case.id);
        let state_path = dir.path().join("wc-state");
        let journal_path = dir.path().join("wc-state.journal");
        fs::write(&state_path, base_bytes).expect("write base wc-state");

        let mut state = WcState::load_from_optional(&state_path)
            .expect("load base wc-state")
            .expect("base wc-state present");
        for delta in parse_deltas(case) {
            state
                .save_with_delta_to(dir.path(), Some(&delta))
                .expect("append delta frame");
        }

        let written_journal = fs::read(&journal_path).expect("read written wc-state.journal");
        assert_eq!(
            hex::encode(&written_journal),
            hex::encode(expected_journal),
            "{}: journal bytes",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha384.digest(&written_journal),
            case.one("sha384"),
            "{}: sha384",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha512.digest(&written_journal),
            case.one("sha512"),
            "{}: sha512",
            case.id
        );

        // 2. Production decode/replay path: reload base + golden journal.
        let replayed = WcState::load_from_optional(&state_path)
            .expect("replay wc-state journal")
            .expect("replayed wc-state present");
        assert!(!replayed.journal_had_truncated_tail(), "{}", case.id);
        assert_eq!(replayed, expected_final, "{}: replayed state", case.id);
    }
}

#[test]
fn wc_state_journal_mismatch_and_torn_tail_rules() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/history/wc-state-journal.txt"
    ));
    let case = cases
        .iter()
        .find(|c| c.id == "records-and-timestamp")
        .expect("records-and-timestamp case");
    let base_bytes = case.one("base_encoding");
    let journal_bytes = case.one("encoding");

    // 1. Base-generation mismatch: valid journal for a different base is ignored cleanly.
    let dir_mismatch = TempDir::new("mismatch");
    let other_base = WcState::from_parts(0x0000019af0f50000, Default::default());
    other_base
        .save_to(dir_mismatch.path())
        .expect("save other base");
    fs::write(dir_mismatch.path().join("wc-state.journal"), journal_bytes)
        .expect("write superseded journal");
    let loaded = WcState::load_from_optional(&dir_mismatch.path().join("wc-state"))
        .expect("superseded journal must be ignored cleanly")
        .expect("base present");
    assert_eq!(loaded, other_base);
    assert!(!loaded.journal_had_truncated_tail());

    // 2. Torn tail frame: truncating the final TimestampOnly frame replays frame 0
    //    and flags journal_had_truncated_tail().
    let dir_torn = TempDir::new("torn");
    fs::write(dir_torn.path().join("wc-state"), base_bytes).expect("write base");
    fs::write(
        dir_torn.path().join("wc-state.journal"),
        &journal_bytes[..journal_bytes.len() - 3],
    )
    .expect("write truncated journal");
    let replayed = WcState::load_from_optional(&dir_torn.path().join("wc-state"))
        .expect("torn tail must recover valid prefix")
        .expect("base present");
    assert!(replayed.journal_had_truncated_tail());
    // Frame 0 updated written_ms to 0x0000019af0f58000 (frame 1's 0x...9000 was truncated).
    assert_eq!(replayed.written_ms, 0x0000_019a_f0f5_8000);
}
