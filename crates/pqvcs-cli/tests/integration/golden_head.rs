//! Golden vector tests for local HEAD state (`.ord/head`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli::head::{self, LocalHead};
use pqvcs_cli::repo::Repo;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path =
            pqvcs_cli::test_tmp::temp_root().join(format!("ord-golden-head-{label}-{pid}-{n}"));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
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

    fn opt_one(&self, key: &str) -> Option<&[u8]> {
        let mut it = self.fields.iter().filter(|(k, _)| k == key);
        let value = it.next()?;
        assert!(it.next().is_none(), "{}: {key} repeated", self.id);
        Some(&value.1)
    }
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

fn parse_expected_current(case: &Case) -> LocalHead {
    match case.one("current_kind") {
        b"attached" => LocalHead::Attached(
            case.opt_one("current_branch")
                .expect("attached case must have current_branch")
                .to_vec(),
        ),
        b"detached" => LocalHead::Detached,
        other => panic!(
            "{}: unknown current_kind {:?}",
            case.id,
            String::from_utf8_lossy(other)
        ),
    }
}

fn parse_history_entries(case: &Case) -> Vec<(ObjectId, Option<LocalHead>)> {
    let mut entries = Vec::new();
    let mut i = 0;
    while i < case.fields.len() {
        if case.fields[i].0 == "history_op_id" {
            let op_str = std::str::from_utf8(&case.fields[i].1).expect("UTF-8 rendered op_id");
            let op_id = ObjectId::parse(op_str).expect("valid rendered ObjectId");
            i += 1;
            assert_eq!(
                case.fields[i].0, "history_before_kind",
                "{}: expected history_before_kind after history_op_id",
                case.id
            );
            let before = match case.fields[i].1.as_slice() {
                b"none" => None,
                b"detached" => Some(LocalHead::Detached),
                b"attached" => {
                    i += 1;
                    assert_eq!(
                        case.fields[i].0, "history_before_branch",
                        "{}: expected history_before_branch after attached",
                        case.id
                    );
                    Some(LocalHead::Attached(case.fields[i].1.clone()))
                }
                other => panic!(
                    "{}: unknown history_before_kind {:?}",
                    case.id,
                    String::from_utf8_lossy(other)
                ),
            };
            entries.push((op_id, before));
        }
        i += 1;
    }
    entries
}

#[test]
fn head_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/history/head.txt"
    ));
    assert!(cases.len() >= 4);

    for case in &cases {
        let expected_bytes = case.one("encoding");
        let expected_current = parse_expected_current(case);
        let history = parse_history_entries(case);

        assert_eq!(
            HashAlgorithm::Sha384.digest(expected_bytes),
            case.one("sha384"),
            "{}: sha384",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha512.digest(expected_bytes),
            case.one("sha512"),
            "{}: sha512",
            case.id
        );

        // 1. Production decode path: write golden bytes to .ord/head and verify read + lookup_before.
        let dir_read = TempDir::new(&format!("read-{}", case.id));
        let repo_read =
            Repo::init(&dir_read.0, HashAlgorithm::Sha384, Profile::Default).expect("init repo");
        fs::write(repo_read.dir().join("head"), expected_bytes).expect("write golden head");

        assert_eq!(
            head::read(&repo_read).expect("read golden head"),
            Some(expected_current.clone()),
            "{}: read current head",
            case.id
        );
        for (op_id, expected_before) in &history {
            assert_eq!(
                head::lookup_before(&repo_read, op_id).expect("lookup_before"),
                Some(expected_before.clone()),
                "{}: lookup_before {}",
                case.id,
                op_id.render()
            );
        }

        // 2. Production encode path for transition cases: replay write_transition calls
        //    and assert the resulting .ord/head matches the golden vector byte-for-byte.
        if !history.is_empty() {
            let dir_write = TempDir::new(&format!("write-{}", case.id));
            let repo_write = Repo::init(&dir_write.0, HashAlgorithm::Sha384, Profile::Default)
                .expect("init repo");
            let head_path = repo_write.dir().join("head");
            // Remove any initial head file if Repo::init created one, so we start clean.
            let _ = fs::remove_file(&head_path);

            for (idx, (op_id, before)) in history.iter().enumerate() {
                let next = if idx + 1 < history.len() {
                    history[idx + 1]
                        .1
                        .clone()
                        .unwrap_or_else(|| expected_current.clone())
                } else {
                    expected_current.clone()
                };
                head::write_transition(&repo_write, op_id, before.clone(), &next)
                    .expect("write_transition");
            }

            let written = fs::read(&head_path).expect("read written .ord/head");
            assert_eq!(
                String::from_utf8_lossy(&written),
                String::from_utf8_lossy(expected_bytes),
                "{}: written .ord/head bytes",
                case.id
            );
        }
    }
}
