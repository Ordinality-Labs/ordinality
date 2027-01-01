//! Integration tests for `ord evolog --format html` predecessor diffs,
//! `--stat` counts, operation metadata, evolution labels, and `ord log` invariance.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use pqvcs_cli_test_support::OrdHarness;

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn ok(out: std::process::Output, context: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{context} failed:\nstdout:\n{}\nstderr:\n{}",
        stdout(&out),
        stderr(&out),
    );
    stdout(&out)
}

#[test]
fn evolog_html_help_empty_json_conflict_and_log_invariance() {
    let ord = OrdHarness::shared("evolog-html-basics");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    let help = ok(ord.run_in_process(["evolog", "--help"]), "evolog --help");
    assert!(
        help.contains("html"),
        "expected evolog --help to document html format:\n{help}"
    );

    fs::write(ord.work().join("hello.txt"), b"v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "first"]), "save first");
    fs::write(ord.work().join("hello.txt"), b"v2\nline2\n").unwrap();
    fs::write(ord.work().join("bin.dat"), b"\x00\x01\x02\x03").unwrap();
    ok(ord.run_in_process(["status"]), "status snapshot");

    // Empty evolog HTML (`-n 0`).
    let empty_html = ok(
        ord.run_in_process(["evolog", "-n", "0", "--format", "html"]),
        "evolog -n 0 --format html",
    );
    assert!(empty_html.starts_with("<!DOCTYPE html>"), "{empty_html}");
    assert!(empty_html.contains("<title>Ordinality Evolution DAG Viewer</title>"));
    assert!(empty_html.contains("<h1 class=\"brand-title\">Ordinality Evolution DAG Viewer</h1>"));
    assert!(empty_html.contains("<h2>No revisions to display</h2>"));
    assert!(!empty_html.contains("<svg"));

    // Non-empty evolog HTML without --stat: embeds changed files with stat: null.
    let html = ok(
        ord.run_in_process(["evolog", "--format", "html"]),
        "evolog --format html",
    );
    assert!(html.starts_with("<!DOCTYPE html>"), "{html}");
    assert!(html.contains("\"mode\":\"evolog\""), "{html}");
    assert!(html.contains("<h1 class=\"brand-title\">Ordinality Evolution DAG Viewer</h1>"));
    assert!(
        html.contains("{\"path\":\"hello.txt\",\"status\":\"M\",\"stat\":null}"),
        "expected hello.txt without stat in evolog html:\n{html}"
    );
    assert!(
        html.contains("{\"path\":\"bin.dat\",\"status\":\"A\",\"stat\":null}"),
        "expected bin.dat without stat in evolog html:\n{html}"
    );
    // Initial revision (no predecessor) emits empty files array without failing.
    assert!(
        html.contains("\"files\":[],\"filesOverflow\":0"),
        "expected empty files list for initial revision:\n{html}"
    );
    assert!(html.contains("\"opType\":\"snapshot\""), "{html}");
    assert!(html.contains("Predecessors"), "{html}");
    assert!(html.contains("Successors"), "{html}");

    // Non-empty evolog HTML with --stat: embeds +ins -del and Bin stats.
    let html_stat = ok(
        ord.run_in_process(["evolog", "--format", "html", "--stat"]),
        "evolog --format html --stat",
    );
    assert!(
        html_stat.contains("{\"path\":\"hello.txt\",\"status\":\"M\",\"stat\":\"+2 -1\"}"),
        "expected text line stat in evolog html --stat:\n{html_stat}"
    );
    assert!(
        html_stat.contains("{\"path\":\"bin.dat\",\"status\":\"A\",\"stat\":\"Bin\"}"),
        "expected binary stat in evolog html --stat:\n{html_stat}"
    );

    // Reject --format html combined with --json.
    let conflict = ord.run_in_process(["evolog", "--format", "html", "--json"]);
    assert_ne!(
        conflict.status.code(),
        Some(0),
        "expected --format html --json to be rejected"
    );

    // `ord log --format html` stays invariant in Log mode.
    let log_html = ok(
        ord.run_in_process(["log", "--format", "html"]),
        "log --format html",
    );
    assert!(log_html.contains("\"mode\":\"log\""), "{log_html}");
    assert!(log_html.contains("<title>Ordinality DAG Viewer</title>"));
    assert!(log_html.contains("<h1 class=\"brand-title\">Ordinality DAG Viewer</h1>"));
    assert!(!log_html.contains("Ordinality Evolution DAG Viewer"));
    assert!(log_html.contains("\"opType\":null,\"opTag\":null"));
}

#[test]
fn evolog_html_exports_rescue_tag_and_caps_changed_files_with_overflow() {
    let ord = OrdHarness::shared("evolog-html-meta-overflow");
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_dir = ord.key_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let alg = default_composite_algorithm();
    let (secret, _) = KeyStore::file(key_dir)
        .load_or_create(device_entry_name(alg), Profile::Default)
        .unwrap();
    let device = Signer::Device(secret.key_pair().unwrap());

    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let mut entries = Vec::with_capacity(55);
    for i in 0..55usize {
        let blob = repo
            .store()
            .put(
                &Blob {
                    content: format!("line {i}\n").into_bytes(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        entries.push(TreeEntry {
            name: format!("f_{i:02}.txt").into_bytes(),
            kind: EntryKind::File,
            target: blob,
        });
    }
    let many_tree = repo
        .store()
        .put(&Tree::new(entries).unwrap().encode().unwrap())
        .unwrap();

    let now = SystemClock.now();
    let cid = ChangeId::random().unwrap();
    let base_change = Change {
        id: cid,
        parents: vec![],
        predecessors: vec![],
        tree: empty_tree,
        description: b"initial".to_vec(),
        time: now,
    };
    let base_id = repo.store().put(&base_change.encode().unwrap()).unwrap();
    let base_view = View::new(base_id.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::INIT,
        &base_view,
        std::slice::from_ref(&base_id),
        None,
    )
    .unwrap();

    let rescue_change = Change {
        id: cid,
        parents: vec![],
        predecessors: vec![base_id],
        tree: many_tree,
        description: b"rescued 55 files".to_vec(),
        time: now.saturating_add(1),
    };
    let rescue_id = repo.store().put(&rescue_change.encode().unwrap()).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::RESCUE,
        &base_view,
        std::slice::from_ref(&rescue_id),
        None,
    )
    .unwrap();
    let rescue_rev = hex::encode(rescue_id.digest())[..12].to_owned();
    drop(idx);
    drop(repo);

    let html = ok(
        ord.run_in_process(["evolog", "-r", &rescue_rev, "--format", "html", "--stat"]),
        "evolog --format html --stat (rescue + overflow)",
    );
    assert!(
        html.contains("\"opType\":\"rescue\",\"opTag\":\"rescue\""),
        "expected rescue opType and opTag:\n{html}"
    );
    assert!(
        html.contains("\"filesOverflow\":5"),
        "expected 55 changed files to cap at 50 with filesOverflow=5:\n{html}"
    );
    assert!(
        html.contains("{\"path\":\"f_00.txt\",\"status\":\"A\",\"stat\":\"+1 -0\"}"),
        "expected deterministic first file f_00.txt:\n{html}"
    );
    assert!(
        html.contains("{\"path\":\"f_49.txt\",\"status\":\"A\",\"stat\":\"+1 -0\"}"),
        "expected deterministic 50th file f_49.txt:\n{html}"
    );
    assert!(
        !html.contains("\"path\":\"f_50.txt\""),
        "expected f_50.txt to be truncated by MAX_EXPORT_FILES_PER_REV:\n{html}"
    );
}
