//! Integration tests for `ord file {annotate, show, list, search}` and `ord blame`.

use std::fs;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind};
use pqvcs_kernel::record::op_type;

use crate::common::fixture::{Built, By};
use crate::common::{stderr, stdout, OrdHarness};

const ALG: HashAlgorithm = HashAlgorithm::Sha384;

fn rev_prefix(id: &ObjectId) -> String {
    hex::encode(id.digest())[..12].to_owned()
}

#[test]
fn annotate_and_blame_attribute_device_other_and_agent_lines() {
    let mut b = Built::new_default("file-annotate-signers");
    let run = [0xab; 16];
    let agent = b.agent(run, b"coder-bot");
    let you_key = b.you_prefix();
    let other_key = b.other_prefix();

    let b1 = b.blob(b"line one\nline two\n");
    let t1 = b.tree(&[(b"app.rs", EntryKind::File, &b1)]);
    let r1 = b.change_with_parents(ChangeId([1; 16]), &[], &t1, b"init", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let b2 = b.blob(b"line one\nagent line\nline two\n");
    let t2 = b.tree(&[(b"app.rs", EntryKind::File, &b2)]);
    let r2 = b.change_with_parents(
        ChangeId([2; 16]),
        &[&r1],
        &t2,
        b"agent edit",
        1_700_000_060_000,
    );
    b.record_wc(agent, op_type::SNAPSHOT, &r2);

    let b3 = b.blob(b"line one\nagent line\nline two\nother\x1b[31m line\n");
    let t3 = b.tree(&[(b"app.rs", EntryKind::File, &b3)]);
    let r3 = b.change_with_parents(
        ChangeId([3; 16]),
        &[&r2],
        &t3,
        b"other edit",
        1_700_000_120_000,
    );
    b.record_wc(By::Other, op_type::SNAPSHOT, &r3);

    let ord = b.finish();

    let annotate = ord.run(["file", "annotate", "app.rs"]);
    assert_eq!(annotate.status.code(), Some(0), "{}", stderr(&annotate));
    let blame = ord.run(["blame", "app.rs"]);
    assert_eq!(blame.status.code(), Some(0), "{}", stderr(&blame));
    assert_eq!(annotate.stdout, blame.stdout);

    let text = stdout(&annotate);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert!(lines[0].contains(&rev_prefix(&r1)), "{}", lines[0]);
    assert!(lines[0].contains(&format!("you {you_key}")), "{}", lines[0]);
    assert!(lines[0].ends_with("1: line one"), "{}", lines[0]);

    assert!(lines[1].contains(&rev_prefix(&r2)), "{}", lines[1]);
    assert!(
        lines[1].contains("agent abababab coder-bot"),
        "{}",
        lines[1]
    );
    assert!(lines[1].ends_with("2: agent line"), "{}", lines[1]);

    assert!(lines[2].contains(&rev_prefix(&r1)), "{}", lines[2]);
    assert!(lines[2].contains(&format!("you {you_key}")), "{}", lines[2]);
    assert!(lines[2].ends_with("3: line two"), "{}", lines[2]);

    assert!(lines[3].contains(&rev_prefix(&r3)), "{}", lines[3]);
    assert!(
        lines[3].contains(&format!("other device {other_key}")),
        "{}",
        lines[3]
    );
    // Control bytes in file content must be escaped in human output.
    assert!(lines[3].ends_with("4: other\\x1b[31m line"), "{}", lines[3]);
    assert!(!text.contains('\x1b'));

    // Range filter -L 2,3 and JSON envelope via both `file annotate` and `blame`.
    let range_json = ord.run(["file", "annotate", "-L", "2,3", "--json", "app.rs"]);
    assert_eq!(range_json.status.code(), Some(0), "{}", stderr(&range_json));
    let blame_json = ord.run(["blame", "-L", "2,3", "--json", "app.rs"]);
    assert_eq!(blame_json.status.code(), Some(0), "{}", stderr(&blame_json));
    assert_eq!(range_json.stdout, blame_json.stdout);

    let json_text = stdout(&range_json);
    assert!(
        json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file annotate\",\"ok\":true,\"data\":{"
        ),
        "{json_text}"
    );
    assert!(json_text.contains("\"line_number\":2"), "{json_text}");
    assert!(json_text.contains("\"line_number\":3"), "{json_text}");
    assert!(!json_text.contains("\"line_number\":1"), "{json_text}");
    assert!(!json_text.contains("\"line_number\":4"), "{json_text}");
    assert!(
        json_text.contains("\"signer\":\"agent abababab coder-bot\""),
        "{json_text}"
    );

    // Historical revision `-r @-` sees state at r2.
    let prev = ord.run(["blame", "-r", "@-", "app.rs"]);
    assert_eq!(prev.status.code(), Some(0), "{}", stderr(&prev));
    assert_eq!(stdout(&prev).lines().count(), 3);
}

#[test]
fn annotate_across_merge_attributes_each_branch_line_to_its_origin() {
    let mut b = Built::new_default("file-annotate-merge");
    let run = [0xcd; 16];
    let agent = b.agent(run, b"merge-agent");
    let you_key = b.you_prefix();
    let other_key = b.other_prefix();

    let base_blob = b.blob(b"shared header\n");
    let base_tree = b.tree(&[(b"merged.txt", EntryKind::File, &base_blob)]);
    let r_base = b.change_with_parents(
        ChangeId([10; 16]),
        &[],
        &base_tree,
        b"base",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &r_base);

    let a_blob = b.blob(b"shared header\nfrom branch A\n");
    let a_tree = b.tree(&[(b"merged.txt", EntryKind::File, &a_blob)]);
    let r_a = b.change_with_parents(
        ChangeId([11; 16]),
        &[&r_base],
        &a_tree,
        b"branch a",
        1_700_000_010_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r_a);

    let b_blob = b.blob(b"shared header\nfrom branch B\n");
    let b_tree = b.tree(&[(b"merged.txt", EntryKind::File, &b_blob)]);
    let r_b = b.change_with_parents(
        ChangeId([12; 16]),
        &[&r_base],
        &b_tree,
        b"branch b",
        1_700_000_020_000,
    );
    b.record_wc(agent, op_type::SNAPSHOT, &r_b);

    let m_blob = b.blob(b"shared header\nfrom branch A\nfrom branch B\nmerge resolution\n");
    let m_tree = b.tree(&[(b"merged.txt", EntryKind::File, &m_blob)]);
    let r_merge = b.change_with_parents(
        ChangeId([13; 16]),
        &[&r_a, &r_b],
        &m_tree,
        b"merge",
        1_700_000_030_000,
    );
    b.record_wc(By::Other, op_type::SNAPSHOT, &r_merge);

    let ord = b.finish();
    let out = ord.run(["file", "annotate", "merged.txt"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");

    assert!(lines[0].contains(&rev_prefix(&r_base)), "{}", lines[0]);
    assert!(lines[0].contains(&format!("you {you_key}")), "{}", lines[0]);
    assert!(lines[0].ends_with("1: shared header"), "{}", lines[0]);

    assert!(lines[1].contains(&rev_prefix(&r_a)), "{}", lines[1]);
    assert!(lines[1].contains(&format!("you {you_key}")), "{}", lines[1]);
    assert!(lines[1].ends_with("2: from branch A"), "{}", lines[1]);

    assert!(lines[2].contains(&rev_prefix(&r_b)), "{}", lines[2]);
    assert!(
        lines[2].contains("agent cdcdcdcd merge-agent"),
        "{}",
        lines[2]
    );
    assert!(lines[2].ends_with("3: from branch B"), "{}", lines[2]);

    assert!(lines[3].contains(&rev_prefix(&r_merge)), "{}", lines[3]);
    assert!(
        lines[3].contains(&format!("other device {other_key}")),
        "{}",
        lines[3]
    );
    assert!(lines[3].ends_with("4: merge resolution"), "{}", lines[3]);
}

#[test]
fn show_outputs_exact_blob_and_chunked_manifest_bytes_without_mutating_wc_or_ops() {
    let mut b = Built::new_default("file-show-readonly");

    let raw_small = b"\x00\x01\x1b[31mraw\r\n\xffbytes";
    let small_id = b.blob(raw_small);

    // Build a deterministic payload larger than BLOB_THRESHOLD so store_file creates a FileManifest.
    let mut raw_chunked = Vec::with_capacity(300_000);
    for i in 0u32..75_000 {
        raw_chunked.extend_from_slice(&i.to_le_bytes());
    }
    let chunked_id =
        store_file(b.repo.store(), ALG, &raw_chunked, &ChunkerParams::default()).unwrap();

    let t1 = b.tree(&[
        (b"big.bin", EntryKind::File, &chunked_id),
        (b"small.bin", EntryKind::File, &small_id),
    ]);
    let r1 = b.change_with_parents(ChangeId([20; 16]), &[], &t1, b"v1", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let updated = b.blob(b"v2 working copy content\n");
    let t2 = b.tree(&[(b"small.bin", EntryKind::File, &updated)]);
    let r2 = b.change_with_parents(ChangeId([21; 16]), &[&r1], &t2, b"v2", 1_700_000_010_000);
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    let op_count_before = b.idx.ops().len();
    let ord = b.finish();

    // Put distinct content in the working copy to prove `ord file show` never touches it.
    let wc_file = ord.work().join("small.bin");
    fs::write(&wc_file, b"untouched working copy").unwrap();

    let show_small = ord.run(["file", "show", "-r", "@-", "small.bin"]);
    assert_eq!(show_small.status.code(), Some(0), "{}", stderr(&show_small));
    assert_eq!(show_small.stdout, raw_small);

    let show_chunked = ord.run(["file", "show", "-r", "@-", "big.bin"]);
    assert_eq!(
        show_chunked.status.code(),
        Some(0),
        "{}",
        stderr(&show_chunked)
    );
    assert_eq!(show_chunked.stdout, raw_chunked);

    // Working copy and operation log must remain untouched.
    assert_eq!(fs::read(&wc_file).unwrap(), b"untouched working copy");
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(idx.ops().len(), op_count_before);
}

#[test]
fn list_and_search_work_across_revisions_skip_binaries_and_respect_c_and_r() {
    let mut b = Built::new_default("file-list-search");

    let a_v1 = b.blob(b"alpha target\nSecond LINE\n");
    let bin_v1 = b.blob(b"\x89PNG\x00\x00target inside binary\n");
    let sub_tree_v1 = b.tree(&[
        (b"bin.dat", EntryKind::File, &bin_v1),
        (b"note.txt", EntryKind::File, &a_v1),
    ]);
    let root_v1 = b.tree(&[
        (b"README.md", EntryKind::File, &a_v1),
        (b"src", EntryKind::Directory, &sub_tree_v1),
    ]);
    let r1 = b.change_with_parents(ChangeId([30; 16]), &[], &root_v1, b"v1", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let a_v2 = b.blob(b"no match here\nother.value\n");
    let sub_tree_v2 = b.tree(&[
        (b"bin.dat", EntryKind::File, &bin_v1),
        (b"lib.rs", EntryKind::File, &a_v2),
    ]);
    let root_v2 = b.tree(&[(b"src", EntryKind::Directory, &sub_tree_v2)]);
    let r2 = b.change_with_parents(
        ChangeId([31; 16]),
        &[&r1],
        &root_v2,
        b"v2",
        1_700_000_010_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    let ord = b.finish();
    fs::create_dir_all(ord.work().join("src")).unwrap();

    // `ord file list -r @-` lists sorted tracked paths at historical revision.
    let list_v1 = ord.run(["file", "list", "-r", "@-"]);
    assert_eq!(list_v1.status.code(), Some(0), "{}", stderr(&list_v1));
    assert_eq!(stdout(&list_v1), "README.md\nsrc/bin.dat\nsrc/note.txt\n");

    // `ord file list --json` uses ordinality.cli.v1 envelope.
    let list_json = ord.run(["file", "list", "-r", "@-", "--json", "src"]);
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    let list_json_text = stdout(&list_json);
    assert!(
        list_json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file list\",\"ok\":true,\"data\":{"
        ),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"files\":[\"src/bin.dat\",\"src/note.txt\"]"),
        "{list_json_text}"
    );

    // Path outside repository fails cleanly (both human and --json).
    let outside = ord.run(["file", "list", "../outside"]);
    assert_eq!(outside.status.code(), Some(1));
    let outside_json = ord.run(["file", "list", "--json", "../outside"]);
    assert_eq!(outside_json.status.code(), Some(1));
    assert!(
        stderr(&outside_json).starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file list\",\"ok\":false,"
        ),
        "{}",
        stderr(&outside_json)
    );

    // `ord file search -r @-` finds text matches and skips binary `src/bin.dat`.
    let search_v1 = ord.run(["file", "search", "-r", "@-", "target"]);
    assert_eq!(search_v1.status.code(), Some(0), "{}", stderr(&search_v1));
    assert_eq!(
        stdout(&search_v1),
        "README.md:1:alpha target\nsrc/note.txt:1:alpha target\n"
    );

    // Case-insensitive search (`-i`) and fixed-string search (`-F`).
    let search_ci = ord.run(["file", "search", "-r", "@-", "-i", "second line"]);
    assert_eq!(search_ci.status.code(), Some(0), "{}", stderr(&search_ci));
    assert_eq!(
        stdout(&search_ci),
        "README.md:2:Second LINE\nsrc/note.txt:2:Second LINE\n"
    );

    let search_fixed = ord.run(["file", "search", "-F", "other.value"]);
    assert_eq!(
        search_fixed.status.code(),
        Some(0),
        "{}",
        stderr(&search_fixed)
    );
    assert_eq!(stdout(&search_fixed), "src/lib.rs:2:other.value\n");

    let search_json = ord.run(["file", "search", "-F", "--json", "other.value"]);
    assert_eq!(
        search_json.status.code(),
        Some(0),
        "{}",
        stderr(&search_json)
    );
    let search_json_text = stdout(&search_json);
    assert!(
        search_json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file search\",\"ok\":true,\"data\":{"
        ),
        "{search_json_text}"
    );
    assert!(
        search_json_text.contains(
            "\"matches\":[{\"path\":\"src/lib.rs\",\"line_number\":2,\"line\":\"other.value\"}]"
        ),
        "{search_json_text}"
    );

    // Missing revision and invalid regex return non-zero exit code.
    let bad_rev = ord.run(["file", "search", "-r", "nonexistent-rev", "target"]);
    assert_eq!(bad_rev.status.code(), Some(1));
    let bad_regex = ord.run(["file", "search", "(unclosed"]);
    assert_eq!(bad_regex.status.code(), Some(1));

    // `-C` into subdirectory resolves relative paths from that subdirectory.
    let src_dir = ord.work().join("src");
    let show_c = ord.run(["-C", src_dir.to_str().unwrap(), "file", "show", "lib.rs"]);
    assert_eq!(show_c.status.code(), Some(0), "{}", stderr(&show_c));
    assert_eq!(show_c.stdout, b"no match here\nother.value\n");

    let list_c = ord.run(["-C", src_dir.to_str().unwrap(), "file", "list", "."]);
    assert_eq!(list_c.status.code(), Some(0), "{}", stderr(&list_c));
    assert_eq!(stdout(&list_c), "src/bin.dat\nsrc/lib.rs\n");

    // `-R` from outside the repository resolves repo-relative paths cleanly.
    let outside_dir = ord.dir().join("outside-caller");
    fs::create_dir_all(&outside_dir).unwrap();
    let mut cmd_r = ord.command([
        "-R",
        ord.work().to_str().unwrap(),
        "file",
        "search",
        "-r",
        "@-",
        "target",
        "src",
    ]);
    cmd_r.current_dir(&outside_dir);
    let out_r = cmd_r.output().unwrap();
    assert_eq!(out_r.status.code(), Some(0), "{}", stderr(&out_r));
    assert_eq!(stdout(&out_r), "src/note.txt:1:alpha target\n");
}

#[test]
fn file_untrack_removes_ignored_entries_keeps_disk_and_is_undoable() {
    let ord = OrdHarness::new("file-untrack");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Create files and snapshot them via `ord status`.
    fs::write(ord.work().join(".env.local"), b"SECRET=123\n").unwrap();
    fs::write(ord.work().join("notes.txt"), b"keep me tracked\n").unwrap();
    fs::create_dir_all(ord.work().join("build/sub")).unwrap();
    fs::write(ord.work().join("build/a.o"), b"obj-a").unwrap();
    fs::write(ord.work().join("build/sub/b.o"), b"obj-b").unwrap();
    fs::create_dir_all(ord.work().join("partial")).unwrap();
    fs::write(ord.work().join("partial/drop.log"), b"drop").unwrap();
    fs::write(ord.work().join("partial/keep.log"), b"keep").unwrap();
    let status = ord.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", stderr(&status));
    let save = ord.run(["save", "-m", "initial tracked files"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Add ignore rules for `.env.local`, `build/`, and `partial/*.log` (except `keep.log`).
    fs::write(
        ord.work().join(".gitignore"),
        b".env.local\nbuild/\npartial/*.log\n!partial/keep.log\n",
    )
    .unwrap();
    let save_ignore = ord.run(["save", "-m", "add gitignore"]);
    assert_eq!(
        save_ignore.status.code(),
        Some(0),
        "{}",
        stderr(&save_ignore)
    );

    // Untracking a non-ignored file fails cleanly without mutating oplog or tree.
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let refuse = ord.run(["file", "untrack", "notes.txt"]);
    assert_eq!(refuse.status.code(), Some(1));
    let refuse_err = stderr(&refuse);
    assert!(refuse_err.contains("not ignored"), "{refuse_err}");
    assert!(refuse_err.contains("ignore rule"), "{refuse_err}");
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );

    // JSON error envelope for non-ignored file.
    let refuse_json = ord.run(["file", "untrack", "--json", "notes.txt"]);
    assert_eq!(refuse_json.status.code(), Some(1));
    assert!(stdout(&refuse_json).is_empty());
    let refuse_json_err = stderr(&refuse_json);
    assert!(
        refuse_json_err.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file untrack\",\"ok\":false,"
        ),
        "{refuse_json_err}"
    );
    assert!(
        refuse_json_err.contains("\"kind\":\"not_ignored\""),
        "{refuse_json_err}"
    );

    // Untracking a directory with a negated non-ignored descendant fails atomically.
    let refuse_dir = ord.run(["file", "untrack", "partial"]);
    assert_eq!(refuse_dir.status.code(), Some(1));
    assert!(stderr(&refuse_dir).contains("partial/keep.log"));
    let list_after_refuse = ord.run(["file", "list"]);
    assert!(stdout(&list_after_refuse).contains("partial/drop.log"));
    assert!(stdout(&list_after_refuse).contains("partial/keep.log"));

    // Untrack a single ignored file: removed from tree, disk bytes untouched, not re-tracked.
    let untrack_file = ord.run(["file", "untrack", ".env.local"]);
    assert_eq!(
        untrack_file.status.code(),
        Some(0),
        "{}",
        stderr(&untrack_file)
    );
    assert_eq!(stdout(&untrack_file), "untracked .env.local\n");
    assert_eq!(
        fs::read(ord.work().join(".env.local")).unwrap(),
        b"SECRET=123\n"
    );
    let list_after = ord.run(["file", "list"]);
    assert!(!stdout(&list_after).contains(".env.local"));
    // Subsequent `ord status` does not re-track `.env.local`.
    let status_after = ord.run(["status"]);
    assert_eq!(
        status_after.status.code(),
        Some(0),
        "{}",
        stderr(&status_after)
    );
    let list_after_status = ord.run(["file", "list"]);
    assert!(!stdout(&list_after_status).contains(".env.local"));

    // `ord log --ops` displays `untrack` and `ord verify` passes.
    let ops = ord.run(["log", "--ops"]);
    assert_eq!(ops.status.code(), Some(0), "{}", stderr(&ops));
    assert!(stdout(&ops).contains("untrack"), "{}", stdout(&ops));
    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", stderr(&verify));

    // `ord undo` restores `.env.local` in the working-copy tree.
    let undo = ord.run(["undo"]);
    assert_eq!(undo.status.code(), Some(0), "{}", stderr(&undo));
    let list_after_undo = ord.run(["file", "list"]);
    assert!(stdout(&list_after_undo).contains(".env.local"));
    assert_eq!(
        fs::read(ord.work().join(".env.local")).unwrap(),
        b"SECRET=123\n"
    );

    // Untrack a directory in `--json` mode: untracks all descendants, leaves disk untouched.
    let untrack_dir = ord.run(["file", "untrack", "--json", "build"]);
    assert_eq!(
        untrack_dir.status.code(),
        Some(0),
        "{}",
        stderr(&untrack_dir)
    );
    let untrack_json = stdout(&untrack_dir);
    assert!(
        untrack_json.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file untrack\",\"ok\":true,\"data\":{"
        ),
        "{untrack_json}"
    );
    assert!(
        untrack_json.contains("\"untracked\":[\"build/a.o\",\"build/sub/b.o\"]"),
        "{untrack_json}"
    );
    assert_eq!(fs::read(ord.work().join("build/a.o")).unwrap(), b"obj-a");
    assert_eq!(
        fs::read(ord.work().join("build/sub/b.o")).unwrap(),
        b"obj-b"
    );
    let list_no_build = ord.run(["file", "list"]);
    assert!(!stdout(&list_no_build).contains("build/"));
    let verify_final = ord.run(["verify"]);
    assert_eq!(
        verify_final.status.code(),
        Some(0),
        "{}",
        stderr(&verify_final)
    );
}

#[test]
fn file_check_ignore_reports_provenance_exit_codes_and_colocated_git_excludes() {
    let ord = OrdHarness::new("file-check-ignore");
    // Create a colocated Git repository with `.git/info/exclude` and custom `core.excludesFile`.
    let git_init = std::process::Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(ord.work())
        .output()
        .unwrap();
    assert!(git_init.status.success());
    let global_ignore = ord.dir().join("global.ignore");
    fs::write(&global_ignore, b"# global\n*.global\n").unwrap();
    let git_cfg = std::process::Command::new("git")
        .args([
            "config",
            "core.excludesFile",
            global_ignore.to_str().unwrap(),
        ])
        .current_dir(ord.work())
        .output()
        .unwrap();
    assert!(git_cfg.status.success());

    let init = ord.run(["init"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(
        ord.work().join(".gitignore"),
        b"# root rules\n*.log\nbuild/\n",
    )
    .unwrap();
    fs::create_dir_all(ord.work().join("sub")).unwrap();
    fs::write(ord.work().join("sub/.gitignore"), b"!keep.log\n").unwrap();
    fs::create_dir_all(ord.work().join("build")).unwrap();
    fs::write(ord.work().join("build/output.log"), b"log").unwrap();
    fs::create_dir_all(ord.work().join(".git/info")).unwrap();
    fs::write(ord.work().join(".git/info/exclude"), b"local.secret\n").unwrap();

    // Snapshot oplog bytes to verify `check-ignore` never mutates `.ord/oplog`.
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();

    // Exit code 1 with empty stderr when no input path is ignored.
    let none = ord.run(["file", "check-ignore", "notes.txt"]);
    assert_eq!(none.status.code(), Some(1));
    assert!(stdout(&none).is_empty());
    assert!(stderr(&none).is_empty());

    // Verbose + non-matching on a mix of ignored, negated, and unmatched paths.
    let verbose = ord.run([
        "file",
        "check-ignore",
        "-v",
        "-n",
        "app.log",
        "sub/keep.log",
        "build/output.log",
        "local.secret",
        "foo.global",
        "notes.txt",
    ]);
    assert_eq!(verbose.status.code(), Some(0), "{}", stderr(&verbose));
    let out = stdout(&verbose);
    let escaped_global_ignore = global_ignore.display().to_string().replace('\\', "\\\\");
    let expected = format!(
        ".gitignore:2:*.log\tapp.log\n\
         sub/.gitignore:1:!keep.log\tsub/keep.log\n\
         .gitignore:3:build/\tbuild/output.log\n\
         .git/info/exclude:1:local.secret\tlocal.secret\n\
         {escaped_global_ignore}:2:*.global\tfoo.global\n\
         ::\tnotes.txt\n",
    );
    assert_eq!(out, expected);

    // JSON output includes full per-path provenance and matched_ancestor.
    let json_out = ord.run([
        "file",
        "check-ignore",
        "--json",
        "build/output.log",
        "sub/keep.log",
        "notes.txt",
    ]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    let json_text = stdout(&json_out);
    assert!(
        json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file check-ignore\",\"ok\":true,\"data\":{\"any_ignored\":true,\"results\":["
        ),
        "{json_text}"
    );
    assert!(
        json_text.contains(
            "{\"path\":\"build/output.log\",\"ignored\":true,\"source\":\".gitignore\",\"line\":3,\"pattern\":\"build/\",\"negated\":false,\"matched_ancestor\":\"build\"}"
        ),
        "{json_text}"
    );
    assert!(
        json_text.contains(
            "{\"path\":\"sub/keep.log\",\"ignored\":false,\"source\":\"sub/.gitignore\",\"line\":1,\"pattern\":\"!keep.log\",\"negated\":true,\"matched_ancestor\":null}"
        ),
        "{json_text}"
    );
    assert!(
        json_text.contains(
            "{\"path\":\"notes.txt\",\"ignored\":false,\"source\":null,\"line\":null,\"pattern\":null,\"negated\":null,\"matched_ancestor\":null}"
        ),
        "{json_text}"
    );

    // Verify `check-ignore` left `.ord/oplog` completely untouched.
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );

    // In the same colocated repo, test `ord file untrack` on a tracked file ignored by `.git/info/exclude`.
    fs::write(ord.work().join("tracked.secret"), b"secret").unwrap();
    let st = ord.run(["status"]);
    assert_eq!(st.status.code(), Some(0), "{}", stderr(&st));
    fs::write(
        ord.work().join(".git/info/exclude"),
        b"local.secret\ntracked.secret\n",
    )
    .unwrap();
    let untrack = ord.run(["file", "untrack", "tracked.secret"]);
    assert_eq!(untrack.status.code(), Some(0), "{}", stderr(&untrack));
    assert_eq!(
        fs::read(ord.work().join("tracked.secret")).unwrap(),
        b"secret"
    );
    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", stderr(&verify));
}

#[test]
fn file_untrack_handles_case_insensitive_repo_resolution() {
    let ord = OrdHarness::new("file-untrack-ci");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Force case_insensitive = true in `.ord/config`.
    let cfg_path = ord.work().join(".ord/config");
    let cfg = fs::read_to_string(&cfg_path).unwrap();
    fs::write(
        &cfg_path,
        cfg.replace("case_insensitive = false", "case_insensitive = true"),
    )
    .unwrap();

    fs::write(ord.work().join("Secret.Env"), b"KEY=VAL\n").unwrap();
    let st = ord.run(["status"]);
    assert_eq!(st.status.code(), Some(0), "{}", stderr(&st));

    fs::write(ord.work().join(".gitignore"), b"Secret.Env\n").unwrap();
    // Pass lowercase spelling; should resolve to `Secret.Env` in the tree.
    let untrack = ord.run(["file", "untrack", "secret.env"]);
    assert_eq!(untrack.status.code(), Some(0), "{}", stderr(&untrack));
    assert_eq!(stdout(&untrack), "untracked Secret.Env\n");
    assert_eq!(
        fs::read(ord.work().join("Secret.Env")).unwrap(),
        b"KEY=VAL\n"
    );
}

#[test]
fn streaming_save_restore_show_and_search_preserve_chunked_files_and_json() {
    let ord = OrdHarness::new("streaming-chunked");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // >1 MiB binary file (with leading NUL byte) and >1 MiB text file.
    let mut bin_bytes = vec![0x5Au8; (1 << 20) + 128 * 1024];
    bin_bytes[0] = 0;
    bin_bytes[42] = 0xAA;
    *bin_bytes.last_mut().unwrap() = 0xEE;

    let mut text_bytes = Vec::new();
    for i in 0..70_000usize {
        if i == 50_000 {
            text_bytes.extend_from_slice(b"needle-across-chunk-boundary\r\n");
        } else {
            text_bytes.extend_from_slice(b"regular-text-line-0123456789\n");
        }
    }
    assert!(text_bytes.len() > (1 << 20));

    let bin_path = ord.work().join("large.bin");
    let text_path = ord.work().join("large.txt");
    fs::write(&bin_path, &bin_bytes).unwrap();
    fs::write(&text_path, &text_bytes).unwrap();

    let save = ord.run([
        "save",
        "--include",
        "large.bin",
        "large.txt",
        "-m",
        "add chunked files",
    ]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Remove and restore both chunked files.
    fs::remove_file(&bin_path).unwrap();
    fs::remove_file(&text_path).unwrap();
    let restore = ord.run(["restore", "large.bin", "large.txt"]);
    assert_eq!(restore.status.code(), Some(0), "{}", stderr(&restore));
    assert_eq!(fs::read(&bin_path).unwrap(), bin_bytes);
    assert_eq!(fs::read(&text_path).unwrap(), text_bytes);

    // `ord file show` streams exact raw bytes of the chunked binary file.
    let show = ord.run(["file", "show", "large.bin"]);
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    assert_eq!(show.stdout, bin_bytes);

    // `ord file search` skips the chunked binary file and matches across chunks in text + JSON.
    let search = ord.run(["file", "search", "-F", "needle-across-chunk-boundary"]);
    assert_eq!(search.status.code(), Some(0), "{}", stderr(&search));
    assert_eq!(
        stdout(&search),
        "large.txt:50001:needle-across-chunk-boundary\n"
    );

    let search_json = ord.run([
        "file",
        "search",
        "-F",
        "--json",
        "needle-across-chunk-boundary",
    ]);
    assert_eq!(
        search_json.status.code(),
        Some(0),
        "{}",
        stderr(&search_json)
    );
    let json_text = stdout(&search_json);
    assert!(
        json_text.contains(
            "\"matches\":[{\"path\":\"large.txt\",\"line_number\":50001,\"line\":\"needle-across-chunk-boundary\"}]"
        ),
        "{json_text}"
    );
}

#[test]
fn search_supports_word_boundaries_anchors_and_rejects_unsupported_escapes() {
    let mut b = Built::new_default("file-search-regex-hardening");
    let src = b.blob(b"fn main() {}\nfn domain() {}\nmain_helper();\n");
    let tree = b.tree(&[(b"main.rs", EntryKind::File, &src)]);
    let r1 = b.change_with_parents(ChangeId([40; 16]), &[], &tree, b"init", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);
    let sor = b.finish();

    let whole_word = sor.run(["file", "search", r"\bmain\b"]);
    assert_eq!(whole_word.status.code(), Some(0), "{}", stderr(&whole_word));
    assert_eq!(stdout(&whole_word), "main.rs:1:fn main() {}\n");

    let non_boundary = sor.run(["file", "search", r"\Bmain\b"]);
    assert_eq!(
        non_boundary.status.code(),
        Some(0),
        "{}",
        stderr(&non_boundary)
    );
    assert_eq!(stdout(&non_boundary), "main.rs:2:fn domain() {}\n");

    let anchored = sor.run(["file", "search", r"\Amain_helper\(\);\z"]);
    assert_eq!(anchored.status.code(), Some(0), "{}", stderr(&anchored));
    assert_eq!(stdout(&anchored), "main.rs:3:main_helper();\n");

    let bad_hex = sor.run(["file", "search", "--json", r"\x41"]);
    assert_eq!(bad_hex.status.code(), Some(1));
    assert!(stdout(&bad_hex).is_empty(), "{}", stdout(&bad_hex));
    assert!(
        stderr(&bad_hex).contains("\"kind\":\"invalid_pattern\""),
        "{}",
        stderr(&bad_hex)
    );

    let bad_unicode = sor.run(["file", "search", "--json", r"\p{L}"]);
    assert_eq!(bad_unicode.status.code(), Some(1));
    assert!(
        stderr(&bad_unicode).contains("\"kind\":\"invalid_pattern\""),
        "{}",
        stderr(&bad_unicode)
    );
}

#[test]
fn blame_rejects_binary_files_and_skips_binary_ancestors() {
    let mut b = Built::new_default("file-blame-binary");
    let png_blob = b.blob(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR");
    let bin_tree = b.tree(&[
        (b"logo.png", EntryKind::File, &png_blob),
        (b"switched.txt", EntryKind::File, &png_blob),
    ]);
    let r1 = b.change_with_parents(
        ChangeId([41; 16]),
        &[],
        &bin_tree,
        b"add binary",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &r1);

    let text_v2 = b.blob(b"first text line\n");
    let tree_v2 = b.tree(&[
        (b"logo.png", EntryKind::File, &png_blob),
        (b"switched.txt", EntryKind::File, &text_v2),
    ]);
    let r2 = b.change_with_parents(
        ChangeId([42; 16]),
        &[&r1],
        &tree_v2,
        b"replace with text",
        1_700_000_010_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    let text_v3 = b.blob(b"first text line\nsecond text line\n");
    let tree_v3 = b.tree(&[
        (b"logo.png", EntryKind::File, &png_blob),
        (b"switched.txt", EntryKind::File, &text_v3),
    ]);
    let r3 = b.change_with_parents(
        ChangeId([43; 16]),
        &[&r2],
        &tree_v3,
        b"append line",
        1_700_000_020_000,
    );
    b.record_wc(By::Other, op_type::SNAPSHOT, &r3);

    let sor = b.finish();

    let bin_err = sor.run(["blame", "logo.png"]);
    assert_eq!(bin_err.status.code(), Some(1));
    assert!(stdout(&bin_err).is_empty(), "{}", stdout(&bin_err));
    assert!(
        stderr(&bin_err).contains("binary file"),
        "{}",
        stderr(&bin_err)
    );

    let bin_json = sor.run(["blame", "--json", "logo.png"]);
    assert_eq!(bin_json.status.code(), Some(1));
    assert!(stdout(&bin_json).is_empty(), "{}", stdout(&bin_json));
    assert!(
        stderr(&bin_json).contains("\"kind\":\"binary_file\""),
        "{}",
        stderr(&bin_json)
    );

    // Replacing a binary ancestor with text attributes lines cleanly without diffing binary bytes.
    let switched = sor.run(["blame", "switched.txt"]);
    assert_eq!(switched.status.code(), Some(0), "{}", stderr(&switched));
    let switched_text = stdout(&switched);
    let lines: Vec<&str> = switched_text.lines().collect();
    assert_eq!(lines.len(), 2, "{switched_text}");
    assert!(lines[0].contains(&rev_prefix(&r2)), "{}", lines[0]);
    assert!(lines[1].contains(&rev_prefix(&r3)), "{}", lines[1]);
}

#[test]
fn blame_bridges_across_resolved_conflict_ancestors() {
    let mut b = Built::new_default("file-blame-conflict-bridge");
    let run = [0xef; 16];
    let agent = b.agent(run, b"conflict-agent");
    let you_key = b.you_prefix();
    let other_key = b.other_prefix();

    let base_blob = b.blob(b"shared header\n");
    let base_tree = b.tree(&[(b"app.rs", EntryKind::File, &base_blob)]);
    let r_base = b.change_with_parents(
        ChangeId([50; 16]),
        &[],
        &base_tree,
        b"base",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &r_base);

    let a_blob = b.blob(b"shared header\nfrom branch A\n");
    let a_tree = b.tree(&[(b"app.rs", EntryKind::File, &a_blob)]);
    let r_a = b.change_with_parents(
        ChangeId([51; 16]),
        &[&r_base],
        &a_tree,
        b"branch a",
        1_700_000_010_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r_a);

    let b_blob = b.blob(b"shared header\nfrom branch B\n");
    let b_tree = b.tree(&[(b"app.rs", EntryKind::File, &b_blob)]);
    let r_b = b.change_with_parents(
        ChangeId([52; 16]),
        &[&r_base],
        &b_tree,
        b"branch b",
        1_700_000_020_000,
    );
    b.record_wc(agent, op_type::SNAPSHOT, &r_b);

    let conflict_id = b.put(&Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, base_blob.clone()),
        current: ConflictSide::entry(EntryKind::File, a_blob.clone()),
        other: ConflictSide::entry(EntryKind::File, b_blob.clone()),
    });
    let conflict_tree = b.tree(&[(b"app.rs", EntryKind::Conflict, &conflict_id)]);
    let r_conflict = b.change_with_parents(
        ChangeId([53; 16]),
        &[&r_a, &r_b],
        &conflict_tree,
        b"conflicted merge",
        1_700_000_030_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r_conflict);

    let resolved_blob = b.blob(b"shared header\nfrom branch A\nfrom branch B\nresolved line\n");
    let resolved_tree = b.tree(&[(b"app.rs", EntryKind::File, &resolved_blob)]);
    let r_resolved = b.change_with_parents(
        ChangeId([54; 16]),
        &[&r_conflict],
        &resolved_tree,
        b"resolve conflict",
        1_700_000_040_000,
    );
    b.record_wc(By::Other, op_type::SNAPSHOT, &r_resolved);

    let sor = b.finish();
    let out = sor.run(["blame", "app.rs"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");

    assert!(lines[0].contains(&rev_prefix(&r_base)), "{}", lines[0]);
    assert!(lines[0].contains(&format!("you {you_key}")), "{}", lines[0]);
    assert!(lines[0].ends_with("1: shared header"), "{}", lines[0]);

    assert!(lines[1].contains(&rev_prefix(&r_a)), "{}", lines[1]);
    assert!(lines[1].contains(&format!("you {you_key}")), "{}", lines[1]);
    assert!(lines[1].ends_with("2: from branch A"), "{}", lines[1]);

    assert!(lines[2].contains(&rev_prefix(&r_b)), "{}", lines[2]);
    assert!(
        lines[2].contains("agent efefefef conflict-agent"),
        "{}",
        lines[2]
    );
    assert!(lines[2].ends_with("3: from branch B"), "{}", lines[2]);

    assert!(lines[3].contains(&rev_prefix(&r_resolved)), "{}", lines[3]);
    assert!(
        lines[3].contains(&format!("other device {other_key}")),
        "{}",
        lines[3]
    );
    assert!(lines[3].ends_with("4: resolved line"), "{}", lines[3]);
}

#[test]
fn conflicted_and_missing_paths_emit_actionable_diagnostics_across_file_commands() {
    let mut b = Built::new_default("file-conflict-and-missing-diagnostics");
    let base_blob = b.blob(b"base\n");
    let left_blob = b.blob(b"left target\n");
    let right_blob = b.blob(b"right target\n");
    let ok_blob = b.blob(b"clean target\n");

    let conflict_id = b.put(&Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, base_blob),
        current: ConflictSide::entry(EntryKind::File, left_blob),
        other: ConflictSide::entry(EntryKind::File, right_blob),
    });
    let tree = b.tree(&[
        (b"conflict.txt", EntryKind::Conflict, &conflict_id),
        (b"ok.txt", EntryKind::File, &ok_blob),
    ]);
    let r1 = b.change_with_parents(ChangeId([60; 16]), &[], &tree, b"init", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);
    let sor = b.finish();

    // `show` on conflicted path mentions conflict and resolve flags.
    let show_conflict = sor.run(["file", "show", "conflict.txt"]);
    assert_eq!(show_conflict.status.code(), Some(1));
    assert!(
        stderr(&show_conflict).contains("conflicted"),
        "{}",
        stderr(&show_conflict)
    );
    assert!(
        stderr(&show_conflict).contains("ord resolve --list"),
        "{}",
        stderr(&show_conflict)
    );
    assert!(
        stderr(&show_conflict).contains("ord resolve --extract"),
        "{}",
        stderr(&show_conflict)
    );

    // `annotate` / `blame` on conflicted path emits path_conflicted under --json.
    let annotate_conflict = sor.run(["file", "annotate", "conflict.txt"]);
    assert_eq!(annotate_conflict.status.code(), Some(1));
    assert!(
        stderr(&annotate_conflict).contains("ord resolve --extract"),
        "{}",
        stderr(&annotate_conflict)
    );

    let blame_conflict_json = sor.run(["blame", "--json", "conflict.txt"]);
    assert_eq!(blame_conflict_json.status.code(), Some(1));
    assert!(
        stderr(&blame_conflict_json).contains("\"kind\":\"path_conflicted\""),
        "{}",
        stderr(&blame_conflict_json)
    );

    // `list` marks conflicted entries in text and JSON.
    let list_text = sor.run(["file", "list"]);
    assert_eq!(list_text.status.code(), Some(0), "{}", stderr(&list_text));
    assert_eq!(stdout(&list_text), "conflict.txt (conflicted)\nok.txt\n");

    let list_json = sor.run(["file", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    let list_json_text = stdout(&list_json);
    assert!(
        list_json_text.contains("\"files\":[\"conflict.txt\",\"ok.txt\"]"),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"conflicted\":[\"conflict.txt\"]"),
        "{list_json_text}"
    );

    // `search` warns on stderr when skipping conflicted files.
    let search_out = sor.run(["file", "search", "target"]);
    assert_eq!(search_out.status.code(), Some(0), "{}", stderr(&search_out));
    assert_eq!(stdout(&search_out), "ok.txt:1:clean target\n");
    assert!(
        stderr(&search_out).contains("skipping conflicted path conflict.txt"),
        "{}",
        stderr(&search_out)
    );

    // `list` and `search` return PathNotFound on unmatched explicit path filters.
    let list_missing = sor.run(["file", "list", "--json", "does-not-exist.rs"]);
    assert_eq!(list_missing.status.code(), Some(1));
    assert!(
        stderr(&list_missing).contains("\"kind\":\"path_not_found\""),
        "{}",
        stderr(&list_missing)
    );

    let search_missing = sor.run(["file", "search", "--json", "target", "does-not-exist.rs"]);
    assert_eq!(search_missing.status.code(), Some(1));
    assert!(
        stderr(&search_missing).contains("\"kind\":\"path_not_found\""),
        "{}",
        stderr(&search_missing)
    );
}

#[test]
fn file_json_streaming_matches_dom_for_utf8_and_non_utf8_inputs() {
    use pqvcs_cli::display::escape;
    use pqvcs_cli::json::{self, Json};

    let mut b = Built::new_default("file-json-parity");
    let you_key = b.you_prefix();
    let signer = format!("you {you_key}");
    let change_id = ChangeId([42; 16]);
    let ts_ms = 1_700_000_000_000u64;

    let utf8_bytes = "match \"quoted\" \\path\t\x1b[31m☃日本語\nsecond line\n".as_bytes();
    let non_utf8_bytes = b"match \xff\xfe invalid\n";
    let utf8_blob = b.blob(utf8_bytes);
    let non_utf8_blob = b.blob(non_utf8_bytes);

    let root = b.tree(&[
        (b"bad-\xff.txt", EntryKind::File, &non_utf8_blob),
        (b"non_utf8.txt", EntryKind::File, &non_utf8_blob),
        (b"utf8.txt", EntryKind::File, &utf8_blob),
    ]);
    let rev = b.change_with_parents(change_id, &[], &root, b"parity", ts_ms);
    b.record_wc(By::You, op_type::INIT, &rev);
    let rev_hex = hex::encode(rev.digest());

    let ord = b.finish();

    // 1. `ord file list --json` matches exact DOM output for UTF-8 and non-UTF-8 paths.
    let list_out = ord.run(["file", "list", "--json"]);
    assert_eq!(list_out.status.code(), Some(0), "{}", stderr(&list_out));
    let expected_list = json::success(
        "file list",
        Json::Object(vec![
            ("revision", Json::text(&rev_hex)),
            (
                "files",
                Json::Array(vec![
                    Json::text(escape(b"bad-\xff.txt")),
                    Json::text("non_utf8.txt"),
                    Json::text("utf8.txt"),
                ]),
            ),
            ("conflicted", Json::Array(vec![])),
        ]),
    );
    assert_eq!(stdout(&list_out), expected_list);

    // 2. `ord file annotate --json` on UTF-8 file with quotes, escapes, control chars, and multi-byte UTF-8.
    let ann_utf8 = ord.run(["file", "annotate", "--json", "utf8.txt"]);
    assert_eq!(ann_utf8.status.code(), Some(0), "{}", stderr(&ann_utf8));
    let expected_ann_utf8 = json::success(
        "file annotate",
        Json::Object(vec![
            ("revision", Json::text(&rev_hex)),
            ("path", Json::text("utf8.txt")),
            (
                "lines",
                Json::Array(vec![
                    Json::Object(vec![
                        ("line_number", Json::Number(1)),
                        ("change_id", Json::text(change_id.render())),
                        ("revision", Json::text(&rev_hex)),
                        ("time", Json::Number(ts_ms)),
                        ("timestamp", Json::text("2023-11-14T22:13:20Z")),
                        ("signer", Json::text(&signer)),
                        (
                            "content",
                            Json::text("match \"quoted\" \\path\t\x1b[31m☃日本語"),
                        ),
                    ]),
                    Json::Object(vec![
                        ("line_number", Json::Number(2)),
                        ("change_id", Json::text(change_id.render())),
                        ("revision", Json::text(&rev_hex)),
                        ("time", Json::Number(ts_ms)),
                        ("timestamp", Json::text("2023-11-14T22:13:20Z")),
                        ("signer", Json::text(&signer)),
                        ("content", Json::text("second line")),
                    ]),
                ]),
            ),
        ]),
    );
    assert_eq!(stdout(&ann_utf8), expected_ann_utf8);

    // 3. `ord file annotate --json` on non-UTF-8 content.
    let ann_non_utf8 = ord.run(["file", "annotate", "--json", "non_utf8.txt"]);
    assert_eq!(
        ann_non_utf8.status.code(),
        Some(0),
        "{}",
        stderr(&ann_non_utf8)
    );
    let expected_ann_non_utf8 = json::success(
        "file annotate",
        Json::Object(vec![
            ("revision", Json::text(&rev_hex)),
            ("path", Json::text("non_utf8.txt")),
            (
                "lines",
                Json::Array(vec![Json::Object(vec![
                    ("line_number", Json::Number(1)),
                    ("change_id", Json::text(change_id.render())),
                    ("revision", Json::text(&rev_hex)),
                    ("time", Json::Number(ts_ms)),
                    ("timestamp", Json::text("2023-11-14T22:13:20Z")),
                    ("signer", Json::text(&signer)),
                    ("content", Json::text(escape(b"match \xff\xfe invalid"))),
                ])]),
            ),
        ]),
    );
    assert_eq!(stdout(&ann_non_utf8), expected_ann_non_utf8);

    // 4. `ord file search --json` on both UTF-8 and non-UTF-8 paths and lines.
    let search_out = ord.run(["file", "search", "-F", "--json", "match"]);
    assert_eq!(search_out.status.code(), Some(0), "{}", stderr(&search_out));
    let expected_search = json::success(
        "file search",
        Json::Object(vec![
            ("revision", Json::text(&rev_hex)),
            ("pattern", Json::text("match")),
            (
                "matches",
                Json::Array(vec![
                    Json::Object(vec![
                        ("path", Json::text(escape(b"bad-\xff.txt"))),
                        ("line_number", Json::Number(1)),
                        ("line", Json::text(escape(b"match \xff\xfe invalid"))),
                    ]),
                    Json::Object(vec![
                        ("path", Json::text("non_utf8.txt")),
                        ("line_number", Json::Number(1)),
                        ("line", Json::text(escape(b"match \xff\xfe invalid"))),
                    ]),
                    Json::Object(vec![
                        ("path", Json::text("utf8.txt")),
                        ("line_number", Json::Number(1)),
                        (
                            "line",
                            Json::text("match \"quoted\" \\path\t\x1b[31m☃日本語"),
                        ),
                    ]),
                ]),
            ),
            ("skipped_conflicted", Json::Array(vec![])),
        ]),
    );
    assert_eq!(stdout(&search_out), expected_search);
}
