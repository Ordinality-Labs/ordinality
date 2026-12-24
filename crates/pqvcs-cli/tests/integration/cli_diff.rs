//! Integration tests for top-level `ord diff`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pqvcs_kernel::history::{ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind};
use pqvcs_kernel::record::op_type;

use crate::common::fixture::{Built, By};
use crate::common::{stderr, stdout, OrdHarness};

/// Snapshots all file paths and contents under `dir` so read-only tests can
/// assert zero mutations.
fn snapshot_dir_bytes(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// Strips ANSI CSI SGR sequences (`\x1b[...m`).
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn diff_working_copy_modified_added_deleted_is_read_only() {
    let ord = OrdHarness::new("diff-wc-readonly");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("keep.txt"), b"one\ntwo\nthree\n").unwrap();
    fs::write(ord.work().join("remove.txt"), b"gone soon\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Unsaved working-copy edits: modify keep.txt, delete remove.txt, add added.txt.
    fs::write(ord.work().join("keep.txt"), b"one\ntwo edited\nthree\n").unwrap();
    fs::remove_file(ord.work().join("remove.txt")).unwrap();
    fs::write(ord.work().join("added.txt"), b"brand new\nsecond line\n").unwrap();

    let ord_before = snapshot_dir_bytes(&ord.work().join(".ord"));

    let diff = ord.run_in_process(["diff"]);
    assert_eq!(diff.status.code(), Some(0), "{}", stderr(&diff));
    let text = stdout(&diff);
    assert!(
        text.contains("diff --ord a/added.txt b/added.txt"),
        "{text}"
    );
    assert!(text.contains("new file mode 100644"), "{text}");
    assert!(text.contains("+++ b/added.txt"), "{text}");
    assert!(text.contains("+brand new"), "{text}");
    assert!(text.contains("diff --ord a/keep.txt b/keep.txt"), "{text}");
    assert!(text.contains("-two"), "{text}");
    assert!(text.contains("+two edited"), "{text}");
    assert!(
        text.contains("diff --ord a/remove.txt b/remove.txt"),
        "{text}"
    );
    assert!(text.contains("deleted file mode 100644"), "{text}");
    assert!(text.contains("--- a/remove.txt"), "{text}");
    assert!(text.contains("+++ /dev/null"), "{text}");
    assert!(text.contains("-gone soon"), "{text}");
    assert!(!diff.stdout.contains(&0x1b), "piped diff must have no ANSI");

    // Verify --stat output on the same unsaved working-copy edits.
    let stat = ord.run_in_process(["diff", "--stat"]);
    assert_eq!(stat.status.code(), Some(0), "{}", stderr(&stat));
    let stat_text = stdout(&stat);
    assert!(stat_text.contains("A added.txt  +2 -0"), "{stat_text}");
    assert!(stat_text.contains("M keep.txt  +1 -1"), "{stat_text}");
    assert!(stat_text.contains("D remove.txt  +0 -1"), "{stat_text}");
    assert!(
        stat_text.contains("3 files changed, 3 insertions(+), 2 deletions(-)"),
        "{stat_text}"
    );

    // Verify strict read-only invariant: `.ord/` is byte-for-byte unchanged.
    let ord_after = snapshot_dir_bytes(&ord.work().join(".ord"));
    assert_eq!(
        ord_before, ord_after,
        ".ord/ must not be mutated by ord diff"
    );
}

#[test]
fn diff_revisions_range_context_and_pathspecs() {
    let ord = OrdHarness::new("diff-rev-range-paths");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::create_dir_all(ord.work().join("src")).unwrap();
    fs::write(
        ord.work().join("src/lib.rs"),
        b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\n",
    )
    .unwrap();
    fs::write(ord.work().join("README.md"), b"hello\n").unwrap();
    let s1 = ord.run_in_process(["save", "-m", "rev1"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));

    fs::write(
        ord.work().join("src/lib.rs"),
        b"l1\nl2\nl3\nl4\nl5 changed\nl6\nl7\nl8\n",
    )
    .unwrap();
    fs::write(ord.work().join("README.md"), b"hello world\n").unwrap();
    let s2 = ord.run_in_process(["save", "-m", "rev2"]);
    assert_eq!(s2.status.code(), Some(0), "{}", stderr(&s2));

    // -r @- compares rev2 against rev1.
    let rev_diff = ord.run_in_process(["diff", "-r", "@-"]);
    assert_eq!(rev_diff.status.code(), Some(0), "{}", stderr(&rev_diff));
    let rev_text = stdout(&rev_diff);
    assert!(
        rev_text.contains("diff --ord a/README.md b/README.md"),
        "{rev_text}"
    );
    assert!(
        rev_text.contains("diff --ord a/src/lib.rs b/src/lib.rs"),
        "{rev_text}"
    );
    assert!(rev_text.contains("-l5"), "{rev_text}");
    assert!(rev_text.contains("+l5 changed"), "{rev_text}");
    // Default context = 3 includes l2..l4 and l6..l8.
    assert!(rev_text.contains(" l2"), "{rev_text}");
    assert!(rev_text.contains(" l8"), "{rev_text}");

    // -U 0 omits unchanged context lines.
    let zero_ctx = ord.run_in_process(["diff", "-r", "@-", "-U", "0", "src/lib.rs"]);
    assert_eq!(zero_ctx.status.code(), Some(0), "{}", stderr(&zero_ctx));
    let zero_text = stdout(&zero_ctx);
    assert!(!zero_text.contains("README.md"), "{zero_text}");
    assert!(!zero_text.contains(" l4"), "{zero_text}");
    assert!(!zero_text.contains(" l6"), "{zero_text}");
    assert!(zero_text.contains("-l5"), "{zero_text}");
    assert!(zero_text.contains("+l5 changed"), "{zero_text}");

    // --from @-- --to @- compares rev1 to rev2, filtered by directory `src`.
    let range_diff = ord.run_in_process(["diff", "--from", "@--", "--to", "@-", "src"]);
    assert_eq!(range_diff.status.code(), Some(0), "{}", stderr(&range_diff));
    let range_text = stdout(&range_diff);
    assert!(range_text.contains("src/lib.rs"), "{range_text}");
    assert!(!range_text.contains("README.md"), "{range_text}");

    // Relative path from a subdirectory via -C.
    let sub_diff = ord.run_in_process([
        "-C",
        ord.work().join("src").to_str().unwrap(),
        "diff",
        "-r",
        "@-",
        "lib.rs",
    ]);
    assert_eq!(sub_diff.status.code(), Some(0), "{}", stderr(&sub_diff));
    assert!(stdout(&sub_diff).contains("src/lib.rs"));
    assert!(!stdout(&sub_diff).contains("README.md"));

    // Unmatched path exits 0 with empty output.
    let unmatched = ord.run_in_process(["diff", "-r", "@-", "nonexistent.txt"]);
    assert_eq!(unmatched.status.code(), Some(0), "{}", stderr(&unmatched));
    assert!(stdout(&unmatched).is_empty());

    // Mutual exclusion between -r and --from / --to.
    let conflict = ord.run_in_process(["diff", "-r", "@-", "--from", "@--"]);
    assert_eq!(conflict.status.code(), Some(2));
}

#[test]
fn diff_json_envelope_and_parentless_root() {
    let ord = OrdHarness::new("diff-json-root");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Before first save, `@` has no parent: `from` must be null.
    fs::write(ord.work().join("first.txt"), b"hello\n").unwrap();
    let root_json = ord.run_in_process(["diff", "--json"]);
    assert_eq!(root_json.status.code(), Some(0), "{}", stderr(&root_json));
    assert!(!root_json.stdout.contains(&0x1b));
    let body = stdout(&root_json);
    assert!(body.contains("\"schema\":\"ordinality.cli.v1\""), "{body}");
    assert!(body.contains("\"command\":\"diff\""), "{body}");
    assert!(body.contains("\"ok\":true"), "{body}");
    assert!(body.contains("\"from\":null"), "{body}");
    assert!(body.contains("\"to\":\"sha384:"), "{body}");
    assert!(body.contains("\"path\":\"first.txt\""), "{body}");
    assert!(body.contains("\"change\":\"added\""), "{body}");
    assert!(
        body.contains("\"patch\":\"diff --ord a/first.txt"),
        "{body}"
    );
    assert!(
        body.contains("\"summary\":{\"files\":1,\"insertions\":1,\"deletions\":0}"),
        "{body}"
    );

    // `--stat --json` omits per-file `patch` field.
    let stat_json = ord.run_in_process(["diff", "--stat", "--json"]);
    assert_eq!(stat_json.status.code(), Some(0), "{}", stderr(&stat_json));
    let stat_body = stdout(&stat_json);
    assert!(!stat_body.contains("\"patch\":"), "{stat_body}");
    assert!(stat_body.contains("\"files\":1"), "{stat_body}");

    // Unknown revision with `--json` emits JSON error envelope on stderr.
    let bad = ord.run_in_process(["diff", "-r", "does-not-exist", "--json"]);
    assert_eq!(bad.status.code(), Some(1));
    let err = stderr(&bad);
    assert!(err.contains("\"schema\":\"ordinality.cli.v1\""), "{err}");
    assert!(err.contains("\"command\":\"diff\""), "{err}");
    assert!(err.contains("\"ok\":false"), "{err}");
}

#[test]
fn diff_handles_binary_modes_conflicts_and_escape_sequences() {
    let mut b = Built::new_default("diff-special-entries");

    let bin_before = b.blob(b"\x00\x01\x02binary-old\xff");
    let bin_after = b.blob(b"\x00\x01\x02binary-new\xfe");
    let script = b.blob(b"#!/bin/sh\necho hi\n");
    let ansi_before = b.blob(b"clean line\n");
    let ansi_after = b.blob(b"clean line\n\x1b[31minjected\x1b[0m\n");
    let normal = b.blob(b"base\n");

    let left = b.blob(b"left\n");
    let right = b.blob(b"right\n");
    let conflict_id = b.put(&Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, normal.clone()),
        current: ConflictSide::entry(EntryKind::File, left),
        other: ConflictSide::entry(EntryKind::File, right),
    });

    let t1 = b.tree(&[
        (b"ansi.txt", EntryKind::File, &ansi_before),
        (b"blob.bin", EntryKind::File, &bin_before),
        (b"conf.txt", EntryKind::File, &normal),
        (b"run.sh", EntryKind::File, &script),
    ]);
    let r1 = b.change_with_parents(ChangeId([1; 16]), &[], &t1, b"base", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let t2 = b.tree(&[
        (b"ansi.txt", EntryKind::File, &ansi_after),
        (b"blob.bin", EntryKind::File, &bin_after),
        (b"conf.txt", EntryKind::Conflict, &conflict_id),
        (b"run.sh", EntryKind::Executable, &script),
    ]);
    let r2 = b.change_with_parents(
        ChangeId([2; 16]),
        &[&r1],
        &t2,
        b"special edits",
        1_700_000_060_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    let r2_prefix = hex::encode(r2.digest())[..12].to_owned();
    let ord = b.finish();

    // Plain output: zero 0x1b bytes even though ansi.txt contains raw ESC bytes.
    let plain = ord.run_in_process(["--color=never", "diff", "-r", &r2_prefix]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    assert!(
        !plain.stdout.contains(&0x1b),
        "raw ESC byte leaked into plain diff output"
    );
    let plain_text = stdout(&plain);
    assert!(
        plain_text.contains("+\\x1b[31minjected\\x1b[0m"),
        "{plain_text}"
    );
    assert!(
        plain_text.contains("Binary files a/blob.bin and b/blob.bin differ"),
        "{plain_text}"
    );
    assert!(
        !plain_text.contains("binary-new"),
        "raw binary bytes must not appear in output"
    );
    assert!(plain_text.contains("old mode 100644"), "{plain_text}");
    assert!(plain_text.contains("new mode 100755"), "{plain_text}");
    assert!(
        plain_text.contains("conflict entry: file -> conflict"),
        "{plain_text}"
    );

    // Colored output emits ANSI SGR and strips back to the exact plain text.
    let colored = ord.run_in_process(["--color=always", "diff", "-r", &r2_prefix]);
    assert_eq!(colored.status.code(), Some(0), "{}", stderr(&colored));
    assert!(colored.stdout.contains(&0x1b));
    assert_eq!(strip_ansi(&stdout(&colored)), plain_text);

    // Stat output flags binary, mode change, and conflict.
    let stat = ord.run_in_process(["--color=never", "diff", "--stat", "-r", &r2_prefix]);
    assert_eq!(stat.status.code(), Some(0), "{}", stderr(&stat));
    let stat_text = stdout(&stat);
    assert!(stat_text.contains("M blob.bin  [binary]"), "{stat_text}");
    assert!(stat_text.contains("M conf.txt  [conflict]"), "{stat_text}");
    assert!(
        stat_text.contains("M run.sh  +0 -0 [mode 100644 -> 100755]"),
        "{stat_text}"
    );

    // JSON output has zero raw 0x1b bytes.
    let json_out = ord.run_in_process(["diff", "--json", "-r", &r2_prefix]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    assert!(!json_out.stdout.contains(&0x1b));
}

#[test]
fn diff_colocated_git_repo_is_read_only() {
    let ord = OrdHarness::new("diff-colocated-readonly");
    let init = ord.run_in_process(["init"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("app.txt"), b"v1\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::write(ord.work().join("app.txt"), b"v1\nv2\n").unwrap();
    let ord_before = snapshot_dir_bytes(&ord.work().join(".ord"));
    let git_before = snapshot_dir_bytes(&ord.work().join(".git"));

    let diff = ord.run_in_process(["diff"]);
    assert_eq!(diff.status.code(), Some(0), "{}", stderr(&diff));
    let text = stdout(&diff);
    assert!(text.contains("diff --ord a/app.txt b/app.txt"), "{text}");
    assert!(text.contains("+v2"), "{text}");

    assert_eq!(
        ord_before,
        snapshot_dir_bytes(&ord.work().join(".ord")),
        ".ord/ must not be mutated by ord diff"
    );
    assert_eq!(
        git_before,
        snapshot_dir_bytes(&ord.work().join(".git")),
        ".git/ must not be mutated by ord diff"
    );
}

#[cfg(unix)]
#[test]
fn diff_handles_symlinks() {
    use std::os::unix::fs::symlink;

    let ord = OrdHarness::new("diff-symlinks");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("target.txt"), b"v1\n").unwrap();
    symlink("target.txt", ord.work().join("link")).unwrap();
    let s1 = ord.run_in_process(["save", "-m", "add symlink"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));

    // Change symlink target in working copy.
    fs::remove_file(ord.work().join("link")).unwrap();
    symlink("other.txt", ord.work().join("link")).unwrap();

    let diff = ord.run_in_process(["diff"]);
    assert_eq!(diff.status.code(), Some(0), "{}", stderr(&diff));
    let text = stdout(&diff);
    assert!(
        text.contains("symlink changed: target.txt -> other.txt"),
        "{text}"
    );

    let stat = ord.run_in_process(["diff", "--stat"]);
    assert_eq!(stat.status.code(), Some(0), "{}", stderr(&stat));
    assert!(stdout(&stat).contains("M link  [symlink]"));
}

#[test]
fn diff_cannot_be_shadowed_by_user_alias() {
    let ord = OrdHarness::new("diff-builtin-alias");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let set_alias = ord.run_in_process(["config", "set", "alias.diff", "status"]);
    assert_ne!(set_alias.status.code(), Some(0));
}
