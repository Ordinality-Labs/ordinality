//! End-to-end CLI integration tests for `ord fix` and layered formatter
//! preferences (`fix.tool.<name>.*`, `fix.default_revset`).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::Path;
use std::process::Command;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::Repo;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::history::{Change, EntryKind, Tree};
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::{
    current_view, init_repo_with_snapshot as init_repo, inspect, load as get, ok_output as ok,
    op_types, read_work, stderr, stdout, write_work as write, OrdHarness,
};

const FROZEN_MAX_OP_TYPE: u64 = 27;

fn current_change(repo: &Repo, idx: &OpIndex) -> Change {
    get(repo, &current_view(repo, idx).working_copy)
}

fn read_tree_file(repo: &Repo, root: &pqvcs_kernel::hash::ObjectId, path: &str) -> Vec<u8> {
    let mut tree_id = root.clone();
    let mut parts = path.split('/');
    let mut part = parts.next().unwrap();
    loop {
        let tree: Tree = get(repo, &tree_id);
        let entry = tree
            .get(part.as_bytes())
            .unwrap_or_else(|| panic!("missing path {path} in tree"));
        if let Some(next) = parts.next() {
            assert_eq!(entry.kind, EntryKind::Directory);
            tree_id = entry.target.clone();
            part = next;
        } else {
            return read_file(repo.store(), &entry.target).unwrap();
        }
    }
}

fn count_files_recursively(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    let mut count = 0usize;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            count += count_files_recursively(&path);
        } else {
            count += 1;
        }
    }
    count
}

fn op_count(ord: &OrdHarness) -> usize {
    inspect(ord, |_, idx| idx.ops().len())
}

fn assert_all_ops_frozen(ord: &OrdHarness) {
    for op in op_types(ord) {
        assert!(
            op <= FROZEN_MAX_OP_TYPE,
            "unexpected non-frozen op_type {op} (must be <= {FROZEN_MAX_OP_TYPE})"
        );
    }
}

fn upper_formatter_cmd() -> &'static str {
    #[cfg(unix)]
    {
        "tr a-z A-Z"
    }
    #[cfg(windows)]
    {
        "python -c \"import sys; sys.stdout.buffer.write(sys.stdin.buffer.read().upper())\""
    }
}

#[test]
fn fix_config_set_persists_layered_formatter_preferences() {
    let ord = OrdHarness::shared("fix-config-layered");
    init_repo(&ord);

    ok(ord.run_in_process([
        "config",
        "set",
        "--global",
        "fix.tool.rustfmt.command",
        "rustfmt --edition 2021",
    ]));
    ok(ord.run_in_process([
        "config",
        "set",
        "--global",
        "fix.tool.rustfmt.patterns",
        "**/*.rs",
    ]));
    ok(ord.run_in_process([
        "config",
        "set",
        "--local",
        "fix.tool.rustfmt.enabled",
        "true",
    ]));
    ok(ord.run_in_process([
        "config",
        "set",
        "--local",
        "fix.default_revset",
        "mutable() & ancestors(@)",
    ]));

    let cmd_out = stdout(&ok(ord.run_in_process([
        "config",
        "get",
        "fix.tool.rustfmt.command",
    ])));
    assert_eq!(cmd_out.trim(), "rustfmt --edition 2021");

    let pat_out = stdout(&ok(ord.run_in_process([
        "config",
        "get",
        "fix.tool.rustfmt.patterns",
    ])));
    assert_eq!(pat_out.trim(), "**/*.rs");

    let enabled_out = stdout(&ok(ord.run_in_process([
        "config",
        "get",
        "fix.tool.rustfmt.enabled",
    ])));
    assert_eq!(enabled_out.trim(), "true");

    let revset_out = stdout(&ok(ord.run_in_process([
        "config",
        "get",
        "fix.default_revset",
    ])));
    assert_eq!(revset_out.trim(), "mutable() & ancestors(@)");
}

#[test]
fn fix_formats_stack_caches_identical_blobs_preserves_change_ids_undoes_and_verifies() {
    let ord = OrdHarness::shared("fix-stack-undo-verify");
    init_repo(&ord);

    // Base commit on main (immutable via trunk() and tag v1).
    write(&ord, "base.rs", b"fn base() {}\n");
    ok(ord.run_in_process(["save", "-m", "base"]));
    let base_rev = inspect(&ord, |repo, idx| {
        current_change(repo, idx).parents[0].clone()
    });
    ok(ord.run_in_process(["tag", "set", "v1", "-r", &base_rev.render()]));

    // Branch off main onto a mutable feature stack.
    ok(ord.run_in_process(["branch", "create", "feature"]));
    ok(ord.run_in_process(["switch", "feature"]));

    // Commit A: modifies a.rs and notes.md.
    write(&ord, "a.rs", b"fn shared() {}\n");
    write(&ord, "notes.md", b"untouched markdown\n");
    ok(ord.run_in_process(["save", "-m", "commit A"]));
    let (rev_a, change_id_a) = inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let id = wc.parents[0].clone();
        let ch: Change = get(repo, &id);
        (id, ch.id)
    });

    // Commit B: modifies b.rs with the EXACT same blob content as a.rs
    // (exercises content-addressed cache hit across revisions).
    write(&ord, "b.rs", b"fn shared() {}\n");
    ok(ord.run_in_process(["save", "-m", "commit B"]));
    let (rev_b, change_id_b) = inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let id = wc.parents[0].clone();
        let ch: Change = get(repo, &id);
        (id, ch.id)
    });

    // Working copy @: modifies c.rs.
    write(&ord, "c.rs", b"fn tip() {}\n");
    ok(ord.run_in_process(["status"]));
    let (rev_wc_before, change_id_wc) = inspect(&ord, |repo, idx| {
        let wc_id = current_view(repo, idx).working_copy;
        let wc: Change = get(repo, &wc_id);
        (wc_id, wc.id)
    });

    // Configure formatter for **/*.rs.
    ok(ord.run_in_process([
        "config",
        "set",
        "fix.tool.upper.command",
        upper_formatter_cmd(),
    ]));
    ok(ord.run_in_process(["config", "set", "fix.tool.upper.patterns", "**/*.rs"]));

    // 1. Dry-run (plain and JSON) leaves oplog, objects, and working copy untouched.
    let ops_before_dry = op_count(&ord);
    let objects_before_dry = count_files_recursively(&ord.work().join(".ord").join("objects"));

    let dry_plain = ok(ord.run_in_process(["fix", "-s", &rev_a.render(), "--dry-run"]));
    assert!(stdout(&dry_plain).contains("would fix"));

    let dry_json_out =
        ok(ord.run_in_process(["fix", "-s", &rev_a.render(), "--dry-run", "--json"]));
    let dry_json = stdout(&dry_json_out);
    assert!(
        dry_json.contains("\"schema\":\"ordinality.cli.v1\""),
        "{dry_json}"
    );
    assert!(dry_json.contains("\"ok\":true"), "{dry_json}");
    assert!(
        dry_json.contains("\"schema\":\"pqvcs/fix/v1\""),
        "{dry_json}"
    );
    assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
    assert!(dry_json.contains("\"op_id\":null"), "{dry_json}");
    assert!(
        dry_json.contains("\"formatted_file_count\":3"),
        "{dry_json}"
    );
    assert!(dry_json.contains("\"rewritten_count\":3"), "{dry_json}");
    // a.rs and b.rs have identical bytes => 2 invocations + 1 cache hit!
    assert!(dry_json.contains("\"tool_invocations\":2"), "{dry_json}");
    assert!(dry_json.contains("\"cache_hits\":1"), "{dry_json}");
    assert!(dry_json.contains("\"new_revision\":null"), "{dry_json}");

    assert_eq!(op_count(&ord), ops_before_dry);
    assert_eq!(
        count_files_recursively(&ord.work().join(".ord").join("objects")),
        objects_before_dry
    );
    assert_eq!(read_work(&ord, "a.rs"), b"fn shared() {}\n");
    assert_eq!(read_work(&ord, "b.rs"), b"fn shared() {}\n");
    assert_eq!(read_work(&ord, "c.rs"), b"fn tip() {}\n");

    // 2. Real fix -s <rev_a> --json formats A, B, and @ in one op_type::REBASE op.
    let fix_out = ok(ord.run_in_process(["fix", "-s", &rev_a.render(), "--json"]));
    let fix_json = stdout(&fix_out);
    assert!(fix_json.contains("\"ok\":true"), "{fix_json}");
    assert!(
        fix_json.contains("\"schema\":\"pqvcs/fix/v1\""),
        "{fix_json}"
    );
    assert!(fix_json.contains("\"dry_run\":false"), "{fix_json}");
    assert!(fix_json.contains("\"noop\":false"), "{fix_json}");
    assert!(!fix_json.contains("\"op_id\":null"), "{fix_json}");
    assert!(fix_json.contains("\"tool_invocations\":2"), "{fix_json}");
    assert!(fix_json.contains("\"cache_hits\":1"), "{fix_json}");
    assert!(fix_json.contains("\"rewritten_count\":3"), "{fix_json}");

    // Latest op is REBASE and all op codes stay within the frozen M8 1.0 set.
    assert_eq!(op_types(&ord).last().copied(), Some(op_type::REBASE));
    assert_all_ops_frozen(&ord);

    // Working copy has formatted files, while non-matching notes.md and base.rs stay untouched.
    assert_eq!(read_work(&ord, "base.rs"), b"fn base() {}\n");
    assert_eq!(read_work(&ord, "a.rs"), b"FN SHARED() {}\n");
    assert_eq!(read_work(&ord, "b.rs"), b"FN SHARED() {}\n");
    assert_eq!(read_work(&ord, "c.rs"), b"FN TIP() {}\n");
    assert_eq!(read_work(&ord, "notes.md"), b"untouched markdown\n");

    // Verify Change.id preservation and predecessors linking across all 3 rewritten revisions.
    inspect(&ord, |repo, idx| {
        let new_wc_id = current_view(repo, idx).working_copy;
        let new_wc: Change = get(repo, &new_wc_id);
        assert_eq!(new_wc.id, change_id_wc);
        assert_eq!(new_wc.predecessors, vec![rev_wc_before.clone()]);

        let new_b_id = new_wc.parents[0].clone();
        let new_b: Change = get(repo, &new_b_id);
        assert_eq!(new_b.id, change_id_b);
        assert_eq!(new_b.predecessors, vec![rev_b.clone()]);
        assert_eq!(
            read_tree_file(repo, &new_b.tree, "b.rs"),
            b"FN SHARED() {}\n"
        );

        let new_a_id = new_b.parents[0].clone();
        let new_a: Change = get(repo, &new_a_id);
        assert_eq!(new_a.id, change_id_a);
        assert_eq!(new_a.predecessors, vec![rev_a.clone()]);
        assert_eq!(
            read_tree_file(repo, &new_a.tree, "a.rs"),
            b"FN SHARED() {}\n"
        );
    });

    // Offline verify succeeds.
    ok(ord.run_in_process(["verify"]));

    // 3. One `ord undo` reverses the entire rewrite and restores working-copy files.
    ok(ord.run_in_process(["undo"]));
    assert_eq!(read_work(&ord, "a.rs"), b"fn shared() {}\n");
    assert_eq!(read_work(&ord, "b.rs"), b"fn shared() {}\n");
    assert_eq!(read_work(&ord, "c.rs"), b"fn tip() {}\n");
    inspect(&ord, |repo, idx| {
        assert_eq!(current_view(repo, idx).working_copy, rev_wc_before);
    });
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn fix_refuses_immutable_revisions_without_recording_op() {
    let ord = OrdHarness::shared("fix-immutable-refuse");
    init_repo(&ord);

    write(&ord, "lib.rs", b"fn lib() {}\n");
    ok(ord.run_in_process(["save", "-m", "released"]));
    let immutable_rev = inspect(&ord, |repo, idx| {
        current_change(repo, idx).parents[0].clone()
    });
    ok(ord.run_in_process(["tag", "set", "release-1", "-r", &immutable_rev.render()]));

    ok(ord.run_in_process([
        "config",
        "set",
        "fix.tool.upper.command",
        upper_formatter_cmd(),
    ]));
    ok(ord.run_in_process(["config", "set", "fix.tool.upper.patterns", "**/*.rs"]));

    let ops_before = op_count(&ord);
    let out = ord.run_in_process(["fix", "-s", &immutable_rev.render()]);
    assert!(
        !out.status.success(),
        "expected immutable revision to be refused"
    );
    assert!(
        stderr(&out).contains("immutable"),
        "expected clear immutable error, got: {}",
        stderr(&out)
    );
    assert_eq!(op_count(&ord), ops_before);
}

#[cfg(unix)]
#[test]
fn fix_handles_tool_errors_and_skips_binary_and_symlinks() {
    let ord = OrdHarness::shared("fix-errors-binary-symlink");
    init_repo(&ord);

    write(&ord, "good.rs", b"fn good() {}\n");
    write(&ord, "broken.rs", b"SYNTAX_ERROR\n");
    write(&ord, "bin.rs", b"fn\0binary\n");
    std::os::unix::fs::symlink("good.rs", ord.work().join("link.rs")).unwrap();
    ok(ord.run_in_process(["status"]));

    // Formatter fails with exit 1 and stderr on SYNTAX_ERROR, uppercases everything else.
    ok(ord.run_in_process([
        "config",
        "set",
        "fix.tool.checkfmt.command",
        "sh -c 'input=$(cat); if echo \"$input\" | grep -q SYNTAX_ERROR; then echo \"parse error\" >&2; exit 1; fi; printf \"%s\\n\" \"$input\" | tr a-z A-Z'",
    ]));
    ok(ord.run_in_process(["config", "set", "fix.tool.checkfmt.patterns", "**/*.rs"]));

    let out = ok(ord.run_in_process(["fix", "-r", "@", "--json"]));
    let json = stdout(&out);
    assert!(json.contains("\"ok\":true"), "{json}");
    assert!(json.contains("\"formatted_file_count\":1"), "{json}");
    assert!(json.contains("\"error_count\":1"), "{json}");
    assert!(json.contains("\"path\":\"broken.rs\""), "{json}");
    assert!(json.contains("\"exit_code\":1"), "{json}");
    assert!(json.contains("parse error"), "{json}");

    assert_eq!(read_work(&ord, "good.rs"), b"FN GOOD() {}\n");
    assert_eq!(read_work(&ord, "broken.rs"), b"SYNTAX_ERROR\n");
    assert_eq!(read_work(&ord, "bin.rs"), b"fn\0binary\n");
    assert!(ord
        .work()
        .join("link.rs")
        .symlink_metadata()
        .unwrap()
        .file_type()
        .is_symlink());
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn fix_include_unchanged_files_and_tool_filter() {
    let ord = OrdHarness::shared("fix-include-unchanged-tool");
    init_repo(&ord);

    write(&ord, "old.rs", b"fn old() {}\n");
    ok(ord.run_in_process(["save", "-m", "commit 1"]));
    write(&ord, "new.txt", b"hello\n");
    ok(ord.run_in_process(["status"]));

    ok(ord.run_in_process([
        "config",
        "set",
        "fix.tool.rsfmt.command",
        upper_formatter_cmd(),
    ]));
    ok(ord.run_in_process(["config", "set", "fix.tool.rsfmt.patterns", "**/*.rs"]));
    ok(ord.run_in_process([
        "config",
        "set",
        "fix.tool.txtfmt.command",
        upper_formatter_cmd(),
    ]));
    ok(ord.run_in_process(["config", "set", "fix.tool.txtfmt.patterns", "**/*.txt"]));

    // Without --include-unchanged-files and with --tool rsfmt on @, old.rs is unchanged so noop.
    let noop_out = ok(ord.run_in_process(["fix", "-r", "@", "--tool", "rsfmt", "--json"]));
    let noop_json = stdout(&noop_out);
    assert!(noop_json.contains("\"noop\":true"), "{noop_json}");
    assert_eq!(read_work(&ord, "old.rs"), b"fn old() {}\n");
    assert_eq!(read_work(&ord, "new.txt"), b"hello\n");

    // With --include-unchanged-files and --tool rsfmt on @, old.rs is formatted while new.txt stays lowercase.
    let fmt_out = ok(ord.run_in_process([
        "fix",
        "-r",
        "@",
        "--include-unchanged-files",
        "--tool",
        "rsfmt",
        "--json",
    ]));
    let fmt_json = stdout(&fmt_out);
    assert!(fmt_json.contains("\"noop\":false"), "{fmt_json}");
    assert!(
        fmt_json.contains("\"formatted_file_count\":1"),
        "{fmt_json}"
    );
    assert_eq!(read_work(&ord, "old.rs"), b"FN OLD() {}\n");
    assert_eq!(read_work(&ord, "new.txt"), b"hello\n");
}

#[test]
fn fix_colocated_git_syncs_refs_and_passes_verify() {
    let ord = OrdHarness::shared("fix-colocated-git");
    // Default `ord init` creates a colocated Git repository.
    ok(ord.run_in_process(["init"]));

    write(&ord, "main.rs", b"fn main() {}\n");
    ok(ord.run_in_process(["save", "-m", "initial"]));

    // Create a feature branch above main so feature commits are mutable.
    ok(ord.run_in_process(["branch", "create", "feature"]));
    ok(ord.run_in_process(["switch", "feature"]));

    write(&ord, "feat.rs", b"fn feat() {}\n");
    ok(ord.run_in_process(["save", "-m", "add feat"]));
    let feat_rev = inspect(&ord, |repo, idx| {
        current_change(repo, idx).parents[0].clone()
    });

    ok(ord.run_in_process([
        "config",
        "set",
        "fix.tool.upper.command",
        upper_formatter_cmd(),
    ]));
    ok(ord.run_in_process(["config", "set", "fix.tool.upper.patterns", "**/*.rs"]));

    ok(ord.run_in_process(["fix", "-s", &feat_rev.render()]));
    assert_eq!(read_work(&ord, "feat.rs"), b"FN FEAT() {}\n");
    ok(ord.run_in_process(["verify"]));

    // Check colocated Git commit on branch `feature` has the formatted file.
    let git_show = Command::new("git")
        .args(["show", "feature:feat.rs"])
        .current_dir(ord.work())
        .output()
        .expect("git show");
    assert!(git_show.status.success(), "git show failed");
    assert_eq!(git_show.stdout, b"FN FEAT() {}\n");

    // Undo restores both working copy and colocated Git ref.
    ok(ord.run_in_process(["undo"]));
    assert_eq!(read_work(&ord, "feat.rs"), b"fn feat() {}\n");
    ok(ord.run_in_process(["verify"]));
}

#[cfg(unix)]
#[test]
fn fix_normalizes_leading_hyphen_path_placeholder() {
    let ord = OrdHarness::shared("fix-leading-hyphen-placeholder");
    init_repo(&ord);

    write(&ord, "--inert-flag-test.txt", b"hello\n");
    ok(ord.run_in_process(["save", "-m", "add leading-dash file"]));

    let probe_log = ord.work().parent().unwrap().join("probe-argv.txt");
    let probe_cmd = format!(
        "sh -c 'printf \"%s\\n\" \"$1\" > \"{}\"; cat' _ $path",
        probe_log.display()
    );
    ok(ord.run_in_process([
        "config",
        "set",
        "--global",
        "fix.tool.probe.command",
        &probe_cmd,
    ]));
    ok(ord.run_in_process([
        "config",
        "set",
        "--global",
        "fix.tool.probe.patterns",
        "*.txt",
    ]));

    ok(ord.run_in_process(["fix", "--dry-run", "--include-unchanged-files"]));
    let recorded = fs::read_to_string(&probe_log).expect("probe log should be written");
    assert_eq!(recorded.trim(), "./--inert-flag-test.txt");
}

#[test]
fn fix_runs_repo_relative_formatter_from_subdirectory() {
    let ord = OrdHarness::shared_executable("fix-subdir-relative");
    init_repo(&ord);

    let scripts_dir = ord.work().join("scripts");
    let subdir = ord.work().join("sub").join("nested");
    fs::create_dir_all(&scripts_dir).unwrap();
    fs::create_dir_all(&subdir).unwrap();

    #[cfg(unix)]
    let formatter_cmd = {
        use std::os::unix::fs::PermissionsExt;
        let script = scripts_dir.join("fmt.sh");
        fs::write(&script, "#!/bin/sh\nexec tr a-z A-Z\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        "./scripts/fmt.sh"
    };
    #[cfg(windows)]
    let formatter_cmd = {
        let script = scripts_dir.join("fmt.ps1");
        fs::write(
            &script,
            "$text = [Console]::In.ReadToEnd()\r\n[Console]::Out.Write($text.ToUpperInvariant())\r\n",
        )
        .unwrap();
        "./scripts/fmt.ps1"
    };

    write(&ord, "sub/nested/lib.rs", b"fn nested() {}\n");
    ok(ord.run_in_process(["status"]));

    ok(ord.run_in_process(["config", "set", "fix.tool.localfmt.command", formatter_cmd]));
    ok(ord.run_in_process(["config", "set", "fix.tool.localfmt.patterns", "**/*.rs"]));

    let out = ok(ord.run_in_process_in(&subdir, ["fix", "-r", "@", "--json"]));
    let json = stdout(&out);
    assert!(json.contains("\"ok\":true"), "{json}");
    assert!(json.contains("\"formatted_file_count\":1"), "{json}");
    assert!(json.contains("\"error_count\":0"), "{json}");

    assert_eq!(read_work(&ord, "sub/nested/lib.rs"), b"FN NESTED() {}\n");
    ok(ord.run_in_process(["verify"]));
}

#[cfg(windows)]
#[test]
fn fix_runs_windows_cmd_shim_and_ps1_formatters() {
    let ord = OrdHarness::shared_executable("fix-windows-cmd-ps1");
    init_repo(&ord);

    let bin = ord.dir().join("bin");
    let scripts_dir = ord.work().join("scripts");
    let subdir = ord.work().join("sub");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&scripts_dir).unwrap();
    fs::create_dir_all(&subdir).unwrap();

    // Extensionless POSIX sibling verifies PATHEXT selects `myfmt.cmd`.
    fs::write(bin.join("myfmt"), "#!/bin/sh\nexit 1\n").unwrap();
    fs::write(
        bin.join("myfmt.cmd"),
        "@echo off\r\necho formatted-by-cmd\r\nfindstr \"^\"\r\n",
    )
    .unwrap();
    fs::write(
        scripts_dir.join("psfmt.ps1"),
        "$text = [Console]::In.ReadToEnd()\r\n[Console]::Out.Write($text.ToUpperInvariant())\r\n",
    )
    .unwrap();

    write(&ord, "a.txt", b"hello\r\n");
    write(&ord, "sub/b.rs", b"fn win() {}\n");
    ok(ord.run_in_process(["status"]));

    ok(ord.run_in_process(["config", "set", "fix.tool.cmdfmt.command", "myfmt"]));
    ok(ord.run_in_process(["config", "set", "fix.tool.cmdfmt.patterns", "**/*.txt"]));
    ok(ord.run_in_process([
        "config",
        "set",
        "fix.tool.psfmt.command",
        "./scripts/psfmt.ps1",
    ]));
    ok(ord.run_in_process(["config", "set", "fix.tool.psfmt.patterns", "**/*.rs"]));

    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let mut entries = vec![bin];
    entries.extend(std::env::split_paths(&existing_path));
    let joined_path = std::env::join_paths(entries).unwrap();

    let out = ok(ord.run_in_process_with_env(
        &subdir,
        ["fix", "-r", "@", "--json"],
        &[
            ("PATH", Some(joined_path.as_os_str())),
            ("PATHEXT", Some(std::ffi::OsStr::new(".CMD;.BAT;.EXE"))),
        ],
    ));
    let json = stdout(&out);
    assert!(json.contains("\"ok\":true"), "{json}");
    assert!(json.contains("\"formatted_file_count\":2"), "{json}");
    assert!(json.contains("\"error_count\":0"), "{json}");

    let txt = String::from_utf8(read_work(&ord, "a.txt")).unwrap();
    assert!(
        txt.contains("formatted-by-cmd"),
        "unexpected a.txt: {txt:?}"
    );
    assert!(txt.contains("hello"), "unexpected a.txt: {txt:?}");
    assert_eq!(read_work(&ord, "sub/b.rs"), b"FN WIN() {}\n");
    ok(ord.run_in_process(["verify"]));
}
