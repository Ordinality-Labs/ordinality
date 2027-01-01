//! Integration tests for `ord clean` directory sizing, totals, and styled output.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::fs;

use pqvcs_cli::term::strip_ansi;
use pqvcs_cli_test_support::{stderr, stdout};

use crate::cli_clean::{init_no_git, set_max_new_file_size};

#[test]
fn clean_reports_directory_sizes_totals_and_styled_human_output() {
    let ord = init_no_git("clean-dir-sizes-and-styling");
    set_max_new_file_size(&ord.work(), 15);

    fs::write(ord.work().join(".gitignore"), "*.log\nbuild/\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Empty state plain vs colored parity.
    let empty_plain = ord.run_in_process(["--color", "never", "clean"]);
    let empty_colored = ord.run_in_process(["--color", "always", "clean"]);
    assert_eq!(
        empty_plain.status.code(),
        Some(0),
        "{}",
        stderr(&empty_plain)
    );
    assert_eq!(
        empty_colored.status.code(),
        Some(0),
        "{}",
        stderr(&empty_colored)
    );
    let empty_p = stdout(&empty_plain);
    let empty_c = stdout(&empty_colored);
    assert_eq!(empty_p, "nothing to clean\n");
    assert!(!empty_p.contains('\x1b'), "{empty_p}");
    assert!(empty_c.contains("\x1b["), "{empty_c}");
    assert_eq!(strip_ansi(&empty_c), empty_p);

    // Populate ignored nested directory (1024 + 512 = 1536 bytes), ignored file (4 bytes),
    // and oversized file (20 bytes). Total = 1560 bytes.
    fs::create_dir_all(ord.work().join("build/nested")).unwrap();
    fs::write(ord.work().join("build/a.bin"), vec![b'a'; 1024]).unwrap();
    fs::write(ord.work().join("build/nested/b.bin"), vec![b'b'; 512]).unwrap();
    fs::write(ord.work().join("debug.log"), "log\n").unwrap();
    fs::write(ord.work().join("big.bin"), b"0123456789abcdefghij").unwrap();

    // JSON dry-run reports accurate directory `bytes` and aggregate `total_bytes` with zero ANSI.
    let dry_json = ord.run_in_process(["--color", "always", "clean", "--json"]);
    assert_eq!(dry_json.status.code(), Some(0), "{}", stderr(&dry_json));
    let dj = stdout(&dry_json);
    assert!(!dj.contains('\x1b'), "JSON must never contain ANSI: {dj}");
    assert!(dj.contains("\"dry_run\":true"), "{dj}");
    assert!(dj.contains("\"removed\":0"), "{dj}");
    assert!(dj.contains("\"total_bytes\":1560"), "{dj}");
    assert!(
        dj.contains(
            "{\"path\":\"build\",\"kind\":\"directory\",\"reason\":\"ignored\",\"bytes\":1536}"
        ),
        "{dj}"
    );
    assert!(
        dj.contains(
            "{\"path\":\"big.bin\",\"kind\":\"file\",\"reason\":\"too_large\",\"bytes\":20}"
        ),
        "{dj}"
    );
    assert!(
        dj.contains(
            "{\"path\":\"debug.log\",\"kind\":\"file\",\"reason\":\"ignored\",\"bytes\":4}"
        ),
        "{dj}"
    );

    // Human dry-run shows per-entry sizes, reclaimable total, and strip_ansi parity.
    let dry_plain = ord.run_in_process(["--color", "never", "clean"]);
    let dry_colored = ord.run_in_process(["--color", "always", "clean"]);
    assert_eq!(dry_plain.status.code(), Some(0), "{}", stderr(&dry_plain));
    assert_eq!(
        dry_colored.status.code(),
        Some(0),
        "{}",
        stderr(&dry_colored)
    );
    let dp = stdout(&dry_plain);
    let dc = stdout(&dry_colored);
    assert!(!dp.contains('\x1b'), "{dp}");
    assert!(dc.contains("\x1b["), "{dc}");
    assert_eq!(strip_ansi(&dc), dp);
    assert!(dp.contains("would remove big.bin (too_large) 20 B"), "{dp}");
    assert!(dp.contains("would remove build/ (ignored) 1.5 KiB"), "{dp}");
    assert!(dp.contains("would remove debug.log (ignored) 4 B"), "{dp}");
    assert!(dp.contains("reclaimable: 1.5 KiB (3 paths)"), "{dp}");
    assert!(
        dp.contains("hint: re-run with --force to delete these paths"),
        "{dp}"
    );

    // Default non-TTY, `NO_COLOR`, and `TERM=dumb` must emit zero ANSI bytes.
    let non_tty = ord.run_in_process(["clean"]);
    assert_eq!(non_tty.status.code(), Some(0), "{}", stderr(&non_tty));
    assert!(!stdout(&non_tty).contains('\x1b'));

    let no_color = ord.run_in_process_with_env(
        &ord.work(),
        ["clean"],
        &[("NO_COLOR", Some(OsStr::new("1")))],
    );
    assert_eq!(no_color.status.code(), Some(0), "{}", stderr(&no_color));
    assert!(!stdout(&no_color).contains('\x1b'));

    let dumb_term = ord.run_in_process_with_env(
        &ord.work(),
        ["clean"],
        &[("TERM", Some(OsStr::new("dumb")))],
    );
    assert_eq!(dumb_term.status.code(), Some(0), "{}", stderr(&dumb_term));
    assert!(!stdout(&dumb_term).contains('\x1b'));

    // `--force --json` computes removed directory `bytes` and `total_bytes` during deletion.
    let force_json = ord.run_in_process(["--color", "always", "clean", "--force", "--json"]);
    assert_eq!(force_json.status.code(), Some(0), "{}", stderr(&force_json));
    let fj = stdout(&force_json);
    assert!(!fj.contains('\x1b'), "JSON must never contain ANSI: {fj}");
    assert!(fj.contains("\"dry_run\":false"), "{fj}");
    assert!(fj.contains("\"removed\":3"), "{fj}");
    assert!(fj.contains("\"total_bytes\":1560"), "{fj}");
    assert!(
        fj.contains(
            "{\"path\":\"build\",\"kind\":\"directory\",\"reason\":\"ignored\",\"bytes\":1536}"
        ),
        "{fj}"
    );

    // Re-create build/ to verify `--force` human styled output and `reclaimed:` summary.
    fs::create_dir_all(ord.work().join("build")).unwrap();
    fs::write(ord.work().join("build/out.bin"), vec![b'x'; 2048]).unwrap();
    let force_colored = ord.run_in_process(["--color", "always", "clean", "--force"]);
    assert_eq!(
        force_colored.status.code(),
        Some(0),
        "{}",
        stderr(&force_colored)
    );
    let fc = stdout(&force_colored);
    assert!(fc.contains("\x1b["), "{fc}");
    let stripped = strip_ansi(&fc);
    assert!(
        stripped.contains("removed build/ (ignored) 2 KiB"),
        "{stripped}"
    );
    assert!(stripped.contains("reclaimed: 2 KiB (1 path)"), "{stripped}");
    assert!(!stripped.contains("hint:"), "{stripped}");
}

#[cfg(unix)]
#[test]
fn clean_directory_sizing_does_not_traverse_symlinks() {
    use std::os::unix::fs::symlink;

    use pqvcs_cli_test_support::TestDir;

    let ord = init_no_git("clean-dir-sizing-symlink");
    let external = TestDir::new("clean-dir-sizing-external");
    let external_file = external.path().join("huge.bin");
    fs::write(&external_file, vec![b'z'; 65_536]).unwrap();

    fs::write(ord.work().join(".gitignore"), "build/\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "gitignore"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    let build_dir = ord.work().join("build");
    fs::create_dir_all(&build_dir).unwrap();
    fs::write(build_dir.join("local.bin"), vec![b'a'; 128]).unwrap();
    symlink(external.path(), build_dir.join("ext_dir")).unwrap();
    symlink(&external_file, build_dir.join("ext_file")).unwrap();

    // Dry-run sizing must only count `local.bin` (128 bytes), ignoring both symlinks.
    let dry_json = ord.run_in_process(["clean", "--dry-run", "--json"]);
    assert_eq!(dry_json.status.code(), Some(0), "{}", stderr(&dry_json));
    let dj = stdout(&dry_json);
    assert!(dj.contains("\"total_bytes\":128"), "{dj}");
    assert!(
        dj.contains(
            "{\"path\":\"build\",\"kind\":\"directory\",\"reason\":\"ignored\",\"bytes\":128}"
        ),
        "{dj}"
    );

    // `--force` deletion must also report only regular-file bytes removed (128) and preserve external target.
    let force_json = ord.run_in_process(["clean", "--force", "--json"]);
    assert_eq!(force_json.status.code(), Some(0), "{}", stderr(&force_json));
    let fj = stdout(&force_json);
    assert!(fj.contains("\"total_bytes\":128"), "{fj}");
    assert!(
        fj.contains(
            "{\"path\":\"build\",\"kind\":\"directory\",\"reason\":\"ignored\",\"bytes\":128}"
        ),
        "{fj}"
    );
    assert!(!build_dir.exists());
    assert_eq!(fs::metadata(&external_file).unwrap().len(), 65_536);
}
