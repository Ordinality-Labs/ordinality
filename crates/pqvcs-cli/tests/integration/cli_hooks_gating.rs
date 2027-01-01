//! Integration tests for config-gated tracked hook checks and skip warnings
//! across `ord save` and `ord apply --save`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::Path;

use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, ok_output as ok, stderr, write_work as write, OrdHarness,
};

fn write_executable_hook(path: &Path, unix: &str, windows: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = unix;
        fs::write(path, windows).unwrap();
    }
    #[cfg(not(windows))]
    {
        let _ = windows;
        fs::write(path, unix).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn disabled_tracked_hooks_warn_without_aborting_save_or_apply() {
    let ord = OrdHarness::shared("hook-disabled-candidates");
    init_repo(&ord);
    write(&ord, "f.txt", b"v0\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let hooks_dir = ord.work().join(".ord").join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    #[cfg(windows)]
    let ext = ".cmd";
    #[cfg(not(windows))]
    let ext = "";
    let pre_save = hooks_dir.join(format!("pre-save{ext}"));
    let commit_msg = hooks_dir.join(format!("commit-msg{ext}"));
    let post_save = hooks_dir.join(format!("post-save{ext}"));

    let apply_patch = |ver_from: &str, ver_to: &str, msg: &str| {
        let patch_path = ord.dir().join(format!("{ver_to}.patch"));
        let patch = format!("--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-{ver_from}\n+{ver_to}\n");
        fs::write(&patch_path, patch).unwrap();
        ord.run_in_process(["apply", "--save", "-m", msg, patch_path.to_str().unwrap()])
    };

    // 1. Disabled executable hooks warn without running on save and apply --save.
    for path in [&pre_save, &commit_msg, &post_save] {
        write_executable_hook(
            path,
            "#!/bin/sh\necho ran > ran.txt\nexit 1\n",
            "@echo off\r\necho ran> ran.txt\r\nexit /b 1\r\n",
        );
    }
    write(&ord, "f.txt", b"v1\n");
    let out = ok(ord.run_in_process(["save", "-m", "exec disabled"]));
    let err = stderr(&out);
    assert!(
        err.contains("skipping .ord/hooks/pre-save (run `ord config set allow_tracked_pre_save_hook true` to enable)"),
        "{err}"
    );
    assert!(
        err.contains("skipping .ord/hooks/commit-msg (run `ord config set allow_tracked_hooks true` to enable)"),
        "{err}"
    );
    assert!(
        err.contains("skipping .ord/hooks/post-save (run `ord config set allow_tracked_hooks true` to enable)"),
        "{err}"
    );
    assert!(!ord.work().join("ran.txt").exists());

    let out = ok(apply_patch("v1", "v2", "apply exec disabled"));
    let err = stderr(&out);
    assert!(err.contains("skipping .ord/hooks/pre-save"), "{err}");
    assert!(err.contains("skipping .ord/hooks/commit-msg"), "{err}");
    assert!(!ord.work().join("ran.txt").exists());

    // Coexisting configured hook emits each disabled tracked skip warning only once.
    #[cfg(not(windows))]
    let cfg_cmd = "echo cfg-ok > cfg.txt";
    #[cfg(windows)]
    let cfg_cmd = "echo cfg-ok> cfg.txt";
    ok(ord.run_in_process(["config", "set", "pre_save_hook", cfg_cmd]));
    write(&ord, "f.txt", b"v3\n");
    let out = ok(ord.run_in_process(["save", "-m", "coexist"]));
    let err = stderr(&out);
    assert_eq!(
        err.matches("skipping .ord/hooks/pre-save").count(),
        1,
        "{err}"
    );
    assert_eq!(
        err.matches("skipping .ord/hooks/commit-msg").count(),
        1,
        "{err}"
    );
    assert!(ord.work().join("cfg.txt").is_file());
    ok(ord.run_in_process(["config", "unset", "pre_save_hook"]));

    // 2. Disabled directory entries warn without aborting save or apply --save.
    for path in [&pre_save, &commit_msg, &post_save] {
        fs::remove_file(path).unwrap();
        fs::create_dir(path).unwrap();
    }
    write(&ord, "f.txt", b"v4\n");
    let out = ok(ord.run_in_process(["save", "-m", "dir disabled"]));
    let err = stderr(&out);
    assert!(err.contains("skipping .ord/hooks/pre-save"), "{err}");
    assert!(err.contains("skipping .ord/hooks/commit-msg"), "{err}");
    assert!(err.contains("skipping .ord/hooks/post-save"), "{err}");
    let out = ok(apply_patch("v4", "v5", "apply dir disabled"));
    assert!(stderr(&out).contains("skipping .ord/hooks/pre-save"));

    // Enabling allow_tracked_pre_save_hook now rejects the directory on save and apply --save.
    ok(ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    assert_eq!(
        ord.run_in_process(["save", "-m", "dir enabled"])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        apply_patch("v5", "v6", "apply dir enabled").status.code(),
        Some(1)
    );
    ok(ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "false"]));
    for path in [&pre_save, &commit_msg, &post_save] {
        fs::remove_dir(path).unwrap();
    }

    // 3. Unix-only: non-executable files, symlinks, and FIFOs warn when disabled
    //    and non-regular entries fail once enabled.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let target = ord.dir().join("ext-hook.sh");
        write_executable_hook(&target, "#!/bin/sh\nexit 1\n", "");
        let cases = ["non-exec", "symlink", "broken-symlink", "fifo"];
        for (i, kind) in cases.iter().enumerate() {
            match *kind {
                "non-exec" => {
                    fs::write(&pre_save, "#!/bin/sh\nexit 1\n").unwrap();
                    fs::set_permissions(&pre_save, fs::Permissions::from_mode(0o644)).unwrap();
                }
                "symlink" => symlink(&target, &pre_save).unwrap(),
                "broken-symlink" => symlink(ord.dir().join("missing"), &pre_save).unwrap(),
                "fifo" => assert!(std::process::Command::new("mkfifo")
                    .arg(&pre_save)
                    .status()
                    .unwrap()
                    .success()),
                _ => unreachable!(),
            }
            let next_save = format!("s{i}");
            write(&ord, "f.txt", format!("{next_save}\n").as_bytes());
            let out = ok(ord.run_in_process(["save", "-m", kind]));
            assert!(
                stderr(&out).contains("skipping .ord/hooks/pre-save"),
                "{kind}: {}",
                stderr(&out)
            );
            let next_apply = format!("a{i}");
            let out = ok(apply_patch(&next_save, &next_apply, kind));
            assert!(
                stderr(&out).contains("skipping .ord/hooks/pre-save"),
                "{kind}: {}",
                stderr(&out)
            );
            if *kind != "non-exec" {
                ok(ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "true"]));
                assert_eq!(
                    ord.run_in_process(["save", "-m", "enabled-fail"])
                        .status
                        .code(),
                    Some(1),
                    "{kind} should fail save when enabled"
                );
                ok(ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "false"]));
            }
            fs::remove_file(&pre_save).unwrap();
        }
    }
}
