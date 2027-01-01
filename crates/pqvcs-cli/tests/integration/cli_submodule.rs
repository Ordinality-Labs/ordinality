//! Submodule round trip and Git LFS pointer reporting (M9 R16, AC-15).
//!
//! No Tree or wire change: a submodule is the frozen `pqvcs/gitlink/v1`
//! record, and an LFS pointer is an ordinary small file.

mod tests {
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use std::sync::OnceLock;

    use pqvcs_cli_test_support::git::{
        colocated_repo, disable_git_maintenance_at, git, git_executable, init_git, isolate_git,
        ok_ord_in_process, RepoTemplate, SharedTemplateCache,
    };
    use pqvcs_cli_test_support::{stdout, OrdHarness};

    fn git_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> String {
        let mut command = Command::new(git_executable());
        command
            .current_dir(dir)
            .args(["-c", "protocol.file.allow=always"])
            .args(args);
        isolate_git(&mut command, ord);
        let out = command.output().unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        stdout(&out).trim().to_owned()
    }

    static SUPER_WITH_SUBMODULE: OnceLock<(RepoTemplate, String)> = OnceLock::new();

    /// A Git repository with one submodule at `libs/sub`, committed, with
    /// Ord initialised on top. Returns the harness and the submodule's first commit.
    fn super_with_submodule(name: &str) -> (OrdHarness, String) {
        let (template, first) = SUPER_WITH_SUBMODULE.get_or_init(|| {
            RepoTemplate::cached_with_metadata(
                "cli-submodule-super",
                |ord| {
                    let source = SharedTemplateCache::global()
                        .scope_dir()
                        .join("cli-submodule-super-subsrc");
                    if source.exists() {
                        let _ = fs::remove_dir_all(&source);
                    }
                    fs::create_dir_all(&source).unwrap();
                    git_in(
                        ord,
                        &source,
                        &["init", "--quiet", "--template=", "-b", "main"],
                    );
                    disable_git_maintenance_at(&source);
                    fs::write(source.join("f.txt"), b"sub\n").unwrap();
                    git_in(ord, &source, &["add", "f.txt"]);
                    git_in(ord, &source, &["commit", "--quiet", "-m", "sub one"]);
                    let first = git_in(ord, &source, &["rev-parse", "HEAD"]);

                    init_git(ord, "true");
                    fs::write(ord.work().join("top.txt"), b"top\n").unwrap();
                    let url = source.to_string_lossy().into_owned();
                    git_in(
                        ord,
                        &ord.work(),
                        &["submodule", "add", "--quiet", &url, "libs/sub"],
                    );
                    git_in(ord, &ord.work(), &["add", "-A"]);
                    git_in(
                        ord,
                        &ord.work(),
                        &["commit", "--quiet", "-m", "add submodule"],
                    );
                    pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["init"]);
                    first
                },
                |first| first.as_bytes().to_vec(),
                |bytes| String::from_utf8(bytes.to_vec()).unwrap(),
            )
        });
        (template.instantiate(name), first.clone())
    }

    #[test]
    fn gitlink_and_gitmodules_round_trip_through_save_and_export() {
        let (ord, first) = super_with_submodule("submodule-round-trip");
        let gitmodules = git_in(&ord, &ord.work(), &["show", "HEAD:.gitmodules"]);

        let status = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["status"],
        ));
        assert!(!status.contains("submodules"), "{status}");

        fs::write(ord.work().join("top.txt"), b"changed\n").unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "edit top"]);

        let entry = git_in(&ord, &ord.work(), &["ls-tree", "HEAD", "libs/sub"]);
        assert!(
            entry.starts_with(&format!("160000 commit {first}\t")),
            "{entry}"
        );
        assert_eq!(
            git_in(&ord, &ord.work(), &["show", "HEAD:.gitmodules"]),
            gitmodules
        );
        assert_eq!(
            fs::read(ord.work().join("libs/sub/f.txt")).unwrap(),
            b"sub\n"
        );
    }

    #[test]
    fn a_moved_submodule_is_reported_and_its_pointer_and_files_stay_put() {
        let (ord, first) = super_with_submodule("submodule-moved");
        let sub = ord.work().join("libs/sub");
        git_in(
            &ord,
            &sub,
            &["commit", "--quiet", "--allow-empty", "-m", "two"],
        );
        let second = git_in(&ord, &sub, &["rev-parse", "HEAD"]);

        let status = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["status"],
        ));
        let expected = format!(
            "  libs/sub: checked out at {}, recorded {}; run: ord git submodule update",
            &second[..12],
            &first[..12]
        );
        assert!(status.contains(&expected), "{status}");

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "no submodule edit"]);
        let entry = git_in(&ord, &ord.work(), &["ls-tree", "HEAD", "libs/sub"]);
        assert!(
            entry.contains(&first),
            "ord must not move the pointer: {entry}"
        );
        assert_eq!(
            git_in(&ord, &sub, &["rev-parse", "HEAD"]),
            second,
            "ord must not touch the submodule checkout"
        );
    }

    #[test]
    fn a_submodule_that_is_not_checked_out_is_reported_with_the_git_command() {
        let (ord, first) = super_with_submodule("submodule-not-checked-out");
        let sub_dir = ord.work().join("libs/sub");
        fs::remove_dir_all(&sub_dir).unwrap();
        fs::create_dir_all(&sub_dir).unwrap();

        let status = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["status"],
        ));
        let expected = format!(
            "  libs/sub: not checked out (recorded {}); run: ord git submodule update --init",
            &first[..12]
        );
        assert!(status.contains(&expected), "{status}");
        let entry = git_in(&ord, &ord.work(), &["ls-tree", "HEAD", "libs/sub"]);
        assert!(entry.contains(&first), "{entry}");
    }

    static NESTED_SUBMODULE: OnceLock<(RepoTemplate, String)> = OnceLock::new();

    /// A Git repository with a nested submodule (`libs/sub` -> `deep`),
    /// constructed with direct Git plumbing and Ord initialized on top.
    fn super_with_nested_submodule(name: &str) -> (OrdHarness, String) {
        let (template, outer_head) = NESTED_SUBMODULE.get_or_init(|| {
            RepoTemplate::cached_with_metadata(
                "cli-submodule-nested-plumbing",
                |ord| {
                    let outer = ord.work().join("libs/sub");
                    let inner = outer.join("deep");
                    fs::create_dir_all(&inner).unwrap();
                    git_in(
                        ord,
                        &inner,
                        &["init", "--quiet", "--template=", "-b", "main"],
                    );
                    disable_git_maintenance_at(&inner);
                    fs::write(inner.join("i.txt"), b"inner\n").unwrap();
                    git_in(ord, &inner, &["add", "i.txt"]);
                    git_in(ord, &inner, &["commit", "--quiet", "-m", "inner"]);
                    let inner_head = git_in(ord, &inner, &["rev-parse", "HEAD"]);

                    git_in(
                        ord,
                        &outer,
                        &["init", "--quiet", "--template=", "-b", "main"],
                    );
                    disable_git_maintenance_at(&outer);
                    fs::write(
                        outer.join(".gitmodules"),
                        "[submodule \"deep\"]\n\tpath = deep\n\turl = ./deep\n",
                    )
                    .unwrap();
                    git_in(ord, &outer, &["add", ".gitmodules"]);
                    git_in(
                        ord,
                        &outer,
                        &[
                            "update-index",
                            "--add",
                            "--cacheinfo",
                            &format!("160000,{inner_head},deep"),
                        ],
                    );
                    git_in(ord, &outer, &["commit", "--quiet", "-m", "outer"]);
                    let outer_head = git_in(ord, &outer, &["rev-parse", "HEAD"]);

                    init_git(ord, "true");
                    fs::write(
                        ord.work().join(".gitmodules"),
                        "[submodule \"libs/sub\"]\n\tpath = libs/sub\n\turl = ./libs/sub\n",
                    )
                    .unwrap();
                    git_in(ord, &ord.work(), &["add", ".gitmodules"]);
                    git_in(
                        ord,
                        &ord.work(),
                        &[
                            "update-index",
                            "--add",
                            "--cacheinfo",
                            &format!("160000,{outer_head},libs/sub"),
                        ],
                    );
                    git_in(ord, &ord.work(), &["commit", "--quiet", "-m", "nested"]);
                    ok_ord_in_process(ord, &["init"]);
                    outer_head
                },
                |outer_head| outer_head.as_bytes().to_vec(),
                |bytes| String::from_utf8(bytes.to_vec()).unwrap(),
            )
        });
        (template.instantiate(name), outer_head.clone())
    }

    #[test]
    fn a_nested_submodule_keeps_only_the_outer_pointer() {
        let (ord, outer_head) = super_with_nested_submodule("submodule-nested");
        fs::write(ord.work().join("top.txt"), b"x\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "edit"]);

        let entry = git_in(&ord, &ord.work(), &["ls-tree", "-r", "HEAD", "libs"]);
        assert_eq!(entry.lines().count(), 1, "{entry}");
        assert!(entry.contains(&outer_head), "{entry}");
        assert!(ord.work().join("libs/sub/deep/i.txt").is_file());
    }
    const OID: &str = "aaaaaaaaaaaa1111111111111111111111111111111111111111222222222222";

    fn pointer() -> String {
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{OID}\nsize 12345\n")
    }

    #[test]
    fn an_lfs_pointer_with_a_missing_object_is_reported_and_kept() {
        let ord = colocated_repo("lfs-missing-object");
        let attributes = "*.bin filter=lfs diff=lfs merge=lfs -text\n";
        fs::write(ord.work().join(".gitattributes"), attributes).unwrap();
        fs::write(ord.work().join("a.bin"), pointer()).unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "pointer"]);

        let status = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["status"],
        ));
        assert!(status.contains("lfs objects missing"), "{status}");
        assert!(
            status.contains("  a.bin (oid aaaaaaaaaaaa, 12345 bytes); run: ord git lfs pull"),
            "{status}"
        );
        assert_eq!(
            git_in(&ord, &ord.work(), &["show", "HEAD:a.bin"]),
            pointer().trim_end()
        );
        assert_eq!(
            git_in(&ord, &ord.work(), &["show", "HEAD:.gitattributes"]),
            attributes.trim_end()
        );

        let object = ord.work().join(".git/lfs/objects/aa/aa").join(OID);
        fs::create_dir_all(object.parent().unwrap()).unwrap();
        fs::write(&object, b"large").unwrap();
        let after = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["status"],
        ));
        assert!(!after.contains("lfs objects missing"), "{after}");
        assert!(git(&ord, ["status", "--porcelain"]).status.success());
    }

    #[test]
    fn custom_lfs_storage_resolves_objects_without_false_positive_missing() {
        let ord = colocated_repo("lfs-custom-storage");
        let attributes = "*.bin filter=lfs diff=lfs merge=lfs -text\n";
        fs::write(ord.work().join(".gitattributes"), attributes).unwrap();
        fs::write(ord.work().join("a.bin"), pointer()).unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "pointer"]);

        // Configure an absolute custom lfs.storage path.
        let custom_dir = ord.dir().join("custom-lfs-cache");
        git_in(
            &ord,
            &ord.work(),
            &["config", "lfs.storage", custom_dir.to_str().unwrap()],
        );

        // Object is not yet in custom_dir -> still reported missing.
        let before = stdout(&ok_ord_in_process(&ord, &["status"]));
        assert!(before.contains("lfs objects missing"), "{before}");

        // Store the object under <custom_dir>/objects/<aa>/<aa>/<oid>.
        let object = custom_dir.join("objects/aa/aa").join(OID);
        fs::create_dir_all(object.parent().unwrap()).unwrap();
        fs::write(&object, b"large-custom").unwrap();

        let after = stdout(&ok_ord_in_process(&ord, &["status"]));
        assert!(
            !after.contains("lfs objects missing"),
            "expected no false-positive missing LFS object with custom lfs.storage:\n{after}"
        );

        // Relative lfs.storage path is resolved against the working tree root.
        git_in(&ord, &ord.work(), &["config", "lfs.storage", ".rel-lfs"]);
        let rel_missing = stdout(&ok_ord_in_process(&ord, &["status"]));
        assert!(rel_missing.contains("lfs objects missing"), "{rel_missing}");

        let rel_object = ord.work().join(".rel-lfs/objects/aa/aa").join(OID);
        fs::create_dir_all(rel_object.parent().unwrap()).unwrap();
        fs::write(&rel_object, b"large-rel").unwrap();

        let rel_after = stdout(&ok_ord_in_process(&ord, &["status"]));
        assert!(
            !rel_after.contains("lfs objects missing"),
            "expected no false-positive missing LFS object with relative lfs.storage:\n{rel_after}"
        );
    }

    #[test]
    fn ord_git_submodule_update_init_and_status_delegate_and_sync() {
        let (ord, first) = super_with_submodule("submodule-ord-delegate");
        // Allow file:// protocol for local submodule clone in tests.
        git_in(
            &ord,
            &ord.work(),
            &["config", "protocol.file.allow", "always"],
        );
        git_in(
            &ord,
            &ord.work(),
            &["submodule", "deinit", "--quiet", "-f", "libs/sub"],
        );

        let before = stdout(&ok_ord_in_process(&ord, &["status"]));
        assert!(
            before.contains("run: ord git submodule update --init"),
            "{before}"
        );

        // Run `ord git submodule update --init` — must check out the submodule
        // and automatically sync so `ord status` reports no mismatch.
        ok_ord_in_process(&ord, &["git", "submodule", "update", "--init"]);
        assert!(ord.work().join("libs/sub/f.txt").is_file());
        let after = stdout(&ok_ord_in_process(&ord, &["status"]));
        assert!(
            !after.contains("submodules"),
            "expected submodule to be aligned after ord git submodule update --init:\n{after}"
        );

        // `ord git submodule status` delegates cleanly and prints the recorded commit.
        let sub_status = stdout(&ok_ord_in_process(&ord, &["git", "submodule", "status"]));
        assert!(
            sub_status.contains(&first[..12]),
            "expected submodule status output to contain recorded commit:\n{sub_status}"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn ord_git_lfs_delegates_releases_write_lock_and_syncs() {
        use std::os::unix::fs::PermissionsExt;

        let ord = colocated_repo("lfs-ord-delegate");
        let attributes = "*.bin filter=lfs diff=lfs merge=lfs -text\n";
        fs::write(ord.work().join(".gitattributes"), attributes).unwrap();
        fs::write(ord.work().join("a.bin"), pointer()).unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "pointer"]);

        // Create a fake `git-lfs` on PATH that verifies `.ord/lock` is released
        // (checking `.ord/lock.info` truncation and a non-blocking shared `flock`
        // probe without spawning the debug `ord` binary), records its arguments,
        // and populates `.git/lfs/objects/...` on `pull`.
        let fake_bin = ord.dir().join("fake-bin");
        fs::create_dir_all(&fake_bin).unwrap();
        let args_log = ord.dir().join("git-lfs-args.log");
        let script = format!(
            "#!/bin/sh\nset -e\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             [ -f .ord/lock ]\n\
             if [ -s .ord/lock.info ]; then\n\
               printf '.ord/lock.info is non-empty while git-lfs is running\\n' >&2\n\
               exit 1\n\
             fi\n\
             if command -v flock >/dev/null 2>&1; then\n\
               flock -n -s 9 9<.ord/lock || {{\n\
                 printf '.ord/lock is still exclusively held while git-lfs is running\\n' >&2\n\
                 exit 1\n\
               }}\n\
             fi\n\
             if [ \"$1\" = \"pull\" ]; then\n\
               mkdir -p .git/lfs/objects/aa/aa\n\
               printf 'fetched-bytes' > .git/lfs/objects/aa/aa/{OID}\n\
             fi\n",
            args_log.display(),
        );
        let fake_lfs = fake_bin.join("git-lfs");
        fs::write(&fake_lfs, script).unwrap();
        fs::set_permissions(&fake_lfs, fs::Permissions::from_mode(0o755)).unwrap();

        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![fake_bin];
        paths.extend(std::env::split_paths(&existing_path));
        let new_path = std::env::join_paths(paths).unwrap();

        let run_with_fake_lfs = |args: &[&str]| {
            let out = pqvcs_cli_test_support::git::run_ord_in_process_with_env(
                &ord,
                &ord.work(),
                args,
                &[("PATH", Some(new_path.as_os_str()))],
            );
            assert!(out.status.success(), "ord {args:?}: {out:?}");
            out
        };

        run_with_fake_lfs(&["git", "lfs", "status"]);
        run_with_fake_lfs(&["git", "lfs", "fetch", "--all"]);
        run_with_fake_lfs(&["git", "lfs", "pull"]);

        let recorded = fs::read_to_string(&args_log).unwrap();
        assert!(recorded.contains("status\n"), "{recorded}");
        assert!(recorded.contains("fetch --all\n"), "{recorded}");
        assert!(recorded.contains("pull\n"), "{recorded}");

        // After `ord git lfs pull`, the object is present and `ord status` is clean.
        let status = stdout(&ok_ord_in_process(&ord, &["status"]));
        assert!(!status.contains("lfs objects missing"), "{status}");
    }

    static SUBMODULE_AND_LFS_UNINIT: OnceLock<RepoTemplate> = OnceLock::new();

    /// A Git repository with a committed submodule gitlink (`libs/sub`) and an
    /// LFS pointer (`a.bin`), constructed via Git plumbing without Ord initialized yet.
    fn repo_with_submodule_and_lfs_uninit(name: &str) -> OrdHarness {
        SUBMODULE_AND_LFS_UNINIT
            .get_or_init(|| {
                RepoTemplate::cached("cli-submodule-lfs-uninit-plumbing", |ord| {
                    init_git(ord, "false");
                    fs::write(
                        ord.work().join(".gitmodules"),
                        "[submodule \"libs/sub\"]\n\tpath = libs/sub\n\turl = https://example.invalid/sub.git\n",
                    )
                    .unwrap();
                    fs::write(ord.work().join("a.bin"), pointer()).unwrap();
                    git_in(ord, &ord.work(), &["add", ".gitmodules", "a.bin"]);
                    git_in(
                        ord,
                        &ord.work(),
                        &[
                            "update-index",
                            "--add",
                            "--cacheinfo",
                            "160000,1111111111111111111111111111111111111111,libs/sub",
                        ],
                    );
                    git_in(ord, &ord.work(), &["commit", "--quiet", "-m", "seed"]);
                })
            })
            .instantiate(name)
    }

    #[test]
    fn init_and_colocate_surface_detected_submodules_and_lfs_pointers() {
        let ord = repo_with_submodule_and_lfs_uninit("init-interop-notices");

        let init_out = stdout(&ok_ord_in_process(&ord, &["init"]));
        assert!(
            init_out.contains("ord git submodule update --init"),
            "expected submodule notice in ord init:\n{init_out}"
        );
        assert!(
            init_out.contains("ord git lfs pull"),
            "expected LFS notice in ord init:\n{init_out}"
        );
    }
}
