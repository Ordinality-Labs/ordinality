//! Submodule round trip and Git LFS pointer reporting (M9 R16, AC-15).
//!
//! No Tree or wire change: a submodule is the frozen `pqvcs/gitlink/v1`
//! record, and an LFS pointer is an ordinary small file.

mod tests {
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use std::sync::OnceLock;

    use crate::common::git::{colocated_repo, RepoTemplate};
    use crate::common::{shared_keys, stdout, OrdHarness};
    use crate::git_common::{git, git_executable, init_git, isolate_git};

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
            let mut first = String::new();
            let template = RepoTemplate::sharing_keys("submodule-template", shared_keys(), |ord| {
                let source = ord.dir().join("subsrc");
                fs::create_dir_all(&source).unwrap();
                git_in(ord, &source, &["init", "--quiet", "-b", "main"]);
                fs::write(source.join("f.txt"), b"sub\n").unwrap();
                git_in(ord, &source, &["add", "f.txt"]);
                git_in(ord, &source, &["commit", "--quiet", "-m", "sub one"]);
                first = git_in(ord, &source, &["rev-parse", "HEAD"]);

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
                crate::common::git::ok_ord_in_process(ord, &["init"]);
            });
            (template, first)
        });
        (template.instantiate(name), first.clone())
    }

    #[test]
    fn gitlink_and_gitmodules_round_trip_through_save_and_export() {
        let (ord, first) = super_with_submodule("submodule-round-trip");
        let gitmodules = git_in(&ord, &ord.work(), &["show", "HEAD:.gitmodules"]);

        let status = stdout(&crate::common::git::ok_ord_in_process(&ord, &["status"]));
        assert!(!status.contains("submodules"), "{status}");

        fs::write(ord.work().join("top.txt"), b"changed\n").unwrap();
        crate::common::git::ok_ord_in_process(&ord, &["save", "-m", "edit top"]);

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

        let status = stdout(&crate::common::git::ok_ord_in_process(&ord, &["status"]));
        let expected = format!(
            "  libs/sub: checked out at {}, recorded {}; run: git submodule update",
            &second[..12],
            &first[..12]
        );
        assert!(status.contains(&expected), "{status}");

        crate::common::git::ok_ord_in_process(&ord, &["save", "-m", "no submodule edit"]);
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
        git_in(
            &ord,
            &ord.work(),
            &["submodule", "deinit", "--quiet", "-f", "libs/sub"],
        );

        let status = stdout(&crate::common::git::ok_ord_in_process(&ord, &["status"]));
        let expected = format!(
            "  libs/sub: not checked out (recorded {}); run: git submodule update --init",
            &first[..12]
        );
        assert!(status.contains(&expected), "{status}");
        let entry = git_in(&ord, &ord.work(), &["ls-tree", "HEAD", "libs/sub"]);
        assert!(entry.contains(&first), "{entry}");
    }

    #[test]
    fn a_nested_submodule_keeps_only_the_outer_pointer() {
        let ord = OrdHarness::new("submodule-nested");
        let inner = ord.dir().join("innersrc");
        fs::create_dir_all(&inner).unwrap();
        git_in(&ord, &inner, &["init", "--quiet", "-b", "main"]);
        fs::write(inner.join("i.txt"), b"inner\n").unwrap();
        git_in(&ord, &inner, &["add", "i.txt"]);
        git_in(&ord, &inner, &["commit", "--quiet", "-m", "inner"]);
        let outer = ord.dir().join("subsrc");
        fs::create_dir_all(&outer).unwrap();
        git_in(&ord, &outer, &["init", "--quiet", "-b", "main"]);
        let inner_url = inner.to_string_lossy().into_owned();
        git_in(
            &ord,
            &outer,
            &["submodule", "add", "--quiet", &inner_url, "deep"],
        );
        git_in(&ord, &outer, &["commit", "--quiet", "-m", "outer"]);
        let outer_head = git_in(&ord, &outer, &["rev-parse", "HEAD"]);

        init_git(&ord, "true");
        let url = outer.to_string_lossy().into_owned();
        git_in(
            &ord,
            &ord.work(),
            &["submodule", "add", "--quiet", &url, "libs/sub"],
        );
        git_in(
            &ord,
            &ord.work(),
            &["submodule", "update", "--init", "--recursive", "--quiet"],
        );
        git_in(&ord, &ord.work(), &["add", "-A"]);
        git_in(&ord, &ord.work(), &["commit", "--quiet", "-m", "nested"]);
        crate::common::git::ok_ord_in_process(&ord, &["init"]);
        fs::write(ord.work().join("top.txt"), b"x\n").unwrap();
        crate::common::git::ok_ord_in_process(&ord, &["save", "-m", "edit"]);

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
        crate::common::git::ok_ord_in_process(&ord, &["save", "-m", "pointer"]);

        let status = stdout(&crate::common::git::ok_ord_in_process(&ord, &["status"]));
        assert!(status.contains("lfs objects missing"), "{status}");
        assert!(
            status.contains("  a.bin (oid aaaaaaaaaaaa, 12345 bytes); run: git lfs pull"),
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
        let after = stdout(&crate::common::git::ok_ord_in_process(&ord, &["status"]));
        assert!(!after.contains("lfs objects missing"), "{after}");
        assert!(git(&ord, ["status", "--porcelain"]).status.success());
    }
}
