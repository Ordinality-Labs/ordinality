use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(windows)]
use super::system_config_file;
#[cfg(unix)]
use super::ExcludesSetting;
use super::{
    configured_excludes_file, default_excludes_file, git_excludes, strip_comment, unquote,
    user_excludes_file, ExcludeSource, IgnoreRules, MAX_GIT_CONFIG_BYTES,
};
use crate::env::EnvGuard;
use crate::ops::test_support::TestDir as OpsTestDir;

struct TestDir(OpsTestDir);

impl TestDir {
    fn new(_name: &str) -> Self {
        Self(OpsTestDir::new())
    }

    fn path(&self) -> &Path {
        &self.0 .0
    }
}

fn isolate_git_env(env: &mut EnvGuard, home: &Path) {
    env.set("HOME", home);
    env.set("USERPROFILE", home);
    env.set("XDG_CONFIG_HOME", home.join(".config"));
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_ATTR_NOSYSTEM", "1");
    env.remove("GIT_CONFIG_GLOBAL");
    env.remove("GIT_CONFIG_SYSTEM");
    env.remove("GIT_CONFIG_PARAMETERS");
    env.remove("GIT_CONFIG_COUNT");
}

fn rules(files: &[(&str, &str)]) -> IgnoreRules {
    let mut r = IgnoreRules::new();
    for (dir, contents) in files {
        r.add_file(dir.as_bytes(), contents.as_bytes());
    }
    r
}

fn ignored(r: &IgnoreRules, path: &str) -> bool {
    r.is_ignored(path.as_bytes(), false)
}

fn ignored_dir(r: &IgnoreRules, path: &str) -> bool {
    r.is_ignored(path.as_bytes(), true)
}

#[test]
fn star_and_negation() {
    let r = rules(&[("", "*.o\n!keep.o\n")]);
    assert!(ignored(&r, "a.o"));
    assert!(ignored(&r, "x/y/a.o"));
    assert!(!ignored(&r, "keep.o"));
    assert!(!ignored(&r, "x/keep.o"));
    assert!(!ignored(&r, "a.c"));
}

#[test]
fn anchored_and_directory_only() {
    let r = rules(&[("", "/build\ndoc/\n")]);
    assert!(ignored(&r, "build"));
    assert!(!ignored(&r, "src/build"));
    assert!(ignored_dir(&r, "doc"));
    assert!(ignored_dir(&r, "src/doc"));
    assert!(!ignored(&r, "doc"));
    assert!(ignored(&r, "doc/a.txt"));
}

#[test]
fn double_star() {
    let r = rules(&[("", "**/logs\na/**/b\nout/**\n")]);
    assert!(ignored(&r, "logs"));
    assert!(ignored(&r, "x/y/logs"));
    assert!(ignored(&r, "a/b"));
    assert!(ignored(&r, "a/x/y/b"));
    assert!(!ignored(&r, "b"));
    assert!(!ignored_dir(&r, "out"));
    assert!(ignored(&r, "out/x"));
}

#[test]
fn escapes_comments_and_spaces() {
    let r = rules(&[("", "\\#name\n# comment\n\\!bang\ntrail \nkeep\\ \n\n")]);
    assert!(ignored(&r, "#name"));
    assert!(!ignored(&r, "# comment"));
    assert!(ignored(&r, "!bang"));
    assert!(ignored(&r, "trail"));
    assert!(!ignored(&r, "trail "));
    assert!(ignored(&r, "keep "));
    assert!(!ignored(&r, "keep"));
}

#[test]
fn classes_and_question_mark() {
    let r = rules(&[("", "[a-c]x\n[!a-c]y\n[]]z\nq?\n")]);
    assert!(ignored(&r, "bx"));
    assert!(!ignored(&r, "dx"));
    assert!(ignored(&r, "dy"));
    assert!(!ignored(&r, "ay"));
    assert!(ignored(&r, "]z"));
    assert!(ignored(&r, "q1"));
    assert!(!ignored(&r, "q"));
    // `?` is one byte, not one character.
    assert!(!ignored(&r, "q\u{e9}"));
    // Never closed: matches nothing.
    let r = rules(&[("", "[ab\n")]);
    assert!(!ignored(&r, "[ab"));
}

#[test]
fn deeper_files_and_parent_directories() {
    let r = rules(&[("", "*.log\n"), ("sub", "!keep.log\n/only\n")]);
    assert!(ignored(&r, "a.log"));
    assert!(!ignored(&r, "sub/keep.log"));
    assert!(ignored(&r, "sub/other.log"));
    assert!(ignored(&r, "sub/only"));
    assert!(!ignored(&r, "only"));
    assert!(!ignored(&r, "sub/x/only"));
    // A file can't come back once its directory is excluded.
    let r = rules(&[("", "/gen/\n"), ("gen", "!keep\n")]);
    assert!(ignored(&r, "gen/keep"));
    assert!(!ignored(&r, "gen"));
}

#[test]
fn is_ignored_entry_skips_ancestor_check() {
    let r = rules(&[
        ("", "/gen/\n*.log\n"),
        ("gen", "!keep\n"),
        ("sub", "!keep.log\n"),
    ]);
    // When the parent directory is ignored, `is_ignored` returns true while
    // `is_ignored_entry` evaluates only `gen/keep` itself.
    assert!(r.is_ignored(b"gen/keep", false));
    assert!(!r.is_ignored_entry(b"gen/keep", false));
    // When no ancestor is ignored, both agree.
    assert_eq!(
        r.is_ignored(b"sub/keep.log", false),
        r.is_ignored_entry(b"sub/keep.log", false)
    );
    assert_eq!(
        r.is_ignored(b"sub/other.log", false),
        r.is_ignored_entry(b"sub/other.log", false)
    );
}

#[test]
fn prefix_suffix_and_empty_fast_paths() {
    let r = IgnoreRules::new();
    assert!(r.is_empty());
    assert!(!r.is_ignored(b"anything", false));
    assert!(!r.is_ignored_entry(b"anything", false));

    let r = rules(&[("", "temp-*\nfoo*.bar\n*\n!keep.txt\n")]);
    assert!(!r.is_empty());
    assert!(ignored(&r, "temp-123"));
    assert!(ignored(&r, "a/b/foo123.bar"));
    assert!(ignored(&r, "foo.bar"));
    assert!(!ignored(&r, "keep.txt"));
    // Prefix+suffix overlap must not match shorter string.
    let r2 = rules(&[("", "ab*bc\n")]);
    assert!(!ignored(&r2, "abc"));
    assert!(ignored(&r2, "abbc"));
    assert!(ignored(&r2, "abxbc"));
}

#[test]
fn bytes_crlf_and_bom() {
    let r = rules(&[("", "\u{feff}a\r\nb\r\n")]);
    assert!(ignored(&r, "a") && ignored(&r, "b"));
    let mut r = IgnoreRules::new();
    r.add_file(b"", b"\xff\xfe\n");
    assert!(r.is_ignored(b"\xff\xfe", false));
    assert!(!r.is_ignored(b"\xff", false));
}

#[test]
fn git_excludes_sit_below_every_gitignore() {
    let mut r = IgnoreRules::new();
    r.add_exclude_file(ExcludeSource::ExcludesFile, b"*.log\nlocal-only\n*.tmp\n");
    r.add_exclude_file(
        ExcludeSource::InfoExclude,
        b"!local-only\nsecret/\n!*.tmp\n",
    );
    r.add_file(b"", b"!keep.log\n");
    r.add_file(b"sub", b"!sub.log\n");
    // `core.excludesFile` ignores these, anywhere in the tree.
    assert!(ignored(&r, "a.log"));
    assert!(ignored(&r, "deep/a.log"));
    // A `.gitignore` negation overrides both of Git's files.
    assert!(!ignored(&r, "keep.log"));
    // `.git/info/exclude` beats `core.excludesFile`: its negation wins.
    assert!(!ignored(&r, "local-only"));
    assert!(!ignored(&r, "x.tmp"));
    // A directory and its contents.
    assert!(ignored_dir(&r, "secret"));
    assert!(ignored(&r, "secret/key"));
    // A nested `.gitignore` beats `core.excludesFile` as well.
    assert!(!ignored(&r, "sub/sub.log"));
    assert!(ignored(&r, "sub/other.log"));
}

#[test]
fn exclude_file_crlf_and_bom() {
    let contents = b"\xef\xbb\xbf*.log\r\n!keep.log\r\nx\r\n";
    let mut r = IgnoreRules::new();
    r.add_exclude_file(ExcludeSource::InfoExclude, contents);
    assert!(ignored(&r, "a.log"));
    assert!(!ignored(&r, "keep.log"));
    assert!(ignored(&r, "x"));
    // The carriage return is part of the line ending, not of the pattern.
    assert!(!ignored(&r, "x\r"));
}

#[test]
fn git_excludes_need_a_colocated_repository() {
    let dir = TestDir::new("excludes");
    let home = TestDir::new("excludes-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    let root = dir.path();
    let ord = root.join(".ord");
    fs::create_dir_all(root.join(".git").join("info")).unwrap();
    fs::create_dir_all(ord.join("git")).unwrap();
    // `.git` alone: not colocated yet, so no Git file is read.
    assert!(git_excludes(root, &ord).is_none());
    fs::write(ord.join("git").join("config"), b"format = 1\n").unwrap();
    // The excludes file first, `.git/info/exclude` last so it wins.
    let user = home.path().join(".config/git/ignore");
    let info = root.join(".git/info/exclude");
    assert_eq!(
        git_excludes(root, &ord),
        Some(vec![
            (ExcludeSource::ExcludesFile, user),
            (ExcludeSource::InfoExclude, info),
        ])
    );
    // A `.git` that is a file names another repository, so this one isn't
    // colocated either (Requirement 4.5).
    let other = TestDir::new("excludes-file");
    let other_ord = other.path().join(".ord");
    fs::create_dir_all(other_ord.join("git")).unwrap();
    fs::write(other.path().join(".git"), b"gitdir: ../elsewhere\n").unwrap();
    fs::write(other_ord.join("git").join("config"), b"format = 1\n").unwrap();
    assert!(git_excludes(other.path(), &other_ord).is_none());
}

#[test]
fn excludes_file_comes_from_git_configuration() {
    let home = TestDir::new("cfg-home");
    let repo = TestDir::new("cfg-repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    let git_dir = repo.path().join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    // Nothing configured: Git's default path.
    let default = Some(home.path().join(".config/git/ignore"));
    assert_eq!(user_excludes_file(repo.path()), default);
    // A global value, with `~` and a comment after it.
    fs::write(
        home.path().join(".gitconfig"),
        b"[core]\n\texcludesFile = ~/mine.txt ; my list\n",
    )
    .unwrap();
    let mine = Some(home.path().join("mine.txt"));
    assert_eq!(user_excludes_file(repo.path()), mine);
    // A relative value stays relative, as Git takes it, and the
    // Repository's own config wins over the global one.
    fs::write(
        git_dir.join("config"),
        b"[core]\n\texcludesFile = rel-ignore\n",
    )
    .unwrap();
    let rel = Some(PathBuf::from("rel-ignore"));
    assert_eq!(user_excludes_file(repo.path()), rel);
    // `$XDG_CONFIG_HOME/git/config` is read, but `~/.gitconfig` after it,
    // so the global file keeps winning while it sets the key.
    fs::write(git_dir.join("config"), b"").unwrap();
    let xdg_dir = home.path().join(".config").join("git");
    fs::create_dir_all(&xdg_dir).unwrap();
    fs::write(
        xdg_dir.join("config"),
        b"[core]\nexcludesFile = xdg-ignore\n",
    )
    .unwrap();
    let xdg = Some(PathBuf::from("xdg-ignore"));
    assert_eq!(user_excludes_file(repo.path()), mine);
    fs::remove_file(home.path().join(".gitconfig")).unwrap();
    assert_eq!(user_excludes_file(repo.path()), xdg);
    fs::write(
        home.path().join(".gitconfig"),
        b"[core]\nexcludesFile = home\n",
    )
    .unwrap();
    let home_value = Some(PathBuf::from("home"));
    assert_eq!(user_excludes_file(repo.path()), home_value);
    // Only `core.excludesFile` counts, and only inside `[core]`.
    fs::write(
        home.path().join(".gitconfig"),
        b"[user]\nexcludesFile = no\n",
    )
    .unwrap();
    assert_eq!(user_excludes_file(repo.path()), xdg);
    // An empty value turns the file off, as git-config(1) says.
    fs::write(git_dir.join("config"), b"[core]\nexcludesFile =\n").unwrap();
    assert_eq!(user_excludes_file(repo.path()), None);
    // Without `$XDG_CONFIG_HOME`, `~/.config/git/config` is read instead.
    env.remove("XDG_CONFIG_HOME");
    fs::write(git_dir.join("config"), b"").unwrap();
    assert_eq!(user_excludes_file(repo.path()), xdg);
}

#[test]
fn quoted_exclude_path_with_escaped_quote_keeps_later_comment_marker() {
    let value = r#""file\" #name" # trailing comment"#;
    let stripped = strip_comment(value);
    assert_eq!(unquote(stripped.trim()), "file\" #name");
}

#[test]
fn configured_exclude_path_round_trips_quote_and_comment_marker() {
    let home = TestDir::new("quoted-excludes-home");
    let repo = TestDir::new("quoted-excludes-repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    fs::create_dir_all(repo.path().join(".git")).unwrap();
    let filename = home.path().join("quoted\" #ignore");
    let encoded = filename
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    fs::write(
        home.path().join(".gitconfig"),
        format!("[core]\nexcludesFile = \"{encoded}\" ; trailing comment\n"),
    )
    .unwrap();
    assert_eq!(user_excludes_file(repo.path()), Some(filename));
}

#[test]
fn default_excludes_file_follows_xdg_then_home() {
    let home = TestDir::new("xdg-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    env.set("XDG_CONFIG_HOME", home.path().join("xdg"));
    let xdg = Some(home.path().join("xdg").join("git").join("ignore"));
    assert_eq!(default_excludes_file(), xdg);
    env.remove("XDG_CONFIG_HOME");
    let config = Some(home.path().join(".config").join("git").join("ignore"));
    assert_eq!(default_excludes_file(), config);
    env.remove("HOME");
    env.set("USERPROFILE", home.path().join("profile"));
    let profile = home.path().join("profile").join(".config").join("git");
    assert_eq!(default_excludes_file(), Some(profile.join("ignore")));
    env.remove("USERPROFILE");
    assert_eq!(default_excludes_file(), None);
}

#[cfg(windows)]
#[test]
fn the_system_config_comes_from_programdata() {
    let dir = TestDir::new("system-cfg");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("GIT_CONFIG_NOSYSTEM");
    env.set("PROGRAMDATA", dir.path());
    let expected = Some(dir.path().join("Git").join("config"));
    assert_eq!(system_config_file(), expected);
}

#[test]
fn hostile_pattern_is_fast() {
    let pattern = format!("{}x\n", "*a".repeat(40));
    let r = rules(&[("", pattern.as_str())]);
    assert!(!ignored(&r, &"a".repeat(2000)));
    let deep = "**/a/".repeat(30) + "z";
    let r = rules(&[("", deep.as_str())]);
    assert!(!ignored(&r, &"a/".repeat(500)));
}

#[test]
fn configured_excludes_file_handles_oversized_non_regular_and_global_symlinks() {
    let home = TestDir::new("ignore-bounded-home");
    let repo = TestDir::new("ignore-bounded-repo");
    fs::create_dir_all(repo.path().join(".git")).unwrap();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());

    let repo_cfg = repo.path().join(".git").join("config");
    fs::File::create(&repo_cfg)
        .unwrap()
        .set_len(MAX_GIT_CONFIG_BYTES + 1)
        .unwrap();
    assert_eq!(configured_excludes_file(repo.path()), None);
    fs::remove_file(&repo_cfg).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Symlinked global config to a regular file still works.
        let target_global = home.path().join("real-gitconfig");
        let custom_excl = home.path().join("custom.ignore");
        fs::write(
            &target_global,
            format!("[core]\n\texcludesFile = {}\n", custom_excl.display()),
        )
        .unwrap();
        let global_link = home.path().join(".gitconfig");
        symlink(&target_global, &global_link).unwrap();
        assert_eq!(
            configured_excludes_file(repo.path()),
            Some(ExcludesSetting::File(custom_excl.clone()))
        );

        // FIFO and symlink to /dev/null at repo .git/config do not hang and are skipped.
        crate::mkfifo_for_test(&repo_cfg, "0600");
        assert_eq!(
            configured_excludes_file(repo.path()),
            Some(ExcludesSetting::File(custom_excl.clone()))
        );
        fs::remove_file(&repo_cfg).unwrap();
        symlink("/dev/null", &repo_cfg).unwrap();
        assert_eq!(
            configured_excludes_file(repo.path()),
            Some(ExcludesSetting::File(custom_excl))
        );
        fs::remove_file(&repo_cfg).unwrap();

        // Symlinked global config pointing to a FIFO or /dev/null does not hang and is skipped.
        let fifo_global = home.path().join("fifo-global");
        crate::mkfifo_for_test(&fifo_global, "0600");
        fs::remove_file(&global_link).unwrap();
        symlink(&fifo_global, &global_link).unwrap();
        assert_eq!(configured_excludes_file(repo.path()), None);
    }
}

#[cfg(unix)]
#[test]
fn git_excludes_rejects_symlinked_dot_git_and_bridge_config() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("excludes-symlink-git");
    let home = TestDir::new("excludes-symlink-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());

    let root = dir.path().join("repo");
    let ord = root.join(".ord");
    let foreign_git = dir.path().join("foreign-git");
    fs::create_dir_all(foreign_git.join("info")).unwrap();
    fs::create_dir_all(ord.join("git")).unwrap();
    fs::write(ord.join("git").join("config"), b"format = 1\n").unwrap();
    symlink(&foreign_git, root.join(".git")).unwrap();

    assert!(git_excludes(&root, &ord).is_none());

    // Replace symlinked .git with a real dir, then symlink .ord/git/config.
    fs::remove_file(root.join(".git")).unwrap();
    fs::create_dir_all(root.join(".git").join("info")).unwrap();
    let outside_cfg = dir.path().join("outside-bridge-config");
    fs::write(&outside_cfg, b"format = 1\n").unwrap();
    fs::remove_file(ord.join("git").join("config")).unwrap();
    symlink(&outside_cfg, ord.join("git").join("config")).unwrap();
    assert!(git_excludes(&root, &ord).is_none());
}

#[test]
fn config_files_ignores_git_config_global_and_system_env() {
    let home = TestDir::new("ignore-env-home");
    let repo = TestDir::new("ignore-env-repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    fs::create_dir_all(repo.path().join(".git")).unwrap();

    let injected_global = home.path().join("injected-global");
    let injected_system = home.path().join("injected-system");
    fs::write(
        &injected_global,
        b"[core]\n\texcludesFile = from-global-env\n",
    )
    .unwrap();
    fs::write(
        &injected_system,
        b"[core]\n\texcludesFile = from-system-env\n",
    )
    .unwrap();
    env.set("GIT_CONFIG_GLOBAL", &injected_global);
    env.set("GIT_CONFIG_SYSTEM", &injected_system);
    env.remove("GIT_CONFIG_NOSYSTEM");

    let default = Some(home.path().join(".config").join("git").join("ignore"));
    assert_eq!(user_excludes_file(repo.path()), default);
}

#[test]
fn lazy_segs_buf_matches_general_and_non_general_patterns() {
    let r = rules(&[(
        "",
        "*.log\n/root_only\nsrc/gen/*.rs\na/**/middle/**/end.txt\n!a/**/keep/**/end.txt\nout/**\n",
    )]);
    assert!(ignored(&r, "debug.log"));
    assert!(ignored(&r, "root_only"));
    assert!(!ignored(&r, "sub/root_only"));
    assert!(ignored(&r, "src/gen/foo.rs"));
    assert!(!ignored(&r, "src/gen/sub/foo.rs"));
    // Fast-reject on first_m / last_m and full General matching reusing SegsBuf.
    assert!(!ignored(&r, "b/x/middle/y/end.txt"));
    assert!(!ignored(&r, "a/x/middle/y/other.txt"));
    assert!(ignored(&r, "a/x/middle/y/end.txt"));
    assert!(!ignored(&r, "a/x/middle/keep/y/end.txt"));
    assert!(ignored(&r, "out/a/b/c"));
}

#[test]
fn indexed_rule_list_preserves_precedence_for_literals_extensions_dir_only_and_fallback() {
    // Multi-dot extension vs single-dot extension vs literal vs fallback vs dir_only.
    let mut r = rules(&[(
        "",
        "*.rs\n!*.gen.rs\nkeep.rs\n!keep.rs/\nfoo/\n!foo\ntemp-*\n!temp-keep.rs\n",
    )]);
    // Single-dot extension matches `.rs`, overridden by later multi-dot `!*.gen.rs`.
    assert!(ignored(&r, "src/lib.rs"));
    assert!(!ignored(&r, "src/lib.gen.rs"));
    // Literal `keep.rs` overrides `*.rs`, and later `!keep.rs/` only un-ignores directories.
    assert!(ignored(&r, "keep.rs"));
    assert!(!ignored_dir(&r, "keep.rs"));
    // `foo/` is dir-only, later `!foo` applies to both files and directories.
    assert!(!ignored(&r, "foo"));
    assert!(!ignored_dir(&r, "foo"));
    // Fallback `temp-*` (idx 6) overrides `!*.gen.rs` (idx 1), overridden by `!temp-keep.rs` (idx 7).
    assert!(ignored(&r, "temp-a.gen.rs"));
    assert!(!ignored(&r, "temp-keep.rs"));

    // Appending a second file for the same directory continues rule numbering monotonically.
    r.add_file(b"", b"*.gen.rs\n!special.gen.rs\n");
    assert!(ignored(&r, "src/lib.gen.rs"));
    assert!(!ignored(&r, "src/special.gen.rs"));
}

#[test]
fn walk_scope_cursor_matches_nested_and_git_exclude_precedence() {
    let mut r = IgnoreRules::new();
    r.add_exclude_file(ExcludeSource::ExcludesFile, b"*.log\n*.bak\n");
    r.add_exclude_file(ExcludeSource::InfoExclude, b"!*.bak\ninfo-only\n");
    r.add_file(b"", b"!root.log\n*.tmp\n");

    // Empty nested `.gitignore` pushes nothing.
    assert!(!r.push_scope(b"empty", b"# comment only\n\n"));

    // Enter `sub` with nested rules overriding root & git excludes.
    assert!(r.push_scope(b"sub", b"!keep.tmp\n/only\n*.gen.rs\n"));
    assert!(!r.is_ignored_in_scope(b"sub/keep.tmp", false));
    assert!(r.is_ignored_in_scope_with_basename(b"sub/other.tmp", b"other.tmp", false));
    assert!(r.is_ignored_in_scope(b"sub/only", false));
    assert!(!r.is_ignored_in_scope(b"sub/nested/only", false));
    assert!(r.is_ignored_in_scope(b"sub/a.log", false));
    assert!(!r.is_ignored_in_scope(b"sub/a.bak", false));
    assert!(r.is_ignored_in_scope(b"sub/info-only", false));

    // Enter deeper `sub/deep` overriding `sub`.
    assert!(r.push_scope(b"sub/deep", b"!keep.gen.rs\n"));
    assert!(!r.is_ignored_in_scope_with_basename(b"sub/deep/keep.gen.rs", b"keep.gen.rs", false));
    assert!(r.is_ignored_in_scope_with_basename(b"sub/deep/other.gen.rs", b"other.gen.rs", false));

    // Pop `sub/deep` -> `sub` rules apply again.
    r.pop_scope();
    assert!(r.is_ignored_in_scope(b"sub/deep/keep.gen.rs", false));

    // Pop `sub` -> only root and git excludes apply.
    r.pop_scope();
    assert!(r.is_ignored_in_scope(b"sub/keep.tmp", false));
    assert!(!r.is_ignored_in_scope(b"sub/only", false));
    assert!(!r.is_ignored_in_scope(b"root.log", false));
}

#[test]
fn ignore_case_matches_literals_prefixes_suffixes_globs_and_classes() {
    let patterns = concat!(
        ".env\n",
        "build/\n",
        "temp-*\n",
        "*.log\n",
        "!KEEP.LOG\n",
        "*.gen.rs\n",
        "!Special.Gen.RS\n",
        "foo*.bar\n",
        "ab*bc\n",
        "[a-c]x\n",
        "[A-C]y\n",
        "[!a-c]z\n",
        "[A-z]w\n",
        "[Z-a]v\n",
        "q?r\n",
        "a/**/b\n",
        "/RootOnly\n",
    );

    // Case-sensitive default (`IgnoreRules::new()` and `with_ignore_case(false)`).
    for sensitive in [IgnoreRules::new(), IgnoreRules::with_ignore_case(false)] {
        let mut r = sensitive;
        r.add_file(b"", patterns.as_bytes());
        assert!(ignored(&r, ".env"));
        assert!(!ignored(&r, ".ENV"));
        assert!(!ignored_dir(&r, "Build"));
        assert!(!ignored(&r, "Build/out.txt"));
        assert!(!ignored(&r, "TEMP-1"));
        assert!(ignored(&r, "a.log"));
        assert!(!ignored(&r, "a.LOG"));
        assert!(ignored(&r, "keep.log"));
        assert!(!ignored(&r, "FOO123.BAR"));
        assert!(!ignored(&r, "Bx"));
        assert!(!ignored(&r, "by"));
        assert!(ignored(&r, "Bz"));
        assert!(!ignored(&r, "A/mid/B"));
        assert!(!ignored(&r, "rootonly"));
    }

    // Case-insensitive (`IgnoreRules::with_ignore_case(true)`).
    let mut r = IgnoreRules::with_ignore_case(true);
    r.add_file(b"", patterns.as_bytes());

    // Literals & dir-only.
    assert!(ignored(&r, ".env"));
    assert!(ignored(&r, ".ENV"));
    assert!(ignored(&r, "Sub/.Env"));
    assert!(ignored_dir(&r, "Build"));
    assert!(ignored(&r, "Build/out.txt"));
    assert!(!ignored(&r, "Build"));
    assert!(ignored(&r, "rootonly"));
    assert!(ignored(&r, "ROOTONLY"));
    assert!(!ignored(&r, "sub/ROOTONLY"));

    // Prefixes, suffixes (indexed extensions), and mixed-case negations.
    assert!(ignored(&r, "TEMP-123"));
    assert!(ignored(&r, "a.LOG"));
    assert!(!ignored(&r, "keep.log"));
    assert!(!ignored(&r, "Keep.Log"));
    assert!(ignored(&r, "src/MOD.GEN.RS"));
    assert!(!ignored(&r, "src/special.gen.rs"));

    // PrefixSuffix.
    assert!(ignored(&r, "FOO123.BAR"));
    assert!(ignored(&r, "Foo.Bar"));
    assert!(!ignored(&r, "ABc"));
    assert!(ignored(&r, "ABbc"));
    assert!(ignored(&r, "AbXBc"));

    // Globs and character classes matching Git's WM_CASEFOLD semantics.
    assert!(ignored(&r, "bx"));
    assert!(ignored(&r, "BX"));
    assert!(ignored(&r, "by"));
    assert!(ignored(&r, "BY"));
    assert!(ignored(&r, "dz"));
    assert!(!ignored(&r, "aZ"));
    assert!(!ignored(&r, "Az"));
    assert!(ignored(&r, "Dz"));
    assert!(ignored(&r, "_w"));
    assert!(ignored(&r, "Aw"));
    assert!(ignored(&r, "zw"));
    assert!(ignored(&r, "zv"));
    assert!(ignored(&r, "Zv"));
    assert!(ignored(&r, "_v"));
    assert!(ignored(&r, "av"));
    assert!(ignored(&r, "Av"));
    assert!(ignored(&r, "Q1R"));

    // Multi-segment `**` patterns.
    assert!(ignored(&r, "A/B"));
    assert!(ignored(&r, "A/x/y/B"));
    assert!(!ignored(&r, "B"));
}

#[test]
fn ignore_case_nested_dirs_walk_scope_excludes_and_non_ascii() {
    let mut r = IgnoreRules::with_ignore_case(true);
    r.add_exclude_file(ExcludeSource::ExcludesFile, b"*.TMP\n");
    r.add_exclude_file(ExcludeSource::InfoExclude, b"!Keep.Tmp\n");
    r.add_file(b"", b".env\n!keep.env\n");
    r.add_file(b"Sub", b"!SubKeep.tmp\n/LocalOnly\n");

    // Excludes and literal negations fold across layers.
    assert!(ignored(&r, "a.tmp"));
    assert!(!ignored(&r, "KEEP.TMP"));
    assert!(ignored(&r, ".ENV"));
    assert!(!ignored(&r, "KEEP.ENV"));

    // Nested `.gitignore` dir key folds case-insensitively.
    assert!(!ignored(&r, "sub/subkeep.TMP"));
    assert!(ignored(&r, "sub/localonly"));
    assert!(!ignored(&r, "sub/deep/localonly"));

    // Walk-stack scopes inherit `ignore_case`.
    assert!(r.push_scope(b"Work", b"*.LOG\n!Ok.Log\n"));
    assert!(r.is_ignored_in_scope_with_basename(b"Work/app.log", b"app.log", false));
    assert!(!r.is_ignored_in_scope_with_basename(b"Work/OK.LOG", b"OK.LOG", false));
    r.pop_scope();

    // Non-ASCII bytes are NOT Unicode case-folded (matches Git's ASCII WM_CASEFOLD).
    let mut non_ascii = IgnoreRules::with_ignore_case(true);
    non_ascii.add_file(b"", "caf\u{e9}\n".as_bytes());
    assert!(ignored(&non_ascii, "CAF\u{e9}"));
    assert!(!ignored(&non_ascii, "caf\u{c9}"));
}

#[test]
fn git_excludes_resolves_linked_worktree_common_dir_and_rejects_bad_gitfiles() {
    let dir = TestDir::new("wt-excludes");
    let home = TestDir::new("wt-excludes-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());

    // Build a valid linked Git worktree layout:
    //   <main>/.git/
    //     config
    //     info/exclude
    //     worktrees/wt1/
    //       commondir -> ../..
    //       gitdir    -> <wt>/.git
    //   <wt>/.git     -> gitdir: <main>/.git/worktrees/wt1
    let main_git = dir.path().join("main").join(".git");
    let wt_git_dir = main_git.join("worktrees").join("wt1");
    let wt_root = dir.path().join("wt1");
    let wt_ord = wt_root.join(".ord");
    fs::create_dir_all(main_git.join("info")).unwrap();
    fs::create_dir_all(&wt_git_dir).unwrap();
    fs::create_dir_all(wt_ord.join("git")).unwrap();

    let custom_excludes = dir.path().join("shared-excludes");
    fs::write(&custom_excludes, b"*.secret\n").unwrap();
    fs::write(
        main_git.join("config"),
        format!(
            "[core]\n\texcludesFile = {}\n",
            custom_excludes.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    fs::write(main_git.join("info").join("exclude"), b"*.local\n").unwrap();
    fs::write(wt_git_dir.join("commondir"), b"../..\n").unwrap();
    fs::write(
        wt_root.join(".git"),
        format!("gitdir: {}\n", wt_git_dir.display()),
    )
    .unwrap();
    fs::write(
        wt_git_dir.join("gitdir"),
        format!("{}\n", wt_root.join(".git").display()),
    )
    .unwrap();
    fs::write(wt_ord.join("git").join("config"), b"format = 1\n").unwrap();

    let resolved = crate::git_dirs::resolve_git_dirs(&wt_root).unwrap();
    assert!(resolved.is_linked_worktree);
    assert_ne!(resolved.git_dir, resolved.common_dir);

    // Verify lock_paths maps index.lock/HEAD.lock to git_dir and packed-refs.lock to common_dir.
    let lock_paths = resolved.lock_paths();
    assert_eq!(
        lock_paths,
        [
            (
                "index.lock",
                resolved.git_dir.join("index.lock"),
                resolved.git_dir.as_path(),
            ),
            (
                "HEAD.lock",
                resolved.git_dir.join("HEAD.lock"),
                resolved.git_dir.as_path(),
            ),
            (
                "packed-refs.lock",
                resolved.common_dir.join("packed-refs.lock"),
                resolved.common_dir.as_path(),
            ),
        ]
    );

    // git_excludes resolves common_dir/config for core.excludesFile and common_dir/info/exclude.
    let excludes = git_excludes(&wt_root, &wt_ord).expect("linked worktree excludes");
    assert_eq!(
        excludes,
        vec![
            (
                ExcludeSource::ExcludesFile,
                PathBuf::from(custom_excludes.to_string_lossy().replace('\\', "/")),
            ),
            (ExcludeSource::InfoExclude, resolved.info_exclude_path()),
        ]
    );

    // Malformed / submodule-like gitfile (no commondir) must be rejected.
    let bad_root = dir.path().join("bad-wt");
    let bad_ord = bad_root.join(".ord");
    let bad_target = dir.path().join("bad-target");
    fs::create_dir_all(&bad_target).unwrap();
    fs::create_dir_all(bad_ord.join("git")).unwrap();
    fs::write(
        bad_root.join(".git"),
        format!("gitdir: {}\n", bad_target.display()),
    )
    .unwrap();
    fs::write(bad_ord.join("git").join("config"), b"format = 1\n").unwrap();
    assert!(git_excludes(&bad_root, &bad_ord).is_none());

    // Symlink `.git` must still be rejected.
    #[cfg(unix)]
    {
        let sym_root = dir.path().join("sym-wt");
        let sym_ord = sym_root.join(".ord");
        fs::create_dir_all(sym_ord.join("git")).unwrap();
        std::os::unix::fs::symlink(&main_git, sym_root.join(".git")).unwrap();
        fs::write(sym_ord.join("git").join("config"), b"format = 1\n").unwrap();
        assert!(git_excludes(&sym_root, &sym_ord).is_none());
    }
}

#[test]
fn with_scope_skips_empty_files_and_shares_arc_layers() {
    let mut base = IgnoreRules::new();
    base.add_exclude_file(ExcludeSource::ExcludesFile, b"*.log\n");
    base.add_exclude_file(ExcludeSource::InfoExclude, b"!keep.log\n");

    // Empty / comment-only files return None for both root and nested scopes.
    assert!(base.with_scope(b"", b"").is_none());
    assert!(base.with_scope(b"", b"# comment only\n   \n").is_none());
    assert!(base.with_scope(b"sub", b"# comment only\n\n").is_none());

    // Attaching root rules shares exclude layers and populates root.
    let with_root = base
        .with_scope(b"", b"/target/\n*.tmp\n")
        .expect("non-empty root");
    assert!(Arc::ptr_eq(&base.info_exclude, &with_root.info_exclude));
    assert!(Arc::ptr_eq(&base.excludes_file, &with_root.excludes_file));
    assert!(!Arc::ptr_eq(&base.root, &with_root.root));
    assert!(base.root.is_empty());
    assert!(with_root.is_ignored_in_scope(b"target", true));
    assert!(!with_root.is_ignored_in_scope(b"target", false));

    // Attaching a nested scope shares root and exclude layers.
    let with_sub = with_root
        .with_scope(b"sub", b"!keep.tmp\n/local\n")
        .expect("non-empty nested");
    assert!(Arc::ptr_eq(&with_root.root, &with_sub.root));
    assert!(Arc::ptr_eq(&with_root.info_exclude, &with_sub.info_exclude));
    assert!(Arc::ptr_eq(
        &with_root.excludes_file,
        &with_sub.excludes_file
    ));
    assert_eq!(with_sub.walk_stack.len(), 1);
    assert!(!with_sub.is_ignored_in_scope(b"sub/keep.tmp", false));
    assert!(with_sub.is_ignored_in_scope(b"sub/local", false));
    assert!(!with_sub.is_ignored_in_scope(b"sub/deep/local", false));

    // Attaching a deeper scope shares the parent walk_stack layer too.
    let with_deep = with_sub
        .with_scope(b"sub/deep", b"docs/out\n")
        .expect("non-empty deep");
    assert!(Arc::ptr_eq(&with_sub.root, &with_deep.root));
    assert_eq!(with_deep.walk_stack.len(), 2);
    assert!(Arc::ptr_eq(
        &with_sub.walk_stack.first().unwrap().rules,
        &with_deep.walk_stack.first().unwrap().rules,
    ));
    assert!(with_deep.is_ignored_in_scope(b"sub/deep/docs/out", false));
    assert!(!with_sub.is_ignored_in_scope(b"sub/deep/docs/out", false));

    // Copy-on-write via Arc::make_mut keeps shared clones isolated.
    let mut mutated = with_root.clone();
    assert!(Arc::ptr_eq(&with_root.root, &mutated.root));
    // Empty add_file / add_exclude_file does not break Arc sharing.
    mutated.add_file(b"", b"# nothing\n");
    mutated.add_exclude_file(ExcludeSource::InfoExclude, b"\n");
    assert!(Arc::ptr_eq(&with_root.root, &mutated.root));
    assert!(Arc::ptr_eq(&with_root.info_exclude, &mutated.info_exclude));

    mutated.add_file(b"", b"!keep.tmp\n");
    assert!(!Arc::ptr_eq(&with_root.root, &mutated.root));
    assert!(with_root.is_ignored(b"keep.tmp", false));
    assert!(!mutated.is_ignored(b"keep.tmp", false));
}

#[test]
fn indexed_anchored_root_and_fixed_literals_preserve_precedence_and_case_folding() {
    // Pure anchored literals should be indexed without entering fallback.
    let indexed_only = rules(&[(
        "",
        "/target/\n/dist\n!/dist/\ndocs/build\n!docs/build/\n/a/b/c\n",
    )]);
    assert!(indexed_only.root.fallback.is_empty());
    assert_eq!(indexed_only.root.root_literals.len(), 2);
    assert_eq!(indexed_only.root.fixed_literals.len(), 2);

    assert!(ignored_dir(&indexed_only, "target"));
    assert!(!ignored(&indexed_only, "target"));
    assert!(!ignored_dir(&indexed_only, "sub/target"));
    assert!(ignored(&indexed_only, "dist"));
    assert!(!ignored_dir(&indexed_only, "dist"));
    assert!(!ignored(&indexed_only, "sub/dist"));
    assert!(ignored(&indexed_only, "docs/build"));
    assert!(!ignored_dir(&indexed_only, "docs/build"));
    assert!(!ignored(&indexed_only, "x/docs/build"));
    assert!(ignored(&indexed_only, "a/b/c"));
    assert!(ignored(&indexed_only, "a/b/c/d"));
    assert!(!indexed_only.is_ignored_entry(b"a/b/c/d", false));
    assert!(!ignored(&indexed_only, "a/b/d"));

    // Non-literal RootSingle and Fixed patterns remain in fallback.
    let mixed_wildcards = rules(&[("", "/temp-*\nsrc/gen/*.rs\n/exact\nsrc/gen/exact.rs\n")]);
    assert_eq!(mixed_wildcards.root.fallback.len(), 2);
    assert_eq!(mixed_wildcards.root.root_literals.len(), 1);
    assert_eq!(mixed_wildcards.root.fixed_literals.len(), 1);
    assert!(ignored(&mixed_wildcards, "temp-1"));
    assert!(!ignored(&mixed_wildcards, "sub/temp-1"));
    assert!(ignored(&mixed_wildcards, "src/gen/foo.rs"));
    assert!(ignored(&mixed_wildcards, "src/gen/exact.rs"));
    assert!(ignored(&mixed_wildcards, "exact"));

    // Exact rule-index ordering across fallback, basename literals, extensions,
    // root_literals, and fixed_literals.
    let precedence = rules(&[(
        "",
        concat!(
            "docs/*\n",         // 0: fallback (ignored)
            "!docs/keep\n",     // 1: fixed_literals (negated)
            "docs/k*\n",        // 2: fallback (ignored)
            "!docs/keep2\n",    // 3: fixed_literals (negated)
            "/root-*\n",        // 4: fallback (ignored)
            "!/root-a\n",       // 5: root_literals (negated)
            "/root-a/\n",       // 6: root_literals (dir_only ignored)
            "*.txt\n",          // 7: extensions (ignored)
            "!docs/note.txt\n", // 8: fixed_literals (negated)
            "/root.txt\n",      // 9: root_literals (ignored)
            "!root.txt\n",      // 10: literals (negated)
            "/root.txt/\n",     // 11: root_literals (dir_only ignored)
        ),
    )]);
    // Rule 2 (`docs/k*`) beats rule 1 (`!docs/keep`).
    assert!(ignored(&precedence, "docs/keep"));
    // Rule 3 (`!docs/keep2`) beats rule 2 (`docs/k*`).
    assert!(!ignored(&precedence, "docs/keep2"));
    // Rule 5 (`!/root-a`) beats rule 4 (`/root-*`) for files, but rule 6 (`/root-a/`) wins for dirs.
    assert!(!ignored(&precedence, "root-a"));
    assert!(ignored_dir(&precedence, "root-a"));
    // Rule 8 (`!docs/note.txt`) beats rule 7 (`*.txt`), only at `docs/note.txt`.
    assert!(!ignored(&precedence, "docs/note.txt"));
    assert!(ignored(&precedence, "other/note.txt"));
    // Rule 10 (`!root.txt`) beats rule 9 (`/root.txt`) for files; rule 11 (`/root.txt/`) wins for dirs.
    assert!(!ignored(&precedence, "root.txt"));
    assert!(ignored_dir(&precedence, "root.txt"));
    assert!(!ignored_dir(&precedence, "sub/root.txt"));

    // ASCII case folding for root_literals and fixed_literals.
    let mut folded = IgnoreRules::with_ignore_case(true);
    folded.add_file(
        b"",
        b"/RootDir/\nDocs/Build\n!Docs/Build/\n/Caf\xc3\xa9\nSub/Caf\xc3\xa9\n",
    );
    assert!(folded.root.fallback.is_empty());
    assert!(ignored_dir(&folded, "rootdir"));
    assert!(ignored_dir(&folded, "ROOTDIR"));
    assert!(!ignored(&folded, "rootdir"));
    assert!(!ignored_dir(&folded, "sub/rootdir"));
    assert!(ignored(&folded, "docs/build"));
    assert!(ignored(&folded, "DOCS/BUILD"));
    assert!(!ignored_dir(&folded, "docs/build"));
    // Non-ASCII bytes are not Unicode case-folded.
    assert!(ignored(&folded, "caf\u{e9}"));
    assert!(!ignored(&folded, "caf\u{c9}"));
    assert!(ignored(&folded, "SUB/caf\u{e9}"));
    assert!(!ignored(&folded, "SUB/caf\u{c9}"));
}
