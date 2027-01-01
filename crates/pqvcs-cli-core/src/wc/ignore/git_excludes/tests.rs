use std::fs;
use std::path::{Path, PathBuf};

use super::{configured_excludes_file, user_excludes_file, ExcludesSetting};
use crate::env::EnvGuard;
use crate::ops::test_support::TestDir;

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

#[test]
fn excludes_file_handles_windows_unc_partial_quotes_trailing_backslash_and_inline_comments() {
    let home = TestDir::new();
    let repo = TestDir::new();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &home.0);
    let git_dir = repo.0.join(".git");
    fs::create_dir_all(&git_dir).unwrap();

    // Unquoted Windows path escapes.
    fs::write(
        git_dir.join("config"),
        b"[core]\n\texcludesFile = C:\\\\Users\\\\alice\\\\.gitignore\n",
    )
    .unwrap();
    assert_eq!(
        configured_excludes_file(&repo.0),
        Some(ExcludesSetting::File(PathBuf::from(
            r"C:\Users\alice\.gitignore"
        )))
    );

    // Unquoted UNC path escapes.
    fs::write(
        git_dir.join("config"),
        b"[core]\n\texcludesFile = \\\\\\\\server\\\\share\\\\.gitignore\n",
    )
    .unwrap();
    assert_eq!(
        configured_excludes_file(&repo.0),
        Some(ExcludesSetting::File(PathBuf::from(
            r"\\server\share\.gitignore"
        )))
    );

    // Partial double quotes with tilde expansion.
    fs::write(
        git_dir.join("config"),
        b"[core]\n\texcludesFile = ~/\"my ignores\"\n",
    )
    .unwrap();
    assert_eq!(user_excludes_file(&repo.0), Some(home.0.join("my ignores")));

    // Trailing escaped backslash must not swallow the following key.
    fs::write(
        git_dir.join("config"),
        b"[core]\n\tother = C:\\\\Users\\\\alice\\\\\n\texcludesFile = after-trailing-bs\n",
    )
    .unwrap();
    assert_eq!(
        configured_excludes_file(&repo.0),
        Some(ExcludesSetting::File(PathBuf::from("after-trailing-bs")))
    );

    // Inline `#` and `;` comments without preceding whitespace.
    fs::write(
        git_dir.join("config"),
        b"[core]\n\texcludesFile = foo#comment\n",
    )
    .unwrap();
    assert_eq!(
        configured_excludes_file(&repo.0),
        Some(ExcludesSetting::File(PathBuf::from("foo")))
    );
    fs::write(
        git_dir.join("config"),
        b"[core]\n\texcludesFile = bar;comment\n",
    )
    .unwrap();
    assert_eq!(
        configured_excludes_file(&repo.0),
        Some(ExcludesSetting::File(PathBuf::from("bar")))
    );
}

#[test]
fn excludes_file_loads_config_worktree_only_when_extensions_worktree_config_enabled() {
    let dir = TestDir::new();
    let home = TestDir::new();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &home.0);

    // Linked worktree layout.
    let main_git = dir.0.join("main").join(".git");
    let wt_git_dir = main_git.join("worktrees").join("wt1");
    let wt_root = dir.0.join("wt1");
    fs::create_dir_all(&wt_git_dir).unwrap();
    fs::create_dir_all(&wt_root).unwrap();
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

    // Without extensions.worktreeConfig, config.worktree is ignored.
    fs::write(
        main_git.join("config"),
        b"[core]\n\texcludesFile = shared-ignore\n",
    )
    .unwrap();
    fs::write(
        wt_git_dir.join("config.worktree"),
        b"[core]\n\texcludesFile = wt-ignore\n",
    )
    .unwrap();
    assert_eq!(
        configured_excludes_file(&wt_root),
        Some(ExcludesSetting::File(PathBuf::from("shared-ignore")))
    );

    // With extensions.worktreeConfig = false, config.worktree is still ignored.
    fs::write(
        main_git.join("config"),
        b"[extensions]\n\tworktreeConfig = false\n[core]\n\texcludesFile = shared-ignore\n",
    )
    .unwrap();
    assert_eq!(
        configured_excludes_file(&wt_root),
        Some(ExcludesSetting::File(PathBuf::from("shared-ignore")))
    );

    // With extensions.worktreeConfig = true, config.worktree overrides common_dir/config.
    fs::write(
        main_git.join("config"),
        b"[core]\n\trepositoryformatversion = 1\n\texcludesFile = shared-ignore\n[extensions]\n\tworktreeConfig = true\n",
    )
    .unwrap();
    assert_eq!(
        configured_excludes_file(&wt_root),
        Some(ExcludesSetting::File(PathBuf::from("wt-ignore")))
    );

    // Empty excludesFile in config.worktree disables excludes.
    fs::write(
        wt_git_dir.join("config.worktree"),
        b"[core]\n\texcludesFile =\n",
    )
    .unwrap();
    assert_eq!(
        configured_excludes_file(&wt_root),
        Some(ExcludesSetting::Off)
    );

    // Missing config.worktree falls back to common_dir/config.
    fs::remove_file(wt_git_dir.join("config.worktree")).unwrap();
    assert_eq!(
        configured_excludes_file(&wt_root),
        Some(ExcludesSetting::File(PathBuf::from("shared-ignore")))
    );

    // Symlinked config.worktree is refused and falls back to common_dir/config.
    #[cfg(unix)]
    {
        let outside = dir.0.join("outside-wt-config");
        fs::write(&outside, b"[core]\n\texcludesFile = symlinked-ignore\n").unwrap();
        std::os::unix::fs::symlink(&outside, wt_git_dir.join("config.worktree")).unwrap();
        assert_eq!(
            configured_excludes_file(&wt_root),
            Some(ExcludesSetting::File(PathBuf::from("shared-ignore")))
        );
    }
}
