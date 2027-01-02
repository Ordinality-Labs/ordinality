//! Unit tests for conditional `[when.path "..."]` and `[when.remote "..."]`
//! preference blocks, matching logic, and layered precedence.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::conditional::{canonicalize_calls, read_repo_remote_urls, reset_canonicalize_calls};
use super::{
    expand_tilde_path, path_prefix_matches, read_local_preferences_if_exists,
    remote_pattern_matches, LayeredPreferences, PrefKey, PrefScope, Preferences, ScopeCondition,
};
use crate::env::EnvGuard;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn parse_render_roundtrip_with_when_path_and_when_remote_blocks() {
    let input = concat!(
        "user.name = Default User\n",
        "user.email = default@example.com\n",
        "\n",
        "[when.path \"~/work/\"]\n",
        "user.name = Alice Work\n",
        "user.email = alice@work.example\n",
        "key.dir = ~/work-keys\n",
        "\n",
        "[when.remote \"git@github.com:acme/*\"]\n",
        "agent.deny_paths = secrets/**\n",
        "\n",
        "[when.path \"/tmp/quoted \\\"dir\\\" \\\\path\"]\n",
        "diff.context = 5\n",
    );

    let parsed = Preferences::parse(input.as_bytes()).unwrap();
    assert_eq!(parsed.get(&PrefKey::UserName), Some("Default User"));
    assert_eq!(parsed.conditionals().len(), 3);
    assert_eq!(
        parsed.conditionals()[0].condition(),
        &ScopeCondition::Path("~/work/".to_owned())
    );
    assert_eq!(
        parsed.conditionals()[0].get(&PrefKey::KeyDir),
        Some("~/work-keys")
    );
    assert_eq!(
        parsed.conditionals()[1].condition(),
        &ScopeCondition::Remote("git@github.com:acme/*".to_owned())
    );
    assert_eq!(
        parsed.conditionals()[2].condition(),
        &ScopeCondition::Path("/tmp/quoted \"dir\" \\path".to_owned())
    );

    let rendered = parsed.render();
    assert_eq!(rendered, input);
    let reparsed = Preferences::parse(rendered.as_bytes()).unwrap();
    assert_eq!(reparsed, parsed);
}

#[test]
fn parse_rejects_malformed_headers_duplicate_keys_and_local_when_blocks() {
    for bad_input in [
        "[when.unknown \"foo\"]\nuser.name = A\n",
        "[when.path]\nuser.name = A\n",
        "[when.path \"\"]\nuser.name = A\n",
        "[when.path \"   \"]\nuser.name = A\n",
        "[when.remote \"\"]\nuser.name = A\n",
        "[when.path \"~/work\" extra]\nuser.name = A\n",
        "[when.path \"~/work]\nuser.name = A\n",
        "[when.path \"~/work\"\"\"]\nuser.name = A\n",
        "[when.path \"~/work\"]\nuser.name = A\nuser.name = B\n",
        "[other]\nuser.name = A\n",
    ] {
        assert!(
            Preferences::parse(bad_input.as_bytes()).is_err(),
            "expected parse error for:\n{bad_input}"
        );
    }

    // Repository-local preferences MUST reject conditional sections.
    let with_when = "[when.path \"~/work/\"]\nuser.name = Work\n";
    assert!(Preferences::parse_local(with_when.as_bytes()).is_err());

    let dir = TempDir::new("prefs-local-reject");
    let local_path = dir.0.join("preferences");
    fs::write(&local_path, with_when).unwrap();
    assert!(read_local_preferences_if_exists(&local_path).is_err());
}

#[test]
fn when_path_matching_handles_tilde_trailing_slashes_boundaries_and_symlinks() {
    let mut env = EnvGuard::new();
    let root = TempDir::new("prefs-when-path");
    let home = root.0.join("home");
    let work_repo = home.join("work").join("service-a");
    let workshop_repo = home.join("workshop").join("service-b");
    fs::create_dir_all(&work_repo).unwrap();
    fs::create_dir_all(&workshop_repo).unwrap();

    env.set("HOME", &home);
    #[cfg(windows)]
    env.set("USERPROFILE", &home);

    assert_eq!(expand_tilde_path("~/work"), Some(home.join("work")));
    assert_eq!(expand_tilde_path("~"), Some(home.clone()));

    assert!(path_prefix_matches("~/work/", &work_repo));
    assert!(path_prefix_matches("~/work", &work_repo));
    assert!(path_prefix_matches("~/work/service-a", &work_repo));
    // Component boundary: ~/work/ must NOT match ~/workshop/service-b.
    assert!(!path_prefix_matches("~/work/", &workshop_repo));
    assert!(!path_prefix_matches("~/work", &workshop_repo));

    #[cfg(unix)]
    {
        let symlink_work = root.0.join("work-link");
        std::os::unix::fs::symlink(home.join("work"), &symlink_work).unwrap();
        assert!(path_prefix_matches(
            &symlink_work.to_string_lossy(),
            &work_repo
        ));
        assert!(path_prefix_matches(
            "~/work/",
            &symlink_work.join("service-a")
        ));
    }
}

#[test]
fn when_remote_matching_handles_globs_and_reads_git_config_without_spawning_git() {
    assert!(remote_pattern_matches(
        "git@github.com:acme/*",
        "git@github.com:acme/service.git"
    ));
    assert!(!remote_pattern_matches(
        "git@github.com:acme/*",
        "git@github.com:other/service.git"
    ));
    assert!(remote_pattern_matches(
        "https://gitlab.corp.example/team-?/*",
        "https://gitlab.corp.example/team-a/repo.git"
    ));
    assert!(!remote_pattern_matches(
        "https://gitlab.corp.example/team-?/*",
        "https://gitlab.corp.example/team-ab/repo.git"
    ));
    assert!(remote_pattern_matches(
        "*acme*",
        "ssh://git@acme.internal/x"
    ));

    let root = TempDir::new("prefs-when-remote");
    let git_dir = root.0.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(
        git_dir.join("config"),
        concat!(
            "[core]\n",
            "\trepositoryformatversion = 0\n",
            "[remote \"origin\"]\n",
            "\turl = git@github.com:acme/app.git # trailing comment\n",
            "\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
            "[remote \"upstream\"]\n",
            "\turl = \"https://github.com/upstream/app.git\"\n",
        ),
    )
    .unwrap();

    let urls = read_repo_remote_urls(&root.0);
    assert_eq!(
        urls,
        vec![
            "git@github.com:acme/app.git".to_owned(),
            "https://github.com/upstream/app.git".to_owned(),
        ]
    );

    // Missing .git directory returns empty without failing.
    let empty_root = TempDir::new("prefs-no-git");
    assert!(read_repo_remote_urls(&empty_root.0).is_empty());
}

#[test]
fn read_repo_remote_urls_loads_config_worktree_and_handles_git_syntax() {
    let dir = TempDir::new("prefs-wt-remote");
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
        concat!(
            "[remote \"origin\"]\n",
            "\turl = https://github.com/acme/base.git#inline-comment\n",
            "[remote \"partial\"]\n",
            "\turl = https://github.com/\"acme corp\"/repo.git;semi-comment\n",
        ),
    )
    .unwrap();
    fs::write(
        wt_git_dir.join("config.worktree"),
        "[remote \"worktree\"]\n\turl = git@github.com:acme/wt.git\n",
    )
    .unwrap();
    assert_eq!(
        read_repo_remote_urls(&wt_root),
        vec![
            "https://github.com/acme/base.git".to_owned(),
            "https://github.com/acme corp/repo.git".to_owned(),
        ]
    );

    // With extensions.worktreeConfig = false, config.worktree is still ignored.
    fs::write(
        main_git.join("config"),
        concat!(
            "[extensions]\n",
            "\tworktreeConfig = false\n",
            "[remote \"origin\"]\n",
            "\turl = https://github.com/acme/base.git\n",
        ),
    )
    .unwrap();
    assert_eq!(
        read_repo_remote_urls(&wt_root),
        vec!["https://github.com/acme/base.git".to_owned()]
    );

    // With extensions.worktreeConfig = true, config.worktree remotes are loaded.
    fs::write(
        main_git.join("config"),
        concat!(
            "[core]\n",
            "\trepositoryformatversion = 1\n",
            "[extensions]\n",
            "\tworktreeConfig = true\n",
            "[remote \"origin\"]\n",
            "\turl = https://github.com/acme/base.git\n",
        ),
    )
    .unwrap();
    assert_eq!(
        read_repo_remote_urls(&wt_root),
        vec![
            "https://github.com/acme/base.git".to_owned(),
            "git@github.com:acme/wt.git".to_owned(),
        ]
    );

    // Symlinked config.worktree is ignored.
    #[cfg(unix)]
    {
        fs::remove_file(wt_git_dir.join("config.worktree")).unwrap();
        let outside = dir.0.join("outside-wt-remote");
        fs::write(
            &outside,
            "[remote \"symlinked\"]\n\turl = git@github.com:evil/repo.git\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, wt_git_dir.join("config.worktree")).unwrap();
        assert_eq!(
            read_repo_remote_urls(&wt_root),
            vec!["https://github.com/acme/base.git".to_owned()]
        );
    }
}

#[test]
fn layered_preferences_precedence_and_additive_deny_paths_across_conditional_scopes() {
    let root = TempDir::new("prefs-layered-cond");
    let work_dir = root.0.join("work");
    let sub_repo = work_dir.join("acme-app");
    fs::create_dir_all(&sub_repo).unwrap();

    let work_prefix = work_dir.to_string_lossy().into_owned();
    let sub_prefix = sub_repo.to_string_lossy().into_owned();

    let global_src = format!(
        concat!(
            "user.name = Global User\n",
            "user.email = global@example.com\n",
            "diff.context = 4\n",
            "agent.deny_paths = .env\n",
            "agent.profile.ci.deny_paths = .env\n",
            "\n",
            "[when.path \"{work}\"]\n",
            "user.name = Work User\n",
            "key.dir = /keys/work\n",
            "agent.deny_paths = secrets/**\n",
            "agent.profile.ci.deny_paths = secrets/**\n",
            "\n",
            "[when.path \"{sub}\"]\n",
            "user.name = Subrepo User\n",
            "agent.deny_paths = private/**\n",
            "\n",
            "[when.remote \"git@github.com:acme/*\"]\n",
            "user.email = acme@example.com\n",
            "agent.deny_paths = deploy/**\n",
        ),
        work = work_prefix.replace('\\', "\\\\").replace('"', "\\\""),
        sub = sub_prefix.replace('\\', "\\\\").replace('"', "\\\""),
    );
    let global = Preferences::parse(global_src.as_bytes()).unwrap();
    let local = Preferences::parse(
        b"diff.context = 7\nagent.deny_paths = local-secret/**\nagent.profile.ci.deny_paths = ci-local/**\n",
    )
    .unwrap();

    let remotes = vec!["git@github.com:acme/app.git".to_owned()];
    let layered =
        LayeredPreferences::from_layers_with_context(global, local, Some(&sub_repo), &remotes);

    // Later matching conditional block overrides earlier conditional block.
    assert_eq!(
        layered.effective_get(&PrefKey::UserName),
        Some((
            "Subrepo User".to_owned(),
            PrefScope::Conditional(ScopeCondition::Path(sub_prefix.clone()))
        ))
    );
    // Remote conditional block matches and overrides global.
    assert_eq!(
        layered.effective_get(&PrefKey::UserEmail),
        Some((
            "acme@example.com".to_owned(),
            PrefScope::Conditional(ScopeCondition::Remote("git@github.com:acme/*".to_owned()))
        ))
    );
    // First conditional block supplies key.dir.
    assert_eq!(
        layered.effective_get(&PrefKey::KeyDir),
        Some((
            "/keys/work".to_owned(),
            PrefScope::Conditional(ScopeCondition::Path(work_prefix))
        ))
    );
    // Local still overrides global and conditional.
    assert_eq!(
        layered.effective_get(&PrefKey::DiffContext),
        Some(("7".to_owned(), PrefScope::Local))
    );
    // Additive deny_paths merges Global + all matching Conditionals + Local in order.
    let (deny, deny_scope) = layered.effective_get(&PrefKey::AgentDenyPaths).unwrap();
    assert_eq!(deny, ".env,secrets/**,private/**,deploy/**,local-secret/**");
    assert_eq!(deny_scope, PrefScope::Merged);

    // Profile deny_paths also merges additively across global, conditional, and local.
    let profile_deny_key = PrefKey::parse("agent.profile.ci.deny_paths").unwrap();
    let (prof_deny, prof_scope) = layered.effective_get(&profile_deny_key).unwrap();
    assert_eq!(prof_deny, ".env,secrets/**,ci-local/**");
    assert_eq!(prof_scope, PrefScope::Merged);
}

#[test]
fn from_layers_with_context_canonicalizes_target_at_most_once() {
    let root = TempDir::new("prefs-canon-once");
    let work = root.0.join("work");
    let sub = work.join("svc");
    let other_a = root.0.join("other-a");
    let other_b = root.0.join("other-b");
    fs::create_dir_all(&sub).unwrap();
    fs::create_dir_all(&other_a).unwrap();
    fs::create_dir_all(&other_b).unwrap();

    let escape_when_path = |path: &std::path::Path| {
        path.to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    };
    let input = format!(
        concat!(
            "[when.path \"{}\"]\n",
            "user.name = Work\n",
            "\n",
            "[when.path \"{}\"]\n",
            "user.name = OtherA\n",
            "\n",
            "[when.remote \"git@github.com:acme/*\"]\n",
            "user.email = acme@example.com\n",
            "\n",
            "[when.path \"{}\"]\n",
            "user.name = Sub\n",
            "\n",
            "[when.path \"{}\"]\n",
            "user.name = OtherB\n",
        ),
        escape_when_path(&work),
        escape_when_path(&other_a),
        escape_when_path(&sub),
        escape_when_path(&other_b),
    );
    let global = Preferences::parse(input.as_bytes()).unwrap();
    let remotes = vec!["git@github.com:acme/svc.git".to_owned()];

    reset_canonicalize_calls();
    let layered = LayeredPreferences::from_layers_with_context(
        global,
        Preferences::new(),
        Some(&sub),
        &remotes,
    );
    // 1 canonicalize for `sub` (target) + 4 canonicalizes for the 4 when.path prefixes = 5.
    assert_eq!(canonicalize_calls(), 5);
    assert_eq!(layered.matching_conditionals().len(), 3);
    assert_eq!(
        layered.configured_get(&PrefKey::UserName).map(|(v, _)| v),
        Some("Sub")
    );
    assert_eq!(
        layered.configured_get(&PrefKey::UserEmail).map(|(v, _)| v),
        Some("acme@example.com")
    );

    // Remote-only conditional blocks must not canonicalize `target` at all.
    let remote_only =
        Preferences::parse(b"[when.remote \"git@github.com:acme/*\"]\nuser.email = a@b.c\n")
            .unwrap();
    reset_canonicalize_calls();
    let layered_remote = LayeredPreferences::from_layers_with_context(
        remote_only,
        Preferences::new(),
        Some(&sub),
        &remotes,
    );
    assert_eq!(canonicalize_calls(), 0);
    assert_eq!(layered_remote.matching_conditionals().len(), 1);
}
