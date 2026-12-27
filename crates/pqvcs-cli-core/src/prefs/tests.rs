use super::*;
use crate::env::EnvGuard;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = crate::test_tmp::temp_root()
            .join(format!("pqvcs-cli-prefs-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn preferences_parse_render_and_roundtrip() {
    let mut prefs = Preferences::new();
    prefs
        .set(PrefKey::CoreEditor, "code --wait".to_owned())
        .unwrap();
    prefs
        .set(PrefKey::UserName, "Ada Lovelace".to_owned())
        .unwrap();
    prefs
        .set(PrefKey::UserEmail, "ada@example.com".to_owned())
        .unwrap();
    prefs.set(PrefKey::MergeTool, "meld".to_owned()).unwrap();
    prefs
        .set(PrefKey::LogDefaultRevset, "@-".to_owned())
        .unwrap();
    prefs
        .set(
            PrefKey::LogTemplate,
            "{change_id_short} {description}".to_owned(),
        )
        .unwrap();
    prefs
        .set(PrefKey::Alias("st".to_owned()), "status".to_owned())
        .unwrap();
    prefs
        .set(PrefKey::RevsetAlias("prev".to_owned()), "@-".to_owned())
        .unwrap();

    let rendered = prefs.render();
    let parsed = Preferences::parse(rendered.as_bytes()).unwrap();
    assert_eq!(parsed, prefs);
}

#[test]
fn preferences_reject_invalid_utf8_duplicates_unknowns_and_shadowing() {
    assert!(Preferences::parse(&[0xff, 0xfe, b'\n']).is_err());
    assert!(Preferences::parse(b"unknown.key = 1\n").is_err());
    assert!(Preferences::parse(b"merge.tool = meld\nmerge.tool = vimdiff\n").is_err());
    assert!(Preferences::parse(b"alias.status = log\n").is_err());
    assert!(Preferences::parse(b"revset-alias.all = @\n").is_err());
    assert!(Preferences::parse(b"merge.tool=meld\n").is_err());
}

#[test]
fn preferences_atomic_write_and_size_limit() {
    let dir = TestDir::new("atomic");
    let path = dir.0.join("nested").join("preferences");
    let mut prefs = Preferences::new();
    prefs.set(PrefKey::MergeTool, "meld".to_owned()).unwrap();
    write_preferences(&path, &prefs).unwrap();

    let loaded = read_preferences_if_exists(&path).unwrap();
    assert_eq!(loaded, prefs);

    // No leftover temp files.
    let entries: Vec<_> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["preferences".to_owned()]);

    // Oversized file is refused unread.
    let huge = format!("log.template = {}\n", "a".repeat(MAX_PREFS_LEN as usize));
    fs::write(&path, huge).unwrap();
    assert!(read_preferences_if_exists(&path).is_err());
}

#[test]
fn read_preferences_if_exists_handles_empty_exact_limit_and_limit_plus_one() {
    let dir = TestDir::new("bounds");

    let empty_path = dir.0.join("empty");
    fs::write(&empty_path, b"").unwrap();
    assert_eq!(
        read_preferences_if_exists(&empty_path).unwrap(),
        Preferences::new()
    );

    let max_len = usize::try_from(MAX_PREFS_LEN).unwrap();
    let exact_path = dir.0.join("exact");
    let mut exact = String::from("merge.tool = meld\n# ");
    exact.push_str(&"a".repeat(max_len - exact.len() - 1));
    exact.push('\n');
    assert_eq!(exact.len(), max_len);
    fs::write(&exact_path, &exact).unwrap();
    let loaded = read_preferences_if_exists(&exact_path).unwrap();
    assert_eq!(loaded.get(&PrefKey::MergeTool), Some("meld"));

    let over_path = dir.0.join("over");
    let mut over = exact;
    over.push('\n');
    assert_eq!(over.len(), max_len + 1);
    fs::write(&over_path, &over).unwrap();
    assert!(read_preferences_if_exists(&over_path).is_err());
}

#[test]
fn layered_precedence_local_overrides_global_and_default() {
    let mut global = Preferences::new();
    global.set(PrefKey::MergeTool, "meld".to_owned()).unwrap();
    global
        .set(PrefKey::LogTemplate, "{change_id_short}".to_owned())
        .unwrap();

    let mut local = Preferences::new();
    local.set(PrefKey::MergeTool, "vimdiff".to_owned()).unwrap();

    let layered = LayeredPreferences::from_layers(global, local);
    assert_eq!(
        layered.effective_get(&PrefKey::MergeTool),
        Some(("vimdiff".to_owned(), PrefScope::Local))
    );
    assert_eq!(
        layered.effective_get(&PrefKey::LogTemplate),
        Some(("{change_id_short}".to_owned(), PrefScope::Global))
    );
    assert_eq!(
        layered.effective_get(&PrefKey::LogDefaultRevset),
        Some(("@".to_owned(), PrefScope::Default))
    );
}

#[test]
fn global_path_honors_ord_config_home_and_xdg() {
    let dir = TestDir::new("env");
    let mut env = EnvGuard::new();
    env.set(CONFIG_HOME_ENV, dir.0.join("ord-home"));
    assert_eq!(
        global_preferences_path().unwrap(),
        dir.0.join("ord-home").join("preferences")
    );

    #[cfg(not(windows))]
    {
        env.remove(CONFIG_HOME_ENV);
        env.set("XDG_CONFIG_HOME", dir.0.join("xdg"));
        assert_eq!(
            global_preferences_path().unwrap(),
            dir.0.join("xdg").join("ord").join("preferences")
        );
        env.remove("XDG_CONFIG_HOME");
        env.set("HOME", dir.0.join("home"));
        assert_eq!(
            global_preferences_path().unwrap(),
            dir.0
                .join("home")
                .join(".config")
                .join("ord")
                .join("preferences")
        );
    }
}

#[test]
fn command_alias_expansion_handles_chaining_cycles_and_depth() {
    let mut aliases = BTreeMap::new();
    aliases.insert("st".to_owned(), "status".to_owned());
    aliases.insert("ll".to_owned(), "log -n 5 --no-graph".to_owned());
    aliases.insert("l2".to_owned(), "ll -r @-".to_owned());
    aliases.insert("cyc1".to_owned(), "cyc2".to_owned());
    aliases.insert("cyc2".to_owned(), "cyc1".to_owned());

    assert_eq!(
        expand_command_alias("st", &aliases).unwrap(),
        Some(vec!["status".to_owned()])
    );
    assert_eq!(
        expand_command_alias("l2", &aliases).unwrap(),
        Some(vec![
            "log".to_owned(),
            "-n".to_owned(),
            "5".to_owned(),
            "--no-graph".to_owned(),
            "-r".to_owned(),
            "@-".to_owned(),
        ])
    );
    assert_eq!(expand_command_alias("status", &aliases).unwrap(), None);
    assert!(expand_command_alias("cyc1", &aliases).is_err());

    // Depth limit check.
    let mut deep = BTreeMap::new();
    for i in 0..=MAX_COMMAND_ALIAS_DEPTH {
        deep.insert(format!("a{i}"), format!("a{}", i + 1));
    }
    deep.insert(
        format!("a{}", MAX_COMMAND_ALIAS_DEPTH + 1),
        "status".to_owned(),
    );
    assert!(expand_command_alias("a0", &deep).is_err());
}

#[test]
fn log_template_parses_placeholders_escapes_and_rejects_unknown() {
    let tpl = LogTemplate::parse("{change_id_short} {{lit}} {description}\\n").unwrap();
    assert_eq!(
        tpl.segments(),
        &[
            TemplateSegment::Placeholder(LogPlaceholder::ChangeIdShort),
            TemplateSegment::Literal(" {lit} ".to_owned()),
            TemplateSegment::Placeholder(LogPlaceholder::Description),
            TemplateSegment::Literal("\n".to_owned()),
        ]
    );
    assert!(LogTemplate::parse("").is_err());
    assert!(LogTemplate::parse("{unknown}").is_err());
    assert!(LogTemplate::parse("{change_id").is_err());
    assert!(LogTemplate::parse("bad}").is_err());
}

#[test]
fn log_template_diagnostics_include_carets_hints_and_full_placeholder_list() {
    let err = LogTemplate::parse_cli("{chng} {desc}").unwrap_err();
    assert_eq!(err.stable_kind(), "invalid_template");
    let msg = err.to_string();
    assert!(msg.contains("invalid log template:"), "{msg}");
    assert!(msg.contains("{chng} {desc}"), "{msg}");
    assert!(msg.contains("^~~~~~"), "{msg}");
    assert!(msg.contains("did you mean 'change'?"), "{msg}");
    for placeholder in [
        "change_id",
        "change_id_short",
        "revision",
        "revision_short",
        "time",
        "signer",
        "description",
        "branches",
        "tags",
        "git",
        "git_author",
        "git_committer",
        "op_tag",
        "working_copy",
    ] {
        assert!(
            msg.contains(placeholder),
            "missing {placeholder} in:\n{msg}"
        );
    }

    // Config parse preserves `invalid_config` kind without 64-character truncation.
    let cfg_err = LogTemplate::parse("{chng} {desc}").unwrap_err();
    assert_eq!(cfg_err.stable_kind(), "invalid_config");
    let cfg_msg = cfg_err.to_string();
    assert!(cfg_msg.contains("working_copy"), "{cfg_msg}");
    assert!(cfg_msg.contains("^~~~~~"), "{cfg_msg}");

    // Unclosed, nested, and unmatched braces point to the offending span.
    let unclosed = LogTemplate::parse_cli("hi {change_id")
        .unwrap_err()
        .to_string();
    assert!(unclosed.contains("   ^~~~~~~~~~"), "{unclosed}");
    let nested = LogTemplate::parse_cli("{a{b}").unwrap_err().to_string();
    assert!(nested.contains("  ^"), "{nested}");
    let unmatched = LogTemplate::parse_cli("bad}").unwrap_err().to_string();
    assert!(unmatched.contains("   ^"), "{unmatched}");

    // Control characters are escaped and never leak raw ANSI bytes.
    let esc = LogTemplate::parse_cli("\x1b{chng}")
        .unwrap_err()
        .to_string();
    assert!(!esc.contains('\x1b'), "{esc}");
    assert!(esc.contains("\\x1b{chng}"), "{esc}");
}

#[test]
fn agent_guardrail_keys_parse_validate_roundtrip_and_merge_additively() {
    let mut global = Preferences::new();
    global
        .set(PrefKey::AgentDefaultName, "global-bot".to_owned())
        .unwrap();
    global
        .set(PrefKey::AgentDefaultHours, "4".to_owned())
        .unwrap();
    global
        .set(PrefKey::AgentDefaultScope, "crates/**,docs/**".to_owned())
        .unwrap();
    global
        .set(PrefKey::AgentDenyPaths, ".env*,secrets/**".to_owned())
        .unwrap();
    global
        .set(
            PrefKey::AgentProfile {
                name: "docs".to_owned(),
                field: AgentProfileField::Name,
            },
            "docs-bot".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::AgentProfile {
                name: "docs".to_owned(),
                field: AgentProfileField::Hours,
            },
            "2".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::AgentProfile {
                name: "docs".to_owned(),
                field: AgentProfileField::Scope,
            },
            "docs/**".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::AgentProfile {
                name: "docs".to_owned(),
                field: AgentProfileField::DenyPaths,
            },
            "docs/internal/**".to_owned(),
        )
        .unwrap();

    // Roundtrip render + parse preserves all agent keys.
    let rendered = global.render();
    let parsed = Preferences::parse(rendered.as_bytes()).unwrap();
    assert_eq!(parsed, global);

    let mut local = Preferences::new();
    local
        .set(PrefKey::AgentDefaultName, "local-bot".to_owned())
        .unwrap();
    local
        .set(PrefKey::AgentDenyPaths, "secrets/**,Cargo.lock".to_owned())
        .unwrap();
    local
        .set(
            PrefKey::AgentProfile {
                name: "coder".to_owned(),
                field: AgentProfileField::Scope,
            },
            "crates/**".to_owned(),
        )
        .unwrap();

    let layered = LayeredPreferences::from_layers(global, local);
    assert_eq!(
        layered.effective_get(&PrefKey::AgentDefaultName),
        Some(("local-bot".to_owned(), PrefScope::Local))
    );
    assert_eq!(
        layered.effective_get(&PrefKey::AgentDefaultHours),
        Some(("4".to_owned(), PrefScope::Global))
    );
    // Additive deny paths merge global + local deduplicated in order.
    assert_eq!(
        layered.effective_get(&PrefKey::AgentDenyPaths),
        Some((".env*,secrets/**,Cargo.lock".to_owned(), PrefScope::Merged))
    );
    assert_eq!(
        layered.agent_profile_names(),
        vec!["coder".to_owned(), "docs".to_owned()]
    );
    assert!(layered.has_agent_profile("docs"));
    assert!(layered.has_agent_profile("coder"));
    assert!(!layered.has_agent_profile("missing"));

    // Built-in defaults when nothing is configured.
    let empty = LayeredPreferences::default();
    assert_eq!(
        empty.effective_get(&PrefKey::AgentDefaultName),
        Some(("agent".to_owned(), PrefScope::Default))
    );
    assert_eq!(
        empty.effective_get(&PrefKey::AgentDefaultHours),
        Some(("8".to_owned(), PrefScope::Default))
    );
    assert_eq!(
        empty.effective_get(&PrefKey::AgentDefaultScope),
        Some(("**".to_owned(), PrefScope::Default))
    );
    assert_eq!(empty.effective_get(&PrefKey::AgentDenyPaths), None);
}

#[test]
fn agent_guardrail_validation_rejects_invalid_keys_and_values() {
    // Invalid profile names & unknown profile fields.
    assert!(PrefKey::parse("agent.profile..scope").is_err());
    assert!(PrefKey::parse("agent.profile.-bad.scope").is_err());
    assert!(PrefKey::parse("agent.profile.bad!name.scope").is_err());
    assert!(PrefKey::parse("agent.profile.a.b.scope").is_err());
    assert!(PrefKey::parse("agent.profile.docs.unknown").is_err());
    assert!(PrefKey::parse("agent.profile.docs").is_err());
    assert!(PrefKey::parse("agent.unknown").is_err());

    // Invalid values rejected on Preferences::parse (file load).
    for bad_line in [
        "agent.default_hours = 0\n",
        "agent.default_hours = 169\n",
        "agent.default_hours = abc\n",
        "agent.default_hours = -1\n",
        "agent.default_hours = +2\n",
        "agent.profile.docs.hours = 0\n",
        "agent.profile.docs.hours = 200\n",
        "agent.default_name =    \n",
        "agent.default_scope = ../outside\n",
        "agent.default_scope = /etc/passwd\n",
        "agent.default_scope = !Cargo.lock\n",
        "agent.default_scope = docs/**,\n",
        "agent.deny_paths = C:/Windows\n",
        "agent.deny_paths = a//b\n",
        "agent.profile.docs.deny_paths = docs\\secret\n",
    ] {
        assert!(
            Preferences::parse(bad_line.as_bytes()).is_err(),
            "expected parse error for {bad_line:?}"
        );
    }

    // Oversized agent name (> 64 bytes) rejected.
    let long_name = format!("agent.default_name = {}\n", "a".repeat(65));
    assert!(Preferences::parse(long_name.as_bytes()).is_err());
}

#[test]
fn agent_duration_and_scope_violation_action_parsing_and_prefs() {
    assert_eq!(
        AgentDuration::parse_ttl_arg("5m").unwrap().as_millis(),
        300_000
    );
    assert_eq!(
        AgentDuration::parse_ttl_arg("90s").unwrap().as_millis(),
        90_000
    );
    assert_eq!(
        AgentDuration::parse_ttl_arg("2h").unwrap().as_millis(),
        7_200_000
    );
    assert_eq!(
        AgentDuration::parse_ttl_arg("1500ms").unwrap().as_millis(),
        1_500
    );
    assert_eq!(
        AgentDuration::format(std::time::Duration::from_millis(300_000)),
        "5m"
    );
    assert_eq!(
        AgentDuration::format(std::time::Duration::from_millis(7_200_000)),
        "2h"
    );
    assert_eq!(
        AgentDuration::format(std::time::Duration::from_millis(90_000)),
        "90s"
    );
    assert_eq!(
        AgentDuration::format(std::time::Duration::from_millis(1_500)),
        "1500ms"
    );

    // Bounds and invalid inputs.
    for bad in ["", "0s", "500ms", "169h", "5d", "abc", "-5s"] {
        assert!(
            AgentDuration::parse_ttl_arg(bad).is_err(),
            "expected TTL error for {bad:?}"
        );
        assert!(
            AgentDuration::parse_timeout_arg(bad).is_err(),
            "expected timeout error for {bad:?}"
        );
    }

    assert_eq!(
        ScopeViolationAction::parse("revert").unwrap(),
        ScopeViolationAction::Revert
    );
    assert_eq!(
        ScopeViolationAction::parse("keep").unwrap(),
        ScopeViolationAction::Keep
    );
    assert_eq!(ScopeViolationAction::Revert.as_str(), "revert");
    assert_eq!(ScopeViolationAction::Keep.as_str(), "keep");
    assert!(ScopeViolationAction::parse("abort").is_none());

    // Valid preference keys and values.
    let parsed = Preferences::parse(
        b"agent.default_ttl = 15m\n\
          agent.default_timeout = 5m\n\
          agent.on_scope_violation = keep\n\
          agent.profile.ci.ttl = 10m\n\
          agent.profile.ci.timeout = 2m\n\
          agent.profile.ci.on_scope_violation = revert\n",
    )
    .unwrap();
    assert_eq!(parsed.get(&PrefKey::AgentDefaultTtl), Some("15m"));
    assert_eq!(parsed.get(&PrefKey::AgentDefaultTimeout), Some("5m"));
    assert_eq!(parsed.get(&PrefKey::AgentOnScopeViolation), Some("keep"));
    assert_eq!(
        parsed.get(&PrefKey::AgentProfile {
            name: "ci".to_owned(),
            field: AgentProfileField::Ttl,
        }),
        Some("10m")
    );
    assert_eq!(
        parsed.get(&PrefKey::AgentProfile {
            name: "ci".to_owned(),
            field: AgentProfileField::Timeout,
        }),
        Some("2m")
    );
    assert_eq!(
        parsed.get(&PrefKey::AgentProfile {
            name: "ci".to_owned(),
            field: AgentProfileField::OnScopeViolation,
        }),
        Some("revert")
    );

    // Defaults.
    let empty = LayeredPreferences::default();
    assert_eq!(
        empty.effective_get(&PrefKey::AgentDefaultTtl),
        Some(("8h".to_owned(), PrefScope::Default))
    );
    assert_eq!(empty.effective_get(&PrefKey::AgentDefaultTimeout), None);
    assert_eq!(
        empty.effective_get(&PrefKey::AgentOnScopeViolation),
        Some(("revert".to_owned(), PrefScope::Default))
    );

    // Invalid values rejected on parse.
    for bad_line in [
        "agent.default_ttl = 0s\n",
        "agent.default_ttl = 200h\n",
        "agent.default_timeout = 500ms\n",
        "agent.on_scope_violation = warn\n",
        "agent.profile.ci.ttl = nope\n",
        "agent.profile.ci.timeout = 0s\n",
        "agent.profile.ci.on_scope_violation = ignore\n",
    ] {
        assert!(
            Preferences::parse(bad_line.as_bytes()).is_err(),
            "expected parse error for {bad_line:?}"
        );
    }
}

#[test]
fn builtin_commands_block_alias_shadowing_and_expansion_for_key_redo_provenance_gc() {
    let mut aliases = BTreeMap::new();
    for name in ["key", "redo", "provenance", "gc"] {
        assert!(
            is_builtin_command(name),
            "expected {name:?} to be recognized as a built-in command"
        );
        let err = validate_command_alias_name(name)
            .expect_err(&format!("expected alias.{name} to be rejected"));
        assert!(
            err.to_string().contains("cannot shadow a built-in command"),
            "unexpected error for alias.{name}: {err}"
        );
        assert!(
            Preferences::parse(format!("alias.{name} = status\n").as_bytes()).is_err(),
            "expected Preferences::parse to reject alias.{name}"
        );
        aliases.insert(name.to_owned(), "status".to_owned());
        assert_eq!(
            expand_command_alias(name, &aliases).unwrap(),
            None,
            "expected expand_command_alias({name:?}) to return Ok(None)"
        );
    }
}

#[test]
fn tracked_ordconfig_allowlist_and_denylist() {
    let allowed = concat!(
        "agent.default_name = ci-bot\n",
        "agent.default_hours = 4\n",
        "agent.default_scope = src/**,tests/**\n",
        "agent.deny_paths = .github/**,Cargo.lock\n",
        "agent.profile.docs.name = docs-bot\n",
        "agent.profile.docs.hours = 2\n",
        "agent.profile.docs.scope = docs/**\n",
        "agent.profile.docs.deny_paths = docs/private/**\n",
        "revset-alias.mine = @-\n",
        "log.default_revset = ancestors(@)\n",
        "log.template = {change_id_short} {description}\n",
    );
    let parsed = Preferences::parse_tracked(allowed.as_bytes()).unwrap();
    assert_eq!(parsed.get(&PrefKey::AgentDefaultName), Some("ci-bot"));
    assert_eq!(
        parsed.get(&PrefKey::RevsetAlias("mine".to_owned())),
        Some("@-")
    );

    let dir = TestDir::new("tracked-roundtrip");
    let path = tracked_preferences_path(&dir.0);
    write_tracked_preferences(&path, &parsed).unwrap();
    assert_eq!(read_tracked_preferences_if_exists(&path).unwrap(), parsed);

    for disallowed in [
        "core.editor = vim\n",
        "merge.tool = meld\n",
        "merge.tool_cmd = meld $LOCAL $REMOTE\n",
        "user.name = Spoofed User\n",
        "user.email = spoof@example.com\n",
        "alias.st = status\n",
    ] {
        let err = Preferences::parse_tracked(disallowed.as_bytes())
            .expect_err(&format!("expected tracked parse to reject {disallowed:?}"));
        let msg = err.to_string();
        assert!(
            msg.contains(".ordconfig"),
            "expected .ordconfig diagnostic for {disallowed:?}, got: {msg}"
        );
    }

    let mut bad_prefs = Preferences::new();
    bad_prefs
        .set(PrefKey::CoreEditor, "vim".to_owned())
        .unwrap();
    let err = write_tracked_preferences(&path, &bad_prefs).unwrap_err();
    assert!(err.to_string().contains(".ordconfig"), "{err}");
}

#[test]
fn tracked_ordconfig_refuses_symlinks_non_regular_and_oversized() {
    let dir = TestDir::new("tracked-guards");
    let path = tracked_preferences_path(&dir.0);

    // Directory is refused on read and write.
    fs::create_dir(&path).unwrap();
    assert!(read_tracked_preferences_if_exists(&path).is_err());
    assert!(write_tracked_preferences(&path, &Preferences::new()).is_err());
    fs::remove_dir(&path).unwrap();

    // Oversized file (> MAX_PREFS_LEN) is refused.
    let huge = format!("log.template = {}\n", "a".repeat(MAX_PREFS_LEN as usize));
    fs::write(&path, huge).unwrap();
    assert!(read_tracked_preferences_if_exists(&path).is_err());
    fs::remove_file(&path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let target = dir.0.join("external.ordconfig");
        fs::write(&target, "agent.default_name = bot\n").unwrap();
        symlink(&target, &path).unwrap();
        assert!(read_tracked_preferences_if_exists(&path).is_err());
        assert!(write_tracked_preferences(&path, &Preferences::new()).is_err());
    }
}

#[test]
fn layered_precedence_with_tracked_and_additive_deny_merge() {
    let mut tracked = Preferences::new();
    tracked
        .set(PrefKey::AgentDefaultName, "team-bot".to_owned())
        .unwrap();
    tracked
        .set(PrefKey::LogDefaultRevset, "heads()".to_owned())
        .unwrap();
    tracked
        .set(PrefKey::AgentDenyPaths, ".github/**,Cargo.lock".to_owned())
        .unwrap();
    tracked
        .set(
            PrefKey::AgentProfile {
                name: "ci".to_owned(),
                field: AgentProfileField::DenyPaths,
            },
            "secrets/**".to_owned(),
        )
        .unwrap();
    tracked
        .set(
            PrefKey::RevsetAlias("team".to_owned()),
            "heads()".to_owned(),
        )
        .unwrap();

    let mut global = Preferences::new();
    global
        .set(PrefKey::AgentDefaultName, "global-bot".to_owned())
        .unwrap();
    global
        .set(PrefKey::AgentDenyPaths, "Cargo.lock,.env".to_owned())
        .unwrap();
    global
        .set(PrefKey::RevsetAlias("team".to_owned()), "@-".to_owned())
        .unwrap();

    let mut local = Preferences::new();
    local
        .set(PrefKey::AgentDenyPaths, "deploy/**".to_owned())
        .unwrap();

    let layered = LayeredPreferences::from_all_layers(tracked, global, local);

    // Scalar: Global overrides Tracked; Tracked overrides Built-in Default.
    assert_eq!(
        layered.effective_get(&PrefKey::AgentDefaultName),
        Some(("global-bot".to_owned(), PrefScope::Global))
    );
    assert_eq!(
        layered.effective_get(&PrefKey::LogDefaultRevset),
        Some(("heads()".to_owned(), PrefScope::Tracked))
    );
    assert_eq!(
        layered.effective_get(&PrefKey::AgentDefaultHours),
        Some((DEFAULT_AGENT_HOURS_STR.to_owned(), PrefScope::Default))
    );

    // Additive deny_paths merges across tracked, global, and local in order without duplicates.
    assert_eq!(
        layered.effective_get(&PrefKey::AgentDenyPaths),
        Some((
            ".github/**,Cargo.lock,.env,deploy/**".to_owned(),
            PrefScope::Merged
        ))
    );
    // Profile deny_paths only in tracked reports PrefScope::Tracked.
    assert_eq!(
        layered.effective_get(&PrefKey::AgentProfile {
            name: "ci".to_owned(),
            field: AgentProfileField::DenyPaths,
        }),
        Some(("secrets/**".to_owned(), PrefScope::Tracked))
    );
    assert!(layered.has_agent_profile("ci"));
    assert_eq!(layered.agent_profile_names(), vec!["ci".to_owned()]);
    assert_eq!(
        layered.revset_aliases().get("team").map(String::as_str),
        Some("@-")
    );

    // Load from disk picks up <repo_root>/.ordconfig when given <repo_root>/.ord.
    let dir = TestDir::new("layered-load-tracked");
    let repo_dir = dir.0.join(".ord");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(
        tracked_preferences_path(&dir.0),
        "agent.default_name = disk-bot\nagent.deny_paths = secrets/**\n",
    )
    .unwrap();
    let mut env = EnvGuard::new();
    env.set(CONFIG_HOME_ENV, dir.0.join("empty-global"));
    let loaded = LayeredPreferences::load(Some(&repo_dir)).unwrap();
    assert_eq!(
        loaded.effective_get(&PrefKey::AgentDefaultName),
        Some(("disk-bot".to_owned(), PrefScope::Tracked))
    );
    assert_eq!(
        loaded.effective_get(&PrefKey::AgentDenyPaths),
        Some(("secrets/**".to_owned(), PrefScope::Tracked))
    );
}

#[test]
fn ui_and_diff_keys_round_trip_with_defaults_and_diff_context_resolution() {
    for (raw, expected_default) in [
        ("ui.color", Some("auto")),
        ("ui.pager", Some("auto")),
        ("ui.time", Some("auto")),
        ("diff.context", Some("3")),
        ("diff.tool", None),
        ("diff.tool_cmd", None),
    ] {
        let key = PrefKey::parse(raw).expect(raw);
        assert_eq!(key.as_key_string(), raw);
        assert_eq!(key.builtin_default(), expected_default);
    }

    let mut global = Preferences::new();
    global
        .set(PrefKey::DiffContext, "5".to_owned())
        .expect("global diff.context");
    let mut local = Preferences::new();
    local
        .set(PrefKey::DiffContext, "7".to_owned())
        .expect("local diff.context");

    let empty = LayeredPreferences::default();
    assert_eq!(resolve_diff_context(None, &empty).unwrap(), 3);
    assert_eq!(resolve_diff_context(Some(1), &empty).unwrap(), 1);

    let global_only = LayeredPreferences::from_layers(global.clone(), Preferences::new());
    assert_eq!(resolve_diff_context(None, &global_only).unwrap(), 5);
    assert_eq!(resolve_diff_context(Some(0), &global_only).unwrap(), 0);

    let layered = LayeredPreferences::from_layers(global, local);
    assert_eq!(resolve_diff_context(None, &layered).unwrap(), 7);
    assert_eq!(resolve_diff_context(Some(2), &layered).unwrap(), 2);

    assert_eq!(parse_diff_context("0").unwrap(), 0);
    assert_eq!(parse_diff_context("12").unwrap(), 12);
    for bad_val in ["", "-1", "+3", " 3", "abc", "3.5"] {
        assert!(
            parse_diff_context(bad_val).is_err(),
            "expected error for {bad_val:?}"
        );
    }
}
