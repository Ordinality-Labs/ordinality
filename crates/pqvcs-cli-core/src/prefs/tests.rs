use super::{
    agent, expand_command_alias, global_preferences_path, is_builtin_command,
    local_preferences_path, parse_diff_context, parse_diff_syntax, read_preferences_if_exists,
    resolve_diff_context, resolve_diff_syntax, validate_command_alias_name, write_preferences,
    AgentDuration, AgentProfileField, BTreeMap, DiffSyntaxMode, LayeredPreferences, LogPlaceholder,
    LogTemplate, PrefKey, PrefScope, Preferences, ScopeViolationAction, TemplateExpr,
    TemplateSegment, TemplateStyle, AGENT_MIN_DURATION_ENV, CONFIG_HOME_ENV,
    MAX_COMMAND_ALIAS_DEPTH, MAX_PREFS_LEN,
};
use crate::env::EnvGuard;
use std::fs;
use std::path::PathBuf;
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
        .set(
            PrefKey::BlameIgnoreRevsFile,
            ".git-blame-ignore-revs".to_owned(),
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

    // Test-only sub-second floor override helper (`resolve_min_duration`).
    assert_eq!(agent::resolve_min_duration(None), AgentDuration::MIN);
    assert_eq!(agent::resolve_min_duration(Some("")), AgentDuration::MIN);
    assert_eq!(agent::resolve_min_duration(Some("0")), AgentDuration::MIN);
    assert_eq!(agent::resolve_min_duration(Some("-10")), AgentDuration::MIN);
    assert_eq!(
        agent::resolve_min_duration(Some("invalid")),
        AgentDuration::MIN
    );
    assert_eq!(
        agent::resolve_min_duration(Some("1001")),
        AgentDuration::MIN
    );
    assert_eq!(
        agent::resolve_min_duration(Some("5000")),
        AgentDuration::MIN
    );
    assert_eq!(
        agent::resolve_min_duration(Some("1")),
        std::time::Duration::from_millis(1)
    );
    assert_eq!(
        agent::resolve_min_duration(Some("100")),
        std::time::Duration::from_millis(100)
    );
    assert_eq!(
        agent::resolve_min_duration(Some("1000")),
        AgentDuration::MIN
    );

    // EnvGuard-scoped override lowers parse_ttl_arg / parse_timeout_arg floor on this thread only.
    {
        let mut guard = EnvGuard::new();
        guard.set(AGENT_MIN_DURATION_ENV, "100");
        assert_eq!(
            AgentDuration::effective_min(),
            std::time::Duration::from_millis(100)
        );
        assert_eq!(
            AgentDuration::parse_ttl_arg("200ms").unwrap().as_millis(),
            200
        );
        assert_eq!(
            AgentDuration::parse_timeout_arg("200ms")
                .unwrap()
                .as_millis(),
            200
        );
        assert!(AgentDuration::parse_ttl_arg("50ms").is_err());
        assert!(AgentDuration::parse_timeout_arg("50ms").is_err());
    }
    assert_eq!(AgentDuration::effective_min(), AgentDuration::MIN);
    assert!(AgentDuration::parse_ttl_arg("500ms").is_err());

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
    assert_eq!(
        empty.effective_get(&PrefKey::AgentRemoteActions),
        Some(("prompt".to_owned(), PrefScope::Default))
    );

    let prompt_and_remote = Preferences::parse(
        b"agent.on_scope_violation = prompt\n\
          agent.remote_actions = deny\n\
          agent.profile.ci.on_scope_violation = prompt\n\
          agent.profile.ci.remote_actions = allow\n",
    )
    .unwrap();
    assert_eq!(
        prompt_and_remote.get(&PrefKey::AgentOnScopeViolation),
        Some("prompt")
    );
    assert_eq!(
        prompt_and_remote.get(&PrefKey::AgentRemoteActions),
        Some("deny")
    );
    assert_eq!(
        prompt_and_remote.get(&PrefKey::AgentProfile {
            name: "ci".to_owned(),
            field: AgentProfileField::RemoteActions,
        }),
        Some("allow")
    );

    // Invalid values rejected on parse.
    for bad_line in [
        "agent.default_ttl = 0s\n",
        "agent.default_ttl = 200h\n",
        "agent.default_timeout = 500ms\n",
        "agent.on_scope_violation = warn\n",
        "agent.remote_actions = ask\n",
        "agent.profile.ci.ttl = nope\n",
        "agent.profile.ci.timeout = 0s\n",
        "agent.profile.ci.on_scope_violation = ignore\n",
        "agent.profile.ci.remote_actions = maybe\n",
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
fn ui_and_diff_keys_round_trip_with_defaults_and_diff_context_resolution() {
    for (raw, expected_default) in [
        ("ui.color", Some("auto")),
        ("ui.pager", Some("auto")),
        ("ui.time", Some("auto")),
        ("diff.context", Some("3")),
        ("diff.layout", Some("unified")),
        ("diff.side_by_side_overflow", Some("wrap")),
        ("diff.syntax", Some("auto")),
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

#[test]
fn diff_syntax_resolution_and_validation() {
    assert_eq!(parse_diff_syntax("auto").unwrap(), DiffSyntaxMode::Auto);
    assert_eq!(parse_diff_syntax("always").unwrap(), DiffSyntaxMode::Always);
    assert_eq!(parse_diff_syntax("never").unwrap(), DiffSyntaxMode::Never);
    for bad_val in ["", "true", "false", "on", "off", "AUTO"] {
        assert!(
            parse_diff_syntax(bad_val).is_err(),
            "expected error for {bad_val:?}"
        );
    }

    assert!(DiffSyntaxMode::Auto.is_enabled(true));
    assert!(!DiffSyntaxMode::Auto.is_enabled(false));
    assert!(DiffSyntaxMode::Always.is_enabled(true));
    assert!(!DiffSyntaxMode::Always.is_enabled(false));
    assert!(!DiffSyntaxMode::Never.is_enabled(true));
    assert!(!DiffSyntaxMode::Never.is_enabled(false));

    let empty = LayeredPreferences::default();
    assert_eq!(
        resolve_diff_syntax(None, &empty).unwrap(),
        DiffSyntaxMode::Auto
    );
    assert_eq!(
        resolve_diff_syntax(Some(DiffSyntaxMode::Never), &empty).unwrap(),
        DiffSyntaxMode::Never
    );

    let mut global = Preferences::new();
    global
        .set(PrefKey::DiffSyntax, "never".to_owned())
        .expect("global diff.syntax");
    let global_only = LayeredPreferences::from_layers(global.clone(), Preferences::new());
    assert_eq!(
        resolve_diff_syntax(None, &global_only).unwrap(),
        DiffSyntaxMode::Never
    );
    assert_eq!(
        resolve_diff_syntax(Some(DiffSyntaxMode::Always), &global_only).unwrap(),
        DiffSyntaxMode::Always
    );

    let mut local = Preferences::new();
    local
        .set(PrefKey::DiffSyntax, "always".to_owned())
        .expect("local diff.syntax");
    let layered = LayeredPreferences::from_layers(global, local);
    assert_eq!(
        resolve_diff_syntax(None, &layered).unwrap(),
        DiffSyntaxMode::Always
    );
    assert_eq!(
        resolve_diff_syntax(Some(DiffSyntaxMode::Never), &layered).unwrap(),
        DiffSyntaxMode::Never
    );
}

#[test]
fn revset_trunk_and_immutable_heads_keys_parse_and_layer() {
    for raw in ["revset.trunk", "revset.immutable_heads"] {
        let key = PrefKey::parse(raw).expect(raw);
        assert_eq!(key.as_key_string(), raw);
        assert_eq!(key.builtin_default(), None);
    }

    let mut global = Preferences::new();
    global
        .set(PrefKey::RevsetTrunk, "origin/main".to_owned())
        .unwrap();
    global
        .set(PrefKey::RevsetImmutableHeads, "trunk()".to_owned())
        .unwrap();

    let mut local = Preferences::new();
    local.set(PrefKey::RevsetTrunk, "main".to_owned()).unwrap();

    let rendered = global.render();
    assert_eq!(Preferences::parse(rendered.as_bytes()).unwrap(), global);

    let layered = LayeredPreferences::from_layers(global, local);
    assert_eq!(layered.revset_trunk(), Some("main"));
    assert_eq!(layered.revset_immutable_heads(), Some("trunk()"));
}

#[test]
fn log_template_parses_new_placeholders_and_hybrid_combinators() {
    let tpl = LogTemplate::parse(
        "{conflict} {empty} {immutable} {parents} {workspaces} {description_first_line}",
    )
    .unwrap();
    assert_eq!(
        tpl.segments(),
        &[
            TemplateSegment::Placeholder(LogPlaceholder::Conflict),
            TemplateSegment::Literal(" ".to_owned()),
            TemplateSegment::Placeholder(LogPlaceholder::Empty),
            TemplateSegment::Literal(" ".to_owned()),
            TemplateSegment::Placeholder(LogPlaceholder::Immutable),
            TemplateSegment::Literal(" ".to_owned()),
            TemplateSegment::Placeholder(LogPlaceholder::Parents),
            TemplateSegment::Literal(" ".to_owned()),
            TemplateSegment::Placeholder(LogPlaceholder::Workspaces),
            TemplateSegment::Literal(" ".to_owned()),
            TemplateSegment::Placeholder(LogPlaceholder::DescriptionFirstLine),
        ]
    );
    assert!(tpl.uses_placeholder(LogPlaceholder::Immutable));
    assert!(tpl.uses_placeholder(LogPlaceholder::Workspaces));

    // Top-level combinator expressions.
    let if_tpl = LogTemplate::parse_cli(r#"if(empty, "(empty)", description_first_line)"#).unwrap();
    assert!(if_tpl.uses_placeholder(LogPlaceholder::Empty));
    assert!(if_tpl.uses_placeholder(LogPlaceholder::DescriptionFirstLine));
    assert_eq!(
        if_tpl.segments(),
        &[TemplateSegment::Expr(TemplateExpr::If {
            cond: Box::new(TemplateExpr::Placeholder(LogPlaceholder::Empty)),
            then_branch: Box::new(TemplateExpr::Literal("(empty)".to_owned())),
            else_branch: Some(Box::new(TemplateExpr::Placeholder(
                LogPlaceholder::DescriptionFirstLine
            ))),
        })]
    );

    let sep_tpl = LogTemplate::parse_cli(
        r#"separate(" ", change_id_short, label("warning", conflict), truncate_end(40, description_first_line))"#,
    )
    .unwrap();
    assert!(sep_tpl.uses_placeholder(LogPlaceholder::Conflict));
    assert_eq!(
        sep_tpl.segments(),
        &[TemplateSegment::Expr(TemplateExpr::Separate {
            sep: Box::new(TemplateExpr::Literal(" ".to_owned())),
            items: vec![
                TemplateExpr::Placeholder(LogPlaceholder::ChangeIdShort),
                TemplateExpr::Label {
                    style: TemplateStyle::Warning,
                    expr: Box::new(TemplateExpr::Placeholder(LogPlaceholder::Conflict)),
                },
                TemplateExpr::TruncateEnd {
                    width: 40,
                    expr: Box::new(TemplateExpr::Placeholder(
                        LogPlaceholder::DescriptionFirstLine
                    )),
                },
            ],
        })]
    );

    // Hybrid template mixing `{placeholder}` and `{combinator(...)}`.
    let hybrid = LogTemplate::parse_cli(
        r#"{change_id_short} {if(!empty, description_first_line, "(empty)")}"#,
    )
    .unwrap();
    assert_eq!(hybrid.segments().len(), 3);
    assert!(matches!(
        hybrid.segments().get(2),
        Some(TemplateSegment::Expr(TemplateExpr::If { .. }))
    ));

    // Structured caret diagnostics for invalid combinators, styles, widths, and arity.
    let bad_comb = LogTemplate::parse_cli(r#"{seprate(" ", desc)}"#)
        .unwrap_err()
        .to_string();
    assert!(bad_comb.contains("did you mean 'separate'?"), "{bad_comb}");
    assert!(bad_comb.contains('^'), "{bad_comb}");

    let bad_style = LogTemplate::parse_cli(r#"label("warnng", conflict)"#)
        .unwrap_err()
        .to_string();
    assert!(bad_style.contains("did you mean 'warning'?"), "{bad_style}");
    assert!(bad_style.contains('^'), "{bad_style}");

    let bad_width = LogTemplate::parse_cli(r#"truncate_end(abc, desc)"#)
        .unwrap_err()
        .to_string();
    assert!(
        bad_width.contains("non-negative integer width"),
        "{bad_width}"
    );
    assert!(bad_width.contains('^'), "{bad_width}");

    let bad_if = LogTemplate::parse_cli(r#"if(empty)"#)
        .unwrap_err()
        .to_string();
    assert!(bad_if.contains("expects 2 or 3 arguments"), "{bad_if}");

    let bad_sep = LogTemplate::parse_cli(r#"separate(" ")"#)
        .unwrap_err()
        .to_string();
    assert!(
        bad_sep.contains("requires a separator and at least one item"),
        "{bad_sep}"
    );
}

#[test]
fn merge_reuse_resolutions_pref_defaults_true_and_layers_local_over_global() {
    let dir = TestDir::new("merge-reuse");
    let config_home = dir.0.join("cfg");
    let repo_dir = dir.0.join("repo");
    fs::create_dir_all(&config_home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    let mut env = EnvGuard::new();
    env.set(CONFIG_HOME_ENV, &config_home);
    let global = config_home.join("preferences");
    let local = local_preferences_path(&repo_dir);

    // Default is true when unset.
    let layered_default = LayeredPreferences::load(Some(&repo_dir)).unwrap();
    assert!(layered_default.merge_reuse_resolutions());
    assert_eq!(
        PrefKey::MergeReuseResolutions.builtin_default(),
        Some("true")
    );

    // Global false disables replay.
    let mut g = Preferences::new();
    g.set(PrefKey::MergeReuseResolutions, "false".to_owned())
        .unwrap();
    write_preferences(&global, &g).unwrap();
    let layered_global = LayeredPreferences::load(Some(&repo_dir)).unwrap();
    assert!(!layered_global.merge_reuse_resolutions());

    // Local true overrides global false.
    let mut l = Preferences::new();
    l.set(PrefKey::MergeReuseResolutions, "true".to_owned())
        .unwrap();
    write_preferences(&local, &l).unwrap();
    let layered_local = LayeredPreferences::load(Some(&repo_dir)).unwrap();
    assert!(layered_local.merge_reuse_resolutions());
}
