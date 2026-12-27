#![allow(unused_imports)]
use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_engine::commands::difftool::{
    build_launch_spec, resolve_effective_tool, validate_tool_cmd, DiffPaths, DIFFTOOL_ENV,
};
use pqvcs_cli_engine::commands::ext_tool::PRESET_NAMES;
use std::ffi::OsString;
use std::path::PathBuf;

fn sample_paths() -> DiffPaths {
    DiffPaths {
        left: PathBuf::from("/tmp/d/left.rs"),
        right: PathBuf::from("/tmp/d/right.rs"),
    }
}

#[test]
fn all_builtin_presets_build_expected_two_way_arguments() {
    let p = sample_paths();
    for name in PRESET_NAMES {
        let spec = build_launch_spec(name, None, &p).unwrap();
        assert_eq!(spec.program, OsString::from(name));
        assert!(spec.args.contains(&p.left.as_os_str().to_os_string()));
        assert!(spec.args.contains(&p.right.as_os_str().to_os_string()));
    }
}

#[test]
fn env_template_substitutes_two_way_placeholders() {
    let p = sample_paths();
    let spec = build_launch_spec(
        "custom",
        Some(r#""/my tools/diff" --old=$LOCAL --new=$REMOTE"#),
        &p,
    )
    .unwrap();
    assert_eq!(spec.program, OsString::from("/my tools/diff"));
    assert_eq!(
        spec.args,
        vec![
            OsString::from("--old=/tmp/d/left.rs"),
            OsString::from("--new=/tmp/d/right.rs"),
        ]
    );
}

#[test]
fn env_template_without_placeholders_appends_left_and_right() {
    let p = sample_paths();
    let spec = build_launch_spec("env", Some("/usr/local/bin/mydiff"), &p).unwrap();
    assert_eq!(spec.program, OsString::from("/usr/local/bin/mydiff"));
    assert_eq!(
        spec.args,
        vec![
            OsString::from("/tmp/d/left.rs"),
            OsString::from("/tmp/d/right.rs"),
        ]
    );
}

#[test]
fn env_selector_can_name_a_builtin_preset() {
    let p = sample_paths();
    let spec = build_launch_spec("env", Some("meld"), &p).unwrap();
    assert_eq!(spec.program, OsString::from("meld"));
    assert_eq!(
        spec.args,
        vec![
            OsString::from("/tmp/d/left.rs"),
            OsString::from("/tmp/d/right.rs"),
        ]
    );
}

#[test]
fn unknown_tool_returns_actionable_error() {
    let p = sample_paths();
    let err = build_launch_spec("no-such-tool", None, &p).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("vimdiff"), "{msg}");
    assert!(msg.contains("ORD_DIFFTOOL"), "{msg}");
}

#[test]
fn resolve_effective_tool_follows_cli_env_pref_precedence() {
    let mut env = EnvGuard::new();
    env.remove(DIFFTOOL_ENV);

    assert_eq!(resolve_effective_tool(None, None, None), None);
    assert_eq!(
        resolve_effective_tool(None, Some("meld"), None),
        Some(("meld".to_owned(), None))
    );
    assert_eq!(
        resolve_effective_tool(None, Some("custom"), Some("mydiff $LOCAL $REMOTE")),
        Some((
            "custom".to_owned(),
            Some("mydiff $LOCAL $REMOTE".to_owned())
        ))
    );

    env.set(DIFFTOOL_ENV, "envdiff $LOCAL $REMOTE");
    assert_eq!(
        resolve_effective_tool(None, Some("meld"), Some("mydiff $LOCAL $REMOTE")),
        Some(("env".to_owned(), Some("envdiff $LOCAL $REMOTE".to_owned())))
    );
    assert_eq!(
        resolve_effective_tool(Some("vimdiff"), Some("meld"), None),
        Some((
            "vimdiff".to_owned(),
            Some("envdiff $LOCAL $REMOTE".to_owned())
        ))
    );

    assert!(validate_tool_cmd("mydiff $LOCAL $REMOTE").is_ok());
    assert!(validate_tool_cmd("   ").is_err());
}
