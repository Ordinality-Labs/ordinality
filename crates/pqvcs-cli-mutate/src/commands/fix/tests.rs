//! Unit tests for `ord fix` formatter execution, caching, and error handling.

use pqvcs_cli_core::prefs::{
    FixToolConfig, FixToolField, LayeredPreferences, PrefKey, Preferences,
};
#[cfg(unix)]
use pqvcs_kernel::hash::HashAlgorithm;

use super::runner::expand_tool_argv;
#[cfg(unix)]
use super::runner::{FormatterCache, ToolRunOutcome};
use super::{is_binary_or_non_utf8, matching_tools, select_tools};

#[test]
fn prefs_layering_and_validation_for_fix_tools() {
    let mut global = Preferences::new();
    global
        .set(
            PrefKey::parse("fix.tool.rustfmt.command").unwrap(),
            "rustfmt --edition 2021".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::parse("fix.tool.rustfmt.patterns").unwrap(),
            "**/*.rs".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::parse("fix.tool.prettier.command").unwrap(),
            "prettier --stdin-filepath $path".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::parse("fix.tool.prettier.patterns").unwrap(),
            "**/*.ts,**/*.tsx".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::parse("fix.default_revset").unwrap(),
            "mutable() & ancestors(@)".to_owned(),
        )
        .unwrap();

    let mut local = Preferences::new();
    local
        .set(
            PrefKey::parse("fix.tool.prettier.enabled").unwrap(),
            "false".to_owned(),
        )
        .unwrap();

    let layered = LayeredPreferences::from_layers(global, local);
    assert_eq!(
        layered.fix_default_revset(),
        Some("mutable() & ancestors(@)")
    );
    assert_eq!(layered.fix_tool_names(), vec!["prettier", "rustfmt"]);

    let tools = layered.resolve_fix_tools().unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0].name, "prettier");
    assert!(!tools[0].enabled);
    assert_eq!(tools[1].name, "rustfmt");
    assert!(tools[1].enabled);
    assert_eq!(tools[1].command, vec!["rustfmt", "--edition", "2021"]);
    assert_eq!(tools[1].patterns, vec![b"**/*.rs".to_vec()]);

    // Default selection includes only enabled tools.
    let active = select_tools(&layered, &[]).unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].name, "rustfmt");

    // Requesting a disabled tool fails clearly.
    let err = select_tools(&layered, &["prettier".to_owned()]).unwrap_err();
    assert!(
        err.to_string().contains("disabled"),
        "unexpected error: {err}"
    );

    // Requesting an unknown tool fails clearly.
    let err = select_tools(&layered, &["unknown".to_owned()]).unwrap_err();
    assert!(
        err.to_string().contains("unknown formatter tool"),
        "unexpected error: {err}"
    );

    // Reject invalid keys and values.
    assert!(PrefKey::parse("fix.tool.rustfmt.bogus").is_err());
    assert!(PrefKey::parse("fix.tool.-bad.command").is_err());
    let mut bad_prefs = Preferences::new();
    assert!(bad_prefs
        .set(
            PrefKey::FixTool {
                name: "rustfmt".to_owned(),
                field: FixToolField::Enabled,
            },
            "yes".to_owned(),
        )
        .is_err());
}

#[test]
fn matching_tools_and_binary_detection() {
    let tools = vec![
        FixToolConfig {
            name: "rs".to_owned(),
            command: vec!["rustfmt".to_owned()],
            patterns: vec![b"**/*.rs".to_vec()],
            enabled: true,
        },
        FixToolConfig {
            name: "ts".to_owned(),
            command: vec!["prettier".to_owned()],
            patterns: vec![b"**/*.ts".to_vec(), b"**/*.tsx".to_vec()],
            enabled: true,
        },
    ];
    let matched = matching_tools(&tools, b"crates/app/src/main.rs");
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].name, "rs");
    assert!(matching_tools(&tools, b"README.md").is_empty());

    assert!(!is_binary_or_non_utf8(b"fn main() {}\n"));
    assert!(is_binary_or_non_utf8(b"abc\0def"));
    assert!(is_binary_or_non_utf8(&[0xff, 0xfe, 0x01]));
}

#[cfg(unix)]
#[test]
fn formatter_cache_deduplicates_identical_blobs() {
    let tool = FixToolConfig {
        name: "upper".to_owned(),
        command: vec!["tr".to_owned(), "a-z".to_owned(), "A-Z".to_owned()],
        patterns: vec![b"**/*.txt".to_vec()],
        enabled: true,
    };
    let mut cache = FormatterCache::new();
    let dir = std::env::temp_dir();

    let first = cache.run_tool(&tool, "a.txt", b"hello\n", HashAlgorithm::Sha384, &dir);
    let second = cache.run_tool(&tool, "b.txt", b"hello\n", HashAlgorithm::Sha384, &dir);
    match (first, second) {
        (ToolRunOutcome::Success(a), ToolRunOutcome::Success(b)) => {
            assert_eq!(a, b"HELLO\n");
            assert_eq!(b, b"HELLO\n");
        }
        other => panic!("expected success, got {other:?}"),
    }
    assert_eq!(cache.tool_invocations, 1);
    assert_eq!(cache.cache_hits, 1);
}

#[test]
fn expand_tool_argv_normalizes_leading_hyphen_and_avoids_double_substitution() {
    let cmd = |parts: &[&str]| parts.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

    // Empty command stays empty.
    assert!(expand_tool_argv(&[], "--inert-flag-test.txt").is_empty());

    // Executable token command[0] is never expanded.
    assert_eq!(
        expand_tool_argv(&cmd(&["$path", "{path}", "$path"]), "--inert-flag-test.txt"),
        vec![
            "$path",
            "./--inert-flag-test.txt",
            "./--inert-flag-test.txt"
        ]
    );
    assert_eq!(
        expand_tool_argv(&cmd(&["{path}", "--flag=$path"]), "dir/file.txt"),
        vec!["{path}", "--flag=dir/file.txt"]
    );

    // Leading-hyphen paths are normalized to ./<path> when substituting at index 0.
    assert_eq!(
        expand_tool_argv(
            &cmd(&[
                "fmt",
                "$path",
                "{path}",
                "$path.bak",
                "{path}.bak",
                "--stdin-filepath=$path",
                "--stdin-filepath={path}",
            ]),
            "--inert-flag-test.txt",
        ),
        vec![
            "fmt",
            "./--inert-flag-test.txt",
            "./--inert-flag-test.txt",
            "./--inert-flag-test.txt.bak",
            "./--inert-flag-test.txt.bak",
            "--stdin-filepath=--inert-flag-test.txt",
            "--stdin-filepath=--inert-flag-test.txt",
        ]
    );

    // Subdirectory paths and normal paths do not start with '-' and stay unchanged.
    assert_eq!(
        expand_tool_argv(&cmd(&["fmt", "$path", "{path}"]), "dir/-foo.txt"),
        vec!["fmt", "dir/-foo.txt", "dir/-foo.txt"]
    );

    // Single-pass substitution prevents double expansion when filenames contain placeholders.
    assert_eq!(
        expand_tool_argv(
            &cmd(&["fmt", "$path", "{path}", "$path/{path}"]),
            "{path}.txt"
        ),
        vec!["fmt", "{path}.txt", "{path}.txt", "{path}.txt/{path}.txt"]
    );
    assert_eq!(
        expand_tool_argv(
            &cmd(&["fmt", "$path", "{path}", "{path}/$path"]),
            "$path.txt"
        ),
        vec!["fmt", "$path.txt", "$path.txt", "$path.txt/$path.txt"]
    );
    assert_eq!(
        expand_tool_argv(&cmd(&["fmt", "$path", "{path}"]), "-{path}$path.txt"),
        vec!["fmt", "./-{path}$path.txt", "./-{path}$path.txt"]
    );
}

#[cfg(unix)]
#[test]
fn formatter_runner_passes_normalized_leading_hyphen_path() {
    let tool = FixToolConfig {
        name: "probe".to_owned(),
        command: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "printf '%s\\n' \"$1\"".to_owned(),
            "_".to_owned(),
            "$path".to_owned(),
        ],
        patterns: vec![b"*.txt".to_vec()],
        enabled: true,
    };
    let mut cache = FormatterCache::new();
    let dir = std::env::temp_dir();

    let outcome = cache.run_tool(
        &tool,
        "--inert-flag-test.txt",
        b"hello\n",
        HashAlgorithm::Sha384,
        &dir,
    );
    match outcome {
        ToolRunOutcome::Success(out) => {
            assert_eq!(out, b"./--inert-flag-test.txt\n");
        }
        other => panic!("expected success, got {other:?}"),
    }
}
