use std::fs;
use std::path::Path;

use clap::ValueEnum as _;
use pqvcs_cli_rehearse::forge::ForgeKind;

use super::super::{
    TOP_LEVEL_ALL_HELP_ANSI, TOP_LEVEL_ALL_HELP_PLAIN, TOP_LEVEL_LONG_HELP_ANSI,
    TOP_LEVEL_LONG_HELP_PLAIN, TOP_LEVEL_SHORT_HELP_ANSI, TOP_LEVEL_SHORT_HELP_PLAIN,
};
use super::render_help_for_args;

#[test]
fn multi_forge_help_and_guides_match_forge_kind_variants() {
    let expected_forges: Vec<&str> = ForgeKind::value_variants()
        .iter()
        .map(|kind| kind.as_str())
        .collect();
    assert!(
        expected_forges.len() >= 7,
        "expected at least 7 ForgeKind variants, got {expected_forges:?}"
    );
    let expected_forge_union = format!("--forge <{}>", expected_forges.join("|"));

    let stale_patterns = [
        "GitHub and GitLab",
        "gh/glab",
        "`gh`/`glab`",
        "gh or glab",
        "`gh` or `glab`",
        "GitHub Enterprise or GitLab",
        "<github|gitlab>",
    ];

    let rendered_helps = [
        ("ord --help", render_help_for_args(&["ord", "--help"])),
        ("ord -h", render_help_for_args(&["ord", "-h"])),
        (
            "TOP_LEVEL_SHORT_HELP_PLAIN",
            TOP_LEVEL_SHORT_HELP_PLAIN.to_string(),
        ),
        (
            "TOP_LEVEL_LONG_HELP_PLAIN",
            TOP_LEVEL_LONG_HELP_PLAIN.to_string(),
        ),
        (
            "TOP_LEVEL_ALL_HELP_PLAIN",
            TOP_LEVEL_ALL_HELP_PLAIN.to_string(),
        ),
        (
            "TOP_LEVEL_SHORT_HELP_ANSI",
            TOP_LEVEL_SHORT_HELP_ANSI.to_string(),
        ),
        (
            "TOP_LEVEL_LONG_HELP_ANSI",
            TOP_LEVEL_LONG_HELP_ANSI.to_string(),
        ),
        (
            "TOP_LEVEL_ALL_HELP_ANSI",
            TOP_LEVEL_ALL_HELP_ANSI.to_string(),
        ),
        (
            "ord pr --help",
            render_help_for_args(&["ord", "pr", "--help"]),
        ),
        (
            "ord pr list --help",
            render_help_for_args(&["ord", "pr", "list", "--help"]),
        ),
        (
            "ord pr check --help",
            render_help_for_args(&["ord", "pr", "check", "--help"]),
        ),
        (
            "ord rehearse --help",
            render_help_for_args(&["ord", "rehearse", "--help"]),
        ),
        (
            "ord rehearse inventory --help",
            render_help_for_args(&["ord", "rehearse", "inventory", "--help"]),
        ),
        (
            "ord rehearse pr --help",
            render_help_for_args(&["ord", "rehearse", "pr", "--help"]),
        ),
    ];

    for (label, text) in &rendered_helps {
        for stale in stale_patterns {
            assert!(
                !text.contains(stale),
                "{label} must not contain stale two-forge wording {stale:?}:\n{text}"
            );
        }
    }

    for label in ["ord pr list --help", "ord rehearse pr --help"] {
        let (_, text) = rendered_helps
            .iter()
            .find(|(name, _)| *name == label)
            .expect("rendered help entry");
        for forge in &expected_forges {
            assert!(
                text.contains(forge),
                "expected {label} to list forge `{forge}`:\n{text}"
            );
        }
    }

    for label in [
        "ord --help",
        "ord -h",
        "TOP_LEVEL_SHORT_HELP_PLAIN",
        "TOP_LEVEL_LONG_HELP_PLAIN",
        "TOP_LEVEL_ALL_HELP_PLAIN",
        "TOP_LEVEL_SHORT_HELP_ANSI",
        "TOP_LEVEL_LONG_HELP_ANSI",
        "TOP_LEVEL_ALL_HELP_ANSI",
        "ord pr --help",
        "ord rehearse inventory --help",
    ] {
        let (_, text) = rendered_helps
            .iter()
            .find(|(name, _)| *name == label)
            .expect("rendered help entry");
        for display_name in [
            "GitHub",
            "GitLab",
            "Gitea",
            "Forgejo",
            "Azure DevOps",
            "Bitbucket Cloud",
            "Bitbucket Data Center",
        ] {
            assert!(
                text.contains(display_name),
                "expected {label} to mention {display_name:?}:\n{text}"
            );
        }
        for cli_name in ["gh", "glab", "tea", "az"] {
            assert!(
                text.contains(cli_name),
                "expected {label} to mention external CLI {cli_name:?}:\n{text}"
            );
        }
    }

    let (_, pr_check_help) = rendered_helps
        .iter()
        .find(|(name, _)| *name == "ord pr check --help")
        .expect("ord pr check --help entry");
    for flag in [
        "--require-trusted",
        "--fail-on-revoked",
        "--local-trust-only",
    ] {
        assert!(
            pr_check_help.contains(flag),
            "expected `ord pr check --help` to document `{flag}`:\n{pr_check_help}"
        );
    }

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve workspace root");
    let m2_guide =
        fs::read_to_string(repo_root.join("docs/m2/README.md")).expect("read docs/m2/README.md");
    let m3_guide =
        fs::read_to_string(repo_root.join("docs/m3/README.md")).expect("read docs/m3/README.md");

    for (label, guide) in [
        ("docs/m2/README.md", &m2_guide),
        ("docs/m3/README.md", &m3_guide),
    ] {
        for stale in stale_patterns {
            assert!(
                !guide.contains(stale),
                "{label} must not contain stale two-forge wording {stale:?}"
            );
        }
        assert!(
            guide.contains(&expected_forge_union),
            "{label} must document `{expected_forge_union}`"
        );
        for forge in &expected_forges {
            assert!(
                guide.contains(forge),
                "{label} must mention ForgeKind identifier `{forge}`"
            );
        }
        for env_var in ["ORD_GH", "ORD_GLAB", "ORD_TEA", "ORD_AZ"] {
            assert!(
                guide.contains(env_var),
                "{label} must document forge CLI override `{env_var}`"
            );
        }
    }

    for flag in [
        "--require-trusted",
        "--fail-on-revoked",
        "--local-trust-only",
    ] {
        assert!(
            m3_guide.contains(flag),
            "docs/m3/README.md must document `ord pr check` trust flag `{flag}`"
        );
    }
}
