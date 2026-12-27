use pqvcs_cli_agent::commands::agent::diff::render_agent_diff;
use pqvcs_cli_engine::commands::diff_core::DiffChangeKind;
use pqvcs_cli_engine::commands::diff_core::{FileDiff, PatchRenderMode};
use pqvcs_cli_runtime::term::Style;

fn sample_diffs() -> Vec<FileDiff> {
    vec![FileDiff {
        path: b"src/lib.rs".to_vec(),
        old_path: None,
        similarity: None,
        change: DiffChangeKind::Modified,
        before_kind: Some(pqvcs_kernel::history::EntryKind::File),
        after_kind: Some(pqvcs_kernel::history::EntryKind::File),
        binary: false,
        insertions: Some(2),
        deletions: Some(1),
        patch: Some(
            "diff --ord a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n-old\n+new\n+more\n"
                .to_owned(),
        ),
    }]
}

#[test]
fn render_agent_diff_styles_stat_and_patch_and_preserves_plain() {
    let diffs = sample_diffs();

    let stat_plain = render_agent_diff(&diffs, true, Style::plain(), PatchRenderMode::Raw);
    assert_eq!(
        stat_plain,
        "M src/lib.rs  +2 -1 ++-\n1 file changed, 2 insertions(+), 1 deletion(-)\n"
    );
    assert!(!stat_plain.contains('\x1b'));

    let stat_colored = render_agent_diff(
        &diffs,
        true,
        Style::colored(),
        PatchRenderMode::TerminalSanitized,
    );
    assert!(stat_colored.contains("\x1b[33mM\x1b[0m"));
    assert!(stat_colored.contains("\x1b[32m+2\x1b[0m"));
    assert!(stat_colored.contains("\x1b[31m-1\x1b[0m"));

    let empty_plain = render_agent_diff(&[], true, Style::plain(), PatchRenderMode::Raw);
    assert_eq!(empty_plain, "no changes\n");
    let empty_colored = render_agent_diff(
        &[],
        true,
        Style::colored(),
        PatchRenderMode::TerminalSanitized,
    );
    assert_eq!(empty_colored, "\x1b[2mno changes\x1b[0m\n");

    let patch_plain = render_agent_diff(&diffs, false, Style::plain(), PatchRenderMode::Raw);
    assert!(!patch_plain.contains('\x1b'));
    assert!(patch_plain.contains("@@ -1 +1,2 @@"));

    let style = Style::colored();
    let patch_colored = render_agent_diff(&diffs, false, style, PatchRenderMode::TerminalSanitized);
    assert!(patch_colored.contains("\x1b[1mdiff --ord a/src/lib.rs b/src/lib.rs\x1b[0m"));
    assert!(patch_colored.contains("\x1b[1;36m@@ -1 +1,2 @@\x1b[0m"));
    assert!(patch_colored.contains(&format!(
        "{}{}",
        style.deleted("-"),
        style.deleted_emphasis("old")
    )));
    assert!(patch_colored.contains(&format!(
        "{}{}",
        style.added("+"),
        style.added_emphasis("new")
    )));
    assert!(patch_colored.contains(&style.added("+more")));
}
