use pqvcs_cli_core::EntityKind;

use crate::json::error;
use crate::CliError;

#[test]
fn entity_not_found_error_envelope_preserves_stable_kind_and_single_line_format() {
    for (cmd, kind, expected_kind, query, candidate, expected_msg, expected_hint_prefix) in [
        (
            "switch",
            EntityKind::SwitchBranch,
            "switch_error",
            b"mian".as_slice(),
            b"main".as_slice(),
            "branch 'mian' does not exist",
            "did you mean 'main'?",
        ),
        (
            "branch delete",
            EntityKind::Branch,
            "branch_error",
            b"mian".as_slice(),
            b"main".as_slice(),
            "branch 'mian' does not exist",
            "did you mean 'main'?",
        ),
        (
            "tag show",
            EntityKind::Tag,
            "tag_error",
            b"v1.0".as_slice(),
            b"v1.0.0".as_slice(),
            "tag 'v1.0' does not exist",
            "did you mean 'v1.0.0'?",
        ),
        (
            "workspace forget",
            EntityKind::Workspace,
            "workspace_error",
            b"wkr".as_slice(),
            b"work".as_slice(),
            "workspace 'wkr' does not exist",
            "did you mean 'work'?",
        ),
    ] {
        let err = CliError::entity_not_found(kind, query, [candidate]);
        let rendered = error(cmd, &err);
        assert!(rendered.ends_with('\n'), "{rendered:?}");
        assert_eq!(
            rendered.matches('\n').count(),
            1,
            "JSON error envelope must stay single-line: {rendered:?}"
        );
        assert!(
            rendered.contains(&format!("\"kind\":\"{expected_kind}\"")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("\"message\":\"{expected_msg}\"")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("\"hint\":\"{expected_hint_prefix}")),
            "{rendered}"
        );
    }
}
