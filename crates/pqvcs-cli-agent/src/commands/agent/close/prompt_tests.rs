use std::io;

use super::{prompt_scope_violation_with_io, ScopePromptDecision};

#[test]
fn prompt_scope_violation_parses_decisions_and_fails_closed() {
    let paths = vec!["secret.txt".to_string()];
    let run = |interactive: bool, raw: &[u8]| -> (ScopePromptDecision, String) {
        let mut input = io::Cursor::new(raw);
        let mut out = Vec::new();
        let decision = prompt_scope_violation_with_io(
            &paths,
            "  secret.txt | 1 +\n",
            interactive,
            &mut input,
            &mut out,
        )
        .unwrap();
        (decision, String::from_utf8(out).unwrap())
    };

    assert_eq!(run(false, b"a\n").0, ScopePromptDecision::Revert);
    assert_eq!(
        run(true, b"a\n").0,
        ScopePromptDecision::ApproveWithDeviceKey
    );
    assert_eq!(
        run(true, b"approve\n").0,
        ScopePromptDecision::ApproveWithDeviceKey
    );
    assert_eq!(run(true, b"k\n").0, ScopePromptDecision::Keep);
    assert_eq!(run(true, b"keep\n").0, ScopePromptDecision::Keep);
    assert_eq!(run(true, b"r\n").0, ScopePromptDecision::Revert);
    assert_eq!(run(true, b"\n").0, ScopePromptDecision::Revert);
    assert_eq!(run(true, b"").0, ScopePromptDecision::Revert);
    let (_, rendered) = run(true, b"r\n");
    assert!(rendered.contains("secret.txt | 1 +"));
    assert!(rendered.contains("[a/R/k]"));
}
