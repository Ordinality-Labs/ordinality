use super::resolve::select_single_open_pr;
use crate::forge::{ChangeRequestSummary, ForgeKind, ForgeTarget};

fn summary(number: u64) -> ChangeRequestSummary {
    ChangeRequestSummary {
        number,
        title: format!("PR {number}"),
        state: "OPEN".to_owned(),
        author: "alice".to_owned(),
        base_ref: "main".to_owned(),
        head_ref: "feat/x".to_owned(),
        head_oid: "abcd".to_owned(),
        url: format!("https://github.com/acme/app/pull/{number}"),
        body: None,
    }
}

#[test]
fn selects_unique_open_pr_and_errors_on_zero_or_multiple() {
    let target = ForgeTarget {
        kind: ForgeKind::GitHub,
        host: None,
        repo: "acme/app".to_owned(),
    };
    let err = select_single_open_pr(&[], &target, "feat/x").unwrap_err();
    assert!(err.to_string().contains("no open PR found"), "{err}");

    let ok = select_single_open_pr(&[summary(42)], &target, "feat/x").unwrap();
    assert_eq!(ok, 42);

    let err = select_single_open_pr(&[summary(42), summary(43)], &target, "feat/x").unwrap_err();
    assert!(err.to_string().contains("multiple open PRs found"), "{err}");
    assert!(err.to_string().contains("#42, #43"), "{err}");
}
