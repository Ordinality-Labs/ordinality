use pqvcs_cli_core::error::CliError;
use pqvcs_cli_engine::commands::integrate::rev_prefix;
use pqvcs_cli_mutate::commands::rebase::todo::{parse_todo_plan, TodoAction, TodoEntry};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

fn fake_rev(label: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, label)
}

#[test]
fn parse_valid_plan_with_shorthands_and_comments() {
    let a = fake_rev(b"commit-a");
    let b = fake_rev(b"commit-b");
    let c = fake_rev(b"commit-c");
    let d = fake_rev(b"commit-d");
    let e = fake_rev(b"commit-e");
    let raw = format!(
        "# header comment\n\
         \n\
         p {} first\n\
         s {} fold with msg\n\
         r {} edit msg\n\
         f {} fold no msg\n\
         d {} remove me\n",
        rev_prefix(&a),
        rev_prefix(&b),
        rev_prefix(&c),
        rev_prefix(&d),
        rev_prefix(&e),
    );
    let parsed = parse_todo_plan(
        &raw,
        &[a.clone(), b.clone(), c.clone(), d.clone(), e.clone()],
    )
    .unwrap();
    assert_eq!(
        parsed,
        vec![
            TodoEntry {
                action: TodoAction::Pick,
                rev_id: a
            },
            TodoEntry {
                action: TodoAction::Squash,
                rev_id: b
            },
            TodoEntry {
                action: TodoAction::Reword,
                rev_id: c
            },
            TodoEntry {
                action: TodoAction::Fixup,
                rev_id: d
            },
            TodoEntry {
                action: TodoAction::Drop,
                rev_id: e
            },
        ]
    );
}

#[test]
fn rejects_empty_or_comment_only_plan() {
    let a = fake_rev(b"commit-a");
    let err = parse_todo_plan("  \n# only comments\n\n", &[a]).unwrap_err();
    assert!(matches!(err, CliError::Editor(msg) if msg.contains("empty plan")));
}

#[test]
fn rejects_unknown_action_and_edit_exec() {
    let a = fake_rev(b"commit-a");
    for bad_action in ["edit", "exec", "bogus"] {
        let raw = format!("{bad_action} {} subject\n", rev_prefix(&a));
        let err = parse_todo_plan(&raw, std::slice::from_ref(&a)).unwrap_err();
        assert!(
            err.to_string().contains("unknown or unsupported action"),
            "unexpected error for {bad_action}: {err}"
        );
    }
}

#[test]
fn rejects_duplicate_and_unknown_revisions() {
    let a = fake_rev(b"commit-a");
    let b = fake_rev(b"commit-b");
    let dup_raw = format!("pick {}\npick {}\n", rev_prefix(&a), rev_prefix(&a));
    let err = parse_todo_plan(&dup_raw, &[a.clone(), b.clone()]).unwrap_err();
    assert!(err.to_string().contains("duplicate revision"), "{err}");

    let unk_raw = "pick deadbeef1234 nonexistent\n";
    let err = parse_todo_plan(unk_raw, &[a, b]).unwrap_err();
    assert!(err.to_string().contains("unknown revision"), "{err}");
}

#[test]
fn rejects_first_line_or_post_drop_squash_and_fixup() {
    let a = fake_rev(b"commit-a");
    let b = fake_rev(b"commit-b");
    for action in ["squash", "fixup"] {
        let first = format!("{action} {}\n", rev_prefix(&a));
        let err = parse_todo_plan(&first, &[a.clone(), b.clone()]).unwrap_err();
        assert!(
            err.to_string()
                .contains("without a preceding pick or reword"),
            "{err}"
        );

        let after_drop = format!("drop {}\n{action} {}\n", rev_prefix(&a), rev_prefix(&b));
        let err = parse_todo_plan(&after_drop, &[a.clone(), b.clone()]).unwrap_err();
        assert!(
            err.to_string()
                .contains("without a preceding pick or reword"),
            "{err}"
        );
    }
}
