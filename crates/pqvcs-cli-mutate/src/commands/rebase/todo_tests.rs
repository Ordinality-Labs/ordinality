use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::super::super::integrate::rev_prefix;
use super::{plan_todo_items, render_todo_template, strip_squash_header, PlannedVerb, StackItem};

fn fake_rev(label: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, label)
}

fn stack_item(label: &[u8], desc: &str) -> StackItem {
    StackItem {
        rev_id: fake_rev(label),
        description: desc.as_bytes().to_vec(),
    }
}

#[test]
fn autosquash_planner_matches_exact_then_unique_prefix_and_preserves_order() {
    let a = stack_item(b"a", "add parser");
    let b = stack_item(b"b", "add tests");
    let c = stack_item(b"c", "fixup! add parser");
    let d = stack_item(b"d", "squash! add parser\n\nextra detail");
    let e = stack_item(b"e", "fixup! nonexistent");
    let f = stack_item(b"f", "fixup! add"); // ambiguous prefix: matches both A and B
    let g = stack_item(b"g", "fixup! add te"); // unique prefix: matches B
    let items = vec![
        a.clone(),
        b.clone(),
        c.clone(),
        d.clone(),
        e.clone(),
        f.clone(),
        g.clone(),
    ];

    // With autosquash=false, order and verbs are unchanged.
    let plain = plan_todo_items(&items, false);
    assert_eq!(
        plain
            .iter()
            .map(|p| (p.verb, p.item.rev_id.clone()))
            .collect::<Vec<_>>(),
        items
            .iter()
            .map(|i| (PlannedVerb::Pick, i.rev_id.clone()))
            .collect::<Vec<_>>()
    );

    // With autosquash=true:
    // A -> C (fixup) -> D (squash) -> B -> G (fixup) -> E (pick) -> F (pick)
    let planned = plan_todo_items(&items, true);
    assert_eq!(
        planned
            .iter()
            .map(|p| (p.verb, p.item.rev_id.clone()))
            .collect::<Vec<_>>(),
        vec![
            (PlannedVerb::Pick, a.rev_id.clone()),
            (PlannedVerb::Fixup, c.rev_id.clone()),
            (PlannedVerb::Squash, d.rev_id.clone()),
            (PlannedVerb::Pick, b.rev_id.clone()),
            (PlannedVerb::Fixup, g.rev_id.clone()),
            (PlannedVerb::Pick, e.rev_id.clone()),
            (PlannedVerb::Pick, f.rev_id.clone()),
        ]
    );

    // Rendered template places exec after each folded group.
    let rendered = render_todo_template(None, &items, &["cargo test".to_owned()], true);
    let non_comment_lines: Vec<&str> = rendered
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(
        non_comment_lines,
        vec![
            format!("pick {} add parser", rev_prefix(&a.rev_id)),
            format!("fixup {} fixup! add parser", rev_prefix(&c.rev_id)),
            format!("squash {} squash! add parser", rev_prefix(&d.rev_id)),
            "exec cargo test".to_owned(),
            format!("pick {} add tests", rev_prefix(&b.rev_id)),
            format!("fixup {} fixup! add te", rev_prefix(&g.rev_id)),
            "exec cargo test".to_owned(),
            format!("pick {} fixup! nonexistent", rev_prefix(&e.rev_id)),
            "exec cargo test".to_owned(),
            format!("pick {} fixup! add", rev_prefix(&f.rev_id)),
            "exec cargo test".to_owned(),
        ]
    );
}

#[test]
fn autosquash_planner_matches_earliest_preceding_non_fixup_only() {
    let first = stack_item(b"first", "refactor");
    let second = stack_item(b"second", "refactor");
    let fix = stack_item(b"fix", "fixup! refactor");
    let leading_fix = stack_item(b"lead", "fixup! later");
    let later = stack_item(b"later", "later");

    let dup_items = [first.clone(), second.clone(), fix.clone()];
    let planned = plan_todo_items(&dup_items, true);
    assert_eq!(
        planned
            .iter()
            .map(|p| (p.verb, p.item.rev_id.clone()))
            .collect::<Vec<_>>(),
        vec![
            (PlannedVerb::Pick, first.rev_id),
            (PlannedVerb::Fixup, fix.rev_id),
            (PlannedVerb::Pick, second.rev_id),
        ]
    );

    // Fixup appearing before its target does not match a later commit.
    let later_items = [leading_fix.clone(), later.clone()];
    let planned_later = plan_todo_items(&later_items, true);
    assert_eq!(
        planned_later
            .iter()
            .map(|p| (p.verb, p.item.rev_id.clone()))
            .collect::<Vec<_>>(),
        vec![
            (PlannedVerb::Pick, leading_fix.rev_id),
            (PlannedVerb::Pick, later.rev_id),
        ]
    );
}

#[test]
fn strip_squash_header_extracts_body_only() {
    assert!(strip_squash_header(b"squash! add parser").is_empty());
    assert!(strip_squash_header(b"squash! add parser\n\n   \n").is_empty());
    assert_eq!(
        strip_squash_header(b"squash! add parser\n\nfirst line\nsecond line\n"),
        b"first line\nsecond line"
    );
    assert_eq!(
        strip_squash_header(b"plain commit message\n"),
        b"plain commit message"
    );
}
