use pqvcs_kernel::hash::HashAlgorithm;

use super::{
    compute_sync_plan, order_stack_topologically, split_description, upsert_stack_section,
    BTreeMap, HashSet, ObjectId, StackLink,
};

fn fake_id(byte: u8) -> ObjectId {
    ObjectId::from_digest(HashAlgorithm::Sha384, &[byte; 48]).unwrap()
}

#[test]
fn orders_three_branch_stack_topologically_with_parent_bases() {
    let r1 = fake_id(1);
    let r2 = fake_id(2);
    let r3 = fake_id(3);

    // Provide branches out of alphabetical & topological order: top, bottom, middle.
    let items = vec![
        (
            "z-top".to_owned(),
            r3.clone(),
            HashSet::from([r1.clone(), r2.clone(), r3.clone()]),
        ),
        (
            "m-mid".to_owned(),
            r2.clone(),
            HashSet::from([r1.clone(), r2.clone()]),
        ),
        ("a-base".to_owned(), r1.clone(), HashSet::from([r1.clone()])),
    ];
    let ordered = order_stack_topologically(&items, "main");
    assert_eq!(ordered.len(), 3);
    assert_eq!(ordered[0].0, "a-base");
    assert_eq!(ordered[0].1, "main");
    assert_eq!(ordered[1].0, "m-mid");
    assert_eq!(ordered[1].1, "a-base");
    assert_eq!(ordered[2].0, "z-top");
    assert_eq!(ordered[2].1, "m-mid");
}

#[test]
fn splits_description_into_title_and_body() {
    assert_eq!(
        split_description("First line\n\nBody paragraph", "feat/x"),
        ("First line".to_owned(), "Body paragraph".to_owned())
    );
    assert_eq!(
        split_description("   ", "feat/x"),
        ("feat/x".to_owned(), String::new())
    );
}

#[test]
fn upserts_stack_navigation_section_idempotently() {
    let links = vec![
        StackLink {
            number: 10,
            head_ref: "feat/base".to_owned(),
            base_ref: "main".to_owned(),
            url: "https://github.com/acme/widgets/pull/10".to_owned(),
        },
        StackLink {
            number: 11,
            head_ref: "feat/top".to_owned(),
            base_ref: "feat/base".to_owned(),
            url: "https://github.com/acme/widgets/pull/11".to_owned(),
        },
    ];
    let mut body = "User description".to_owned();
    upsert_stack_section(&mut body, &links, "feat/top");
    assert!(body.contains("User description"));
    assert!(body.contains("[#10](https://github.com/acme/widgets/pull/10)"));
    assert!(body.contains("**[#11](https://github.com/acme/widgets/pull/11) `feat/top`**"));
    let once = body.clone();
    upsert_stack_section(&mut body, &links, "feat/top");
    assert_eq!(body, once, "second upsert must be idempotent");
}

#[test]
fn computes_sync_plan_reparenting_children_past_merged_ancestors() {
    let stack = vec![
        ("feat/one".to_owned(), "main".to_owned()),
        ("feat/two".to_owned(), "feat/one".to_owned()),
        ("feat/three".to_owned(), "feat/two".to_owned()),
    ];
    let mut states = BTreeMap::new();
    states.insert(
        "feat/one".to_owned(),
        (10, "MERGED".to_owned(), "main".to_owned()),
    );
    states.insert(
        "feat/two".to_owned(),
        (11, "OPEN".to_owned(), "feat/one".to_owned()),
    );
    states.insert(
        "feat/three".to_owned(),
        (12, "OPEN".to_owned(), "feat/two".to_owned()),
    );
    let plan = compute_sync_plan(&stack, &states, "main");
    assert!(plan[0].merged);
    assert!(!plan[1].merged);
    assert_eq!(plan[1].new_base_ref, "main");
    assert!(!plan[2].merged);
    assert_eq!(plan[2].new_base_ref, "feat/two");
}
