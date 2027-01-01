use std::time::Instant;

use serde_json::{json, Value};

use super::iam_types::ScimGroupRecord;
use super::scim_groups::{apply_group_patch_op, extract_member_ids, parse_group_patch_ops};

fn sample_group(members: &[&str]) -> ScimGroupRecord {
    ScimGroupRecord {
        id: "grp-test-1".to_owned(),
        external_id: Some("ext-1".to_owned()),
        display_name: "engineers".to_owned(),
        members: members.iter().map(|s| (*s).to_owned()).collect(),
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    }
}

#[test]
fn extract_member_ids_preserves_first_seen_order_trims_and_stays_case_sensitive() {
    let val = json!([
        {"value": "  usr-b  "},
        {"value": "usr-a"},
        {"value": "usr-b"},
        {"value": "USR-B"},
        " usr-c ",
        "usr-a",
        {"value": "usr-d"}
    ]);
    let ids = extract_member_ids(Some(&val)).expect("extract members");
    assert_eq!(ids, vec!["usr-b", "usr-a", "USR-B", "usr-c", "usr-d"]);

    assert_eq!(
        extract_member_ids(None).expect("none"),
        Vec::<String>::new()
    );
    assert_eq!(
        extract_member_ids(Some(&json!({"value": "  single-obj  "}))).expect("single object"),
        vec!["single-obj"]
    );
    assert_eq!(
        extract_member_ids(Some(&json!("  single-str  "))).expect("single string"),
        vec!["single-str"]
    );

    assert!(extract_member_ids(Some(&json!({"value": "   "}))).is_err());
    assert!(extract_member_ids(Some(&json!([{"value": ""}]))).is_err());
    assert!(extract_member_ids(Some(&json!([123]))).is_err());
    assert!(extract_member_ids(Some(&json!(42))).is_err());
}

#[test]
fn apply_group_patch_op_supports_add_replace_pathless_and_bulk_remove() {
    let mut group = sample_group(&["u1", "u2", "U2"]);

    // Path `add` preserves existing order and appends unseen IDs in first-seen order.
    apply_group_patch_op(
        &mut group,
        "add",
        Some("members"),
        Some(&json!([
            {"value": " u2 "},
            {"value": "u3"},
            {"value": "u4"},
            {"value": "u3"},
            {"value": "u1"}
        ])),
    )
    .expect("add members");
    assert_eq!(group.members, vec!["u1", "u2", "U2", "u3", "u4"]);

    // Pathless `add` merges members and updates displayName.
    apply_group_patch_op(
        &mut group,
        "add",
        None,
        Some(&json!({
            "displayName": "  core-engineers  ",
            "members": [{"value": "u4"}, {"value": "u5"}]
        })),
    )
    .expect("pathless add");
    assert_eq!(group.display_name, "core-engineers");
    assert_eq!(group.members, vec!["u1", "u2", "U2", "u3", "u4", "u5"]);

    // Bulk `remove` removes only exact case-sensitive matches, preserving remaining order.
    apply_group_patch_op(
        &mut group,
        "remove",
        Some("members"),
        Some(&json!([
            {"value": " u2 "},
            {"value": "u4"},
            {"value": "nonexistent"}
        ])),
    )
    .expect("bulk remove");
    assert_eq!(group.members, vec!["u1", "U2", "u3", "u5"]);

    // Empty-array `remove` leaves members intact.
    apply_group_patch_op(&mut group, "remove", Some("members"), Some(&json!([])))
        .expect("empty array remove");
    assert_eq!(group.members, vec!["u1", "U2", "u3", "u5"]);

    // Single-member filter path `members[value eq "..."]` removes only that member.
    apply_group_patch_op(&mut group, "remove", Some("members[value eq \"U2\"]"), None)
        .expect("filter remove");
    assert_eq!(group.members, vec!["u1", "u3", "u5"]);

    // Empty-value `remove` on `members` clears all members.
    apply_group_patch_op(&mut group, "remove", Some("members"), None).expect("clear members");
    assert!(group.members.is_empty());

    // Pathless `replace` updates displayName, externalId (including clear), and members.
    apply_group_patch_op(
        &mut group,
        "replace",
        None,
        Some(&json!({
            "displayName": "platform",
            "externalId": "  ext-platform  ",
            "members": [{"value": "m2"}, {"value": "m1"}, {"value": "m2"}]
        })),
    )
    .expect("pathless replace");
    assert_eq!(group.display_name, "platform");
    assert_eq!(group.external_id.as_deref(), Some("ext-platform"));
    assert_eq!(group.members, vec!["m2", "m1"]);

    // Pathless `replace` with blank externalId clears external_id without touching omitted members.
    apply_group_patch_op(
        &mut group,
        "replace",
        None,
        Some(&json!({ "externalId": "   " })),
    )
    .expect("pathless replace clear externalId");
    assert_eq!(group.external_id, None);
    assert_eq!(group.members, vec!["m2", "m1"]);

    // Path `replace` on members replaces list with deduplicated order.
    apply_group_patch_op(
        &mut group,
        "replace",
        Some("members"),
        Some(&json!([{"value": "z"}, {"value": "a"}, {"value": "z"}])),
    )
    .expect("replace members");
    assert_eq!(group.members, vec!["z", "a"]);
}

#[test]
fn apply_group_patch_op_rejects_invalid_operations() {
    let mut group = sample_group(&["u1"]);

    assert!(apply_group_patch_op(&mut group, "bogus", Some("members"), None).is_err());
    assert!(apply_group_patch_op(&mut group, "add", Some("unknown"), Some(&json!("x"))).is_err());
    assert!(
        apply_group_patch_op(&mut group, "add", Some("displayName"), Some(&json!("  "))).is_err()
    );
    assert!(apply_group_patch_op(&mut group, "add", None, Some(&json!("not-an-object"))).is_err());
    assert!(
        apply_group_patch_op(&mut group, "replace", Some("unknown"), Some(&json!("x"))).is_err()
    );
    assert!(
        apply_group_patch_op(&mut group, "replace", None, Some(&json!(["not-an-object"]))).is_err()
    );
    assert!(apply_group_patch_op(&mut group, "remove", None, None).is_err());
    assert!(apply_group_patch_op(&mut group, "remove", Some("unknown"), None).is_err());
    assert!(apply_group_patch_op(
        &mut group,
        "add",
        Some("members"),
        Some(&json!([{"value": ""}]))
    )
    .is_err());
    assert_eq!(group.members, vec!["u1"]);
}

#[test]
fn scim_group_member_helpers_scale_linearly_on_10k_members() {
    let count = 10_000usize;
    let incoming_arr: Value = Value::Array(
        (0..count)
            .map(|i| json!({ "value": format!("usr-{i:05}") }))
            .collect(),
    );

    let t_extract = Instant::now();
    let extracted = extract_member_ids(Some(&incoming_arr)).expect("extract 10k");
    let extract_elapsed = t_extract.elapsed();
    assert_eq!(extracted.len(), count);

    let mut group = sample_group(&[]);
    group.members = (0..count).map(|i| format!("usr-{i:05}")).collect();

    // Add 5,000 overlapping + 5,000 new members.
    let add_arr: Value = Value::Array(
        (5_000..(count + 5_000))
            .map(|i| json!({ "value": format!("usr-{i:05}") }))
            .collect(),
    );
    let t_add = Instant::now();
    apply_group_patch_op(&mut group, "add", Some("members"), Some(&add_arr)).expect("patch add");
    let add_elapsed = t_add.elapsed();
    assert_eq!(group.members.len(), count + 5_000);

    // Bulk remove 5,000 members.
    let remove_arr: Value = Value::Array(
        (0..5_000)
            .map(|i| json!({ "value": format!("usr-{i:05}") }))
            .collect(),
    );
    let t_remove = Instant::now();
    apply_group_patch_op(&mut group, "remove", Some("members"), Some(&remove_arr))
        .expect("patch remove");
    let remove_elapsed = t_remove.elapsed();
    assert_eq!(group.members.len(), count);
    assert_eq!(group.members.first().map(String::as_str), Some("usr-05000"));
    assert_eq!(group.members.last().map(String::as_str), Some("usr-14999"));

    eprintln!(
        "[scim_groups bench n={count}] extract_member_ids={extract_elapsed:?} patch_add={add_elapsed:?} patch_remove={remove_elapsed:?}"
    );
    assert!(
        extract_elapsed.as_secs() < 5,
        "slow extract_member_ids: {extract_elapsed:?}"
    );
    assert!(add_elapsed.as_secs() < 5, "slow patch add: {add_elapsed:?}");
    assert!(
        remove_elapsed.as_secs() < 5,
        "slow patch remove: {remove_elapsed:?}"
    );
}

#[test]
fn parse_group_patch_ops_validates_entries_before_lock() {
    let valid_ops = vec![
        json!({"op": "ADD", "path": "members", "value": [{"value": "u1"}, {"value": "u1"}]}),
        json!({"op": "remove", "path": "members[value eq \"u1\"]"}),
        json!({"op": "replace", "path": "externalId", "value": "ext-2"}),
    ];
    let parsed = parse_group_patch_ops(&valid_ops).expect("parse valid ops");
    assert_eq!(parsed.len(), 3);

    let non_object = vec![json!("not-an-object")];
    assert!(parse_group_patch_ops(&non_object).is_err());

    let bad_second = vec![
        json!({"op": "add", "path": "members", "value": [{"value": "u1"}]}),
        json!({"op": "delete", "path": "members"}),
    ];
    assert!(parse_group_patch_ops(&bad_second).is_err());
}
