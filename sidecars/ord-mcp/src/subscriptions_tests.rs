use serde_json::json;

use crate::client::{OrdSuccess, ENVELOPE_SCHEMA};
use crate::subscriptions::{hash_success, SubscriptionRegistry};

fn sample_success(val: &str) -> OrdSuccess {
    OrdSuccess {
        schema: ENVELOPE_SCHEMA,
        command: "status".to_owned(),
        ok: true,
        data: json!({ "state": val }),
    }
}

#[test]
fn compare_and_update_seeds_then_detects_changes() {
    let reg = SubscriptionRegistry::new();
    reg.subscribe("ord://status".to_owned());

    let h1 = hash_success(&sample_success("clean"));
    let h2 = hash_success(&sample_success("dirty"));
    assert_ne!(h1, h2);

    // First observation seeds without notifying.
    assert!(!reg.compare_and_update("ord://status", h1));
    // Same hash does not notify.
    assert!(!reg.compare_and_update("ord://status", h1));
    // Different hash notifies.
    assert!(reg.compare_and_update("ord://status", h2));
    // Subsequent same hash does not notify again.
    assert!(!reg.compare_and_update("ord://status", h2));

    // Mutation invalidation returns subscribed URIs and resets hash so next poll re-seeds.
    let uris = reg.invalidate_all_and_list();
    assert_eq!(uris, vec!["ord://status"]);
    assert!(!reg.compare_and_update("ord://status", h2));

    reg.unsubscribe("ord://status");
    assert!(reg.invalidate_all_and_list().is_empty());
}
