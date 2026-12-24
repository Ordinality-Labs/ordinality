//! Text and JSON output of the inventory.

use std::fmt::Write as _;

use super::types::{Candidate, Inventory};
use crate::json::{JsonObject, JsonSink};

/// The payload `schema` field of the JSON output.
pub(crate) const SCHEMA: &str = "pqvcs/rehearsal-inventory/v1";

fn short(id: &str) -> &str {
    id.get(
        ..id.find(':')
            .map_or(0, |colon| colon.saturating_add(1))
            .saturating_add(12),
    )
    .unwrap_or(id)
}

/// The human listing: one line per candidate, then its reason and next step.
pub(crate) fn text(inventory: &Inventory) -> String {
    let mut out = String::new();
    for candidate in &inventory.candidates {
        let probe = &candidate.probe;
        let _ = writeln!(
            out,
            "{:<16} {:<10} {}  head {}  base {}",
            probe.state.label(),
            candidate.source.label(),
            candidate.name,
            probe.head.as_deref().map_or("-", short),
            probe.base.as_deref().map_or("-", short),
        );
        if let Some(reason) = &probe.reason {
            let _ = writeln!(out, "    why: {reason}");
        }
        if let Some(next) = &probe.next_step {
            let _ = writeln!(out, "    next: {next}");
        }
    }
    let _ = writeln!(out, "{} candidate(s) listed", inventory.candidates.len());
    if inventory.omitted() > 0 {
        let _ = writeln!(
            out,
            "truncated: {} more candidate(s) not listed; the limit is {}",
            inventory.omitted(),
            inventory.limit
        );
    }
    out
}

fn write_candidate_json<S: JsonSink>(w: &mut JsonObject<'_, S>, candidate: &Candidate) {
    let probe = &candidate.probe;
    w.field_str("source", candidate.source.label());
    w.field_str("name", &candidate.name);
    w.field_opt_str("head", probe.head.as_deref());
    w.field_opt_str("base", probe.base.as_deref());
    w.field_str("state", probe.state.label());
    w.field_opt_str("reason", probe.reason.as_deref());
    w.field_opt_str("next_step", probe.next_step.as_deref());
}

/// Writes the versioned `rehearse inventory` payload fields directly into a
/// streaming [`JsonObject`].
pub(crate) fn write_json<S: JsonSink>(w: &mut JsonObject<'_, S>, inventory: &Inventory) {
    let to_u64 = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    w.field_str("schema", SCHEMA);
    w.field_u64("limit", to_u64(inventory.limit));
    w.field_u64("total", to_u64(inventory.total));
    w.field_bool("truncated", inventory.omitted() > 0);
    w.field_u64("omitted", to_u64(inventory.omitted()));
    w.field_array("candidates", |arr| {
        for candidate in &inventory.candidates {
            arr.object(|obj| write_candidate_json(obj, candidate));
        }
    });
}
