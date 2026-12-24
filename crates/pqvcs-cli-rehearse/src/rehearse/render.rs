//! Text and JSON output of the inventory.

use std::fmt::Write as _;

use super::types::{Candidate, Inventory};
use crate::json::{self, Json};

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

fn candidate_json(candidate: &Candidate) -> Json {
    let probe = &candidate.probe;
    Json::Object(vec![
        ("source", Json::text(candidate.source.label())),
        ("name", Json::text(candidate.name.clone())),
        ("head", Json::opt_text(probe.head.clone())),
        ("base", Json::opt_text(probe.base.clone())),
        ("state", Json::text(probe.state.label())),
        ("reason", Json::opt_text(probe.reason.clone())),
        ("next_step", Json::opt_text(probe.next_step.clone())),
    ])
}

/// The `ordinality.cli.v1` envelope around the versioned payload.
pub(crate) fn json(inventory: &Inventory) -> String {
    let to_u64 = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    json::success(
        "rehearse inventory",
        Json::Object(vec![
            ("schema", Json::text(SCHEMA)),
            ("limit", Json::Number(to_u64(inventory.limit))),
            ("total", Json::Number(to_u64(inventory.total))),
            ("truncated", Json::Bool(inventory.omitted() > 0)),
            ("omitted", Json::Number(to_u64(inventory.omitted()))),
            (
                "candidates",
                Json::Array(inventory.candidates.iter().map(candidate_json).collect()),
            ),
        ]),
    )
}
