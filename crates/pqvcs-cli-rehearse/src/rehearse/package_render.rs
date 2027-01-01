//! Pure text and JSON output for `ord rehearse package`
//! (`pqvcs/repair-package/v1`, `docs/m9/design.md` section 2.5, R8).

use std::fmt::Write as _;

use super::pairs_types::ConflictInfo;
use super::plan_types::{ConflictingCandidate, HeadDigest, RepairPackage};
use crate::json::{self, JsonObject, JsonSink, JsonWriter};

/// The payload `schema` field of the JSON output.
pub(crate) const SCHEMA: &str = "pqvcs/repair-package/v1";

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Human-readable repair brief for one conflicted candidate.
pub(crate) fn text(pkg: &RepairPackage) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "repair package (advisory only): {}:{}",
        pkg.candidate_source.label(),
        pkg.candidate_name
    );
    let _ = writeln!(
        out,
        "base: {} (tree {}, hash {})",
        pkg.base_head, pkg.base_tree, pkg.base_hash_algorithm
    );
    let _ = writeln!(
        out,
        "candidate head: {} ({})",
        pkg.candidate_head,
        pkg.candidate_state.label()
    );
    match (pkg.wave, &pkg.wave_explanation) {
        (Some(wave), Some(expl)) => {
            let _ = writeln!(out, "wave: {wave} ({expl})");
        }
        (Some(wave), None) => {
            let _ = writeln!(out, "wave: {wave}");
        }
        (None, _) => {
            let _ = writeln!(out, "wave: none (outside waves)");
        }
    }
    if !pkg.suggested_order.is_empty() {
        let _ = writeln!(out, "suggested order: {}", pkg.suggested_order.join(" -> "));
    }
    if !pkg.conflicting_candidates.is_empty() {
        let _ = writeln!(
            out,
            "conflicting candidates ({}):",
            pkg.conflicting_candidates.len()
        );
        for other in &pkg.conflicting_candidates {
            let wave_label = other
                .wave
                .map_or_else(|| "no wave".to_owned(), |w| format!("wave {w}"));
            let _ = writeln!(
                out,
                "    {}:{} ({}, {wave_label}): {}",
                other.source.label(),
                other.name,
                other.head,
                other.reason
            );
            for path in &other.paths {
                let _ = writeln!(out, "        path {path}");
            }
        }
    }
    if !pkg.conflicts.is_empty() {
        let _ = writeln!(out, "conflicted paths ({}):", pkg.conflicts.len());
        for conflict in &pkg.conflicts {
            let _ = writeln!(out, "    {} ({})", conflict.path, conflict.kind);
        }
    }
    if pkg.checks.is_empty() {
        let _ = writeln!(out, "checks: none specified");
    } else {
        let _ = writeln!(out, "checks ({}):", pkg.checks.len());
        for check in &pkg.checks {
            let _ = writeln!(out, "    {check}");
        }
    }
    let _ = writeln!(out, "digests ({}):", pkg.digests.hash_algorithm);
    let _ = writeln!(out, "    base_head: {}", pkg.digests.base_head);
    let _ = writeln!(out, "    base_tree: {}", pkg.digests.base_tree);
    let _ = writeln!(out, "    candidate_head: {}", pkg.digests.candidate_head);
    for hd in &pkg.digests.conflicting_heads {
        let _ = writeln!(out, "    conflict {}: {}", hd.name, hd.digest);
    }
    if let Some(ref reh) = pkg.digests.rehearsal_sha384 {
        let _ = writeln!(out, "    rehearsal_sha384: {reh}");
    }
    if let Some(ref bundle) = pkg.digests.resolution_bundle_sha384 {
        let _ = writeln!(out, "    resolution_bundle_sha384: {bundle}");
    }
    out
}

fn write_conflict<S: JsonSink>(obj: &mut JsonObject<'_, S>, conflict: &ConflictInfo) {
    obj.field_str("path", &conflict.path);
    obj.field_str("kind", conflict.kind);
}

fn write_conflicting_candidate<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    other: &ConflictingCandidate,
) {
    obj.field_str("source", other.source.label());
    obj.field_str("name", &other.name);
    obj.field_str("head", &other.head);
    obj.field_opt_u64("wave", other.wave.map(to_u64));
    obj.field_array("paths", |arr| {
        for p in &other.paths {
            arr.str(p);
        }
    });
    obj.field_str("reason", &other.reason);
}

fn write_head_digest<S: JsonSink>(obj: &mut JsonObject<'_, S>, hd: &HeadDigest) {
    obj.field_str("name", &hd.name);
    obj.field_str("head", &hd.head);
    obj.field_str("digest", &hd.digest);
}

/// Streams the `pqvcs/repair-package/v1` payload into a [`JsonWriter`].
pub(crate) fn write_json<S: JsonSink>(w: &mut JsonWriter<S>, pkg: &RepairPackage) {
    w.object(|obj| {
        obj.field_str("schema", SCHEMA);
        obj.field_bool("advisory", true);
        obj.field_object("base", |b| {
            b.field_str("head", &pkg.base_head);
            b.field_str("tree", &pkg.base_tree);
            b.field_str("hash_algorithm", &pkg.base_hash_algorithm);
        });
        obj.field_object("candidate", |c| {
            c.field_str("source", pkg.candidate_source.label());
            c.field_str("name", &pkg.candidate_name);
            c.field_str("head", &pkg.candidate_head);
            c.field_str("state", pkg.candidate_state.label());
        });
        obj.field_array("conflicting_candidates", |arr| {
            for other in &pkg.conflicting_candidates {
                arr.object(|o| write_conflicting_candidate(o, other));
            }
        });
        obj.field_array("conflicts", |arr| {
            for c in &pkg.conflicts {
                arr.object(|o| write_conflict(o, c));
            }
        });
        obj.field_opt_u64("wave", pkg.wave.map(to_u64));
        obj.field_opt_str("wave_explanation", pkg.wave_explanation.as_deref());
        obj.field_array("suggested_order", |arr| {
            for s in &pkg.suggested_order {
                arr.str(s);
            }
        });
        obj.field_array("checks", |arr| {
            for c in &pkg.checks {
                arr.str(c);
            }
        });
        obj.field_object("digests", |d| {
            d.field_str("hash_algorithm", &pkg.digests.hash_algorithm);
            d.field_str("base_head", &pkg.digests.base_head);
            d.field_str("base_tree", &pkg.digests.base_tree);
            d.field_str("candidate_head", &pkg.digests.candidate_head);
            d.field_array("conflicting_heads", |arr| {
                for hd in &pkg.digests.conflicting_heads {
                    arr.object(|o| write_head_digest(o, hd));
                }
            });
            d.field_opt_str("rehearsal_sha384", pkg.digests.rehearsal_sha384.as_deref());
            if let Some(ref bundle) = pkg.digests.resolution_bundle_sha384 {
                d.field_str("resolution_bundle_sha384", bundle);
            }
        });
    });
}

/// The `ordinality.cli.v1` envelope around `pqvcs/repair-package/v1`.
pub(crate) fn json(pkg: &RepairPackage) -> String {
    json::success_stream("rehearse package", 512, |w| write_json(w, pkg))
}
