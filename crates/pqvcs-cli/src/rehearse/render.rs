//! Text and JSON output of the inventory.

use std::fmt::Write as _;

use super::types::{Candidate, Inventory, State};
use crate::json::{JsonObject, JsonSink};
use crate::term::Style;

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

fn pad_styled(plain: &str, width: usize, styled: String) -> String {
    let pad = width.saturating_sub(plain.len());
    if pad == 0 {
        styled
    } else {
        format!("{styled}{}", " ".repeat(pad))
    }
}

fn style_state(state: State, style: Style) -> String {
    let label = state.label();
    let colored = match state {
        State::Available => style.ok(label),
        State::MissingObjects | State::Shallow | State::Unknown => style.warning(label),
        State::FormatMismatch | State::Unsupported | State::Unreadable => style.conflict(label),
    };
    pad_styled(label, 16, colored)
}

/// The human listing: one line per candidate, then its reason and next step.
pub(crate) fn text(inventory: &Inventory, style: Style) -> String {
    let mut out = String::new();
    for candidate in &inventory.candidates {
        let probe = &candidate.probe;
        let state_col = style_state(probe.state, style);
        let source_label = candidate.source.label();
        let source_col = pad_styled(source_label, 10, style.dim(source_label));
        let head = probe.head.as_deref().map_or("-", short);
        let base = probe.base.as_deref().map_or("-", short);
        let _ = writeln!(
            out,
            "{state_col} {source_col} {}  {} {}  {} {}",
            candidate.name,
            style.dim("head"),
            style.dim(head),
            style.dim("base"),
            style.dim(base),
        );
        if let Some(reason) = &probe.reason {
            let _ = writeln!(out, "    {} {reason}", style.dim("why:"));
        }
        if let Some(next) = &probe.next_step {
            let _ = writeln!(out, "    {} {next}", style.dim("next:"));
        }
    }
    let _ = writeln!(
        out,
        "{} candidate(s) listed",
        style.header(&inventory.candidates.len().to_string())
    );
    if inventory.omitted() > 0 {
        let _ = writeln!(
            out,
            "{} {} more candidate(s) not listed; the limit is {}",
            style.warning("truncated:"),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rehearse::types::{Probe, Source};

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if c == 'm' {
                        break;
                    }
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    #[test]
    fn inventory_text_plain_matches_legacy_and_colored_strips_cleanly() {
        let listing = Inventory {
            limit: 2,
            total: 3,
            candidates: vec![
                Candidate {
                    source: Source::OrdBranch,
                    name: "main".to_owned(),
                    probe: Probe::available(
                        "sha384:0123456789abcdef0000".to_owned(),
                        Some("sha384:fedcba98765432100000".to_owned()),
                    ),
                },
                Candidate {
                    source: Source::GitRef,
                    name: "refs/heads/bad".to_owned(),
                    probe: Probe::refused(
                        State::Unreadable,
                        None,
                        "permission denied",
                        Some("fix permissions".to_owned()),
                    ),
                },
            ],
        };

        let plain = text(&listing, Style::plain());
        assert!(!plain.as_bytes().contains(&0x1b));
        assert_eq!(
            plain,
            concat!(
                "available        ord-branch main  head sha384:0123456789ab  base sha384:fedcba987654\n",
                "unreadable       git-ref    refs/heads/bad  head -  base -\n",
                "    why: permission denied\n",
                "    next: fix permissions\n",
                "2 candidate(s) listed\n",
                "truncated: 1 more candidate(s) not listed; the limit is 2\n",
            )
        );

        let colored = text(&listing, Style::colored());
        assert!(colored.as_bytes().contains(&0x1b));
        assert!(colored.contains("\x1b[1;32mavailable\x1b[0m"));
        assert!(colored.contains("\x1b[1;31munreadable\x1b[0m"));
        assert!(colored.contains("\x1b[1;33mtruncated:\x1b[0m"));
        assert_eq!(strip_ansi(&colored), plain);
    }
}
