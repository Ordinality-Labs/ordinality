//! Blast-radius budget formatting helpers for `ord agent policy`.

use std::fmt::Write as _;

use pqvcs_cli_core::agent_policy::ResolvedAgentPolicy;

use crate::term::Style;

pub(super) fn write_budget_text(out: &mut String, policy: &ResolvedAgentPolicy, style: Style) {
    for (label, value, source) in [
        ("max_files:", policy.max_files, &policy.max_files_source),
        ("max_lines:", policy.max_lines, &policy.max_lines_source),
        ("max_bytes:", policy.max_bytes, &policy.max_bytes_source),
    ] {
        let text = value.map_or_else(|| style.dim("(unbounded)"), |n| n.to_string());
        let _ = writeln!(
            out,
            "{}  {text}  {}",
            style.header(label),
            style.dim(&format!("({})", source.label())),
        );
    }
}
