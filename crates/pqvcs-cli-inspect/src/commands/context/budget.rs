//! Deterministic priority-order JSON serialization and byte-budget
//! enforcement for `ord context --json`.
//!
//! Priority order (highest to lowest):
//! 1. `identity` (always included)
//! 2. `agent` (active run identity and resolved guardrails)
//! 3. `status` (conflicts and summary first, then changes and auxiliary lists)
//! 4. `diffstat` (summary first, then per-file line counts)
//! 5. `branches` (head and stack first, then local branches list)
//! 6. `log` (recent revision summaries)
//! 7. `workspaces` (sibling workspace summaries)

use std::io;

use super::budget_write::{
    write_agent_section, write_branches_section, write_diffstat_section, write_log_section,
    write_status_section, write_workspaces_section,
};
use super::collect::ContextPacket;
use crate::commands::RunContext;
use crate::error::CliError;
use crate::json::{self, JsonArray, JsonSink, JsonWriter};

/// Zero-allocation byte-counting writer used to measure exact serialized JSON
/// envelope lengths during budget shrinking and binary-search probes.
#[derive(Debug, Default)]
struct CountingWriter(usize);

impl CountingWriter {
    #[inline]
    fn bytes_written(&self) -> usize {
        self.0
    }
}

impl io::Write for CountingWriter {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl JsonSink for CountingWriter {
    #[inline]
    fn push_str(&mut self, text: &str) {
        self.0 = self.0.saturating_add(text.len());
    }

    #[inline]
    fn push_char(&mut self, ch: char) {
        self.0 = self.0.saturating_add(ch.len_utf8());
    }
}

#[derive(Debug, Clone)]
pub(super) struct RenderPlan {
    include_agent: bool,
    agent_dead_runs: usize,
    agent_recent_runs: usize,
    include_status: bool,
    pub(super) status_conflicts: usize,
    pub(super) status_changes: usize,
    pub(super) status_unmaterialized: usize,
    pub(super) status_pending: usize,
    pub(super) status_too_large: usize,
    pub(super) status_rescues: usize,
    pub(super) status_portability: usize,
    pub(super) status_warnings: usize,
    include_diffstat: bool,
    diffstat_files: usize,
    include_branches: bool,
    branches_stack: usize,
    branches_list: usize,
    include_log: bool,
    log_revisions: usize,
    include_workspaces: bool,
    workspaces_list: usize,
}

impl RenderPlan {
    fn full(packet: &ContextPacket) -> Self {
        Self {
            include_agent: packet.agent.is_some(),
            agent_dead_runs: packet.agent.as_ref().map_or(0, |a| a.dead_runs.len()),
            agent_recent_runs: packet.agent.as_ref().map_or(0, |a| a.recent_runs.len()),
            include_status: packet.status.is_some(),
            status_conflicts: packet.status.as_ref().map_or(0, |s| s.conflicts.len()),
            status_changes: packet.status.as_ref().map_or(0, |s| s.changes.len()),
            status_unmaterialized: packet.status.as_ref().map_or(0, |s| s.unmaterialized.len()),
            status_pending: packet.status.as_ref().map_or(0, |s| s.pending.len()),
            status_too_large: packet.status.as_ref().map_or(0, |s| s.too_large.len()),
            status_rescues: packet.status.as_ref().map_or(0, |s| s.rescues.len()),
            status_portability: packet.status.as_ref().map_or(0, |s| s.portability.len()),
            status_warnings: packet.status.as_ref().map_or(0, |s| s.warnings.len()),
            include_diffstat: packet.diffstat.is_some(),
            diffstat_files: packet.diffstat.as_ref().map_or(0, |d| d.files.len()),
            include_branches: packet.branches.is_some(),
            branches_stack: packet.branches.as_ref().map_or(0, |b| b.stack.len()),
            branches_list: packet.branches.as_ref().map_or(0, |b| b.branches.len()),
            include_log: packet.log.is_some(),
            log_revisions: packet.log.as_ref().map_or(0, |l| l.revisions.len()),
            include_workspaces: packet.workspaces.is_some(),
            workspaces_list: packet.workspaces.as_ref().map_or(0, |w| w.workspaces.len()),
        }
    }

    fn has_omitted_sections(&self, packet: &ContextPacket) -> bool {
        (packet.agent.is_some() && !self.include_agent)
            || (packet.status.is_some() && !self.include_status)
            || (packet.diffstat.is_some() && !self.include_diffstat)
            || (packet.branches.is_some() && !self.include_branches)
            || (packet.log.is_some() && !self.include_log)
            || (packet.workspaces.is_some() && !self.include_workspaces)
    }

    fn write_omitted_sections<S: JsonSink>(
        &self,
        arr: &mut JsonArray<'_, S>,
        packet: &ContextPacket,
    ) {
        if packet.agent.is_some() && !self.include_agent {
            arr.str("agent");
        }
        if packet.status.is_some() && !self.include_status {
            arr.str("status");
        }
        if packet.diffstat.is_some() && !self.include_diffstat {
            arr.str("diffstat");
        }
        if packet.branches.is_some() && !self.include_branches {
            arr.str("branches");
        }
        if packet.log.is_some() && !self.include_log {
            arr.str("log");
        }
        if packet.workspaces.is_some() && !self.include_workspaces {
            arr.str("workspaces");
        }
    }

    fn omitted_counts(&self, packet: &ContextPacket) -> OmittedCounts {
        let dead_runs_total = packet.agent.as_ref().map_or(0, |a| a.dead_runs.len());
        let recent_runs_total = packet.agent.as_ref().map_or(0, |a| a.recent_runs.len());
        let status_total_changes = packet.status.as_ref().map_or(0, |s| s.changes.len());
        let status_total_conflicts = packet.status.as_ref().map_or(0, |s| s.conflicts.len());
        let diffstat_total = packet.diffstat.as_ref().map_or(0, |d| d.files.len());
        let branches_total = packet.branches.as_ref().map_or(0, |b| b.branches.len());
        let stack_total = packet.branches.as_ref().map_or(0, |b| b.stack.len());
        let log_total = packet.log.as_ref().map_or(0, |l| l.revisions.len());
        let ws_total = packet.workspaces.as_ref().map_or(0, |w| w.workspaces.len());

        OmittedCounts {
            dead_runs: if self.include_agent {
                dead_runs_total.saturating_sub(self.agent_dead_runs)
            } else {
                dead_runs_total
            },
            recent_runs: if self.include_agent {
                recent_runs_total.saturating_sub(self.agent_recent_runs)
            } else {
                recent_runs_total
            },
            changes: if self.include_status {
                status_total_changes.saturating_sub(self.status_changes)
            } else {
                status_total_changes
            },
            conflicts: if self.include_status {
                status_total_conflicts.saturating_sub(self.status_conflicts)
            } else {
                status_total_conflicts
            },
            diffstat_files: if self.include_diffstat {
                diffstat_total.saturating_sub(self.diffstat_files)
            } else {
                diffstat_total
            },
            branches: if self.include_branches {
                branches_total.saturating_sub(self.branches_list)
            } else {
                branches_total
            },
            stack: if self.include_branches {
                stack_total.saturating_sub(self.branches_stack)
            } else {
                stack_total
            },
            revisions: if self.include_log {
                log_total.saturating_sub(self.log_revisions)
            } else {
                log_total
            },
            workspaces: if self.include_workspaces {
                ws_total.saturating_sub(self.workspaces_list)
            } else {
                ws_total
            },
        }
    }

    fn is_truncated(&self, packet: &ContextPacket, c: &OmittedCounts) -> bool {
        if self.has_omitted_sections(packet) {
            return true;
        }
        if c.dead_runs > 0
            || c.recent_runs > 0
            || c.changes > 0
            || c.conflicts > 0
            || c.diffstat_files > 0
            || c.branches > 0
            || c.stack > 0
            || c.revisions > 0
            || c.workspaces > 0
        {
            return true;
        }
        if let Some(s) = &packet.status
            && self.include_status
            && (self.status_unmaterialized < s.unmaterialized.len()
                || self.status_pending < s.pending.len()
                || self.status_too_large < s.too_large.len()
                || self.status_rescues < s.rescues.len()
                || self.status_portability < s.portability.len()
                || self.status_warnings < s.warnings.len())
        {
            return true;
        }
        false
    }

    fn write_drill_down_commands<S: JsonSink>(
        &self,
        arr: &mut JsonArray<'_, S>,
        packet: &ContextPacket,
        c: &OmittedCounts,
    ) {
        if (packet.status.is_some() && !self.include_status) || c.changes > 0 || c.conflicts > 0 {
            arr.str("ord status --no-snapshot --json");
        }
        if (packet.diffstat.is_some() && !self.include_diffstat) || c.diffstat_files > 0 {
            arr.str("ord diff --stat --json");
        }
        if (packet.branches.is_some() && !self.include_branches) || c.branches > 0 || c.stack > 0 {
            arr.str("ord branch list --json");
        }
        if (packet.log.is_some() && !self.include_log) || c.revisions > 0 {
            arr.str("ord log -n 20 --json");
        }
        if (packet.workspaces.is_some() && !self.include_workspaces) || c.workspaces > 0 {
            arr.str("ord workspace list --status --json");
        }
        if c.dead_runs > 0 {
            arr.str("ord orphan --json");
        }
        if c.recent_runs > 0 {
            arr.str("ord agent list --json");
        }
        if packet.agent.is_some() && !self.include_agent {
            arr.str("ord agent policy --json");
        }
    }
}

struct OmittedCounts {
    dead_runs: usize,
    recent_runs: usize,
    changes: usize,
    conflicts: usize,
    diffstat_files: usize,
    branches: usize,
    stack: usize,
    revisions: usize,
    workspaces: usize,
}

/// Streams `packet` directly to stdout as a minified, newline-terminated
/// `ordinality.cli.v1` JSON envelope guaranteed to stay within `max_bytes`
/// whenever the minimal `identity` + `budget` envelope fits.
pub(crate) fn print_budgeted_json(
    ctx: &RunContext,
    packet: &ContextPacket,
    max_bytes: usize,
) -> Result<(), CliError> {
    let (plan, used_bytes) = resolve_budget_plan(packet, max_bytes);
    json::print_success_stream(ctx, "context", |w| {
        write_context_data(w, packet, &plan, max_bytes, used_bytes);
    })
}

/// Renders `packet` into a single pre-sized `String` as a minified,
/// newline-terminated `ordinality.cli.v1` JSON envelope guaranteed to stay
/// within `max_bytes` whenever the minimal `identity` + `budget` envelope fits.
#[cfg(test)]
pub(super) fn render_budgeted_json(packet: &ContextPacket, max_bytes: usize) -> String {
    let (plan, used_bytes) = resolve_budget_plan(packet, max_bytes);
    json::success_stream("context", used_bytes, |w| {
        write_context_data(w, packet, &plan, max_bytes, used_bytes);
    })
}

/// Resolves the highest-priority [`RenderPlan`] that fits within `max_bytes`
/// together with its exact converged `used_bytes` byte length, measuring
/// candidate payloads with a zero-allocation [`CountingWriter`].
fn resolve_budget_plan(packet: &ContextPacket, max_bytes: usize) -> (RenderPlan, usize) {
    let mut plan = RenderPlan::full(packet);
    let full_len = measure_converged_len(packet, &plan, max_bytes);
    if full_len <= max_bytes {
        return (plan, full_len);
    }

    // Trim from lowest priority to highest priority until used_bytes <= max_bytes.
    // 1. Workspaces list, then workspaces section.
    if let Some(len) = shrink_field(packet, &mut plan, max_bytes, |p| &mut p.workspaces_list) {
        return (plan, len);
    }
    if plan.include_workspaces {
        plan.include_workspaces = false;
        let len = measure_converged_len(packet, &plan, max_bytes);
        if len <= max_bytes {
            return (plan, len);
        }
    }

    // 2. Recent revisions list, then log section.
    if let Some(len) = shrink_field(packet, &mut plan, max_bytes, |p| &mut p.log_revisions) {
        return (plan, len);
    }
    if plan.include_log {
        plan.include_log = false;
        let len = measure_converged_len(packet, &plan, max_bytes);
        if len <= max_bytes {
            return (plan, len);
        }
    }

    // 3. Branches list, then stack list, then branches section.
    if let Some(len) = shrink_field(packet, &mut plan, max_bytes, |p| &mut p.branches_list) {
        return (plan, len);
    }
    if let Some(len) = shrink_field(packet, &mut plan, max_bytes, |p| &mut p.branches_stack) {
        return (plan, len);
    }
    if plan.include_branches {
        plan.include_branches = false;
        let len = measure_converged_len(packet, &plan, max_bytes);
        if len <= max_bytes {
            return (plan, len);
        }
    }

    // 4. Diffstat files list, then diffstat section.
    if let Some(len) = shrink_field(packet, &mut plan, max_bytes, |p| &mut p.diffstat_files) {
        return (plan, len);
    }
    if plan.include_diffstat {
        plan.include_diffstat = false;
        let len = measure_converged_len(packet, &plan, max_bytes);
        if len <= max_bytes {
            return (plan, len);
        }
    }

    // 5. Status auxiliary lists, then changes list, then conflicts list, then status section.
    for accessor in [
        (|p: &mut RenderPlan| &mut p.status_warnings) as fn(&mut RenderPlan) -> &mut usize,
        |p| &mut p.status_portability,
        |p| &mut p.status_rescues,
        |p| &mut p.status_too_large,
        |p| &mut p.status_pending,
        |p| &mut p.status_unmaterialized,
        |p| &mut p.status_changes,
        |p| &mut p.status_conflicts,
    ] {
        if let Some(len) = shrink_field(packet, &mut plan, max_bytes, accessor) {
            return (plan, len);
        }
    }
    if plan.include_status {
        plan.include_status = false;
        let len = measure_converged_len(packet, &plan, max_bytes);
        if len <= max_bytes {
            return (plan, len);
        }
    }

    // 6. Agent recent runs, then dead runs, then agent section as last resort.
    if let Some(len) = shrink_field(packet, &mut plan, max_bytes, |p| &mut p.agent_recent_runs) {
        return (plan, len);
    }
    if let Some(len) = shrink_field(packet, &mut plan, max_bytes, |p| &mut p.agent_dead_runs) {
        return (plan, len);
    }
    if plan.include_agent {
        plan.include_agent = false;
    }
    let final_len = measure_converged_len(packet, &plan, max_bytes);
    (plan, final_len)
}

/// Binary-searches the largest count in `0..=current` for a list field that fits
/// within `max_bytes`. Returns `Some(used_bytes)` if a fitting count was found.
fn shrink_field(
    packet: &ContextPacket,
    plan: &mut RenderPlan,
    max_bytes: usize,
    field: fn(&mut RenderPlan) -> &mut usize,
) -> Option<usize> {
    let original = *field(plan);
    if original == 0 {
        return None;
    }
    *field(plan) = 0;
    let zero_len = measure_converged_len(packet, plan, max_bytes);
    if zero_len > max_bytes {
        return None;
    }
    let mut lo = 0usize;
    let mut best_len = zero_len;
    let mut hi = original;
    while lo < hi {
        let mid = lo.saturating_add(hi.saturating_sub(lo).saturating_add(1) / 2);
        *field(plan) = mid;
        let len = measure_converged_len(packet, plan, max_bytes);
        if len <= max_bytes {
            lo = mid;
            best_len = len;
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    *field(plan) = lo;
    Some(best_len)
}

/// Number of base-10 ASCII digits required to format `n`.
#[inline]
pub(super) fn decimal_digits(n: usize) -> usize {
    usize::try_from(n.checked_ilog10().unwrap_or(0))
        .unwrap_or(0)
        .saturating_add(1)
}

/// Computes the exact converged `used_bytes` length analytically from
/// `base_len` (the serialized envelope byte length measured with a 1-byte
/// placeholder `used_bytes` of `0`).
///
/// Finds the minimal fixed point `final_len == (base_len - 1) + digits(final_len)`,
/// handling the power-of-10 digit-width boundary with at most one increment.
#[inline]
pub(super) fn converged_used_bytes(base_len: usize) -> usize {
    let fixed = base_len.saturating_sub(1);
    let d = decimal_digits(base_len);
    let cand = fixed.saturating_add(d);
    let cand_digits = decimal_digits(cand);
    if cand_digits == d {
        cand
    } else {
        fixed.saturating_add(cand_digits)
    }
}

/// Measures the exact converged byte length of the serialized envelope for
/// `(packet, plan, max_bytes)` in a single zero-allocation counting pass.
fn measure_converged_len(packet: &ContextPacket, plan: &RenderPlan, max_bytes: usize) -> usize {
    let base_len = pqvcs_kernel::json::write_success_envelope_to_sink(
        CountingWriter::default(),
        json::SCHEMA,
        "context",
        |w| {
            write_context_data(w, packet, plan, max_bytes, 0);
        },
    )
    .bytes_written();
    converged_used_bytes(base_len)
}

fn write_context_data<S: JsonSink>(
    w: &mut JsonWriter<S>,
    packet: &ContextPacket,
    plan: &RenderPlan,
    max_bytes: usize,
    used_bytes: usize,
) {
    let omitted_counts = plan.omitted_counts(packet);
    let truncated = plan.is_truncated(packet, &omitted_counts);

    w.object(|obj| {
        // 1. Identity (always present)
        obj.field_object("identity", |id| {
            id.field_str("repo_root", &packet.identity.repo_root);
            id.field_str("workspace", &packet.identity.workspace);
            id.field_str("working_copy", &packet.identity.working_copy_id);
            id.field_str("working_copy_prefix", &packet.identity.working_copy_prefix);
            id.field_opt_str("parent", packet.identity.parent.as_deref());
            id.field_opt_str("parent_prefix", packet.identity.parent_prefix.as_deref());
            id.field_bool("git_colocated", packet.identity.git_colocated);
        });

        // 2. Agent guardrails & active/dead/recent runs
        if plan.include_agent
            && let Some(agent) = &packet.agent
        {
            obj.field_object("agent", |a| {
                write_agent_section(a, agent, plan.agent_dead_runs, plan.agent_recent_runs);
            });
        }

        // 3. Working-copy status & conflicts
        if plan.include_status
            && let Some(status) = &packet.status
        {
            obj.field_object("status", |s| write_status_section(s, status, plan));
        }

        // 4. Per-file diffstat counts
        if plan.include_diffstat
            && let Some(diffstat) = &packet.diffstat
        {
            obj.field_object("diffstat", |d| {
                write_diffstat_section(d, diffstat, plan.diffstat_files);
            });
        }

        // 5. Active branch & stack
        if plan.include_branches
            && let Some(branches) = &packet.branches
        {
            obj.field_object("branches", |b| {
                write_branches_section(b, branches, plan.branches_stack, plan.branches_list);
            });
        }

        // 6. Recent revisions
        if plan.include_log
            && let Some(log) = &packet.log
        {
            obj.field_object("log", |l| write_log_section(l, log, plan.log_revisions));
        }

        // 7. Sibling workspaces
        if plan.include_workspaces
            && let Some(ws) = &packet.workspaces
        {
            obj.field_object("workspaces", |w_obj| {
                write_workspaces_section(w_obj, ws, plan.workspaces_list);
            });
        }

        // Budget metadata
        obj.field_object("budget", |b| {
            b.field_u64("max_bytes", u64::try_from(max_bytes).unwrap_or(u64::MAX));
            b.field_u64("used_bytes", u64::try_from(used_bytes).unwrap_or(u64::MAX));
            b.field_bool("truncated", truncated);
            b.field_array("omitted_sections", |arr| {
                plan.write_omitted_sections(arr, packet);
            });
            b.field_object("omitted_counts", |c| {
                c.field_u64(
                    "dead_runs",
                    u64::try_from(omitted_counts.dead_runs).unwrap_or(u64::MAX),
                );
                c.field_u64(
                    "recent_runs",
                    u64::try_from(omitted_counts.recent_runs).unwrap_or(u64::MAX),
                );
                c.field_u64(
                    "changes",
                    u64::try_from(omitted_counts.changes).unwrap_or(u64::MAX),
                );
                c.field_u64(
                    "conflicts",
                    u64::try_from(omitted_counts.conflicts).unwrap_or(u64::MAX),
                );
                c.field_u64(
                    "diffstat_files",
                    u64::try_from(omitted_counts.diffstat_files).unwrap_or(u64::MAX),
                );
                c.field_u64(
                    "branches",
                    u64::try_from(omitted_counts.branches).unwrap_or(u64::MAX),
                );
                c.field_u64(
                    "stack",
                    u64::try_from(omitted_counts.stack).unwrap_or(u64::MAX),
                );
                c.field_u64(
                    "revisions",
                    u64::try_from(omitted_counts.revisions).unwrap_or(u64::MAX),
                );
                c.field_u64(
                    "workspaces",
                    u64::try_from(omitted_counts.workspaces).unwrap_or(u64::MAX),
                );
            });
            b.field_array("drill_down", |arr| {
                if truncated {
                    plan.write_drill_down_commands(arr, packet, &omitted_counts);
                }
            });
        });
    });
}
