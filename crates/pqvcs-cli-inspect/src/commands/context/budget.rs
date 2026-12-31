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

use super::budget_write::{
    write_agent_section, write_branches_section, write_diffstat_section, write_log_section,
    write_status_section, write_workspaces_section,
};
use super::collect::ContextPacket;
use crate::json;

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

    fn omitted_sections(&self, packet: &ContextPacket) -> Vec<&'static str> {
        let mut out = Vec::new();
        if packet.agent.is_some() && !self.include_agent {
            out.push("agent");
        }
        if packet.status.is_some() && !self.include_status {
            out.push("status");
        }
        if packet.diffstat.is_some() && !self.include_diffstat {
            out.push("diffstat");
        }
        if packet.branches.is_some() && !self.include_branches {
            out.push("branches");
        }
        if packet.log.is_some() && !self.include_log {
            out.push("log");
        }
        if packet.workspaces.is_some() && !self.include_workspaces {
            out.push("workspaces");
        }
        out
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

    fn is_truncated(&self, packet: &ContextPacket) -> bool {
        if !self.omitted_sections(packet).is_empty() {
            return true;
        }
        let c = self.omitted_counts(packet);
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

    fn drill_down_commands(&self, packet: &ContextPacket) -> Vec<&'static str> {
        let mut cmds = Vec::new();
        let c = self.omitted_counts(packet);
        if (packet.status.is_some() && !self.include_status) || c.changes > 0 || c.conflicts > 0 {
            cmds.push("ord status --no-snapshot --json");
        }
        if (packet.diffstat.is_some() && !self.include_diffstat) || c.diffstat_files > 0 {
            cmds.push("ord diff --stat --json");
        }
        if (packet.branches.is_some() && !self.include_branches) || c.branches > 0 || c.stack > 0 {
            cmds.push("ord branch list --json");
        }
        if (packet.log.is_some() && !self.include_log) || c.revisions > 0 {
            cmds.push("ord log -n 20 --json");
        }
        if (packet.workspaces.is_some() && !self.include_workspaces) || c.workspaces > 0 {
            cmds.push("ord workspace list --status --json");
        }
        if c.dead_runs > 0 {
            cmds.push("ord orphan --json");
        }
        if c.recent_runs > 0 {
            cmds.push("ord agent list --json");
        }
        if packet.agent.is_some() && !self.include_agent {
            cmds.push("ord agent policy --json");
        }
        cmds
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

/// Renders `packet` as a minified, newline-terminated `ordinality.cli.v1` JSON
/// envelope guaranteed to stay within `max_bytes` whenever the minimal
/// `identity` + `budget` envelope fits.
pub(crate) fn render_budgeted_json(packet: &ContextPacket, max_bytes: usize) -> String {
    let mut plan = RenderPlan::full(packet);
    let rendered = serialize_converged(packet, &plan, max_bytes);
    if rendered.len() <= max_bytes {
        return rendered;
    }

    // Trim from lowest priority to highest priority until rendered.len() <= max_bytes.
    // 1. Workspaces list, then workspaces section.
    if shrink_field(packet, &mut plan, max_bytes, |p| &mut p.workspaces_list) {
        return serialize_converged(packet, &plan, max_bytes);
    }
    if plan.include_workspaces {
        plan.include_workspaces = false;
        let out = serialize_converged(packet, &plan, max_bytes);
        if out.len() <= max_bytes {
            return out;
        }
    }

    // 2. Recent revisions list, then log section.
    if shrink_field(packet, &mut plan, max_bytes, |p| &mut p.log_revisions) {
        return serialize_converged(packet, &plan, max_bytes);
    }
    if plan.include_log {
        plan.include_log = false;
        let out = serialize_converged(packet, &plan, max_bytes);
        if out.len() <= max_bytes {
            return out;
        }
    }

    // 3. Branches list, then stack list, then branches section.
    if shrink_field(packet, &mut plan, max_bytes, |p| &mut p.branches_list) {
        return serialize_converged(packet, &plan, max_bytes);
    }
    if shrink_field(packet, &mut plan, max_bytes, |p| &mut p.branches_stack) {
        return serialize_converged(packet, &plan, max_bytes);
    }
    if plan.include_branches {
        plan.include_branches = false;
        let out = serialize_converged(packet, &plan, max_bytes);
        if out.len() <= max_bytes {
            return out;
        }
    }

    // 4. Diffstat files list, then diffstat section.
    if shrink_field(packet, &mut plan, max_bytes, |p| &mut p.diffstat_files) {
        return serialize_converged(packet, &plan, max_bytes);
    }
    if plan.include_diffstat {
        plan.include_diffstat = false;
        let out = serialize_converged(packet, &plan, max_bytes);
        if out.len() <= max_bytes {
            return out;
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
        if shrink_field(packet, &mut plan, max_bytes, accessor) {
            return serialize_converged(packet, &plan, max_bytes);
        }
    }
    if plan.include_status {
        plan.include_status = false;
        let out = serialize_converged(packet, &plan, max_bytes);
        if out.len() <= max_bytes {
            return out;
        }
    }

    // 6. Agent recent runs, then dead runs, then agent section as last resort.
    if shrink_field(packet, &mut plan, max_bytes, |p| &mut p.agent_recent_runs) {
        return serialize_converged(packet, &plan, max_bytes);
    }
    if shrink_field(packet, &mut plan, max_bytes, |p| &mut p.agent_dead_runs) {
        return serialize_converged(packet, &plan, max_bytes);
    }
    if plan.include_agent {
        plan.include_agent = false;
    }
    serialize_converged(packet, &plan, max_bytes)
}

/// Binary-searches the largest count in `0..=current` for a list field that fits
/// within `max_bytes`. Returns `true` if a fitting count was found.
fn shrink_field(
    packet: &ContextPacket,
    plan: &mut RenderPlan,
    max_bytes: usize,
    field: fn(&mut RenderPlan) -> &mut usize,
) -> bool {
    let original = *field(plan);
    if original == 0 {
        return false;
    }
    *field(plan) = 0;
    if serialize_converged(packet, plan, max_bytes).len() > max_bytes {
        return false;
    }
    let mut lo = 0usize;
    let mut hi = original;
    while lo < hi {
        let mid = lo.saturating_add(hi.saturating_sub(lo).saturating_add(1) / 2);
        *field(plan) = mid;
        if serialize_converged(packet, plan, max_bytes).len() <= max_bytes {
            lo = mid;
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    *field(plan) = lo;
    true
}

/// Serializes `packet` with `used_bytes` converged to the exact byte length of
/// the emitted envelope.
fn serialize_converged(packet: &ContextPacket, plan: &RenderPlan, max_bytes: usize) -> String {
    let mut used = max_bytes;
    let mut out = serialize_once(packet, plan, max_bytes, used);
    for _ in 0..3 {
        let actual = out.len();
        if actual == used {
            break;
        }
        used = actual;
        out = serialize_once(packet, plan, max_bytes, used);
    }
    out
}

fn serialize_once(
    packet: &ContextPacket,
    plan: &RenderPlan,
    max_bytes: usize,
    used_bytes: usize,
) -> String {
    let omitted_sections = plan.omitted_sections(packet);
    let omitted_counts = plan.omitted_counts(packet);
    let truncated = plan.is_truncated(packet);
    let drill_down = if truncated {
        plan.drill_down_commands(packet)
    } else {
        Vec::new()
    };

    json::success_stream("context", max_bytes.min(65_536), |w| {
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
                    for sec in &omitted_sections {
                        arr.str(sec);
                    }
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
                    for cmd in &drill_down {
                        arr.str(cmd);
                    }
                });
            });
        });
    })
}
