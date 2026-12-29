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

use super::collect::{
    AgentSection, BranchesSection, ContextPacket, DiffstatSection, LogSection, WorkspacesSection,
};
use crate::commands::status::status_json::{write_git_observation, write_path_change};
use crate::commands::status::{bisect, rebase, StatusReport};
use crate::display::escape_cow;
use crate::json::{self, JsonObject, JsonSink};

#[derive(Debug, Clone)]
struct RenderPlan {
    include_agent: bool,
    include_status: bool,
    status_conflicts: usize,
    status_changes: usize,
    status_unmaterialized: usize,
    status_pending: usize,
    status_too_large: usize,
    status_rescues: usize,
    status_portability: usize,
    status_warnings: usize,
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
        let status_total_changes = packet.status.as_ref().map_or(0, |s| s.changes.len());
        let status_total_conflicts = packet.status.as_ref().map_or(0, |s| s.conflicts.len());
        let diffstat_total = packet.diffstat.as_ref().map_or(0, |d| d.files.len());
        let branches_total = packet.branches.as_ref().map_or(0, |b| b.branches.len());
        let stack_total = packet.branches.as_ref().map_or(0, |b| b.stack.len());
        let log_total = packet.log.as_ref().map_or(0, |l| l.revisions.len());
        let ws_total = packet.workspaces.as_ref().map_or(0, |w| w.workspaces.len());

        OmittedCounts {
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
        if c.changes > 0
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
        if packet.agent.is_some() && !self.include_agent {
            cmds.push("ord agent policy --json");
        }
        cmds
    }
}

struct OmittedCounts {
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

    // 6. Agent section as last resort before returning minimal identity + budget.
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

            // 2. Agent guardrails & active run
            if plan.include_agent
                && let Some(agent) = &packet.agent
            {
                obj.field_object("agent", |a| write_agent_section(a, agent));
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

fn write_agent_section<S: JsonSink>(obj: &mut JsonObject<'_, S>, agent: &AgentSection) {
    match &agent.active_run {
        Some(run) => obj.field_object("active_run", |r| {
            r.field_str("run_id", &run.run_id);
            r.field_str("run_id_prefix", &run.run_id_prefix);
            r.field_opt_str("workload", run.workload.as_deref());
            r.field_array("scope", |arr| {
                for p in &run.scope {
                    arr.str(p);
                }
            });
            r.field_array("deny_paths", |arr| {
                for p in &run.deny_paths {
                    arr.str(p);
                }
            });
            r.field_opt_str("description", run.description.as_deref());
            r.field_opt_str("workspace", run.workspace.as_deref());
            r.field_bool("active", run.active);
        }),
        None => obj.field_null("active_run"),
    }
    obj.field_object("policy", |p| {
        p.field_opt_str("profile", agent.policy.profile.as_deref());
        p.field_str("name", &agent.policy.name);
        p.field_str("ttl", &agent.policy.ttl);
        p.field_u64("ttl_ms", agent.policy.ttl_ms);
        p.field_opt_str("timeout", agent.policy.timeout.as_deref());
        p.field_opt_u64("timeout_ms", agent.policy.timeout_ms);
        p.field_str("on_scope_violation", agent.policy.on_scope_violation);
        p.field_str("remote_actions", agent.policy.remote_actions);
        p.field_array("scope", |arr| {
            for s in &agent.policy.scope {
                arr.str(s);
            }
        });
        p.field_array("deny_paths", |arr| {
            for d in &agent.policy.deny_paths {
                arr.str(d);
            }
        });
        p.field_array("profiles", |arr| {
            for prof in &agent.policy.profiles {
                arr.str(prof);
            }
        });
    });
}

fn write_status_section<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    status: &StatusReport,
    plan: &RenderPlan,
) {
    obj.field_object("summary", |sum| {
        sum.field_u64(
            "changes_count",
            u64::try_from(status.changes.len()).unwrap_or(u64::MAX),
        );
        sum.field_u64(
            "conflicts_count",
            u64::try_from(status.conflicts.len()).unwrap_or(u64::MAX),
        );
        sum.field_u64(
            "rescues_count",
            u64::try_from(status.rescues.len()).unwrap_or(u64::MAX),
        );
        sum.field_u64(
            "warnings_count",
            u64::try_from(status.warnings.len()).unwrap_or(u64::MAX),
        );
        sum.field_bool("has_conflicts", !status.conflicts.is_empty());
    });
    obj.field_array("conflicts", |arr| {
        for item in status.conflicts.iter().take(plan.status_conflicts) {
            let path = escape_cow(&item.path);
            arr.object(|c| {
                c.field_str("path", &path);
                c.field_str("kind", item.kind);
                c.field_opt_str("origin", item.origin);
                c.field_str("current", item.current_kind);
                c.field_str("base", item.base_kind);
                c.field_str("other", item.other_kind);
            });
        }
    });
    obj.field_array("changes", |arr| {
        for change in status.changes.iter().take(plan.status_changes) {
            arr.object(|item| write_path_change(item, change));
        }
    });
    obj.field_array("unmaterialized_paths", |arr| {
        for item in status
            .unmaterialized
            .iter()
            .take(plan.status_unmaterialized)
        {
            let path = escape_cow(&item.path);
            let reason = escape_cow(&item.reason);
            arr.object(|u| {
                u.field_str("path", &path);
                u.field_str("reason", &reason);
            });
        }
    });
    obj.field_array("pending_paths", |arr| {
        for item in status.pending.iter().take(plan.status_pending) {
            let path = escape_cow(&item.path);
            let reason = escape_cow(&item.reason);
            arr.object(|p| {
                p.field_str("path", &path);
                p.field_str("reason", &reason);
            });
        }
    });
    obj.field_array("too_large", |arr| {
        for item in status.too_large.iter().take(plan.status_too_large) {
            let path = escape_cow(&item.path);
            arr.object(|t| {
                t.field_str("path", &path);
                t.field_u64("bytes", item.bytes);
            });
        }
    });
    obj.field_array("rescues", |arr| {
        for item in status.rescues.iter().take(plan.status_rescues) {
            arr.object(|r| {
                r.field_str("change_id", &item.change_id);
                r.field_str("change_id_prefix", &item.change_id_prefix);
                r.field_u64("files_count", item.files_count);
                r.field_str("summary", &item.summary);
            });
        }
    });
    obj.field_array("portability_warnings", |arr| {
        for item in status.portability.iter().take(plan.status_portability) {
            let path = escape_cow(&item.path);
            arr.object(|p| {
                p.field_str("path", &path);
                p.field_str("reason", item.reason);
            });
        }
    });
    match &status.git {
        Some((observation, view)) => {
            obj.field_object("git", |g| write_git_observation(g, observation, view));
        }
        None => obj.field_null("git"),
    }
    match &status.bisect {
        Some(b) => obj.field_object("bisect", |b_obj| bisect::write_bisect_json(b_obj, b)),
        None => obj.field_null("bisect"),
    }
    match &status.rebase {
        Some(r) => obj.field_object("rebase", |r_obj| rebase::write_rebase_json(r_obj, r)),
        None => obj.field_null("rebase"),
    }
    obj.field_array("warnings", |arr| {
        for warning in status.warnings.iter().take(plan.status_warnings) {
            arr.str(warning);
        }
    });
}

fn write_diffstat_section<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    diffstat: &DiffstatSection,
    files_limit: usize,
) {
    obj.field_object("summary", |s| {
        s.field_u64(
            "files_changed",
            u64::try_from(diffstat.summary.files_changed).unwrap_or(u64::MAX),
        );
        s.field_u64(
            "insertions",
            u64::try_from(diffstat.summary.insertions).unwrap_or(u64::MAX),
        );
        s.field_u64(
            "deletions",
            u64::try_from(diffstat.summary.deletions).unwrap_or(u64::MAX),
        );
        s.field_u64(
            "binary_files",
            u64::try_from(diffstat.summary.binary_files).unwrap_or(u64::MAX),
        );
    });
    obj.field_array("files", |arr| {
        for f in diffstat.files.iter().take(files_limit) {
            let path = escape_cow(&f.path);
            arr.object(|item| {
                item.field_str("path", &path);
                item.field_str("change", f.change.as_str());
                item.field_bool("binary", f.binary);
                item.field_opt_u64(
                    "insertions",
                    f.insertions.map(|n| u64::try_from(n).unwrap_or(u64::MAX)),
                );
                item.field_opt_u64(
                    "deletions",
                    f.deletions.map(|n| u64::try_from(n).unwrap_or(u64::MAX)),
                );
            });
        }
    });
}

fn write_branches_section<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    branches: &BranchesSection,
    stack_limit: usize,
    branches_limit: usize,
) {
    obj.field_object("head", |h| {
        h.field_str("state", branches.head_state);
        h.field_opt_str("branch", branches.active_branch.as_deref());
    });
    obj.field_opt_str("active_branch", branches.active_branch.as_deref());
    obj.field_array("stack", |arr| {
        for item in branches.stack.iter().take(stack_limit) {
            arr.object(|s| {
                s.field_str("change_id", &item.change_id);
                s.field_str("change_id_prefix", &item.change_id_prefix);
                s.field_str("revision", &item.revision);
                s.field_str("revision_prefix", &item.revision_prefix);
                s.field_array("branches", |b_arr| {
                    for b in &item.branches {
                        b_arr.str(b);
                    }
                });
                s.field_str("description", &item.description);
            });
        }
    });
    obj.field_array("branches", |arr| {
        for br in branches.branches.iter().take(branches_limit) {
            arr.object(|b| {
                b.field_str("name", &br.name);
                b.field_str("revision", &br.revision);
                b.field_str("revision_prefix", &br.revision_prefix);
                b.field_str("change_id", &br.change_id);
                b.field_str("change_id_prefix", &br.change_id_prefix);
                b.field_bool("active", br.active);
                if let Some(up) = &br.upstream {
                    let up_name = escape_cow(&up.name);
                    b.field_object("upstream", |u| {
                        u.field_str("name", &up_name);
                        u.field_u64("ahead", up.ahead);
                        u.field_u64("behind", up.behind);
                        u.field_bool("gone", up.gone);
                    });
                }
            });
        }
    });
}

fn write_log_section<S: JsonSink>(obj: &mut JsonObject<'_, S>, log: &LogSection, rev_limit: usize) {
    obj.field_u64("limit", u64::try_from(log.limit).unwrap_or(u64::MAX));
    obj.field_array("revisions", |arr| {
        for rev in log.revisions.iter().take(rev_limit) {
            arr.object(|r| {
                r.field_str("change_id", &rev.change_id);
                r.field_str("change_id_prefix", &rev.change_id_prefix);
                r.field_str("revision", &rev.revision);
                r.field_str("revision_prefix", &rev.revision_prefix);
                r.field_u64("time_ms", rev.time_ms);
                r.field_str("description", &rev.description);
                r.field_array("branches", |b_arr| {
                    for b in &rev.branches {
                        b_arr.str(b);
                    }
                });
                r.field_bool("is_working_copy", rev.is_working_copy);
            });
        }
    });
}

fn write_workspaces_section<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    ws: &WorkspacesSection,
    ws_limit: usize,
) {
    obj.field_str("current", &ws.current);
    obj.field_array("workspaces", |arr| {
        for item in ws.workspaces.iter().take(ws_limit) {
            let path_str = item.path.as_ref().map(|p| p.display().to_string());
            arr.object(|w| {
                w.field_str("name", &item.name);
                w.field_bool("current", item.current);
                w.field_str("change_id", &item.change_id);
                w.field_str("change_id_prefix", &item.change_id_prefix);
                w.field_str("revision", &item.revision);
                w.field_str("revision_prefix", &item.revision_prefix);
                w.field_str("description", &item.description);
                w.field_opt_str("path", path_str.as_deref());
                w.field_bool("available", item.available);
                w.field_array("active_runs", |r_arr| {
                    for run in &item.active_runs {
                        r_arr.str(run);
                    }
                });
                w.field_bool("has_conflict", item.has_conflict);
                w.field_bool("stale", item.stale);
            });
        }
    });
}
