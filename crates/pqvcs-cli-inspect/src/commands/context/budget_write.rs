//! JSON section writers for `ord context --json`.

use super::budget::RenderPlan;
use super::collect::{
    AgentSection, BranchesSection, DiffstatSection, LogSection, WorkspacesSection,
};
use crate::commands::status::status_json::{write_git_observation, write_path_change};
use crate::commands::status::{bisect, rebase, StatusReport};
use crate::display::escape_cow;
use crate::json::{JsonObject, JsonSink};

pub(super) fn write_agent_section<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    agent: &AgentSection,
    dead_runs_limit: usize,
    recent_runs_limit: usize,
) {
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
            r.field_opt_str("remaining_ttl", run.remaining_ttl.as_deref());
            r.field_opt_u64("remaining_ttl_ms", run.remaining_ttl_ms);
            match run.expired {
                Some(expired) => r.field_bool("expired", expired),
                None => r.field_null("expired"),
            }
            r.field_opt_u64("max_files", run.max_files);
            r.field_opt_u64("max_lines", run.max_lines);
            r.field_opt_u64("max_bytes", run.max_bytes);
            r.field_object("usage", |u| {
                u.field_u64("files", run.usage.files);
                u.field_u64("lines", run.usage.lines);
                u.field_u64("bytes", run.usage.bytes);
            });
            r.field_object("headroom", |h| {
                h.field_opt_u64("files", run.headroom.files);
                h.field_opt_u64("lines", run.headroom.lines);
                h.field_opt_u64("bytes", run.headroom.bytes);
            });
            r.field_bool("exceeded", run.exceeded);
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
        p.field_opt_u64("max_files", agent.policy.max_files);
        p.field_opt_u64("max_lines", agent.policy.max_lines);
        p.field_opt_u64("max_bytes", agent.policy.max_bytes);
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
        let sb = &agent.policy.sandbox_policy;
        p.field_object("sandbox_policy", |s| {
            s.field_str("sandbox", sb.sandbox.as_str());
            s.field_str("network", sb.network.as_str());
            s.field_array("network_allowlist", |arr| {
                for host in &sb.network_allowlist {
                    arr.str(host);
                }
            });
            s.field_array("allow_read", |arr| {
                for path in &sb.allow_read {
                    let esc = escape_cow(path.as_bytes());
                    arr.str(&esc);
                }
            });
            s.field_array("allow_write", |arr| {
                for path in &sb.allow_write {
                    let esc = escape_cow(path.as_bytes());
                    arr.str(&esc);
                }
            });
            s.field_array("allow_env", |arr| {
                for var in &sb.allow_env {
                    arr.str(var);
                }
            });
        });
        p.field_array("profiles", |arr| {
            for prof in &agent.policy.profiles {
                arr.str(prof);
            }
        });
    });
    obj.field_array("dead_runs", |arr| {
        for run in agent.dead_runs.iter().take(dead_runs_limit) {
            arr.object(|r| {
                r.field_str("run_id", &run.run_id);
                r.field_str("run_id_prefix", &run.run_id_prefix);
                r.field_str("workspace", &run.workspace);
                r.field_opt_str("description", run.description.as_deref());
                r.field_u64("started_at", run.started_at);
                r.field_str("recovery", &run.recovery);
            });
        }
    });
    obj.field_array("recent_runs", |arr| {
        for run in agent.recent_runs.iter().take(recent_runs_limit) {
            arr.object(|r| {
                r.field_str("run_id", &run.run_id);
                r.field_str("run_id_prefix", &run.run_id_prefix);
                r.field_str("status", run.status);
                r.field_str("workspace", &run.workspace);
                r.field_opt_str("description", run.description.as_deref());
                r.field_u64("started_at", run.started_at);
                r.field_opt_u64("ended_at", run.ended_at);
                r.field_opt_i64("exit_code", run.exit_code.map(i64::from));
                r.field_bool("timed_out", run.timed_out);
                r.field_bool("discarded", run.discarded);
            });
        }
    });
}

pub(super) fn write_status_section<S: JsonSink>(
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

pub(super) fn write_diffstat_section<S: JsonSink>(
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

pub(super) fn write_branches_section<S: JsonSink>(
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

pub(super) fn write_log_section<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    log: &LogSection,
    rev_limit: usize,
) {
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

pub(super) fn write_workspaces_section<S: JsonSink>(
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
