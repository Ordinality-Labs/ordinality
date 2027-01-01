//! Concise human-readable renderer for `ord context`.

use std::fmt::Write as _;

use super::collect::ContextPacket;
use crate::display::escape;
use crate::term::Style;

pub(crate) fn render_context_text(packet: &ContextPacket, style: Style) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} (workspace: {}, working copy: {})",
        style.header("context:"),
        packet.identity.repo_root,
        packet.identity.workspace,
        packet.identity.working_copy_prefix,
    );
    if !packet.paths.is_empty() {
        let _ = writeln!(
            out,
            "{} {}",
            style.header("paths:"),
            packet.paths.join(", ")
        );
    }

    if let Some(agent) = &packet.agent {
        if let Some(run) = &agent.active_run {
            let workload = run.workload.as_deref().unwrap_or("agent");
            let _ = writeln!(
                out,
                "{} active run {} ({}) scope=[{}] deny=[{}]",
                style.header("agent:"),
                run.run_id_prefix,
                workload,
                run.scope.join(", "),
                run.deny_paths.join(", "),
            );
            if let Some(ttl) = run.remaining_ttl.as_deref() {
                let expired_suffix = if run.expired == Some(true) {
                    " (expired)"
                } else {
                    ""
                };
                let _ = writeln!(out, "  ttl: {ttl}{expired_suffix}");
            }
            let fmt_cap = |used: u64, cap: Option<u64>, rem: Option<u64>| match (cap, rem) {
                (Some(c), Some(r)) => format!("{used}/{c} (rem {r})"),
                _ => format!("{used}/unbounded"),
            };
            let exceeded_suffix = if run.exceeded { " [EXCEEDED]" } else { "" };
            let _ = writeln!(
                out,
                "  budget: files={} lines={} bytes={}{exceeded_suffix}",
                fmt_cap(run.usage.files, run.max_files, run.headroom.files),
                fmt_cap(run.usage.lines, run.max_lines, run.headroom.lines),
                fmt_cap(run.usage.bytes, run.max_bytes, run.headroom.bytes),
            );
        } else {
            let _ = writeln!(
                out,
                "{} policy name={} scope=[{}] deny=[{}] on_scope_violation={}",
                style.header("agent:"),
                agent.policy.name,
                agent.policy.scope.join(", "),
                agent.policy.deny_paths.join(", "),
                agent.policy.on_scope_violation,
            );
        }
        if !agent.dead_runs.is_empty() {
            let _ = writeln!(out, "  dead runs: {}", agent.dead_runs.len());
            for run in &agent.dead_runs {
                let _ = writeln!(
                    out,
                    "    {} (workspace: {}) -> {}",
                    run.run_id_prefix, run.workspace, run.recovery,
                );
            }
        }
        if !agent.recent_runs.is_empty() {
            let _ = writeln!(out, "  recent runs: {}", agent.recent_runs.len());
            for run in &agent.recent_runs {
                let exit = match run.exit_code {
                    Some(code) => format!(" exit={code}"),
                    None => String::new(),
                };
                let timeout = if run.timed_out { " [timed out]" } else { "" };
                let desc = match &run.description {
                    Some(d) if !d.is_empty() => format!("  {d}"),
                    _ => String::new(),
                };
                let _ = writeln!(
                    out,
                    "    {} {}{exit}{timeout} (workspace: {}){desc}",
                    run.run_id_prefix, run.status, run.workspace,
                );
            }
        }
    }

    if let Some(status) = &packet.status {
        let _ = writeln!(
            out,
            "{} {} change(s), {} conflict(s), {} rescue(s), {} warning(s)",
            style.header("status:"),
            status.changes.len(),
            status.conflicts.len(),
            status.rescues.len(),
            status.warnings.len(),
        );
    }

    if let Some(diffstat) = &packet.diffstat {
        let _ = writeln!(
            out,
            "{} {} file(s) changed, +{} -{} ({} binary)",
            style.header("diffstat:"),
            diffstat.summary.files_changed,
            diffstat.summary.insertions,
            diffstat.summary.deletions,
            diffstat.summary.binary_files,
        );
        for f in diffstat.files.iter().take(20) {
            let path = escape(&f.path);
            let counts = if f.binary {
                "Bin".to_owned()
            } else {
                format!(
                    "+{} -{}",
                    f.insertions.unwrap_or(0),
                    f.deletions.unwrap_or(0)
                )
            };
            let _ = writeln!(out, "  {} {path} ({counts})", f.change.code());
        }
    }

    if let Some(branches) = &packet.branches {
        let head = branches.active_branch.as_deref().unwrap_or("detached");
        let _ = writeln!(
            out,
            "{} head={} ({} local branch(es), {} stack item(s))",
            style.header("branches:"),
            head,
            branches.branches.len(),
            branches.stack.len(),
        );
    }

    if let Some(log) = &packet.log {
        let _ = writeln!(
            out,
            "{} {} recent revision(s)",
            style.header("log:"),
            log.revisions.len(),
        );
        for rev in &log.revisions {
            let marker = if rev.is_working_copy { "@" } else { "o" };
            let desc = if rev.description.is_empty() {
                "(no description)"
            } else {
                &rev.description
            };
            let _ = writeln!(
                out,
                "  {marker} {} {}  {desc}",
                rev.change_id_prefix, rev.revision_prefix
            );
        }
    }

    if let Some(ws) = &packet.workspaces {
        let stale_count = ws.workspaces.iter().filter(|w| w.stale).count();
        if stale_count > 0 {
            let _ = writeln!(
                out,
                "{} {} workspace(s) (current: {}, {} stale)",
                style.header("workspaces:"),
                ws.workspaces.len(),
                ws.current,
                stale_count,
            );
        } else {
            let _ = writeln!(
                out,
                "{} {} workspace(s) (current: {})",
                style.header("workspaces:"),
                ws.workspaces.len(),
                ws.current,
            );
        }
        for item in &ws.workspaces {
            if item.stale || !item.available {
                let marker = if item.current { "*" } else { " " };
                let mut tags = Vec::new();
                if item.stale {
                    tags.push("stale");
                }
                if !item.available {
                    tags.push("unavailable");
                }
                let _ = writeln!(out, "  {marker} {} [{}]", item.name, tags.join(", "));
            }
        }
    }

    out
}
