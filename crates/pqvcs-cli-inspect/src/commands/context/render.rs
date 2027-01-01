//! Concise human-readable renderer for `ord context`.

use std::fmt::Write as _;

use super::collect::ContextPacket;
use crate::commands::status::status_render::{
    render_active_banners, render_conflicts_section, render_git_alerts, render_pending_section,
    render_portability_section, render_rescues_section, render_too_large_section,
    render_unmaterialized_section, render_warnings_section,
};
use crate::display::escape;
use crate::term::{shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};

const MAX_CONTEXT_LIST_ITEMS: usize = 20;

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
            let fmt_limit = |value: Option<u64>| {
                value.map_or_else(|| "unbounded".to_owned(), |n| n.to_string())
            };
            let _ = writeln!(
                out,
                "  limits: max_files={} max_lines={} max_bytes={}",
                fmt_limit(agent.policy.max_files),
                fmt_limit(agent.policy.max_lines),
                fmt_limit(agent.policy.max_bytes),
            );
            let sb = &agent.policy.sandbox_policy;
            let mut sb_parts = vec![
                format!("sandbox={}", sb.sandbox.as_str()),
                format!("network={}", sb.network.as_str()),
            ];
            if !sb.network_allowlist.is_empty() {
                sb_parts.push(format!(
                    "network_allowlist=[{}]",
                    sb.network_allowlist.join(", ")
                ));
            }
            if !sb.allow_read.is_empty() {
                let escaped: Vec<String> =
                    sb.allow_read.iter().map(|p| escape(p.as_bytes())).collect();
                sb_parts.push(format!("allow_read=[{}]", escaped.join(", ")));
            }
            if !sb.allow_write.is_empty() {
                let escaped: Vec<String> = sb
                    .allow_write
                    .iter()
                    .map(|p| escape(p.as_bytes()))
                    .collect();
                sb_parts.push(format!("allow_write=[{}]", escaped.join(", ")));
            }
            if !sb.allow_env.is_empty() {
                sb_parts.push(format!("allow_env=[{}]", sb.allow_env.join(", ")));
            }
            let _ = writeln!(out, "  sandbox_policy: {}", sb_parts.join(" "));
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
        render_active_banners(&mut out, status, style);
        let _ = writeln!(
            out,
            "{} {} change(s), {} conflict(s), {} rescue(s), {} warning(s)",
            style.header("status:"),
            status.changes.len(),
            status.conflicts.len(),
            status.rescues.len(),
            status.warnings.len(),
        );
        let mut visible_changes: Vec<&str> = vec![status.working_copy.as_str()];
        for rescue in &status.rescues {
            visible_changes.push(rescue.change_id.as_str());
        }
        let change_unique = shortest_unique_prefixes(visible_changes, MIN_UNIQUE_PREFIX);
        let parked_hexes: Vec<String> = status
            .git
            .as_ref()
            .map(|(_, view)| {
                view.branches()
                    .iter()
                    .filter(|(name, _)| name.starts_with(b"parked:"))
                    .map(|(_, rev)| hex::encode(rev.digest()))
                    .collect()
            })
            .unwrap_or_default();
        let visible_revs: Vec<&str> = parked_hexes.iter().map(String::as_str).collect();
        let rev_unique = shortest_unique_prefixes(visible_revs, MIN_UNIQUE_PREFIX);

        render_conflicts_section(
            &mut out,
            &status.conflicts,
            style,
            Some(MAX_CONTEXT_LIST_ITEMS),
        );
        render_unmaterialized_section(
            &mut out,
            &status.unmaterialized,
            style,
            Some(MAX_CONTEXT_LIST_ITEMS),
        );
        render_pending_section(
            &mut out,
            &status.pending,
            style,
            Some(MAX_CONTEXT_LIST_ITEMS),
        );
        render_too_large_section(
            &mut out,
            &status.too_large,
            style,
            Some(MAX_CONTEXT_LIST_ITEMS),
        );
        render_rescues_section(
            &mut out,
            &status.rescues,
            &change_unique,
            style,
            Some(MAX_CONTEXT_LIST_ITEMS),
        );
        render_portability_section(
            &mut out,
            &status.portability,
            style,
            Some(MAX_CONTEXT_LIST_ITEMS),
        );
        if let Some((observation, view)) = &status.git {
            render_git_alerts(
                &mut out,
                observation,
                view,
                &rev_unique,
                style,
                Some(MAX_CONTEXT_LIST_ITEMS),
            );
        }
        render_warnings_section(
            &mut out,
            &status.warnings,
            style,
            Some(MAX_CONTEXT_LIST_ITEMS),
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
        for f in diffstat.files.iter().take(MAX_CONTEXT_LIST_ITEMS) {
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
        if diffstat.files.len() > MAX_CONTEXT_LIST_ITEMS {
            let omitted = diffstat.files.len().saturating_sub(MAX_CONTEXT_LIST_ITEMS);
            let _ = writeln!(out, "  ... and {omitted} more file(s)");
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
        let conflict_count = ws.workspaces.iter().filter(|w| w.has_conflict).count();
        let active_run_count = ws
            .workspaces
            .iter()
            .filter(|w| !w.active_runs.is_empty())
            .count();
        let mut summary_parts = vec![format!("current: {}", ws.current)];
        if stale_count > 0 {
            summary_parts.push(format!("{stale_count} stale"));
        }
        if conflict_count > 0 {
            summary_parts.push(format!("{conflict_count} conflict(s)"));
        }
        if active_run_count > 0 {
            summary_parts.push(format!("{active_run_count} active run(s)"));
        }
        let _ = writeln!(
            out,
            "{} {} workspace(s) ({})",
            style.header("workspaces:"),
            ws.workspaces.len(),
            summary_parts.join(", "),
        );
        for item in &ws.workspaces {
            if item.stale || !item.available || item.has_conflict || !item.active_runs.is_empty() {
                let marker = if item.current { "*" } else { " " };
                let mut tags: Vec<String> = Vec::new();
                if item.stale {
                    tags.push("stale".to_owned());
                }
                if !item.available {
                    tags.push("unavailable".to_owned());
                }
                if item.has_conflict {
                    tags.push("conflict".to_owned());
                }
                if !item.active_runs.is_empty() {
                    let count = item.active_runs.len();
                    let label = if count == 1 {
                        "1 active run".to_owned()
                    } else {
                        format!("{count} active runs")
                    };
                    tags.push(label);
                }
                let _ = writeln!(out, "  {marker} {} [{}]", item.name, tags.join(", "));
            }
        }
    }

    out
}
