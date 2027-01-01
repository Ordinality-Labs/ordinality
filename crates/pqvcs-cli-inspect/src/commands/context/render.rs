//! Concise human-readable renderer for `ord context`.

use std::fmt::Write as _;

use pqvcs_cli_engine::commands::diff_core::DiffChangeKind;

use super::collect::ContextPacket;
use crate::commands::status::status_render::{
    render_active_banners, render_conflicts_section, render_git_alerts, render_pending_section,
    render_portability_section, render_rescues_section, render_too_large_section,
    render_unmaterialized_section, render_warnings_section,
};
use crate::display::escape;
use crate::term::{shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};

const MAX_CONTEXT_LIST_ITEMS: usize = 20;

fn style_nonzero_count(
    count: usize,
    label: &str,
    style: Style,
    paint: fn(Style, &str) -> String,
) -> String {
    let text = format!("{count} {label}");
    if count > 0 {
        paint(style, &text)
    } else {
        text
    }
}

fn rev_hex(revision: &str) -> &str {
    revision.split_once(':').map_or(revision, |(_, hex)| hex)
}

pub(crate) fn render_context_text(packet: &ContextPacket, style: Style) -> String {
    let mut out = String::new();
    let workspace_escaped = escape(packet.identity.workspace.as_bytes());
    let _ = writeln!(
        out,
        "{} {} (workspace: {}, working copy: {})",
        style.header("context:"),
        packet.identity.repo_root,
        style.branch_badge(&workspace_escaped),
        style.change_id_unique(&packet.identity.working_copy_prefix),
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
                "{} {} run {} ({}) scope=[{}] deny=[{}]",
                style.header("agent:"),
                style.ok("active"),
                style.revision_id_unique(&run.run_id_prefix),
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
                value.map_or_else(|| style.dim("unbounded"), |n| n.to_string())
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
            let _ = writeln!(
                out,
                "  {}",
                style.warning(&format!("dead runs: {}", agent.dead_runs.len()))
            );
            for run in &agent.dead_runs {
                let _ = writeln!(
                    out,
                    "    {} (workspace: {}) -> {}",
                    style.revision_id_unique(&run.run_id_prefix),
                    run.workspace,
                    style.hint(&run.recovery),
                );
            }
        }
        if !agent.recent_runs.is_empty() {
            let _ = writeln!(out, "  recent runs: {}", agent.recent_runs.len());
            for run in &agent.recent_runs {
                let status = if run.status == "ended" {
                    style.ok(run.status)
                } else {
                    style.warning(run.status)
                };
                let exit = match run.exit_code {
                    Some(0) => " exit=0".to_owned(),
                    Some(code) => format!(" {}", style.warning(&format!("exit={code}"))),
                    None => String::new(),
                };
                let timeout = if run.timed_out {
                    format!(" {}", style.warning("[timed out]"))
                } else {
                    String::new()
                };
                let desc = match &run.description {
                    Some(d) if !d.is_empty() => format!("  {d}"),
                    _ => String::new(),
                };
                let _ = writeln!(
                    out,
                    "    {} {status}{exit}{timeout} (workspace: {}){desc}",
                    style.revision_id_unique(&run.run_id_prefix),
                    run.workspace,
                );
            }
        }
    }

    if let Some(status) = &packet.status {
        render_active_banners(&mut out, status, style);
        let _ = writeln!(
            out,
            "{} {}, {}, {}, {}",
            style.header("status:"),
            style_nonzero_count(status.changes.len(), "change(s)", style, Style::modified),
            style_nonzero_count(
                status.conflicts.len(),
                "conflict(s)",
                style,
                Style::conflict
            ),
            style_nonzero_count(status.rescues.len(), "rescue(s)", style, Style::warning),
            style_nonzero_count(status.warnings.len(), "warning(s)", style, Style::warning),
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
            "{} {} file(s) changed, {} {} ({} binary)",
            style.header("diffstat:"),
            diffstat.summary.files_changed,
            style.added(&format!("+{}", diffstat.summary.insertions)),
            style.deleted(&format!("-{}", diffstat.summary.deletions)),
            diffstat.summary.binary_files,
        );
        for f in diffstat.files.iter().take(MAX_CONTEXT_LIST_ITEMS) {
            let code = f.change.code().to_string();
            let styled_code = match f.change {
                DiffChangeKind::Added => style.added(&code),
                DiffChangeKind::Deleted => style.deleted(&code),
                DiffChangeKind::Modified => style.modified(&code),
                DiffChangeKind::Renamed | DiffChangeKind::Copied => style.kind_changed(&code),
            };
            let path = escape(&f.path);
            let counts = if f.binary {
                style.dim("Bin")
            } else {
                format!(
                    "{} {}",
                    style.added(&format!("+{}", f.insertions.unwrap_or(0))),
                    style.deleted(&format!("-{}", f.deletions.unwrap_or(0))),
                )
            };
            let _ = writeln!(out, "  {styled_code} {path} ({counts})");
        }
        if diffstat.files.len() > MAX_CONTEXT_LIST_ITEMS {
            let omitted = diffstat.files.len().saturating_sub(MAX_CONTEXT_LIST_ITEMS);
            let _ = writeln!(
                out,
                "  {}",
                style.dim(&format!("... and {omitted} more file(s)"))
            );
        }
    }

    if let Some(branches) = &packet.branches {
        let head = match branches.active_branch.as_deref() {
            Some(name) => style.branch_badge(name),
            None => style.dim("detached"),
        };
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
        let change_unique = shortest_unique_prefixes(
            log.revisions.iter().map(|r| r.change_id.as_str()),
            MIN_UNIQUE_PREFIX,
        );
        let rev_unique = shortest_unique_prefixes(
            log.revisions.iter().map(|r| rev_hex(&r.revision)),
            MIN_UNIQUE_PREFIX,
        );
        for rev in &log.revisions {
            let marker = if rev.is_working_copy {
                style.working_copy("@")
            } else {
                style.dim("o")
            };
            let change_u = change_unique
                .get(&rev.change_id)
                .copied()
                .unwrap_or(MIN_UNIQUE_PREFIX);
            let change_styled = style.format_unique_prefix(
                &rev.change_id_prefix,
                change_u,
                Style::change_id_unique,
            );
            let rev_u = rev_unique
                .get(rev_hex(&rev.revision))
                .copied()
                .unwrap_or(MIN_UNIQUE_PREFIX);
            let rev_styled = match rev.revision_prefix.split_once(':') {
                Some((alg, hex_pfx)) => format!(
                    "{alg}:{}",
                    style.format_unique_prefix(hex_pfx, rev_u, Style::revision_id_unique)
                ),
                None => style.format_unique_prefix(
                    &rev.revision_prefix,
                    rev_u,
                    Style::revision_id_unique,
                ),
            };
            let desc = if rev.description.is_empty() {
                style.dim("(no description)")
            } else {
                rev.description.clone()
            };
            let _ = writeln!(out, "  {marker} {change_styled} {rev_styled}  {desc}");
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
        let current_escaped = escape(ws.current.as_bytes());
        let mut summary_parts = vec![format!("current: {}", style.branch_badge(&current_escaped))];
        if stale_count > 0 {
            summary_parts.push(style.warning(&format!("{stale_count} stale")));
        }
        if conflict_count > 0 {
            summary_parts.push(style.conflict(&format!("{conflict_count} conflict(s)")));
        }
        if active_run_count > 0 {
            summary_parts.push(style.ok(&format!("{active_run_count} active run(s)")));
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
                let marker = if item.current {
                    style.working_copy("*")
                } else {
                    " ".to_owned()
                };
                let name_escaped = escape(item.name.as_bytes());
                let mut tags: Vec<String> = Vec::new();
                if item.stale {
                    tags.push(style.warning("stale"));
                }
                if !item.available {
                    tags.push(style.conflict("unavailable"));
                }
                if item.has_conflict {
                    tags.push(style.conflict("conflict"));
                }
                if !item.active_runs.is_empty() {
                    let count = item.active_runs.len();
                    let label = if count == 1 {
                        "1 active run".to_owned()
                    } else {
                        format!("{count} active runs")
                    };
                    tags.push(style.ok(&label));
                }
                let _ = writeln!(
                    out,
                    "  {marker} {} [{}]",
                    style.branch_badge(&name_escaped),
                    tags.join(", ")
                );
            }
        }
    }

    out
}
