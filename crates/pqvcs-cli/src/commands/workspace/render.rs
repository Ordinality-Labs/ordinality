//! Human-readable and `--json` (`ordinality.cli.v1`) rendering for `ord workspace`.

use std::fmt::Write as _;

use crate::display::escape;
use crate::json::{self, Json};

use super::doctor::OrphanReport;

/// Summary row for `ord workspace list` / `show` / `add` / `relink`.
#[derive(Debug, Clone)]
pub(super) struct WorkspaceView {
    /// `"primary"` or 32-hex ID.
    pub(super) id: String,
    /// Workspace name (`"primary"` or linked name).
    pub(super) name: String,
    /// `"primary"` or `"linked"`.
    pub(super) role: String,
    /// Absolute root path.
    pub(super) root: String,
    /// Owner label (linked workspaces).
    pub(super) owner: Option<String>,
    /// Integration target (linked workspaces).
    pub(super) integration_target: Option<String>,
    /// Creation timestamp in ms (linked workspaces).
    pub(super) created_ms: Option<u64>,
    /// Current revision hex if known.
    pub(super) revision: Option<String>,
    /// Whether this workspace is the currently opened one.
    pub(super) current: bool,
    /// Whether this workspace is colocated with a linked Git worktree.
    pub(super) git_worktree: bool,
    /// Optional damage notice when a linked state file could not be parsed.
    pub(super) damaged: Option<String>,
}

/// Renders one workspace record as a [`Json`] object.
pub(super) fn workspace_view_to_json(ws: &WorkspaceView) -> Json {
    Json::Object(vec![
        ("id", Json::text(&ws.id)),
        ("name", Json::text(&ws.name)),
        ("current", Json::Bool(ws.current)),
        ("role", Json::text(&ws.role)),
        ("root", Json::text(&ws.root)),
        ("owner", ws.owner.as_deref().map_or(Json::Null, Json::text)),
        (
            "integration_target",
            ws.integration_target
                .as_deref()
                .map_or(Json::Null, Json::text),
        ),
        ("created_ms", ws.created_ms.map_or(Json::Null, Json::Number)),
        (
            "revision",
            ws.revision.as_deref().map_or(Json::Null, Json::text),
        ),
        ("git_worktree", Json::Bool(ws.git_worktree)),
        (
            "damaged",
            ws.damaged.as_deref().map_or(Json::Null, Json::text),
        ),
    ])
}

/// Formats `ord workspace list` in human-readable text.
pub(super) fn render_list_text(workspaces: &[WorkspaceView]) -> String {
    let mut out = String::new();
    for ws in workspaces {
        let marker = if ws.current { "*" } else { " " };
        let rev = ws
            .revision
            .as_deref()
            .and_then(|r| r.get(..12))
            .unwrap_or("-");
        let name = escape(ws.name.as_bytes());
        let root = escape(ws.root.as_bytes());
        if let Some(err) = &ws.damaged {
            let _ = writeln!(
                out,
                "{marker} {name} [damaged]  id={}  error={}",
                ws.id,
                escape(err.as_bytes())
            );
        } else {
            let target = ws
                .integration_target
                .as_deref()
                .map(|t| format!("  target={}", escape(t.as_bytes())))
                .unwrap_or_default();
            let _ = writeln!(out, "{marker} {name}: ({})  {rev}  {root}{target}", ws.role);
        }
    }
    out
}

/// Formats `ord workspace list --json`.
pub(super) fn render_list_json(workspaces: &[WorkspaceView]) -> String {
    json::success(
        "workspace list",
        Json::Object(vec![(
            "workspaces",
            Json::Array(workspaces.iter().map(workspace_view_to_json).collect()),
        )]),
    )
}

/// Formats `ord workspace show` in human-readable text.
pub(super) fn render_show_text(ws: &WorkspaceView) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "name:               {}", escape(ws.name.as_bytes()));
    let _ = writeln!(out, "id:                 {}", ws.id);
    let _ = writeln!(out, "role:               {}", ws.role);
    let _ = writeln!(out, "root:               {}", escape(ws.root.as_bytes()));
    if let Some(owner) = &ws.owner {
        let _ = writeln!(out, "owner:              {}", escape(owner.as_bytes()));
    }
    if let Some(target) = &ws.integration_target {
        let _ = writeln!(out, "integration_target: {}", escape(target.as_bytes()));
    }
    if let Some(created_ms) = ws.created_ms {
        let _ = writeln!(out, "created_ms:         {created_ms}");
    }
    if let Some(rev) = &ws.revision {
        let _ = writeln!(out, "revision:           {rev}");
    }
    let _ = writeln!(out, "current:            {}", ws.current);
    if let Some(err) = &ws.damaged {
        let _ = writeln!(out, "damaged:            {}", escape(err.as_bytes()));
    }
    out
}

/// Formats `ord workspace show --json`.
pub(super) fn render_show_json(ws: &WorkspaceView) -> String {
    json::success("workspace show", workspace_view_to_json(ws))
}

/// Formats `ord workspace add` in human-readable text.
pub(super) fn render_add_text(ws: &WorkspaceView) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "added workspace {} ({}) at {}",
        escape(ws.name.as_bytes()),
        ws.id,
        escape(ws.root.as_bytes())
    );
    if let Some(rev) = &ws.revision {
        let short = rev.get(..12).unwrap_or(rev);
        let _ = writeln!(out, "revision: {short}");
    }
    out
}

/// Formats `ord workspace add --json`.
pub(super) fn render_add_json(ws: &WorkspaceView) -> String {
    json::success("workspace add", workspace_view_to_json(ws))
}

/// Formats `ord workspace relink` in human-readable text.
pub(super) fn render_relink_text(ws: &WorkspaceView) -> String {
    format!(
        "relinked workspace '{}' ({}) to {}\n",
        escape(ws.name.as_bytes()),
        ws.id,
        escape(ws.root.as_bytes())
    )
}

/// Formats `ord workspace relink --json`.
pub(super) fn render_relink_json(ws: &WorkspaceView) -> String {
    json::success("workspace relink", workspace_view_to_json(ws))
}

/// Formats `ord workspace forget` in human-readable text.
pub(super) fn render_forget_text(
    name: &str,
    id: &str,
    forced: bool,
    rescue_op_id: Option<&str>,
    deleted_root: bool,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "forgot workspace '{}' ({}){}",
        escape(name.as_bytes()),
        id,
        if forced { " [forced]" } else { "" }
    );
    if let Some(op_id) = rescue_op_id {
        let short = op_id.get(..12).unwrap_or(op_id);
        let _ = writeln!(out, "rescue snapshot recorded: {short}");
    }
    if deleted_root {
        let _ = writeln!(out, "deleted workspace root directory");
    }
    out
}

/// Formats `ord workspace forget --json`.
pub(super) fn render_forget_json(
    name: &str,
    id: &str,
    forced: bool,
    rescue_op_id: Option<&str>,
    deleted_root: bool,
) -> String {
    json::success(
        "workspace forget",
        Json::Object(vec![
            ("name", Json::text(name)),
            ("id", Json::text(id)),
            ("forced", Json::Bool(forced)),
            ("rescue_op_id", rescue_op_id.map_or(Json::Null, Json::text)),
            ("deleted_root", Json::Bool(deleted_root)),
        ]),
    )
}

/// Formats `ord workspace doctor` in human-readable text.
pub(super) fn render_doctor_text(report: &OrphanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "workspace doctor ({}): {} workspace(s), {} finding(s)",
        escape(report.primary_root.as_bytes()),
        report.workspaces.len(),
        report.findings.len()
    );
    for ws in &report.workspaces {
        let rev = ws
            .revision
            .as_deref()
            .and_then(|r| r.get(..12))
            .unwrap_or("-");
        let _ = writeln!(
            out,
            "  [{}] {} ({})  {rev}  {}",
            ws.status,
            escape(ws.name.as_bytes()),
            ws.role,
            escape(ws.root.as_bytes())
        );
    }
    if report.findings.is_empty() {
        let _ = writeln!(out, "no orphan work or workspace issues found");
    } else {
        let _ = writeln!(out, "\nfindings:");
        for finding in &report.findings {
            let ws_label = finding
                .workspace_name
                .as_deref()
                .or(finding.workspace_id.as_deref())
                .unwrap_or("shared");
            let _ = writeln!(
                out,
                "  [{}] {} ({}): {}",
                finding.severity.as_str(),
                finding.kind,
                escape(ws_label.as_bytes()),
                escape(finding.summary.as_bytes())
            );
            let _ = writeln!(
                out,
                "    kept:     {}",
                escape(finding.preserved.as_bytes())
            );
            let _ = writeln!(
                out,
                "    recovery: {}",
                escape(finding.recovery_command.as_bytes())
            );
        }
    }
    out
}

/// Formats `ord workspace doctor --json` (`pqvcs/orphan-report/v1` inside
/// `ordinality.cli.v1`).
pub(super) fn render_doctor_json(report: &OrphanReport) -> String {
    let workspaces_json = report
        .workspaces
        .iter()
        .map(|ws| {
            Json::Object(vec![
                ("id", Json::text(&ws.id)),
                ("name", Json::text(&ws.name)),
                ("role", Json::text(&ws.role)),
                ("root", Json::text(&ws.root)),
                ("owner", ws.owner.as_deref().map_or(Json::Null, Json::text)),
                (
                    "integration_target",
                    ws.integration_target
                        .as_deref()
                        .map_or(Json::Null, Json::text),
                ),
                (
                    "revision",
                    ws.revision.as_deref().map_or(Json::Null, Json::text),
                ),
                ("status", Json::text(&ws.status)),
            ])
        })
        .collect();

    let findings_json = report
        .findings
        .iter()
        .map(|f| {
            Json::Object(vec![
                ("kind", Json::text(&f.kind)),
                ("severity", Json::text(f.severity.as_str())),
                (
                    "workspace_name",
                    f.workspace_name.as_deref().map_or(Json::Null, Json::text),
                ),
                (
                    "workspace_id",
                    f.workspace_id.as_deref().map_or(Json::Null, Json::text),
                ),
                ("summary", Json::text(&f.summary)),
                ("preserved", Json::text(&f.preserved)),
                ("recovery_command", Json::text(&f.recovery_command)),
                ("path", f.path.as_deref().map_or(Json::Null, Json::text)),
            ])
        })
        .collect();

    json::success(
        "workspace doctor",
        Json::Object(vec![
            ("schema", Json::text(report.schema)),
            ("primary_root", Json::text(&report.primary_root)),
            ("ok", Json::Bool(!report.has_errors())),
            ("workspaces", Json::Array(workspaces_json)),
            ("findings", Json::Array(findings_json)),
        ]),
    )
}
