//! Read-only MCP resources and workspace-scoped resource templates backed by `ord --json` (`ordinality.cli.v1`).

use crate::protocol::{ResourceDefinition, ResourceTemplate};

/// MIME type for all JSON envelope resources.
pub const JSON_MIME_TYPE: &str = "application/json";

/// URI for read-only, budget-capped repository orientation packet.
pub const URI_CONTEXT: &str = "ord://context";
/// URI for read-only repository working-copy status.
pub const URI_STATUS: &str = "ord://status";
/// URI for local and remote branch listing.
pub const URI_BRANCHES: &str = "ord://branches";
/// URI for unresolved working-copy conflicts.
pub const URI_CONFLICTS: &str = "ord://conflicts";
/// URI for effective layered agent guardrail policy.
pub const URI_AGENT_POLICY: &str = "ord://agent/policy";
/// URI for recent revision log entries.
pub const URI_LOG_RECENT: &str = "ord://log/recent";

/// URI template for workspace-scoped orientation packet.
pub const TEMPLATE_CONTEXT: &str = "ord://workspace/{workspace}/context";
/// URI template for workspace-scoped working-copy status.
pub const TEMPLATE_STATUS: &str = "ord://workspace/{workspace}/status";
/// URI template for workspace-scoped branch listing.
pub const TEMPLATE_BRANCHES: &str = "ord://workspace/{workspace}/branches";
/// URI template for workspace-scoped active conflicts.
pub const TEMPLATE_CONFLICTS: &str = "ord://workspace/{workspace}/conflicts";
/// URI template for workspace-scoped effective agent policy.
pub const TEMPLATE_AGENT_POLICY: &str = "ord://workspace/{workspace}/agent/policy";
/// URI template for workspace-scoped recent revisions.
pub const TEMPLATE_LOG_RECENT: &str = "ord://workspace/{workspace}/log/recent";

const WORKSPACE_URI_PREFIX: &str = "ord://workspace/";

/// Parsed target for an MCP `resources/read` URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedResource {
    pub workspace: Option<String>,
    pub ord_args: Vec<String>,
}

/// Returns the catalog of read-only MCP resources exposed by `ord-mcp`.
pub fn catalog() -> Vec<ResourceDefinition> {
    vec![
        ResourceDefinition {
            uri: URI_CONTEXT.to_owned(),
            name: "Repository Context".to_owned(),
            description: "Read-only, budget-capped repository orientation packet (`ord context --json`) containing working-copy status, diffstat counts, branch stack, recent revisions, agent guardrails, and sibling workspaces.".to_owned(),
            mime_type: JSON_MIME_TYPE.to_owned(),
        },
        ResourceDefinition {
            uri: URI_STATUS.to_owned(),
            name: "Repository Status".to_owned(),
            description: "Read-only working-copy status without taking a snapshot (`ord status --no-snapshot --json`).".to_owned(),
            mime_type: JSON_MIME_TYPE.to_owned(),
        },
        ResourceDefinition {
            uri: URI_BRANCHES.to_owned(),
            name: "Repository Branches".to_owned(),
            description: "Local and remote branches and their tips (`ord branch list --json`).".to_owned(),
            mime_type: JSON_MIME_TYPE.to_owned(),
        },
        ResourceDefinition {
            uri: URI_CONFLICTS.to_owned(),
            name: "Active Conflicts".to_owned(),
            description: "Conflicted paths and conflict kinds in the working copy (`ord resolve --list --json`).".to_owned(),
            mime_type: JSON_MIME_TYPE.to_owned(),
        },
        ResourceDefinition {
            uri: URI_AGENT_POLICY.to_owned(),
            name: "Agent Policy".to_owned(),
            description: "Effective layered agent guardrails and their source layers (`ord agent policy --json`).".to_owned(),
            mime_type: JSON_MIME_TYPE.to_owned(),
        },
        ResourceDefinition {
            uri: URI_LOG_RECENT.to_owned(),
            name: "Recent Revisions".to_owned(),
            description: "Recent repository revision history (`ord log --all -n 20 --json`).".to_owned(),
            mime_type: JSON_MIME_TYPE.to_owned(),
        },
    ]
}

/// Returns the catalog of workspace-scoped MCP resource templates exposed by `ord-mcp`.
pub fn template_catalog() -> Vec<ResourceTemplate> {
    vec![
        ResourceTemplate {
            uri_template: TEMPLATE_CONTEXT.to_owned(),
            name: "Workspace Context".to_owned(),
            description: "Read-only, budget-capped orientation packet (`ord context --json`) for a named registered workspace.".to_owned(),
            mime_type: JSON_MIME_TYPE.to_owned(),
        },
        ResourceTemplate {
            uri_template: TEMPLATE_STATUS.to_owned(),
            name: "Workspace Status".to_owned(),
            description: "Read-only working-copy status without taking a snapshot (`ord status --no-snapshot --json`) for a named registered workspace.".to_owned(),
            mime_type: JSON_MIME_TYPE.to_owned(),
        },
        ResourceTemplate {
            uri_template: TEMPLATE_BRANCHES.to_owned(),
            name: "Workspace Branches".to_owned(),
            description: "Local and remote branches and their tips (`ord branch list --json`) for a named registered workspace.".to_owned(),
            mime_type: JSON_MIME_TYPE.to_owned(),
        },
        ResourceTemplate {
            uri_template: TEMPLATE_CONFLICTS.to_owned(),
            name: "Workspace Conflicts".to_owned(),
            description: "Conflicted paths and conflict kinds (`ord resolve --list --json`) in a named registered workspace.".to_owned(),
            mime_type: JSON_MIME_TYPE.to_owned(),
        },
        ResourceTemplate {
            uri_template: TEMPLATE_AGENT_POLICY.to_owned(),
            name: "Workspace Agent Policy".to_owned(),
            description: "Effective layered agent guardrails (`ord agent policy --json`) for a named registered workspace.".to_owned(),
            mime_type: JSON_MIME_TYPE.to_owned(),
        },
        ResourceTemplate {
            uri_template: TEMPLATE_LOG_RECENT.to_owned(),
            name: "Workspace Recent Revisions".to_owned(),
            description: "Recent revision history (`ord log --all -n 20 --json`) for a named registered workspace.".to_owned(),
            mime_type: JSON_MIME_TYPE.to_owned(),
        },
    ]
}

/// Returns the read-only MCP resource URI that provides an equivalent view for `tool_name`, if any.
pub fn resource_alternative_for_tool(tool_name: &str) -> Option<&'static str> {
    match tool_name {
        "ord_context" => Some(URI_CONTEXT),
        "ord_status" => Some(URI_STATUS),
        "ord_branch_list" => Some(URI_BRANCHES),
        "ord_resolve_list" => Some(URI_CONFLICTS),
        "ord_agent_policy" => Some(URI_AGENT_POLICY),
        "ord_log" => Some(URI_LOG_RECENT),
        _ => None,
    }
}

fn resource_args_for_suffix(suffix: &str) -> Option<Vec<String>> {
    match suffix {
        "context" => Some(vec!["context".to_owned()]),
        "status" => Some(vec!["status".to_owned(), "--no-snapshot".to_owned()]),
        "branches" => Some(vec!["branch".to_owned(), "list".to_owned()]),
        "conflicts" => Some(vec!["resolve".to_owned(), "--list".to_owned()]),
        "agent/policy" => Some(vec!["agent".to_owned(), "policy".to_owned()]),
        "log/recent" => Some(vec![
            "log".to_owned(),
            "--all".to_owned(),
            "-n".to_owned(),
            "20".to_owned(),
        ]),
        _ => None,
    }
}

/// Resolves a static or workspace-scoped resource URI to its optional workspace name and `ord` CLI arguments.
pub fn resolve_uri(uri: &str) -> Option<ResolvedResource> {
    if let Some(static_suffix) = uri.strip_prefix("ord://")
        && let Some(ord_args) = resource_args_for_suffix(static_suffix)
    {
        return Some(ResolvedResource {
            workspace: None,
            ord_args,
        });
    }

    let rest = uri.strip_prefix(WORKSPACE_URI_PREFIX)?;
    for suffix in [
        "agent/policy",
        "log/recent",
        "context",
        "status",
        "branches",
        "conflicts",
    ] {
        let needle = format!("/{suffix}");
        if let Some(ws) = rest.strip_suffix(&needle)
            && let Some(ord_args) = resource_args_for_suffix(suffix)
        {
            return Some(ResolvedResource {
                workspace: Some(ws.to_owned()),
                ord_args,
            });
        }
    }
    None
}
