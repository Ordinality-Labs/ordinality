//! Read-only MCP resources backed by `ord --json` (`ordinality.cli.v1`).

use crate::protocol::ResourceDefinition;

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

/// Resolves a resource URI to the read-only `ord` CLI arguments to execute.
pub fn resolve_uri_args(uri: &str) -> Option<Vec<String>> {
    match uri {
        URI_CONTEXT => Some(vec!["context".to_owned()]),
        URI_STATUS => Some(vec!["status".to_owned(), "--no-snapshot".to_owned()]),
        URI_BRANCHES => Some(vec!["branch".to_owned(), "list".to_owned()]),
        URI_CONFLICTS => Some(vec!["resolve".to_owned(), "--list".to_owned()]),
        URI_AGENT_POLICY => Some(vec!["agent".to_owned(), "policy".to_owned()]),
        URI_LOG_RECENT => Some(vec![
            "log".to_owned(),
            "--all".to_owned(),
            "-n".to_owned(),
            "20".to_owned(),
        ]),
        _ => None,
    }
}
