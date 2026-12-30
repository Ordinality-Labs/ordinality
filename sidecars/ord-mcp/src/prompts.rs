//! Guided MCP workflow prompt templates for conflict resolution, agent run review,
//! and pull request readiness.

use serde_json::{Map, Value};

use crate::protocol::{
    GetPromptResult, PromptArgument, PromptDefinition, PromptMessage, TextContent,
};

/// Errors produced when looking up or rendering an MCP prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptError {
    UnknownPrompt(String),
    InvalidParams(String),
}

/// Returns the catalog of guided workflow prompts exposed by `ord-mcp`.
pub fn catalog() -> Vec<PromptDefinition> {
    vec![
        PromptDefinition {
            name: "resolve_conflicts".to_owned(),
            description: "Guided workflow to inspect active conflicts, examine all sides, apply resolutions safely, and verify repository state.".to_owned(),
            arguments: vec![PromptArgument {
                name: "path".to_owned(),
                description: "Optional specific conflicted file path to focus on.".to_owned(),
                required: false,
            }],
        },
        PromptDefinition {
            name: "review_agent_run".to_owned(),
            description: "Guided workflow to audit a delegated agent run's diff, guardrails, and cryptographic signatures before promoting or rolling back.".to_owned(),
            arguments: vec![PromptArgument {
                name: "run".to_owned(),
                description: "Run_ID hex prefix of the delegated agent run to review.".to_owned(),
                required: true,
            }],
        },
        PromptDefinition {
            name: "check_pr_readiness".to_owned(),
            description: "Guided workflow to verify signatures, provenance, merge rehearsal, CI checks, and PR readiness before opening or updating a pull request.".to_owned(),
            arguments: vec![
                PromptArgument {
                    name: "base".to_owned(),
                    description: "Optional target base branch (defaults to remote trunk or `main`).".to_owned(),
                    required: false,
                },
                PromptArgument {
                    name: "head".to_owned(),
                    description: "Optional source head branch (defaults to the current branch).".to_owned(),
                    required: false,
                },
            ],
        },
    ]
}

/// Renders a prompt by name and optional JSON arguments object.
pub fn get_prompt(name: &str, raw_args: Option<&Value>) -> Result<GetPromptResult, PromptError> {
    let empty = Map::new();
    let args = match raw_args {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(PromptError::InvalidParams(
                "`arguments` must be a JSON object".to_owned(),
            ));
        }
    };

    match name {
        "resolve_conflicts" => render_resolve_conflicts(args),
        "review_agent_run" => render_review_agent_run(args),
        "check_pr_readiness" => render_check_pr_readiness(args),
        other => Err(PromptError::UnknownPrompt(other.to_owned())),
    }
}

fn opt_prompt_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, PromptError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.as_str())),
        Some(Value::String(_)) => Err(PromptError::InvalidParams(format!(
            "`{key}` must be a non-empty string"
        ))),
        Some(_) => Err(PromptError::InvalidParams(format!(
            "`{key}` must be a string"
        ))),
    }
}

fn render_resolve_conflicts(args: &Map<String, Value>) -> Result<GetPromptResult, PromptError> {
    let path = opt_prompt_str(args, "path")?;
    let focus = match path {
        Some(p) => format!("Focus specifically on conflicted path `{p}`."),
        None => "Inspect all conflicted paths in the working copy.".to_owned(),
    };
    let text = format!(
        "You are resolving Ordinality working-copy conflicts.\n\
         {focus}\n\n\
         Follow these steps using `ord-mcp` tools and resources:\n\
         1. Read `ord://conflicts` (or call `ord_resolve_list`) to enumerate conflicted paths and conflict kinds.\n\
         2. For each conflicted path, call `ord_resolve_show` to inspect the base, ours, theirs, and marker content.\n\
         3. Decide whether to take `ours`, `theirs`, or write merged content via `ord_resolve_apply` (use `dry_run: true` first if unsure).\n\
         4. After applying resolutions, check `ord://status` (or `ord_status`) and run `ord_verify` to confirm a clean, signed state before saving."
    );
    Ok(GetPromptResult {
        description: "Step-by-step conflict inspection and resolution workflow".to_owned(),
        messages: vec![PromptMessage {
            role: "user",
            content: TextContent {
                content_type: "text",
                text,
            },
        }],
    })
}

fn render_review_agent_run(args: &Map<String, Value>) -> Result<GetPromptResult, PromptError> {
    let Some(run) = opt_prompt_str(args, "run")? else {
        return Err(PromptError::InvalidParams(
            "`run` is required and must be a non-empty string".to_owned(),
        ));
    };
    let text = format!(
        "You are reviewing delegated Ordinality agent run `{run}`.\n\n\
         Follow these steps using `ord-mcp` tools and resources:\n\
         1. Call `ord_agent_show` with `run: \"{run}\"` and `stat: true` to inspect run metadata, exit status, and changed files.\n\
         2. Call `ord_agent_diff` with `run: \"{run}\"` to review the exact unified patch.\n\
         3. Read `ord://agent/policy` (or call `ord_agent_policy`) to verify the run complied with active guardrails.\n\
         4. Call `ord_verify` to verify signatures and delegation provenance.\n\
         5. Summarize your findings and recommend whether to promote (`ord_agent_promote` with `dry_run: true` first) or roll back (`ord_agent_rollback` / `ord_undo`)."
    );
    Ok(GetPromptResult {
        description: format!("Review checklist for delegated agent run `{run}`"),
        messages: vec![PromptMessage {
            role: "user",
            content: TextContent {
                content_type: "text",
                text,
            },
        }],
    })
}

fn render_check_pr_readiness(args: &Map<String, Value>) -> Result<GetPromptResult, PromptError> {
    let base = opt_prompt_str(args, "base")?;
    let head = opt_prompt_str(args, "head")?;
    let scope = match (head, base) {
        (Some(h), Some(b)) => format!("Evaluate branch `{h}` targeting `{b}`."),
        (Some(h), None) => format!("Evaluate branch `{h}` targeting the default trunk branch."),
        (None, Some(b)) => format!("Evaluate the current branch targeting `{b}`."),
        (None, None) => {
            "Evaluate the current branch targeting the default trunk branch.".to_owned()
        }
    };
    let text = format!(
        "You are checking pull request readiness in an Ordinality repository.\n\
         {scope}\n\n\
         Follow these steps using `ord-mcp` tools and resources:\n\
         1. Read `ord://status` and `ord://conflicts` to ensure there are no unexpected edits or unresolved conflicts.\n\
         2. Call `ord_pr_check` (passing `base` / `head` if specified) to run offline signature, provenance, and merge-rehearsal readiness checks.\n\
         3. Call `ord_pr_status` and `ord_pr_checks` if a pull request already exists on the forge.\n\
         4. If ready to open a new pull request, preview with `ord_pr_create` (`dry_run: true`) before creating it."
    );
    Ok(GetPromptResult {
        description: "Pull request readiness verification checklist".to_owned(),
        messages: vec![PromptMessage {
            role: "user",
            content: TextContent {
                content_type: "text",
                text,
            },
        }],
    })
}
