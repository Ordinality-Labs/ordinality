//! Guided MCP workflow prompt templates for conflict resolution, agent run review,
//! and pull request readiness.

use serde_json::{Map, Value};

use crate::protocol::{
    GetPromptResult, PromptArgument, PromptDefinition, PromptMessage, TextContent,
};
use crate::server::CapabilityPolicy;
use crate::tools;
use crate::toolsets::profiles_for_tool;

/// Errors produced when looking up or rendering an MCP prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptError {
    UnknownPrompt(String),
    InvalidParams(String),
}

const RESOLVE_CONFLICTS_REQUIRED_TOOLS: &[&str] = &["ord_resolve_show"];
const REVIEW_AGENT_RUN_REQUIRED_TOOLS: &[&str] = &["ord_agent_show", "ord_agent_diff"];
const CHECK_PR_READINESS_REQUIRED_TOOLS: &[&str] = &["ord_pr_check"];

fn tool_allowed(policy: CapabilityPolicy, tool_name: &str) -> bool {
    tools::find_tool(tool_name).is_some_and(|tool| policy.allows(&tool.name, &tool.annotations))
}

fn required_tools_for_prompt(name: &str) -> Option<&'static [&'static str]> {
    match name {
        "resolve_conflicts" => Some(RESOLVE_CONFLICTS_REQUIRED_TOOLS),
        "review_agent_run" => Some(REVIEW_AGENT_RUN_REQUIRED_TOOLS),
        "check_pr_readiness" => Some(CHECK_PR_READINESS_REQUIRED_TOOLS),
        _ => None,
    }
}

fn prompt_block_reason(name: &str, policy: CapabilityPolicy) -> Option<String> {
    let required = required_tools_for_prompt(name)?;
    let mut blocked_tools = Vec::new();
    let mut blocked_toolset = false;
    let mut blocked_mutation = false;
    let mut blocked_open_world = false;

    for &tool_name in required {
        match tools::find_tool(tool_name) {
            Some(tool) => {
                if !policy.allows(&tool.name, &tool.annotations) {
                    blocked_tools.push(tool_name);
                    if !policy.toolsets.allows_tool(&tool.name) {
                        blocked_toolset = true;
                    }
                    if policy.read_only && !tool.annotations.read_only_hint {
                        blocked_mutation = true;
                    }
                    if policy.local_only && tool.annotations.open_world_hint {
                        blocked_open_world = true;
                    }
                }
            }
            None => {
                blocked_tools.push(tool_name);
            }
        }
    }

    if blocked_tools.is_empty() {
        return None;
    }

    let mut flags = Vec::new();
    if blocked_toolset {
        flags.push(format!("--toolset {}", policy.toolsets.describe()));
    }
    if blocked_mutation {
        flags.push("--read-only".to_owned());
    }
    if blocked_open_world {
        flags.push("--local-only".to_owned());
    }

    let tools_list = blocked_tools
        .iter()
        .map(|tool| format!("`{tool}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let tool_clause = if blocked_tools.len() == 1 {
        format!("required tool {tools_list} is unavailable")
    } else {
        format!("required tools {tools_list} are unavailable")
    };

    let mut needed_profiles: Vec<&'static str> = Vec::new();
    if blocked_toolset {
        for &tool_name in &blocked_tools {
            if !policy.toolsets.allows_tool(tool_name) {
                for ts in profiles_for_tool(tool_name) {
                    let label = ts.as_str();
                    if !needed_profiles.contains(&label) {
                        needed_profiles.push(label);
                    }
                }
            }
        }
    }

    let profile_hint = if needed_profiles.is_empty() {
        String::new()
    } else {
        let joined = needed_profiles.join(",");
        format!("; enable with `--toolset {joined}` (or `--toolset full`)")
    };

    if flags.is_empty() {
        Some(format!(
            "prompt `{name}` is unavailable because {tool_clause}{profile_hint}"
        ))
    } else {
        Some(format!(
            "prompt `{name}` is blocked by active server mode (`{}`) because {tool_clause}{profile_hint}",
            flags.join(" ")
        ))
    }
}

fn prompt_available(name: &str, policy: CapabilityPolicy) -> bool {
    required_tools_for_prompt(name)
        .is_some_and(|required| required.iter().all(|&tool| tool_allowed(policy, tool)))
}

/// Returns the catalog of guided workflow prompts exposed by `ord-mcp` for the active policy.
pub fn catalog(policy: CapabilityPolicy) -> Vec<PromptDefinition> {
    let mut prompts = Vec::new();

    if prompt_available("resolve_conflicts", policy) {
        let resolve_desc = match (
            tool_allowed(policy, "ord_resolve_apply"),
            tool_allowed(policy, "ord_verify"),
        ) {
            (true, true) => "Guided workflow to inspect active conflicts, examine all sides, apply resolutions safely, and verify repository state.",
            (true, false) => "Guided workflow to inspect active conflicts, examine all sides, and apply resolutions safely.",
            (false, _) => "Guided read-only workflow to inspect active conflicts, examine all sides, and recommend resolutions without modifying repository state.",
        };
        prompts.push(PromptDefinition {
            name: "resolve_conflicts".to_owned(),
            description: resolve_desc.to_owned(),
            arguments: vec![PromptArgument {
                name: "path".to_owned(),
                description: "Optional specific conflicted file path to focus on.".to_owned(),
                required: false,
            }],
        });
    }

    if prompt_available("review_agent_run", policy) {
        let can_mutate = tool_allowed(policy, "ord_agent_promote")
            || tool_allowed(policy, "ord_agent_rollback")
            || tool_allowed(policy, "ord_undo");
        let can_verify = tool_allowed(policy, "ord_verify");
        let review_desc = match (can_mutate, can_verify) {
            (true, true) => "Guided workflow to audit a delegated agent run's diff, guardrails, and cryptographic signatures before promoting or rolling back.",
            (true, false) => "Guided workflow to audit a delegated agent run's diff and guardrails before promoting or rolling back.",
            (false, true) => "Guided read-only workflow to audit a delegated agent run's diff, guardrails, and cryptographic signatures and summarize recommended actions.",
            (false, false) => "Guided read-only workflow to audit a delegated agent run's diff and guardrails and summarize recommended actions.",
        };
        prompts.push(PromptDefinition {
            name: "review_agent_run".to_owned(),
            description: review_desc.to_owned(),
            arguments: vec![PromptArgument {
                name: "run".to_owned(),
                description: "Run_ID hex prefix of the delegated agent run to review.".to_owned(),
                required: true,
            }],
        });
    }

    if prompt_available("check_pr_readiness", policy) {
        let can_pr_mutate = tool_allowed(policy, "ord_pr_create")
            || tool_allowed(policy, "ord_pr_review")
            || tool_allowed(policy, "ord_pr_sync")
            || tool_allowed(policy, "ord_pr_merge");
        let can_forge_read = tool_allowed(policy, "ord_pr_status")
            || tool_allowed(policy, "ord_pr_checks")
            || tool_allowed(policy, "ord_pr_diff");
        let can_proof_verify = tool_allowed(policy, "ord_proof_verify");
        let pr_desc = match (can_pr_mutate, can_forge_read, can_proof_verify, policy.read_only) {
            (true, true, true, _) => "Guided workflow to verify signatures, provenance, offline proofs, merge rehearsal, CI checks, and PR readiness before opening, reviewing, syncing, or merging a pull request.",
            (true, true, false, _) => "Guided workflow to verify signatures, provenance, merge rehearsal, CI checks, and PR readiness before opening, reviewing, syncing, or merging a pull request.",
            (true, false, _, _) => "Guided workflow to verify local status, signatures, provenance, and merge-rehearsal readiness before opening or updating a pull request.",
            (false, true, true, _) => "Guided read-only workflow to verify signatures, provenance, offline proofs, merge rehearsal, CI checks, and PR diffs and summarize recommended actions.",
            (false, true, false, _) => "Guided read-only workflow to verify signatures, provenance, merge rehearsal, CI checks, and PR readiness and summarize recommended actions.",
            (false, false, _, false) => "Guided offline workflow to verify local status, signatures, provenance, and merge-rehearsal readiness without contacting remote forges.",
            (false, false, _, true) => "Guided read-only offline workflow to verify local status, signatures, provenance, and merge-rehearsal readiness without contacting remote forges or modifying repository state.",
        };
        prompts.push(PromptDefinition {
            name: "check_pr_readiness".to_owned(),
            description: pr_desc.to_owned(),
            arguments: vec![
                PromptArgument {
                    name: "base".to_owned(),
                    description:
                        "Optional target base branch (defaults to remote trunk or `main`)."
                            .to_owned(),
                    required: false,
                },
                PromptArgument {
                    name: "head".to_owned(),
                    description: "Optional source head branch (defaults to the current branch)."
                        .to_owned(),
                    required: false,
                },
            ],
        });
    }

    prompts
}

/// Renders a prompt by name, optional JSON arguments object, and active server policy.
pub fn get_prompt(
    name: &str,
    raw_args: Option<&Value>,
    policy: CapabilityPolicy,
) -> Result<GetPromptResult, PromptError> {
    if required_tools_for_prompt(name).is_none() {
        return Err(PromptError::UnknownPrompt(name.to_owned()));
    }
    if let Some(reason) = prompt_block_reason(name, policy) {
        return Err(PromptError::InvalidParams(reason));
    }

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
        "resolve_conflicts" => render_resolve_conflicts(args, policy),
        "review_agent_run" => render_review_agent_run(args, policy),
        "check_pr_readiness" => render_check_pr_readiness(args, policy),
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

fn render_resolve_conflicts(
    args: &Map<String, Value>,
    policy: CapabilityPolicy,
) -> Result<GetPromptResult, PromptError> {
    let path = opt_prompt_str(args, "path")?;
    let focus = match path {
        Some(p) => format!("Focus specifically on conflicted path `{p}`."),
        None => "Inspect all conflicted paths in the working copy.".to_owned(),
    };

    let can_list = tool_allowed(policy, "ord_resolve_list");
    let can_apply = tool_allowed(policy, "ord_resolve_apply");
    let can_status = tool_allowed(policy, "ord_status");
    let can_verify = tool_allowed(policy, "ord_verify");

    let step_one = if can_list {
        "1. Read `ord://conflicts` (or call `ord_resolve_list`) to enumerate conflicted paths and conflict kinds."
    } else {
        "1. Read `ord://conflicts` to enumerate conflicted paths and conflict kinds."
    };

    let (description, step_three) = if can_apply {
        (
            "Step-by-step conflict inspection and resolution workflow",
            "3. To resolve each conflict, either call `ord_resolve_apply` with `take` (`ours` or `theirs`), or edit the conflicted file on disk to write the merged resolution and then call `ord_resolve_apply` with `mark_resolved: true` (use `dry_run: true` first if unsure).",
        )
    } else if policy.read_only {
        (
            "Read-only conflict inspection and resolution recommendation workflow",
            "3. Because the server is running in `--read-only` mode, do not modify repository state; instead, summarize each conflict and recommend whether to take `ours`, take `theirs`, or perform a manual merge.",
        )
    } else {
        (
            "Read-only conflict inspection and resolution recommendation workflow",
            "3. Because applying conflict resolutions requires `--toolset mutate` (or `--toolset full`), do not modify repository state; instead, summarize each conflict and recommend whether an operator should take `ours`, take `theirs`, or perform a manual merge.",
        )
    };

    let status_ref = if can_status {
        "`ord://status` (or `ord_status`)"
    } else {
        "`ord://status`"
    };

    let step_four = match (can_apply, can_verify) {
        (true, true) => format!(
            "4. After applying resolutions, check {status_ref} and run `ord_verify` to confirm a clean, signed state before saving."
        ),
        (true, false) => format!(
            "4. After applying resolutions, check {status_ref} to confirm a clean working-copy state before saving (signature verification requires `--toolset inspect` or `--toolset full`)."
        ),
        (false, true) => format!(
            "4. Check {status_ref} and run `ord_verify` to include current repository and signature status in your summary."
        ),
        (false, false) => format!(
            "4. Check {status_ref} to include current repository status in your summary (signature verification requires `--toolset inspect` or `--toolset full`)."
        ),
    };

    let text = format!(
        "You are resolving Ordinality working-copy conflicts.\n\
         {focus}\n\n\
         Follow these steps using `ord-mcp` tools and resources:\n\
         {step_one}\n\
         2. For each conflicted path, call `ord_resolve_show` to inspect the base, ours, theirs, and marker content.\n\
         {step_three}\n\
         {step_four}"
    );
    Ok(GetPromptResult {
        description: description.to_owned(),
        messages: vec![PromptMessage {
            role: "user",
            content: TextContent {
                content_type: "text",
                text,
            },
        }],
    })
}

fn render_review_agent_run(
    args: &Map<String, Value>,
    policy: CapabilityPolicy,
) -> Result<GetPromptResult, PromptError> {
    let Some(run) = opt_prompt_str(args, "run")? else {
        return Err(PromptError::InvalidParams(
            "`run` is required and must be a non-empty string".to_owned(),
        ));
    };

    let can_policy = tool_allowed(policy, "ord_agent_policy");
    let can_verify = tool_allowed(policy, "ord_verify");
    let can_promote = tool_allowed(policy, "ord_agent_promote");
    let can_rollback = tool_allowed(policy, "ord_agent_rollback");
    let can_undo = tool_allowed(policy, "ord_undo");

    let step_three = if can_policy {
        "3. Read `ord://agent/policy` (or call `ord_agent_policy`) to verify the run complied with active guardrails."
    } else {
        "3. Read `ord://agent/policy` to verify the run complied with active guardrails."
    };

    let step_four = if can_verify {
        "4. Call `ord_verify` to verify signatures and delegation provenance."
    } else {
        "4. Signature verification requires `--toolset inspect` (or `--toolset full`); review the run metadata from step 1 and hand off signature or provenance verification to an operator if required."
    };

    let description = if can_promote || can_rollback || can_undo {
        format!("Review checklist for delegated agent run `{run}`")
    } else {
        format!("Read-only review checklist for delegated agent run `{run}`")
    };

    let step_five = match (can_promote, can_rollback, can_undo) {
        (true, true, true) => "5. Summarize your findings and recommend whether to promote (`ord_agent_promote` with `dry_run: true` first) or roll back (`ord_agent_rollback` / `ord_undo`).",
        (true, true, false) => "5. Summarize your findings and recommend whether to promote (`ord_agent_promote` with `dry_run: true` first) or roll back (`ord_agent_rollback`).",
        (true, false, true) => "5. Summarize your findings and recommend whether to promote (`ord_agent_promote` with `dry_run: true` first) or roll back (`ord_undo`).",
        (true, false, false) => "5. Summarize your findings and recommend whether to promote (`ord_agent_promote` with `dry_run: true` first) or hand off rollback to an operator.",
        (false, true, true) => "5. Summarize your findings and recommend whether an operator should promote this run or roll it back (`ord_agent_rollback` / `ord_undo`).",
        (false, true, false) => "5. Summarize your findings and recommend whether an operator should promote this run or roll it back (`ord_agent_rollback`).",
        (false, false, true) => "5. Summarize your findings and recommend whether an operator should promote this run or roll it back (`ord_undo`).",
        (false, false, false) if policy.read_only => "5. Because the server is running in `--read-only` mode, summarize your findings and recommend whether an operator should promote or roll back this run instead of invoking mutation tools.",
        (false, false, false) => "5. Because promotion and rollback require `--toolset agent` or `--toolset mutate` (or `--toolset full`), summarize your findings and recommend whether an operator should promote or roll back this run.",
    };

    let text = format!(
        "You are reviewing delegated Ordinality agent run `{run}`.\n\n\
         Follow these steps using `ord-mcp` tools and resources:\n\
         1. Call `ord_agent_show` with `run: \"{run}\"` and `stat: true` to inspect run metadata, exit status, and changed files.\n\
         2. Call `ord_agent_diff` with `run: \"{run}\"` to review the exact unified patch.\n\
         {step_three}\n\
         {step_four}\n\
         {step_five}"
    );
    Ok(GetPromptResult {
        description,
        messages: vec![PromptMessage {
            role: "user",
            content: TextContent {
                content_type: "text",
                text,
            },
        }],
    })
}

fn render_check_pr_readiness(
    args: &Map<String, Value>,
    policy: CapabilityPolicy,
) -> Result<GetPromptResult, PromptError> {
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

    let can_status = tool_allowed(policy, "ord_pr_status");
    let can_checks = tool_allowed(policy, "ord_pr_checks");
    let can_diff = tool_allowed(policy, "ord_pr_diff");
    let can_create = tool_allowed(policy, "ord_pr_create");
    let can_review = tool_allowed(policy, "ord_pr_review");
    let can_reply = tool_allowed(policy, "ord_pr_reply");
    let can_resolve_thread = tool_allowed(policy, "ord_pr_resolve_thread");
    let can_sync = tool_allowed(policy, "ord_pr_sync");
    let can_ready = tool_allowed(policy, "ord_pr_ready");
    let can_merge = tool_allowed(policy, "ord_pr_merge");
    let can_proof_create = tool_allowed(policy, "ord_proof_create");
    let can_proof_verify = tool_allowed(policy, "ord_proof_verify");
    let can_forge_read = can_status || can_checks || can_diff;
    let can_pr_mutate = can_create || can_review || can_sync || can_merge;

    let description = match (can_pr_mutate, can_forge_read, policy.read_only) {
        (true, true, _) | (true, false, _) => "Pull request readiness verification checklist",
        (false, true, _) => "Read-only pull request readiness verification checklist",
        (false, false, false) => "Offline pull request readiness verification checklist",
        (false, false, true) => "Read-only offline pull request readiness verification checklist",
    };

    let mut steps = vec![
        "1. Read `ord://status` and `ord://conflicts` to ensure there are no unexpected edits or unresolved conflicts.".to_owned(),
        "2. Call `ord_pr_check` (passing `base` / `head` if specified) to run offline signature, provenance, and merge-rehearsal readiness checks.".to_owned(),
    ];

    match (can_proof_create, can_proof_verify) {
        (true, true) => steps.push(
            "3. Export an offline `.ocp` proof bundle with `ord_proof_create` if needed, and verify proof bundles offline with `ord_proof_verify`.".to_owned(),
        ),
        (false, true) => steps.push(
            "3. If an `.ocp` proof bundle is present, verify it offline with `ord_proof_verify`.".to_owned(),
        ),
        (true, false) => steps.push(
            "3. Export an offline `.ocp` proof bundle with `ord_proof_create` if attaching proof receipts.".to_owned(),
        ),
        (false, false) => {}
    }

    let mut forge_read_tools = Vec::new();
    if can_status {
        forge_read_tools.push("`ord_pr_status`");
    }
    if can_checks {
        forge_read_tools.push("`ord_pr_checks`");
    }
    if can_diff {
        forge_read_tools.push("`ord_pr_diff`");
    }

    if !forge_read_tools.is_empty() {
        let joined = forge_read_tools.join(", ");
        let n = steps.len() + 1;
        steps.push(format!(
            "{n}. Call {joined} if a pull request already exists on the forge."
        ));
    } else if can_pr_mutate {
        let n = steps.len() + 1;
        steps.push(format!(
            "{n}. Skip remote forge status, CI check, and diff steps because those tools are unavailable under the active server policy."
        ));
    }

    let mut followup_actions = Vec::new();
    if can_create {
        followup_actions.push("open or update the PR (`ord_pr_create`)");
    }
    if can_sync {
        followup_actions.push("sync a stacked PR branch (`ord_pr_sync`)");
    }
    if can_reply && can_resolve_thread {
        followup_actions.push("address review threads (`ord_pr_reply` / `ord_pr_resolve_thread`)");
    } else if can_reply {
        followup_actions.push("reply to review threads (`ord_pr_reply`)");
    } else if can_resolve_thread {
        followup_actions.push("resolve addressed review threads (`ord_pr_resolve_thread`)");
    }
    if can_review {
        followup_actions.push("submit a review (`ord_pr_review`)");
    }
    if can_ready {
        followup_actions.push("mark a draft ready (`ord_pr_ready`)");
    }
    if can_merge {
        followup_actions.push("merge when checks and reviews pass (`ord_pr_merge`)");
    }

    let n = steps.len() + 1;
    if !followup_actions.is_empty() {
        steps.push(format!(
            "{n}. Preview mutations with `dry_run: true` before applying: {}.",
            followup_actions.join(", ")
        ));
    } else if !forge_read_tools.is_empty() && policy.read_only {
        steps.push(format!(
            "{n}. Because the server is running in `--read-only` mode, summarize readiness findings and recommended next steps instead of creating or mutating a pull request."
        ));
    } else if !forge_read_tools.is_empty() {
        steps.push(format!(
            "{n}. Because pull request mutation tools are unavailable under the active server policy, summarize readiness findings and recommended next steps."
        ));
    } else if policy.read_only && policy.local_only {
        steps.push(format!(
            "{n}. Because the server is running in `--read-only --local-only` mode, skip remote forge and mutation steps and summarize offline readiness findings and recommended actions."
        ));
    } else if policy.local_only {
        steps.push(format!(
            "{n}. Because the server is running in `--local-only` mode, skip remote forge status, CI check, and pull request mutation steps and summarize offline readiness findings."
        ));
    } else {
        steps.push(format!(
            "{n}. Because remote forge and pull request mutation tools are unavailable under the active server policy, summarize offline readiness findings and recommended actions."
        ));
    }

    let text = format!(
        "You are checking pull request readiness in an Ordinality repository.\n\
         {scope}\n\n\
         Follow these steps using `ord-mcp` tools and resources:\n\
         {}",
        steps.join("\n")
    );
    Ok(GetPromptResult {
        description: description.to_owned(),
        messages: vec![PromptMessage {
            role: "user",
            content: TextContent {
                content_type: "text",
                text,
            },
        }],
    })
}
