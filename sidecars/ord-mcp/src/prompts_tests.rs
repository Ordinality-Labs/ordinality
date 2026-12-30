use serde_json::json;

use crate::prompts::{catalog, get_prompt, PromptError};

#[test]
fn catalog_lists_three_guided_prompts() {
    let items = catalog();
    let names: Vec<&str> = items.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "resolve_conflicts",
            "review_agent_run",
            "check_pr_readiness"
        ]
    );
}

#[test]
fn get_prompt_renders_all_templates_and_validates_args() {
    let conflicts = get_prompt("resolve_conflicts", Some(&json!({ "path": "src/lib.rs" })))
        .expect("resolve_conflicts renders");
    assert!(conflicts.messages[0].content.text.contains("src/lib.rs"));

    assert!(matches!(
        get_prompt("review_agent_run", None),
        Err(PromptError::InvalidParams(_))
    ));
    let review = get_prompt("review_agent_run", Some(&json!({ "run": "deadbeef" })))
        .expect("review_agent_run renders");
    assert!(review.messages[0].content.text.contains("deadbeef"));

    let pr = get_prompt(
        "check_pr_readiness",
        Some(&json!({ "base": "main", "head": "feat/mcp" })),
    )
    .expect("check_pr_readiness renders");
    assert!(pr.messages[0].content.text.contains("feat/mcp"));
    assert!(pr.messages[0].content.text.contains("main"));

    assert!(matches!(
        get_prompt("unknown_prompt", None),
        Err(PromptError::UnknownPrompt(_))
    ));
}
