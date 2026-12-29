use std::fs;

use super::templates::{load_pr_template, merge_body_and_template};
use crate::forge::ForgeKind;

#[test]
fn loads_github_and_gitlab_templates() {
    let dir = std::env::temp_dir().join(format!("ord-pr-templates-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let gh_dir = dir.join(".github");
    fs::create_dir_all(&gh_dir).unwrap();
    fs::write(gh_dir.join("PULL_REQUEST_TEMPLATE.md"), "## Summary\n- ").unwrap();

    let gl_dir = dir.join(".gitlab/merge_request_templates");
    fs::create_dir_all(&gl_dir).unwrap();
    fs::write(gl_dir.join("Default.md"), "## MR Checklist\n- [ ] Tests").unwrap();

    assert_eq!(
        load_pr_template(&dir, ForgeKind::GitHub).as_deref(),
        Some("## Summary\n-")
    );
    assert_eq!(
        load_pr_template(&dir, ForgeKind::GitLab).as_deref(),
        Some("## MR Checklist\n- [ ] Tests")
    );
    assert_eq!(
        merge_body_and_template(String::new(), Some("## Summary")),
        "## Summary"
    );
    assert_eq!(
        merge_body_and_template("Fix bug".to_owned(), Some("## Summary")),
        "Fix bug\n\n## Summary"
    );
    let _ = fs::remove_dir_all(&dir);
}
