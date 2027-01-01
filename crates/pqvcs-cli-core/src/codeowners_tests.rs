//! Unit tests for `crate::codeowners`.

use std::fs;
use std::path::PathBuf;

use crate::codeowners::{discover_codeowners_path, Codeowners};
use crate::test_tmp::temp_root;

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path = temp_root().join(format!("ord-codeowners-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test dir");
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn discovery_precedence_default_and_gitlab() {
    let dir = TestDir::new("precedence");
    let root = dir.path();

    assert_eq!(discover_codeowners_path(root, false), None);
    assert_eq!(Codeowners::load_from_repo(root, false).expect("load"), None);

    // Lowest precedence: .gitlab/CODEOWNERS (for default order)
    fs::create_dir_all(root.join(".gitlab")).expect("mkdir .gitlab");
    fs::write(root.join(".gitlab/CODEOWNERS"), "* @gitlab-team\n").expect("write gitlab");
    assert_eq!(
        discover_codeowners_path(root, false),
        Some(".gitlab/CODEOWNERS")
    );
    assert_eq!(
        discover_codeowners_path(root, true),
        Some(".gitlab/CODEOWNERS")
    );

    // docs/CODEOWNERS beats .gitlab/CODEOWNERS in default order, but not in GitLab order
    fs::create_dir_all(root.join("docs")).expect("mkdir docs");
    fs::write(root.join("docs/CODEOWNERS"), "* @docs-team\n").expect("write docs");
    assert_eq!(
        discover_codeowners_path(root, false),
        Some("docs/CODEOWNERS")
    );
    assert_eq!(
        discover_codeowners_path(root, true),
        Some(".gitlab/CODEOWNERS")
    );

    // Root CODEOWNERS beats docs/CODEOWNERS
    fs::write(root.join("CODEOWNERS"), "* @root-team\n").expect("write root");
    assert_eq!(discover_codeowners_path(root, false), Some("CODEOWNERS"));
    assert_eq!(
        discover_codeowners_path(root, true),
        Some(".gitlab/CODEOWNERS")
    );

    // .github/CODEOWNERS has highest precedence in default order
    fs::create_dir_all(root.join(".github")).expect("mkdir .github");
    fs::write(root.join(".github/CODEOWNERS"), "* @github-team\n").expect("write github");
    let loaded_default = Codeowners::load_from_repo(root, false)
        .expect("load default")
        .expect("present");
    assert_eq!(loaded_default.source_path(), ".github/CODEOWNERS");
    assert_eq!(
        loaded_default
            .owners_for("README.md")
            .expect("match")
            .owners,
        vec!["@github-team"]
    );

    let loaded_gitlab = Codeowners::load_from_repo(root, true)
        .expect("load gitlab")
        .expect("present");
    assert_eq!(loaded_gitlab.source_path(), ".gitlab/CODEOWNERS");
    assert_eq!(
        loaded_gitlab.owners_for("README.md").expect("match").owners,
        vec!["@gitlab-team"]
    );
}

#[test]
fn last_match_wins_and_gitignore_semantics() {
    let content = "\
# Global fallback
* @global-owner

*.rs @rust-team # inline comment
/README.md @docs-lead
docs/* @docs-shallow
/docs/ @docs-root
apps/ @apps-anywhere
crates/**/Cargo.toml @cargo-team
src/special/[a-c]?.rs @special-team
docs/my\\ file.md @escaped-space
";
    let co = Codeowners::parse(".github/CODEOWNERS", content);

    let r = co.owners_for("LICENSE").expect("fallback");
    assert_eq!(r.line_number, 2);
    assert_eq!(r.pattern, "*");
    assert_eq!(r.owners, vec!["@global-owner"]);

    let r = co.owners_for("crates/core/src/lib.rs").expect("rs");
    assert_eq!(r.line_number, 4);
    assert_eq!(r.owners, vec!["@rust-team"]);

    let r = co.owners_for("README.md").expect("root readme");
    assert_eq!(r.line_number, 5);
    assert_eq!(r.owners, vec!["@docs-lead"]);

    // Anchored /README.md must not match nested README.md
    let r = co.owners_for("sub/README.md").expect("nested readme");
    assert_eq!(r.line_number, 2);
    assert_eq!(r.owners, vec!["@global-owner"]);

    // /docs/ comes after docs/* so last match wins for both shallow and nested
    let r = co.owners_for("docs/guide.md").expect("docs shallow");
    assert_eq!(r.line_number, 7);
    assert_eq!(r.owners, vec!["@docs-root"]);
    let r = co.owners_for("docs/sub/guide.md").expect("docs nested");
    assert_eq!(r.line_number, 7);
    assert_eq!(r.owners, vec!["@docs-root"]);

    // /docs/ is anchored so sub/docs/guide.md does not match /docs/
    let r = co.owners_for("sub/docs/guide.md").expect("sub docs");
    assert_eq!(r.line_number, 2);
    assert_eq!(r.owners, vec!["@global-owner"]);

    // apps/ is unanchored directory rule: matches at any depth
    assert_eq!(
        co.owners_for("apps/web/index.ts")
            .expect("root apps")
            .owners,
        vec!["@apps-anywhere"]
    );
    assert_eq!(
        co.owners_for("packages/apps/web/index.ts")
            .expect("nested apps")
            .owners,
        vec!["@apps-anywhere"]
    );
    // File literally named apps should not match directory-only apps/
    assert_eq!(
        co.owners_for("apps").expect("file apps").owners,
        vec!["@global-owner"]
    );

    // Globstar in middle matches 0 or more dirs
    assert_eq!(
        co.owners_for("crates/Cargo.toml")
            .expect("zero dirs")
            .owners,
        vec!["@cargo-team"]
    );
    assert_eq!(
        co.owners_for("crates/a/b/Cargo.toml")
            .expect("multi dirs")
            .owners,
        vec!["@cargo-team"]
    );

    // Character class & single-char wildcard
    assert_eq!(
        co.owners_for("src/special/b1.rs").expect("class").owners,
        vec!["@special-team"]
    );
    assert_eq!(
        co.owners_for("src/special/z1.rs")
            .expect("class miss")
            .owners,
        vec!["@rust-team"]
    );

    // Escaped space in pattern
    assert_eq!(
        co.owners_for("docs/my file.md")
            .expect("escaped space")
            .owners,
        vec!["@escaped-space"]
    );

    // Leading ./ and backslashes in queried paths are normalized
    assert_eq!(
        co.owners_for("./docs\\my file.md")
            .expect("normalized")
            .owners,
        vec!["@escaped-space"]
    );
}

#[test]
fn negation_and_empty_owner_unassignment() {
    let content = "\
* @default-team
docs/** @docs-team
docs/generated/
!docs/public/**
docs/public/security.md @sec-team
";
    let co = Codeowners::parse("CODEOWNERS", content);

    // Normal docs file is owned
    assert_eq!(
        co.owners_for("docs/index.md").expect("owned").owners,
        vec!["@docs-team"]
    );
    // File named literally `docs` does NOT match `docs/**`
    assert_eq!(
        co.owners_for("docs").expect("file docs").owners,
        vec!["@default-team"]
    );
    // Empty-owner rule unassigns docs/generated/*
    assert_eq!(co.owners_for("docs/generated/api.md"), None);
    // Negated rule unassigns docs/public/*
    assert_eq!(co.owners_for("docs/public/faq.md"), None);
    // Later rule can re-assign ownership after negation
    assert_eq!(
        co.owners_for("docs/public/security.md")
            .expect("reassigned")
            .owners,
        vec!["@sec-team"]
    );
}

#[test]
fn malformed_inputs_never_panic() {
    let weird = "\
\r\n
   \t  \r\n
**/**/**/**/**/** @deep
[unclosed-class @alice
[a- @bob
trailing\\ @carol
trailing_only\\
!
/
///
\\#literal-hash @hash-owner
\\!literal-bang @bang-owner
";
    let co = Codeowners::parse("CODEOWNERS", weird);

    // Must never panic on weird paths or weird patterns
    assert_eq!(co.owners_for(""), None);
    assert_eq!(co.owners_for("/"), None);
    assert_eq!(co.owners_for("./"), None);
    assert_eq!(
        co.owners_for("[unclosed-class").expect("literal [").owners,
        vec!["@alice"]
    );
    assert_eq!(
        co.owners_for("#literal-hash").expect("escaped #").owners,
        vec!["@hash-owner"]
    );
    assert_eq!(
        co.owners_for("!literal-bang").expect("escaped !").owners,
        vec!["@bang-owner"]
    );
    assert_eq!(
        co.owners_for("a/b/c/d/e/f").expect("globstar").owners,
        vec!["@deep"]
    );
}
