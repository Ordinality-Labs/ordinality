use super::id;
use crate::commands::log_export::{ExportFile, ExportMode, ExportNode};
use crate::commands::log_export_html::{render_html, render_html_with_mode};
use crate::commands::log_graph::NodeKind;
use crate::display::escape;

fn extract_embedded_json(html: &str) -> &str {
    let marker = "<script type=\"application/json\" id=\"ord-dag-data\">";
    let start = html
        .find(marker)
        .expect("missing embedded JSON script tag")
        .saturating_add(marker.len());
    let rest = html.get(start..).expect("JSON payload slice");
    let end = rest.find("</script>").expect("missing closing script tag");
    rest.get(..end).expect("JSON slice")
}

fn find_file_object<'a>(json: &'a str, path: &str) -> &'a str {
    let needle = format!("{{\"path\":\"{path}\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing file object for {path}"));
    let rest = json.get(start..).expect("file object slice");
    let mut in_string = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for (idx, b) in rest.bytes().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => depth = depth.saturating_add(1),
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return rest.get(..=idx).expect("complete file object");
                }
            }
            _ => {}
        }
    }
    panic!("unterminated file object for {path}");
}

fn node_with_files(files: Vec<ExportFile>) -> Vec<ExportNode> {
    vec![ExportNode {
        id: id(b"patch-syntax-node"),
        parents: vec![],
        change_prefix: "kkkkkkkk".to_owned(),
        rev_prefix: "aaaaaaaaaaaa".to_owned(),
        description: escape(b"add syntax highlighted diffs"),
        signer: "you 1234567890ab".to_owned(),
        timestamp: "2025-06-15T12:00:00Z".to_owned(),
        branches: vec![escape(b"main")],
        tags: vec![],
        remotes: vec![],
        run_id: None,
        kind: NodeKind::WorkingCopy,
        has_conflict: false,
        files,
        files_overflow: 0,
        op_type: None,
        op_tag: None,
    }]
}

#[test]
fn html_pretokenizes_all_14_languages_skips_metadata_overlong_and_unknown() {
    let overlong_code = format!("+let x = \"{}\";", "a".repeat(1100));
    let samples: &[(&str, &str, &str)] = &[
        (
            "src/lib.rs",
            "diff --ord a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,3 @@\n pub fn answer() -> usize {\n-    let n = 41; // old\n+    let msg = \"ok\";\n+    42\n }",
            "[\"kw\",\"pub\"]",
        ),
        (
            "scripts/run.py",
            "@@ -1 +1 @@\n+def greet(name: str) -> int: # hi\n+    return 7",
            "[\"kw\",\"def\"]",
        ),
        (
            "web/app.js",
            "@@ -1 +1 @@\n+const msg = \"hello\"; // js",
            "[\"kw\",\"const\"]",
        ),
        (
            "web/app.ts",
            "@@ -1 +1 @@\n+interface User { id: number; }",
            "[\"kw\",\"interface\"]",
        ),
        (
            "cmd/main.go",
            "@@ -1 +1 @@\n+func main() { var n int = 3 }",
            "[\"kw\",\"func\"]",
        ),
        (
            "src/core.c",
            "@@ -1 +1 @@\n+#include <stdio.h>\n+int x = 1;",
            "[\"kw\",\"#include\"]",
        ),
        (
            "src/core.cpp",
            "@@ -1 +1 @@\n+class Box { int v = 9; };",
            "[\"kw\",\"class\"]",
        ),
        (
            "src/App.java",
            "@@ -1 +1 @@\n+public class App { int n = 5; }",
            "[\"kw\",\"public\"]",
        ),
        ("config.json", "@@ -1 +1 @@\n+  \"port\": 8080", "[\"num\",\"8080\"]"),
        ("Cargo.toml", "@@ -1 +1 @@\n+[package]\n+name = \"ord\"", "[\"typ\",\"[package]\"]"),
        ("ci.yaml", "@@ -1 +1 @@\n+name: build # ci", "[\"com\",\"# ci\"]"),
        (
            "Makefile",
            "@@ -1 +1 @@\n+if true; then echo \"ok\"; fi",
            "[\"kw\",\"if\"]",
        ),
        (
            "schema.sql",
            "@@ -1 +1 @@\n+SELECT 1 FROM users; -- q",
            "[\"kw\",\"SELECT\"]",
        ),
        ("README.md", "@@ -1 +1 @@\n+# Heading\n+Use `ord log`", "[\"str\",\"`ord log`\"]"),
    ];

    let mut files: Vec<ExportFile> = samples
        .iter()
        .map(|&(path, patch, _)| ExportFile {
            path: path.to_owned(),
            status: "M".to_owned(),
            stat: Some("+1 -0".to_owned()),
            patch: Some(patch.to_owned()),
        })
        .collect();
    files.push(ExportFile {
        path: "notes.txt".to_owned(),
        status: "A".to_owned(),
        stat: Some("+1 -0".to_owned()),
        patch: Some("@@ -0,0 +1 @@\n+let fn return 42 \"str\"".to_owned()),
    });
    files.push(ExportFile {
        path: "src/minified.rs".to_owned(),
        status: "M".to_owned(),
        stat: Some("+2 -0".to_owned()),
        patch: Some(format!("@@ -1 +1,2 @@\n{overlong_code}\n+let ok = 1;")),
    });

    let nodes = node_with_files(files);
    let html_log = render_html(&nodes);
    let html_evo = render_html_with_mode(&nodes, ExportMode::Evolog);

    assert_eq!(
        html_log,
        render_html(&nodes),
        "log HTML must be deterministic"
    );
    assert_eq!(
        html_evo,
        render_html_with_mode(&nodes, ExportMode::Evolog),
        "evolog HTML must be deterministic"
    );

    for html in [&html_log, &html_evo] {
        assert_eq!(html.matches("</script>").count(), 2);
        assert!(!html.contains("rgba("));
        assert!(!html.contains("box-shadow:"));
        assert!(!html.contains("linear-gradient("));
        assert!(!html.contains("radial-gradient("));
        assert!(!html.contains("https://"));

        let json = extract_embedded_json(html);

        // All 14 built-in languages emit compact patchTokens while preserving raw patch text.
        for &(path, _, expected_token) in samples {
            let file_obj = find_file_object(json, path);
            assert!(
                file_obj.contains("\"patch\":"),
                "raw patch must stay intact for Copy Patch on {path}"
            );
            assert!(
                file_obj.contains("\"patchTokens\":["),
                "expected patchTokens for {path}"
            );
            assert!(
                file_obj.contains(expected_token),
                "expected token {expected_token} in {path}, got: {file_obj}"
            );
        }

        // Rust metadata (`diff `, `---`, `+++`) and hunk (`@@`) lines skip tokenization (4 leading nulls),
        // and all 5 syntax token kinds appear across the Rust patch.
        let rust_obj = find_file_object(json, "src/lib.rs");
        assert!(
            rust_obj.contains("\"patchTokens\":[null,null,null,null,["),
            "metadata and hunk lines must emit null in patchTokens: {rust_obj}"
        );
        for kind_marker in [
            "[\"kw\",",
            "[\"str\",",
            "[\"com\",",
            "[\"num\",",
            "[\"typ\",",
        ] {
            assert!(
                rust_obj.contains(kind_marker),
                "missing token kind {kind_marker} in Rust patchTokens"
            );
        }

        // Unknown language omits patchTokens cleanly while keeping raw patch.
        let txt_obj = find_file_object(json, "notes.txt");
        assert!(txt_obj.contains("\"patch\":"));
        assert!(!txt_obj.contains("\"patchTokens\""));

        // Overlong line (> 1024 bytes) skips tokenization (null) while normal line still tokenizes.
        let min_obj = find_file_object(json, "src/minified.rs");
        assert!(
            min_obj.contains("\"patchTokens\":[null,null,[[\"kw\",\"let\"],[\"\",\" ok = \"],[\"num\",\"1\"],[\"\",\";\"]]]"),
            "overlong line must be null while normal line tokenizes: {min_obj}"
        );
    }
}

#[test]
fn html_exposes_bulk_diff_controls_syntax_styles_and_gated_d_shortcut() {
    let html = render_html(&node_with_files(vec![ExportFile {
        path: "src/main.rs".to_owned(),
        status: "M".to_owned(),
        stat: Some("+1 -1".to_owned()),
        patch: Some("@@ -1 +1 @@\n-let a = 1;\n+let b = 2;".to_owned()),
    }]));

    // Flat hex syntax CSS tokens and classes.
    for needle in [
        "--syn-kw:",
        "--syn-str:",
        "--syn-com:",
        "--syn-num:",
        "--syn-typ:",
        ".syn-kw { color: var(--syn-kw);",
        ".syn-str { color: var(--syn-str);",
        ".syn-com { color: var(--syn-com);",
        ".syn-num { color: var(--syn-num);",
        ".syn-typ { color: var(--syn-typ);",
        ".kv-header { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }",
        ".bulk-diff-btn {",
        ".bulk-diff-btn:focus-visible",
    ] {
        assert!(html.contains(needle), "missing CSS marker: {needle}");
    }

    // Safe DOM construction (no innerHTML), bulk diff toggle sync, and d/D shortcut gated behind shortcutsEnabled.
    assert!(!html.contains("innerHTML"));
    for needle in [
        "function syncBulkDiffBtn()",
        "function toggleAllDiffs()",
        "bulkDiffBtn.id = 'toggle-all-diffs-btn'",
        "'Expand all diffs'",
        "'Collapse all diffs'",
        "<div><dt><kbd>d</kbd> / <kbd>D</kbd></dt><dd>Toggle all inline diffs</dd></div>",
    ] {
        assert!(html.contains(needle), "missing UI/JS marker: {needle}");
    }

    let gate_pos = html
        .find("if (!shortcutsEnabled) return;")
        .expect("missing shortcutsEnabled gate");
    let d_pos = html
        .find("else if (e.key === 'd' || e.key === 'D') { e.preventDefault(); toggleAllDiffs(); }")
        .expect("missing d/D shortcut binding");
    assert!(
        d_pos > gate_pos,
        "d/D shortcut must be gated behind shortcutsEnabled"
    );
}
