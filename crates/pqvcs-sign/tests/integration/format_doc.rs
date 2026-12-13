//! Checks every worked example in `docs/onramp/format.md` against the kernel's
//! golden vectors, byte for byte (on-ramp task 9.2, Requirement 15.12).
//!
//! A block opened with ```` ```hex <vector file> <field> ```` lists one item
//! per line, then `;` and a comment. An item is hex bytes, or `{name}` for
//! the vector's `name` field. Joined, the items must equal `<field>`, or, when
//! the opening line ends with `contains`, appear in it. A block opened with
//! ```` ```text <vector file> <field> ```` holds the field's ASCII bytes.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The single case in a vector file, as `key -> bytes`.
fn load_vector(name: &str) -> HashMap<String, Vec<u8>> {
    let path = repo_root()
        .join("crates/pqvcs-kernel/vectors/onramp")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut fields = HashMap::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let (key, value) = line.split_once(" =").unwrap();
        let value = value.trim();
        if key == "tcId" {
            continue;
        }
        let bytes = hex::decode(value).unwrap_or_else(|e| panic!("{name} {key}: {e}"));
        assert!(
            fields.insert(key.to_owned(), bytes).is_none(),
            "{name}: {key} twice"
        );
    }
    fields
}

#[test]
fn every_worked_example_matches_its_vector() {
    let doc = std::fs::read_to_string(repo_root().join("docs/onramp/format.md")).unwrap();
    let mut lines = doc.lines();
    let mut seen = BTreeSet::new();
    let mut blocks = 0;
    while let Some(line) = lines.next() {
        let Some(info) = line.strip_prefix("```") else {
            continue;
        };
        let words: Vec<&str> = info.split_whitespace().collect();
        let (kind, file, field, contains) = match words.as_slice() {
            [kind @ ("hex" | "text"), file, field] => (*kind, *file, *field, false),
            ["hex", file, field, "contains"] => ("hex", *file, *field, true),
            _ => {
                // Any other fenced block: skip to its end.
                if !info.is_empty() {
                    for l in lines.by_ref() {
                        if l == "```" {
                            break;
                        }
                    }
                }
                continue;
            }
        };
        let vector = load_vector(file);
        let expected = vector
            .get(field)
            .unwrap_or_else(|| panic!("{file} has no field {field}"));
        let body: Vec<&str> = lines.by_ref().take_while(|l| *l != "```").collect();
        let actual: Vec<u8> = if kind == "text" {
            assert_eq!(body.len(), 1, "{file} {field}: one line of text");
            body[0].as_bytes().to_vec()
        } else {
            let mut bytes = Vec::new();
            for l in &body {
                let items = l.split_once(';').map_or(*l, |(items, _)| items);
                for item in items.split_whitespace() {
                    match item.strip_prefix('{').and_then(|i| i.strip_suffix('}')) {
                        Some(name) => bytes.extend_from_slice(
                            vector
                                .get(name)
                                .unwrap_or_else(|| panic!("{file} has no field {name}")),
                        ),
                        None => bytes.extend(
                            hex::decode(item).unwrap_or_else(|e| panic!("{file}: {item}: {e}")),
                        ),
                    }
                }
            }
            bytes
        };
        if contains {
            assert!(
                expected
                    .windows(actual.len())
                    .any(|w| w == actual.as_slice()),
                "{file} {field}: the example is not part of the vector"
            );
        } else {
            assert!(
                actual == *expected,
                "{file} {field}: the example differs from the vector"
            );
        }
        seen.insert(file.to_owned());
        blocks += 1;
    }
    assert!(blocks >= 9, "only {blocks} checked examples");

    // Every on-ramp vector file is a worked example.
    let all: BTreeSet<String> =
        std::fs::read_dir(repo_root().join("crates/pqvcs-kernel/vectors/onramp"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".txt"))
            .collect();
    assert_eq!(seen, all);
}
