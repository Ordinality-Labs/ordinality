//! Checks every worked example, history and pack vector file coverage, M2 domain tag,
//! and `ConflictOrigin` code in `docs/m2/format.md` against the kernel and its
//! golden vectors (`crates/pqvcs-kernel/vectors/history/` and
//! `crates/pqvcs-kernel/vectors/pack/`).
//!
//! A block opened with ```` ```hex <vector file> <tcId> <field> ```` lists hex
//! bytes or `{key}` / `{key[n]}` references to that case, optionally followed
//! by `;` and a comment. Joined, the items must equal `<field>` (or `<field>[n]`)
//! byte for byte, or, when the opening line ends with `contains`, appear as a
//! contiguous slice inside it. A block opened with
//! ```` ```text <vector file> <tcId> <field> ```` holds the field's ASCII bytes.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::DomainTag;
use pqvcs_kernel::history::ConflictOrigin;

use crate::vector_file::{parse, Case};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_cases(file: &str) -> Vec<Case> {
    let path = if let Some(pack_file) = file.strip_prefix("pack/") {
        repo_root()
            .join("crates/pqvcs-kernel/vectors/pack")
            .join(pack_file)
    } else if let Some(keys_file) = file.strip_prefix("keys/") {
        repo_root()
            .join("crates/pqvcs-kernel/vectors/keys")
            .join(keys_file)
    } else {
        repo_root()
            .join("crates/pqvcs-kernel/vectors/history")
            .join(file)
    };
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse(&text)
}

/// Resolves `name` or `name[n]` against `case`.
fn resolve_field<'a>(file: &str, case: &'a Case, spec: &str) -> &'a [u8] {
    if let Some((name, rest)) = spec.split_once('[') {
        let idx_str = rest
            .strip_suffix(']')
            .unwrap_or_else(|| panic!("{file} {}: malformed indexed field {spec}", case.id));
        let idx: usize = idx_str
            .parse()
            .unwrap_or_else(|e| panic!("{file} {}: bad index in {spec}: {e}", case.id));
        let all = case.all(name);
        all.get(idx).unwrap_or_else(|| {
            panic!(
                "{file} {}: field {name}[{idx}] out of range (len {})",
                case.id,
                all.len()
            )
        })
    } else {
        case.one(spec)
    }
}

fn section<'a>(doc: &'a str, heading_prefix: &str, next_heading_prefix: &str) -> &'a str {
    let start = doc
        .find(heading_prefix)
        .unwrap_or_else(|| panic!("docs/m2/format.md missing section `{heading_prefix}`"));
    let tail = &doc[start..];
    let end = tail
        .find(next_heading_prefix)
        .unwrap_or_else(|| panic!("docs/m2/format.md missing section `{next_heading_prefix}`"));
    &tail[..end]
}

#[test]
fn every_m2_worked_example_matches_its_vector() {
    let doc = std::fs::read_to_string(repo_root().join("docs/m2/format.md")).unwrap();
    let mut lines = doc.lines();
    let mut seen_files = BTreeSet::new();
    let mut blocks = 0usize;

    while let Some(line) = lines.next() {
        let Some(info) = line.strip_prefix("```") else {
            continue;
        };
        let words: Vec<&str> = info.split_whitespace().collect();
        let (kind, file, tc_id, field, contains) = match words.as_slice() {
            [kind @ ("hex" | "text"), file, tc_id, field] => (*kind, *file, *tc_id, *field, false),
            ["hex", file, tc_id, field, "contains"] => ("hex", *file, *tc_id, *field, true),
            ["hex", ..] => {
                panic!("docs/m2/format.md has malformed hex block header: ```{info}");
            }
            _ => {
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

        let cases = load_cases(file);
        let case = cases
            .iter()
            .find(|c| c.id == tc_id)
            .unwrap_or_else(|| panic!("{file} has no tcId `{tc_id}`"));
        let expected = resolve_field(file, case, field);
        let body: Vec<&str> = lines.by_ref().take_while(|l| *l != "```").collect();

        let actual: Vec<u8> = if kind == "text" {
            assert_eq!(
                body.len(),
                1,
                "{file} {tc_id} {field}: expected one line of text"
            );
            body[0].as_bytes().to_vec()
        } else {
            let mut bytes = Vec::new();
            for l in &body {
                let items = l.split_once(';').map_or(*l, |(items, _)| items);
                for item in items.split_whitespace() {
                    match item.strip_prefix('{').and_then(|i| i.strip_suffix('}')) {
                        Some(reference) => {
                            bytes.extend_from_slice(resolve_field(file, case, reference));
                        }
                        None => {
                            bytes.extend(hex::decode(item).unwrap_or_else(|e| {
                                panic!("{file} {tc_id} {field}: invalid hex `{item}`: {e}")
                            }));
                        }
                    }
                }
            }
            bytes
        };

        if contains {
            assert!(
                !actual.is_empty()
                    && expected
                        .windows(actual.len())
                        .any(|w| w == actual.as_slice()),
                "{file} {tc_id} {field}: worked example bytes not found in vector field"
            );
        } else {
            assert_eq!(
                hex::encode(&actual),
                hex::encode(expected),
                "{file} {tc_id} {field}: worked example differs from vector"
            );
        }

        seen_files.insert(file.to_owned());
        blocks += 1;
    }

    assert!(blocks >= 30, "only {blocks} checked M2 worked examples");

    // Every file in crates/pqvcs-kernel/vectors/history/ and vectors/pack/ must appear in at least one worked example.
    let mut all_files: BTreeSet<String> =
        std::fs::read_dir(repo_root().join("crates/pqvcs-kernel/vectors/history"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".txt"))
            .collect();
    for entry in std::fs::read_dir(repo_root().join("crates/pqvcs-kernel/vectors/pack")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name.ends_with(".txt") {
            all_files.insert(format!("pack/{name}"));
        }
    }
    all_files.insert("keys/key-backup.txt".to_owned());
    assert_eq!(
        seen_files, all_files,
        "docs/m2/format.md must cover every .txt file in crates/pqvcs-kernel/vectors/history/, crates/pqvcs-kernel/vectors/pack/, and keys/key-backup.txt"
    );
}

#[test]
fn every_m2_domain_tag_is_documented() {
    let doc = std::fs::read_to_string(repo_root().join("docs/m2/format.md")).unwrap();
    let sec2 = section(&doc, "## 2. Domain tags", "## 3. ");

    // Explicit M2 domain tags plus any future version under an M2 tag family.
    let m2_prefixes = [
        "pqvcs/tree/",
        "pqvcs/change/",
        "pqvcs/view/",
        "pqvcs/tag/",
        "pqvcs/tag-sig/",
        "pqvcs/conflict/",
        "pqvcs/storedrecord/",
        "pqvcs/publickey/",
        "pqvcs/wcstate/",
    ];
    let mut m2_tags: BTreeSet<&'static str> = [
        DomainTag::TREE.name(),
        DomainTag::CHANGE.name(),
        DomainTag::VIEW.name(),
        DomainTag::VIEW_V2.name(),
        DomainTag::VIEW_V3.name(),
        DomainTag::VIEW_V4.name(),
        DomainTag::TAG.name(),
        DomainTag::TAG_SIG.name(),
        DomainTag::CONFLICT.name(),
        DomainTag::CONFLICT_V2.name(),
        DomainTag::STORED_RECORD.name(),
        DomainTag::PUBLIC_KEY.name(),
        DomainTag::WC_STATE.name(),
    ]
    .into_iter()
    .collect();

    for tag in DomainTag::ALL {
        let name = tag.name();
        if m2_prefixes.iter().any(|p| name.starts_with(p)) {
            m2_tags.insert(name);
        }
    }

    for tag in m2_tags {
        let row_marker = format!("| `{tag}` |");
        assert!(
            sec2.contains(&row_marker),
            "docs/m2/format.md Section 2 domain tag table is missing `{tag}`"
        );
    }
}

#[test]
fn every_conflict_origin_code_is_documented() {
    let doc = std::fs::read_to_string(repo_root().join("docs/m2/format.md")).unwrap();
    let sec7 = section(&doc, "## 7. Conflict", "## 8. ");

    let mut checked = 0usize;
    for code in 0..=255u64 {
        let Some(origin) = ConflictOrigin::from_code(code) else {
            continue;
        };
        // Exhaustive match so adding a new ConflictOrigin variant fails to compile
        // until it is documented in docs/m2/format.md and checked here.
        let (variant_name, keyword) = match origin {
            ConflictOrigin::UndoRun => ("UndoRun", "undo"),
            ConflictOrigin::Merge => ("Merge", "merge"),
            ConflictOrigin::Rebase => ("Rebase", "rebase"),
        };
        let code_row = format!("| {code} | `{variant_name}` |");
        assert!(
            sec7.contains(&code_row),
            "docs/m2/format.md Section 7 ConflictOrigin table is missing `{code_row}`"
        );
        assert!(
            sec7.to_ascii_lowercase().contains(keyword),
            "docs/m2/format.md Section 7 is missing description `{keyword}` for ConflictOrigin::{origin:?}"
        );
        checked += 1;
    }
    assert!(
        checked >= 3,
        "expected at least 3 ConflictOrigin codes, found {checked}"
    );
}

#[test]
fn every_packfile_version_and_comp_mode_is_documented() {
    let doc = std::fs::read_to_string(repo_root().join("docs/m2/format.md")).unwrap();
    let sec10 = section(&doc, "## 10. ", "## 11. ");

    // Parse every `PACK_MAGIC_V*` and `COMP_*` definition directly from
    // `crates/pqvcs-kernel-store/src/pack.rs` so adding a new packfile version
    // or compression mode fails CI until Section 10 is updated.
    let pack_src =
        std::fs::read_to_string(repo_root().join("crates/pqvcs-kernel-store/src/pack.rs")).unwrap();

    let mut magic_count = 0usize;
    let mut comp_count = 0usize;

    for raw_line in pack_src.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("const PACK_MAGIC_V") {
            let (ver_str, rhs) = rest
                .split_once('=')
                .unwrap_or_else(|| panic!("malformed PACK_MAGIC_V line: {line}"));
            let ver_num: u8 = ver_str
                .split(':')
                .next()
                .unwrap()
                .trim()
                .parse()
                .unwrap_or_else(|e| panic!("bad version number in `{line}`: {e}"));
            let expected_literal = format!(r#"b"ORDPACK\x{ver_num:02}""#);
            assert!(
                rhs.contains(&expected_literal),
                "unexpected PACK_MAGIC_V{ver_num} literal in `{line}`"
            );
            let doc_magic = format!("`ORDPACK\\x{ver_num:02}`");
            let doc_hex = format!("4f52445041434b{ver_num:02}");
            assert!(
                sec10.contains(&doc_magic) && sec10.contains(&doc_hex),
                "docs/m2/format.md Section 10 is missing packfile magic {doc_magic} (`{doc_hex}`)"
            );
            magic_count += 1;
        } else if let Some(rest) = line
            .strip_prefix("pub const COMP_")
            .or_else(|| line.strip_prefix("const COMP_"))
        {
            let (name_and_ty, rhs) = rest
                .split_once('=')
                .unwrap_or_else(|| panic!("malformed COMP_ line: {line}"));
            let name = format!("COMP_{}", name_and_ty.split(':').next().unwrap().trim());
            let code_str = rhs.trim().trim_end_matches(';').trim();
            let code: u8 = code_str
                .parse()
                .unwrap_or_else(|e| panic!("bad comp mode code in `{line}`: {e}"));
            let row_marker = format!("| `{code}` | `{name}` |");
            assert!(
                sec10.contains(&row_marker),
                "docs/m2/format.md Section 10 comp mode table is missing `{row_marker}`"
            );
            comp_count += 1;
        }
    }

    assert!(
        magic_count >= 3,
        "expected at least 3 PACK_MAGIC_V* constants in pack.rs, found {magic_count}"
    );
    assert!(
        comp_count >= 6,
        "expected at least 6 COMP_* constants in pack.rs, found {comp_count}"
    );
}

#[test]
fn every_run_metadata_version_is_documented() {
    let doc = std::fs::read_to_string(repo_root().join("docs/m2/format.md")).unwrap();
    let sec10 = section(&doc, "## 10. ", "## 11. ");

    // Parse every `METADATA_MAGIC_V*` and `MAX_WORKSPACE_NAME_BYTES` definition
    // directly from `crates/pqvcs-cli-engine/src/commands/run_meta.rs` so adding
    // a new run metadata version or changing the workspace name limit fails CI
    // until Section 10 is updated.
    let run_meta_src = std::fs::read_to_string(
        repo_root().join("crates/pqvcs-cli-engine/src/commands/run_meta.rs"),
    )
    .unwrap();

    let mut magic_count = 0usize;
    let mut found_ws_limit = false;

    for raw_line in run_meta_src.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line
            .strip_prefix("pub const METADATA_MAGIC_V")
            .or_else(|| line.strip_prefix("const METADATA_MAGIC_V"))
        {
            let (ver_str, rhs) = rest
                .split_once('=')
                .unwrap_or_else(|| panic!("malformed METADATA_MAGIC_V line: {line}"));
            let ver_num: u8 = ver_str
                .split(':')
                .next()
                .unwrap()
                .trim()
                .parse()
                .unwrap_or_else(|e| panic!("bad version number in `{line}`: {e}"));
            let expected_literal = format!(r#"b"ord/run-meta/v{ver_num}\0""#);
            assert!(
                rhs.contains(&expected_literal),
                "unexpected METADATA_MAGIC_V{ver_num} literal in `{line}`"
            );
            let doc_header = format!("\"ord/run-meta/v{ver_num}\"");
            let doc_const = format!("`METADATA_MAGIC_V{ver_num}`");
            assert!(
                sec10.contains(&doc_header) && sec10.contains(&doc_const),
                "docs/m2/format.md Section 10 is missing run metadata header {doc_header} ({doc_const})"
            );
            magic_count += 1;
        } else if let Some(rest) = line
            .strip_prefix("pub const MAX_WORKSPACE_NAME_BYTES")
            .or_else(|| line.strip_prefix("const MAX_WORKSPACE_NAME_BYTES"))
        {
            let (_, rhs) = rest
                .split_once('=')
                .unwrap_or_else(|| panic!("malformed MAX_WORKSPACE_NAME_BYTES line: {line}"));
            let limit_str: String = rhs
                .trim()
                .trim_end_matches(';')
                .trim()
                .chars()
                .filter(|c| *c != '_')
                .collect();
            let limit: usize = limit_str
                .parse()
                .unwrap_or_else(|e| panic!("bad MAX_WORKSPACE_NAME_BYTES value in `{line}`: {e}"));
            let limit_doc = format!("`{limit}`");
            assert!(
                sec10.contains("`MAX_WORKSPACE_NAME_BYTES`") && sec10.contains(&limit_doc),
                "docs/m2/format.md Section 10 is missing `MAX_WORKSPACE_NAME_BYTES` ({limit_doc})"
            );
            found_ws_limit = true;
        }
    }

    assert!(
        magic_count >= 6,
        "expected at least 6 METADATA_MAGIC_V* constants in run_meta.rs, found {magic_count}"
    );
    assert!(
        found_ws_limit,
        "expected MAX_WORKSPACE_NAME_BYTES constant in run_meta.rs"
    );
}

fn format_with_commas(value: usize) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (digits.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn parse_const_usize(line: &str, name: &str) -> Option<usize> {
    let rest = line
        .strip_prefix("pub(super) const ")
        .or_else(|| line.strip_prefix("pub(crate) const "))
        .or_else(|| line.strip_prefix("pub const "))
        .or_else(|| line.strip_prefix("const "))?;
    let after_name = rest.strip_prefix(name)?;
    if after_name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    let (_, rhs) = after_name
        .split_once('=')
        .unwrap_or_else(|| panic!("malformed {name} line: {line}"));
    let digits: String = rhs
        .trim()
        .trim_end_matches(';')
        .trim()
        .chars()
        .filter(|c| *c != '_')
        .collect();
    let value: usize = digits
        .parse()
        .unwrap_or_else(|e| panic!("bad {name} value in `{line}`: {e}"));
    Some(value)
}

#[test]
fn run_checkpoints_format_is_documented() {
    let doc = std::fs::read_to_string(repo_root().join("docs/m2/format.md")).unwrap();
    let sec10 = section(&doc, "## 10. ", "## 11. ");

    // Parse `CHECKPOINTS_MAGIC` and all five size/count limits directly from
    // `crates/pqvcs-cli-agent/src/commands/agent/checkpoint.rs` so any magic
    // or bound drift fails CI until Section 10 is updated.
    let checkpoint_src = std::fs::read_to_string(
        repo_root().join("crates/pqvcs-cli-agent/src/commands/agent/checkpoint.rs"),
    )
    .unwrap();

    let expected_limits = [
        "MAX_CHECKPOINTS_FILE_BYTES",
        "MAX_CHECKPOINTS_PER_RUN",
        "MAX_CHECKPOINT_NAME_BYTES",
        "MAX_CHECKPOINT_MESSAGE_BYTES",
        "MAX_OBJECT_ID_BYTES",
    ];
    let mut found_magic = false;
    let mut found_limits = BTreeSet::new();

    for raw_line in checkpoint_src.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line
            .strip_prefix("pub(super) const CHECKPOINTS_MAGIC")
            .or_else(|| line.strip_prefix("pub(crate) const CHECKPOINTS_MAGIC"))
            .or_else(|| line.strip_prefix("pub const CHECKPOINTS_MAGIC"))
            .or_else(|| line.strip_prefix("const CHECKPOINTS_MAGIC"))
        {
            let (_, rhs) = rest
                .split_once('=')
                .unwrap_or_else(|| panic!("malformed CHECKPOINTS_MAGIC line: {line}"));
            let trimmed = rhs.trim().trim_end_matches(';').trim();
            let inner = trimmed
                .strip_prefix("b\"")
                .and_then(|s| s.strip_suffix("\\0\""))
                .unwrap_or_else(|| panic!("unexpected CHECKPOINTS_MAGIC literal in `{line}`"));
            let doc_header = format!("\"{inner}\"");
            assert!(
                sec10.contains(&doc_header) && sec10.contains("`CHECKPOINTS_MAGIC`"),
                "docs/m2/format.md Section 10 is missing checkpoint magic header {doc_header} (`CHECKPOINTS_MAGIC`)"
            );
            found_magic = true;
            continue;
        }

        for &limit_name in &expected_limits {
            if let Some(limit) = parse_const_usize(line, limit_name) {
                let doc_const = format!("`{limit_name}`");
                let doc_value = format!("`{}`", format_with_commas(limit));
                assert!(
                    sec10.contains(&doc_const) && sec10.contains(&doc_value),
                    "docs/m2/format.md Section 10 is missing {doc_const} ({doc_value})"
                );
                found_limits.insert(limit_name);
            }
        }
    }

    assert!(
        found_magic,
        "expected CHECKPOINTS_MAGIC constant in checkpoint.rs"
    );
    for &limit_name in &expected_limits {
        assert!(
            found_limits.contains(limit_name),
            "expected {limit_name} constant in checkpoint.rs"
        );
    }
}

#[test]
fn key_backup_format_is_documented() {
    let doc = std::fs::read_to_string(repo_root().join("docs/m2/format.md")).unwrap();
    let sec10 = section(&doc, "## 10. ", "## 11. ");

    let backup_src =
        std::fs::read_to_string(repo_root().join("crates/pqvcs-keystore/src/file/backup.rs"))
            .unwrap();

    let expected_limits = [
        "DEFAULT_KDF_ITERATIONS",
        "MIN_KDF_ITERATIONS",
        "MAX_KDF_ITERATIONS",
        "SALT_LEN",
        "NONCE_LEN",
        "MAX_BACKUP_FILE_LEN",
    ];
    let mut found_limits = BTreeSet::new();

    for raw_line in backup_src.lines() {
        let line = raw_line.trim();
        for &limit_name in &expected_limits {
            if let Some(limit) = parse_const_usize(line, limit_name) {
                let doc_const = format!("`{limit_name}`");
                let doc_value = format!("`{}`", format_with_commas(limit));
                assert!(
                    sec10.contains(&doc_const) && sec10.contains(&doc_value),
                    "docs/m2/format.md Section 10 is missing {doc_const} ({doc_value})"
                );
                found_limits.insert(limit_name);
            }
        }
    }

    assert!(
        sec10.contains("`pqvcs/key-backup/v1`"),
        "docs/m2/format.md Section 10 is missing `pqvcs/key-backup/v1`"
    );
    for &limit_name in &expected_limits {
        assert!(
            found_limits.contains(limit_name),
            "expected {limit_name} constant in backup.rs"
        );
    }
}
