//! Open format specification coverage checks for `DomainTag::ALL` and
//! `localop::op_type`.
//!
//! Ensures every tag in [`DomainTag::ALL`] is listed in
//! `docs/format-spec/01-encoding.md`, every signed record tag links to a
//! relative specification document whose target section heading exists, and
//! every `op_type` constant in `crates/pqvcs-kernel/src/record/localop.rs` is
//! documented in `docs/m2/format.md` or `docs/m3/format.md` with an up-to-date
//! upper bound in `docs/format-spec/04-signed-records.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::DomainTag;

/// Parsed row from the domain tag table in `docs/format-spec/01-encoding.md`.
#[derive(Debug, Clone)]
struct TagTableRow {
    hex: String,
    used_for: String,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/ directory")
        .parent()
        .expect("repository root")
        .to_path_buf()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Maps `DomainTag` constant names (e.g. `AGENT_CHANGE_WARRANT`) to their tag
/// strings (e.g. `pqvcs/agent-change-warrant/v1`) from `encoding.rs`.
fn parse_domain_tag_consts(encoding_rs: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in encoding_rs.lines().map(str::trim) {
        let Some(rest) = line.strip_prefix("pub const ") else {
            continue;
        };
        let Some((ident, rhs)) = rest.split_once(": Self = Self(\"") else {
            continue;
        };
        let Some((tag_name, _)) = rhs.split_once("\");") else {
            continue;
        };
        map.insert(ident.trim().to_string(), tag_name.to_string());
    }
    map
}

/// Discovers every `DomainTag` used in an `impl Signable for ...` block under
/// `crates/pqvcs-kernel/src/`.
fn discover_signed_record_tags(kernel_src: &Path) -> BTreeSet<String> {
    let encoding_rs = fs::read_to_string(kernel_src.join("encoding.rs")).unwrap();
    let const_map = parse_domain_tag_consts(&encoding_rs);
    assert!(
        const_map.len() >= DomainTag::ALL.len(),
        "failed to parse DomainTag constants from encoding.rs"
    );

    let mut rs_files = Vec::new();
    collect_rs_files(kernel_src, &mut rs_files);

    let mut signed_tags = BTreeSet::new();
    for path in rs_files {
        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if !line.trim().starts_with("impl Signable for ") {
                continue;
            }
            let mut found = false;
            for body_line in lines.iter().skip(idx + 1).take(10) {
                let trimmed = body_line.trim();
                if let Some(rest) = trimmed.strip_prefix("const TAG: DomainTag = DomainTag::")
                    && let Some((ident, _)) = rest.split_once(';')
                {
                    let tag_name = const_map.get(ident.trim()).unwrap_or_else(|| {
                        panic!(
                            "Signable impl in {} references unknown DomainTag::{ident}",
                            path.display()
                        )
                    });
                    signed_tags.insert(tag_name.clone());
                    found = true;
                    break;
                }
            }
            assert!(
                found,
                "could not find `const TAG: DomainTag = DomainTag::...;` in Signable impl in {}:{}",
                path.display(),
                idx + 1
            );
        }
    }
    signed_tags
}

/// Parses the `| \`tag\` | \`hex\` | used for |` table from `01-encoding.md`.
fn parse_encoding_tag_table(markdown: &str) -> BTreeMap<String, TagTableRow> {
    let mut rows = BTreeMap::new();
    for line in markdown.lines().map(str::trim) {
        if !line.starts_with("| `pqvcs/") {
            continue;
        }
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        // Leading and trailing pipes give empty first/last elements.
        if cols.len() < 5 {
            continue;
        }
        let tag = cols[1].trim_matches('`').to_string();
        let hex = cols[2].trim_matches('`').to_string();
        let used_for = cols[3].to_string();
        let prev = rows.insert(tag.clone(), TagTableRow { hex, used_for });
        assert!(prev.is_none(), "duplicate tag `{tag}` in 01-encoding.md");
    }
    rows
}

/// Extracts the first relative Markdown link target `[...](target)` from `cell`.
fn extract_relative_md_link(cell: &str) -> Option<&str> {
    let mut rest = cell;
    while let Some(open) = rest.find("](") {
        let after = &rest[open + 2..];
        let close = after.find(')')?;
        let target = after[..close].trim();
        if !target.starts_with("http://") && !target.starts_with("https://") && !target.is_empty() {
            return Some(target);
        }
        rest = &after[close + 1..];
    }
    None
}

/// Computes the GitHub-flavored Markdown anchor slug for a heading line.
fn heading_slug(heading_text: &str) -> String {
    let mut slug = String::new();
    for ch in heading_text.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '_' || lower == '-' {
            slug.push(lower);
        } else if lower == ' ' {
            slug.push('-');
        }
    }
    slug
}

/// Extracts `(raw_heading_text, slug)` for every Markdown heading outside code fences.
fn parse_markdown_headings(markdown: &str) -> Vec<(String, String)> {
    let mut headings = Vec::new();
    let mut in_fence = false;
    for line in markdown.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || !trimmed.starts_with('#') {
            continue;
        }
        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes) {
            let rest = &trimmed[hashes..];
            if let Some(title) = rest.strip_prefix(' ') {
                let title = title.trim().to_string();
                let slug = heading_slug(&title);
                headings.push((title, slug));
            }
        }
    }
    headings
}

/// Validates that every tag in `all_tags` appears in `encoding_md` with its
/// exact hex encoding, and that every tag in `signed_tags` has a relative spec
/// link whose target file and section heading exist under `spec_dir`.
fn verify_signed_tag_spec_coverage(
    all_tags: &[&str],
    signed_tags: &BTreeSet<String>,
    encoding_md: &str,
    spec_dir: &Path,
) -> Result<(), Vec<String>> {
    let table = parse_encoding_tag_table(encoding_md);
    let mut errors = Vec::new();

    for &tag in all_tags {
        let Some(row) = table.get(tag) else {
            errors.push(format!(
                "DomainTag `{tag}` is missing from docs/format-spec/01-encoding.md"
            ));
            continue;
        };

        let mut expected_bytes = tag.as_bytes().to_vec();
        expected_bytes.push(0);
        let expected_hex = hex::encode(expected_bytes);
        if row.hex != expected_hex {
            errors.push(format!(
                "DomainTag `{tag}` has hex `{}` in 01-encoding.md, expected `{expected_hex}`",
                row.hex
            ));
        }

        if !signed_tags.contains(tag) {
            continue;
        }

        let Some(link_target) = extract_relative_md_link(&row.used_for) else {
            errors.push(format!(
                "signed record tag `{tag}` in 01-encoding.md has no relative spec link (found: `{}`)",
                row.used_for
            ));
            continue;
        };

        let (rel_path, fragment) = match link_target.split_once('#') {
            Some((path, frag)) => (path, Some(frag)),
            None => (link_target, None),
        };
        let target_file = spec_dir.join(rel_path);
        let Ok(target_md) = fs::read_to_string(&target_file) else {
            errors.push(format!(
                "signed record tag `{tag}` links to missing spec file `{}`",
                target_file.display()
            ));
            continue;
        };

        let headings = parse_markdown_headings(&target_md);
        match fragment {
            Some(anchor) => {
                if !headings.iter().any(|(_, slug)| slug == anchor) {
                    errors.push(format!(
                        "signed record tag `{tag}` links to `{link_target}`, but heading `#{anchor}` does not exist in `{}`",
                        target_file.display()
                    ));
                }
            }
            None => {
                if !headings.iter().any(|(title, _)| title.contains(tag)) {
                    errors.push(format!(
                        "signed record tag `{tag}` links to `{link_target}` without a `#heading` anchor and no heading in `{}` names `{tag}`",
                        target_file.display()
                    ));
                }
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[test]
fn all_signed_domain_tags_have_format_spec_links_and_headings() {
    let root = repo_root();
    let kernel_src = root.join("crates/pqvcs-kernel/src");
    let spec_dir = root.join("docs/format-spec");
    let encoding_md = fs::read_to_string(spec_dir.join("01-encoding.md")).unwrap();

    let all_tags: Vec<&str> = DomainTag::ALL.iter().map(DomainTag::name).collect();
    let signed_tags = discover_signed_record_tags(&kernel_src);
    assert!(
        signed_tags.contains(DomainTag::AGENT_CHANGE_WARRANT.name()),
        "expected AgentChangeWarrant in discovered signed tags"
    );
    assert!(
        signed_tags.contains(DomainTag::HOSTED_POLICY_RELEASE.name()),
        "expected HostedPolicyRelease in discovered signed tags"
    );
    assert!(
        signed_tags.contains(DomainTag::HOSTED_POLICY_DECISION.name()),
        "expected HostedPolicyDecision in discovered signed tags"
    );

    if let Err(errors) =
        verify_signed_tag_spec_coverage(&all_tags, &signed_tags, &encoding_md, &spec_dir)
    {
        panic!(
            "format spec coverage check failed for DomainTag::ALL:\n- {}",
            errors.join("\n- ")
        );
    }
}

#[test]
fn spec_coverage_rejects_missing_link_and_missing_heading() {
    let spec_dir = repo_root().join("docs/format-spec");
    let tag = "pqvcs/example-signed/v1";
    let mut raw = tag.as_bytes().to_vec();
    raw.push(0);
    let hex_tag = hex::encode(raw);
    let signed = BTreeSet::from([tag.to_string()]);

    // Missing relative spec link (e.g. only a Rust source path).
    let no_link_md = format!(
        "| `{tag}` | `{hex_tag}` | Example signed payload (`crates/pqvcs-kernel/src/record/example.rs`) |\n"
    );
    let err = verify_signed_tag_spec_coverage(&[tag], &signed, &no_link_md, &spec_dir).unwrap_err();
    assert!(
        err.iter().any(|msg| msg.contains("no relative spec link")),
        "expected missing-link error, got: {err:?}"
    );

    // Link pointing to a nonexistent heading in 04-signed-records.md.
    let bad_heading_md = format!(
        "| `{tag}` | `{hex_tag}` | [Example](04-signed-records.md#499-nonexistent-section) |\n"
    );
    let err =
        verify_signed_tag_spec_coverage(&[tag], &signed, &bad_heading_md, &spec_dir).unwrap_err();
    assert!(
        err.iter()
            .any(|msg| msg.contains("#499-nonexistent-section") && msg.contains("does not exist")),
        "expected missing-heading error, got: {err:?}"
    );

    // Missing tag row entirely.
    let err = verify_signed_tag_spec_coverage(&[tag], &signed, "", &spec_dir).unwrap_err();
    assert!(
        err.iter().any(|msg| msg.contains("missing from")),
        "expected missing-tag error, got: {err:?}"
    );
}

/// Parses every `pub const <NAME>: u64 = <CODE>;` inside `pub mod op_type` from
/// `crates/pqvcs-kernel/src/record/localop.rs`.
fn parse_op_type_consts(localop_rs: &str) -> BTreeMap<u64, String> {
    let mut map = BTreeMap::new();
    let mut in_mod = false;
    for raw_line in localop_rs.lines() {
        let line = raw_line.trim();
        if !in_mod {
            if line == "pub mod op_type {" {
                in_mod = true;
            }
            continue;
        }
        if line == "}" {
            break;
        }
        let Some(rest) = line.strip_prefix("pub const ") else {
            continue;
        };
        let Some((name, rhs)) = rest.split_once(": u64 = ") else {
            continue;
        };
        let Some((code_str, _)) = rhs.split_once(';') else {
            continue;
        };
        let code: u64 = code_str
            .trim()
            .parse()
            .unwrap_or_else(|e| panic!("invalid op_type code `{code_str}` for `{name}`: {e}"));
        let prev = map.insert(code, name.trim().to_string());
        assert!(
            prev.is_none(),
            "duplicate op_type code {code} in localop.rs"
        );
    }
    assert!(in_mod, "could not find `pub mod op_type {{` in localop.rs");
    assert!(
        !map.is_empty(),
        "parsed zero op_type constants from localop.rs"
    );
    map
}

/// Extracts the lines of a Markdown section starting at `heading` up to the
/// next heading of the same or shallower level (outside code fences).
fn markdown_section<'a>(markdown: &'a str, heading: &str) -> &'a str {
    let start = markdown
        .find(heading)
        .unwrap_or_else(|| panic!("missing Markdown heading `{heading}`"));
    let level = heading.bytes().take_while(|&b| b == b'#').count();
    let rest = &markdown[start..];
    let mut offset = 0usize;
    let mut in_fence = false;
    for (idx, line) in rest.split_inclusive('\n').enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
        } else if idx > 0 && !in_fence && trimmed.starts_with('#') {
            let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
            if hashes <= level && trimmed.as_bytes().get(hashes) == Some(&b' ') {
                return &rest[..offset];
            }
        }
        offset = offset.saturating_add(line.len());
    }
    rest
}

/// Parses operation type codes from the `### Operation types` table in
/// `docs/m2/format.md`.
fn parse_m2_op_type_codes(m2_md: &str) -> BTreeSet<u64> {
    let sec = markdown_section(m2_md, "### Operation types");
    let mut codes = BTreeSet::new();
    for line in sec.lines().map(str::trim) {
        if !line.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        if let Some(first_col) = cols.get(1)
            && let Ok(code) = first_col.parse::<u64>()
        {
            let inserted = codes.insert(code);
            assert!(
                inserted,
                "duplicate op_type code {code} in docs/m2/format.md"
            );
        }
    }
    codes
}

/// Parses operation type codes from the `## 8. Operation types` table in
/// `docs/m3/format.md`.
fn parse_m3_op_type_codes(m3_md: &str) -> BTreeSet<u64> {
    let sec = markdown_section(m3_md, "## 8. Operation types");
    let mut codes = BTreeSet::new();
    for line in sec.lines().map(str::trim) {
        if !line.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        if let Some(first_col) = cols.get(1)
            && let Some(first_tok) = first_col.split_whitespace().next()
            && let Ok(code) = first_tok.parse::<u64>()
        {
            let inserted = codes.insert(code);
            assert!(
                inserted,
                "duplicate op_type code {code} in docs/m3/format.md"
            );
        }
    }
    codes
}

/// Validates that every `op_type` code appears in either `docs/m2/format.md` or
/// `docs/m3/format.md`, and that `docs/format-spec/04-signed-records.md`
/// Section 4.9 states the highest defined operation code number.
fn verify_op_type_spec_coverage(
    op_types: &BTreeMap<u64, String>,
    m2_md: &str,
    m3_md: &str,
    signed_records_md: &str,
) -> Result<(), Vec<String>> {
    let mut documented = parse_m2_op_type_codes(m2_md);
    documented.extend(parse_m3_op_type_codes(m3_md));

    let mut errors = Vec::new();
    for (code, name) in op_types {
        if !documented.contains(code) {
            errors.push(format!(
                "op_type::{name} ({code}) is missing from docs/m2/format.md and docs/m3/format.md"
            ));
        }
    }

    if let Some(&max_code) = op_types.keys().next_back() {
        let localop_sec = markdown_section(signed_records_md, "## 4.9 Local operation record");
        let expected_range = format!("operation codes 1 through {max_code}");
        if !localop_sec.contains(&expected_range) {
            errors.push(format!(
                "docs/format-spec/04-signed-records.md section 4.9 does not state `{expected_range}`"
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[test]
fn all_localop_types_are_documented_in_format_specs() {
    let root = repo_root();
    let localop_rs =
        fs::read_to_string(root.join("crates/pqvcs-kernel/src/record/localop.rs")).unwrap();
    let m2_md = fs::read_to_string(root.join("docs/m2/format.md")).unwrap();
    let m3_md = fs::read_to_string(root.join("docs/m3/format.md")).unwrap();
    let signed_records_md =
        fs::read_to_string(root.join("docs/format-spec/04-signed-records.md")).unwrap();

    let op_types = parse_op_type_consts(&localop_rs);
    assert!(
        op_types.len() >= 24,
        "expected at least 24 op_type constants in localop.rs, found {}",
        op_types.len()
    );

    if let Err(errors) = verify_op_type_spec_coverage(&op_types, &m2_md, &m3_md, &signed_records_md)
    {
        panic!(
            "format spec coverage check failed for localop::op_type:\n- {}",
            errors.join("\n- ")
        );
    }
}

#[test]
fn op_type_spec_coverage_rejects_missing_code() {
    let root = repo_root();
    let localop_rs =
        fs::read_to_string(root.join("crates/pqvcs-kernel/src/record/localop.rs")).unwrap();
    let m2_md = fs::read_to_string(root.join("docs/m2/format.md")).unwrap();
    let m3_md = fs::read_to_string(root.join("docs/m3/format.md")).unwrap();
    let signed_records_md =
        fs::read_to_string(root.join("docs/format-spec/04-signed-records.md")).unwrap();

    let mut op_types = parse_op_type_consts(&localop_rs);
    let synthetic_code = op_types
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    op_types.insert(synthetic_code, "SYNTHETIC_FUTURE_OP".to_string());

    let err =
        verify_op_type_spec_coverage(&op_types, &m2_md, &m3_md, &signed_records_md).unwrap_err();
    assert!(
        err.iter()
            .any(|msg| msg.contains("SYNTHETIC_FUTURE_OP")
                && msg.contains(&synthetic_code.to_string())),
        "expected missing-code error for synthetic op_type, got: {err:?}"
    );
    assert!(
        err.iter()
            .any(|msg| msg.contains(&format!("operation codes 1 through {synthetic_code}"))),
        "expected stale upper-bound error in 04-signed-records.md, got: {err:?}"
    );
}

/// Parsed loose-object framing constants from
/// `crates/pqvcs-kernel-store/src/fs/loose.rs` and
/// `crates/pqvcs-kernel/src/store/mod.rs`.
#[derive(Debug, Clone)]
struct LooseFramingConsts {
    magic_literal: String,
    magic_bytes: Vec<u8>,
    header_len: usize,
    comp_lz4: u8,
    comp_zstd: u8,
    max_object_len: u64,
}

fn unescape_rust_byte_string(lit: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let bytes = lit.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let next = *bytes
                .get(i.saturating_add(1))
                .expect("incomplete escape in byte literal");
            match next {
                b'0' => {
                    out.push(0);
                    i = i.saturating_add(2);
                }
                b'x' => {
                    let hex_slice = lit
                        .get(i.saturating_add(2)..i.saturating_add(4))
                        .expect("incomplete \\x escape");
                    let val = u8::from_str_radix(hex_slice, 16).expect("valid \\x hex byte");
                    out.push(val);
                    i = i.saturating_add(4);
                }
                b'\\' => {
                    out.push(b'\\');
                    i = i.saturating_add(2);
                }
                other => panic!(
                    "unsupported escape \\{} in byte literal `{lit}`",
                    other as char
                ),
            }
        } else {
            out.push(bytes[i]);
            i = i.saturating_add(1);
        }
    }
    out
}

fn parse_const_rhs<'a>(src: &'a str, decl_prefix: &str) -> &'a str {
    for line in src.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix(decl_prefix)
            && let Some((rhs, _)) = rest.split_once(';')
        {
            return rhs.trim();
        }
    }
    panic!("could not find `{decl_prefix}...;` in source");
}

fn parse_u64_const_expr(expr: &str) -> u64 {
    if let Some((lhs, rhs)) = expr.split_once("<<") {
        let base: u64 = lhs.trim().replace('_', "").parse().expect("shift base");
        let shift: u32 = rhs.trim().replace('_', "").parse().expect("shift amount");
        return base.checked_shl(shift).expect("shift overflow");
    }
    expr.trim().replace('_', "").parse().expect("u64 literal")
}

fn parse_loose_framing_consts(loose_rs: &str, store_mod_rs: &str) -> LooseFramingConsts {
    let magic_rhs = parse_const_rhs(loose_rs, "pub(crate) const LOOSE_MAGIC: &[u8; 7] = ");
    let magic_literal = magic_rhs
        .strip_prefix("b\"")
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or_else(|| panic!("unexpected LOOSE_MAGIC literal `{magic_rhs}`"))
        .to_string();
    let magic_bytes = unescape_rust_byte_string(&magic_literal);
    assert_eq!(magic_bytes.len(), 7, "LOOSE_MAGIC must be 7 bytes");

    let header_len: usize =
        parse_const_rhs(loose_rs, "pub(crate) const LOOSE_HEADER_LEN: usize = ")
            .parse()
            .expect("valid LOOSE_HEADER_LEN");
    let comp_lz4: u8 = parse_const_rhs(loose_rs, "pub(crate) const LOOSE_COMP_LZ4: u8 = ")
        .parse()
        .expect("valid LOOSE_COMP_LZ4");
    let comp_zstd: u8 = parse_const_rhs(loose_rs, "pub(crate) const LOOSE_COMP_ZSTD: u8 = ")
        .parse()
        .expect("valid LOOSE_COMP_ZSTD");
    let max_object_len = parse_u64_const_expr(parse_const_rhs(
        store_mod_rs,
        "pub const MAX_OBJECT_LEN: u64 = ",
    ));

    LooseFramingConsts {
        magic_literal,
        magic_bytes,
        header_len,
        comp_lz4,
        comp_zstd,
        max_object_len,
    }
}

fn format_spaced_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Validates that `LOOSE_MAGIC`, `LOOSE_HEADER_LEN`, `LOOSE_COMP_LZ4`,
/// `LOOSE_COMP_ZSTD`, and `MAX_OBJECT_LEN` are accurately documented in
/// `docs/format-spec/02-objects.md` Section 2.8, and that
/// `objects/loose-framing.txt` is listed in `docs/format-spec/01-encoding.md`
/// Section 1.5.
fn verify_loose_framing_spec_coverage(
    consts: &LooseFramingConsts,
    objects_md: &str,
    encoding_md: &str,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let sec_2_8 = markdown_section(objects_md, "## 2.8 Object store layout (informative)");

    let expected_magic_tok = format!("`{}`", consts.magic_literal);
    let expected_magic_hex = format_spaced_hex(&consts.magic_bytes);
    if !sec_2_8.contains("LOOSE_MAGIC")
        || !sec_2_8.contains(&expected_magic_tok)
        || !sec_2_8.contains(&expected_magic_hex)
    {
        errors.push(format!(
            "docs/format-spec/02-objects.md section 2.8 must document LOOSE_MAGIC as {expected_magic_tok} (hex `{expected_magic_hex}`)"
        ));
    }

    let expected_header_len = format!("LOOSE_HEADER_LEN = {}", consts.header_len);
    if !sec_2_8.contains(&expected_header_len) {
        errors.push(format!(
            "docs/format-spec/02-objects.md section 2.8 does not state `{expected_header_len}`"
        ));
    }

    let expected_lz4_row = format!("| `{}` | `LOOSE_COMP_LZ4` |", consts.comp_lz4);
    if !sec_2_8.contains(&expected_lz4_row) {
        errors.push(format!(
            "docs/format-spec/02-objects.md section 2.8 does not document `{expected_lz4_row}`"
        ));
    }

    let expected_zstd_row = format!("| `{}` | `LOOSE_COMP_ZSTD` |", consts.comp_zstd);
    if !sec_2_8.contains(&expected_zstd_row) {
        errors.push(format!(
            "docs/format-spec/02-objects.md section 2.8 does not document `{expected_zstd_row}`"
        ));
    }

    let max_mib = consts.max_object_len / (1024 * 1024);
    let expected_max_mib = format!("{max_mib} MiB");
    let expected_max_shift = format!("{max_mib} << 20");
    if !sec_2_8.contains("MAX_OBJECT_LEN")
        || !sec_2_8.contains(&expected_max_mib)
        || !sec_2_8.contains(&expected_max_shift)
    {
        errors.push(format!(
            "docs/format-spec/02-objects.md section 2.8 must document MAX_OBJECT_LEN as `{expected_max_shift}` ({expected_max_mib})"
        ));
    }

    let sec_1_5 = markdown_section(encoding_md, "## 1.5 Golden vector files");
    if !sec_1_5.contains("| `objects/loose-framing.txt` |") {
        errors.push(
            "docs/format-spec/01-encoding.md section 1.5 does not list `objects/loose-framing.txt` in the golden vector table"
                .to_string(),
        );
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[test]
fn loose_framing_constants_are_documented_in_format_specs() {
    let root = repo_root();
    let loose_rs =
        fs::read_to_string(root.join("crates/pqvcs-kernel-store/src/fs/loose.rs")).unwrap();
    let store_mod_rs =
        fs::read_to_string(root.join("crates/pqvcs-kernel/src/store/mod.rs")).unwrap();
    let objects_md = fs::read_to_string(root.join("docs/format-spec/02-objects.md")).unwrap();
    let encoding_md = fs::read_to_string(root.join("docs/format-spec/01-encoding.md")).unwrap();

    let consts = parse_loose_framing_consts(&loose_rs, &store_mod_rs);
    if let Err(errors) = verify_loose_framing_spec_coverage(&consts, &objects_md, &encoding_md) {
        panic!(
            "format spec coverage check failed for loose framing:\n- {}",
            errors.join("\n- ")
        );
    }
}

#[test]
fn loose_framing_spec_coverage_rejects_drift() {
    let root = repo_root();
    let loose_rs =
        fs::read_to_string(root.join("crates/pqvcs-kernel-store/src/fs/loose.rs")).unwrap();
    let store_mod_rs =
        fs::read_to_string(root.join("crates/pqvcs-kernel/src/store/mod.rs")).unwrap();
    let objects_md = fs::read_to_string(root.join("docs/format-spec/02-objects.md")).unwrap();
    let encoding_md = fs::read_to_string(root.join("docs/format-spec/01-encoding.md")).unwrap();

    let base = parse_loose_framing_consts(&loose_rs, &store_mod_rs);

    let mut bad_magic = base.clone();
    bad_magic.magic_literal = "\\0ORDLO\\x02".to_string();
    bad_magic.magic_bytes = b"\0ORDLO\x02".to_vec();
    let err =
        verify_loose_framing_spec_coverage(&bad_magic, &objects_md, &encoding_md).unwrap_err();
    assert!(
        err.iter().any(|msg| msg.contains("LOOSE_MAGIC")),
        "expected LOOSE_MAGIC drift error, got: {err:?}"
    );

    let mut bad_header_len = base.clone();
    bad_header_len.header_len = 16;
    let err =
        verify_loose_framing_spec_coverage(&bad_header_len, &objects_md, &encoding_md).unwrap_err();
    assert!(
        err.iter().any(|msg| msg.contains("LOOSE_HEADER_LEN = 16")),
        "expected LOOSE_HEADER_LEN drift error, got: {err:?}"
    );

    let mut bad_lz4 = base.clone();
    bad_lz4.comp_lz4 = 9;
    let err = verify_loose_framing_spec_coverage(&bad_lz4, &objects_md, &encoding_md).unwrap_err();
    assert!(
        err.iter().any(|msg| msg.contains("LOOSE_COMP_LZ4")),
        "expected LOOSE_COMP_LZ4 drift error, got: {err:?}"
    );

    let mut bad_zstd = base.clone();
    bad_zstd.comp_zstd = 3;
    let err = verify_loose_framing_spec_coverage(&bad_zstd, &objects_md, &encoding_md).unwrap_err();
    assert!(
        err.iter().any(|msg| msg.contains("LOOSE_COMP_ZSTD")),
        "expected LOOSE_COMP_ZSTD drift error, got: {err:?}"
    );

    let mut bad_max = base.clone();
    bad_max.max_object_len = 512 << 20;
    let err = verify_loose_framing_spec_coverage(&bad_max, &objects_md, &encoding_md).unwrap_err();
    assert!(
        err.iter()
            .any(|msg| msg.contains("MAX_OBJECT_LEN") && msg.contains("512 MiB")),
        "expected MAX_OBJECT_LEN drift error, got: {err:?}"
    );

    let encoding_without_loose =
        encoding_md.replace("objects/loose-framing.txt", "objects/removed.txt");
    let err = verify_loose_framing_spec_coverage(&base, &objects_md, &encoding_without_loose)
        .unwrap_err();
    assert!(
        err.iter()
            .any(|msg| msg.contains("objects/loose-framing.txt")),
        "expected missing vector table entry error, got: {err:?}"
    );
}

fn collect_vector_files_rec(root: &Path, dir: &Path, out: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_vector_files_rec(root, &path, out);
        } else if path.extension().is_some_and(|e| e == "txt" || e == "json") {
            let rel = path
                .strip_prefix(root)
                .expect("vector file under vectors root")
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel);
        }
    }
}

fn collect_vector_files(vectors_root: &Path) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    collect_vector_files_rec(vectors_root, vectors_root, &mut files);
    assert!(
        !files.is_empty(),
        "expected .txt or .json vector files under {}",
        vectors_root.display()
    );
    files
}

/// Extracts all backticked vector file paths and `<dir>/*.txt` globs from the
/// first column of the Section 1.5 table in `docs/format-spec/01-encoding.md`.
fn parse_encoding_vector_table_patterns(encoding_md: &str) -> Vec<String> {
    let sec = markdown_section(encoding_md, "## 1.5 Golden vector files");
    let mut patterns = Vec::new();
    for line in sec.lines().map(str::trim) {
        if !line.starts_with('|') {
            continue;
        }
        let Some(first_col) = line.split('|').nth(1).map(str::trim) else {
            continue;
        };
        let mut rest = first_col;
        while let Some((_, after_open)) = rest.split_once('`') {
            let Some((token, after_close)) = after_open.split_once('`') else {
                break;
            };
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                patterns.push(trimmed.to_string());
            }
            rest = after_close;
        }
    }
    patterns
}

fn vector_pattern_matches(pattern: &str, rel_path: &str) -> bool {
    if let Some(dir_prefix) = pattern.strip_suffix("/*.txt") {
        let Some(rest) = rel_path.strip_prefix(dir_prefix) else {
            return false;
        };
        let Some(file_name) = rest.strip_prefix('/') else {
            return false;
        };
        file_name.ends_with(".txt") && !file_name.contains('/')
    } else {
        pattern == rel_path
    }
}

/// Verifies that every `.txt` and `.json` file under `crates/pqvcs-kernel/vectors/` is
/// covered by Section 1.5 of `docs/format-spec/01-encoding.md` and that every
/// listed path or `<dir>/*.txt` glob matches at least one vector file.
fn verify_encoding_vector_table_coverage(
    vector_files: &BTreeSet<String>,
    encoding_md: &str,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let patterns = parse_encoding_vector_table_patterns(encoding_md);
    if patterns.is_empty() {
        errors.push(
            "docs/format-spec/01-encoding.md section 1.5 golden vector table has no file patterns"
                .to_string(),
        );
        return Err(errors);
    }

    let mut matched_files: BTreeSet<&str> = BTreeSet::new();
    for pattern in &patterns {
        let mut matched_any = false;
        for file in vector_files {
            if vector_pattern_matches(pattern, file) {
                matched_any = true;
                matched_files.insert(file.as_str());
            }
        }
        if !matched_any {
            errors.push(format!(
                "docs/format-spec/01-encoding.md section 1.5 pattern `{pattern}` matched zero vector files"
            ));
        }
    }

    for file in vector_files {
        if !matched_files.contains(file.as_str()) {
            errors.push(format!(
                "vector file `{file}` under crates/pqvcs-kernel/vectors/ is not listed in docs/format-spec/01-encoding.md section 1.5"
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[test]
fn all_golden_vector_files_are_documented_in_encoding_spec() {
    let root = repo_root();
    let vector_files = collect_vector_files(&root.join("crates/pqvcs-kernel/vectors"));
    let encoding_md = fs::read_to_string(root.join("docs/format-spec/01-encoding.md")).unwrap();

    if let Err(errors) = verify_encoding_vector_table_coverage(&vector_files, &encoding_md) {
        panic!(
            "format spec coverage check failed for golden vector files:\n- {}",
            errors.join("\n- ")
        );
    }
}

#[test]
fn encoding_vector_table_coverage_rejects_drift() {
    let root = repo_root();
    let vector_files = collect_vector_files(&root.join("crates/pqvcs-kernel/vectors"));
    let encoding_md = fs::read_to_string(root.join("docs/format-spec/01-encoding.md")).unwrap();

    let encoding_without_pack_v3 = encoding_md.replace(", `pack/pack-v3.txt`", "");
    let err = verify_encoding_vector_table_coverage(&vector_files, &encoding_without_pack_v3)
        .unwrap_err();
    assert!(
        err.iter().any(|msg| msg.contains("pack/pack-v3.txt")),
        "expected missing pack/pack-v3.txt error, got: {err:?}"
    );

    let mut files_with_extra = vector_files.clone();
    files_with_extra.insert("pack/pack-v99.txt".to_string());
    let err = verify_encoding_vector_table_coverage(&files_with_extra, &encoding_md).unwrap_err();
    assert!(
        err.iter().any(|msg| msg.contains("pack/pack-v99.txt")),
        "expected unlisted vector file error, got: {err:?}"
    );

    let encoding_with_stale_exact =
        encoding_md.replace("`pack/pack-v3.txt`", "`pack/pack-v3.txt`, `pack/stale.txt`");
    let err = verify_encoding_vector_table_coverage(&vector_files, &encoding_with_stale_exact)
        .unwrap_err();
    assert!(
        err.iter()
            .any(|msg| msg.contains("pack/stale.txt") && msg.contains("zero vector files")),
        "expected stale exact pattern error, got: {err:?}"
    );

    let encoding_with_stale_glob =
        encoding_md.replace("`git/*.txt`", "`git/*.txt`, `stale-dir/*.txt`");
    let err = verify_encoding_vector_table_coverage(&vector_files, &encoding_with_stale_glob)
        .unwrap_err();
    assert!(
        err.iter()
            .any(|msg| msg.contains("stale-dir/*.txt") && msg.contains("zero vector files")),
        "expected stale glob pattern error, got: {err:?}"
    );
}
