#!/usr/bin/env python3
"""Top-level documentation drift checks for `docs/README.md` and `README.md`.

Imported by `scripts/check_cli_docs_coverage.py` (stdlib-only, zero external deps).
Verifies that:
1. `docs/README.md` states the exact visible `ord` command count exposed by `cli.rs`,
2. `README.md` `## Command overview` states the exact visible `ord` command count
   (when a count is stated), and
3. `README.md` does not label any visible `ord` command as hidden from default
   `ord --help`.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DOCS_COMMAND_COUNT_RE = re.compile(
    r"\b(\d+)\s+"
    r"(?:(?:visible|local|top-level|built-in|shipped)\s+)?"
    r"(?:`?ord`?\s+)?"
    r"commands\b",
    re.IGNORECASE,
)

README_COMMAND_OVERVIEW_HEADING_RE = re.compile(
    r"^##\s+Command overview\s*$",
    re.MULTILINE,
)
NEXT_H2_RE = re.compile(r"^##\s+", re.MULTILINE)

HIDDEN_CLAIM_RE = re.compile(
    r"\bhidden\s+(?:from\s+(?:default\s+)?`?ord\s+--help`?|preview\s+commands?|commands?)\b",
    re.IGNORECASE,
)
HIDDEN_NEGATION_RE = re.compile(
    r"\b(?:not|no\s+longer|never)\s+hidden\b",
    re.IGNORECASE,
)
ORD_COMMAND_REF_RE = re.compile(r"`ord\s+([a-z][a-z0-9-]*)(?:\s+[^`]*)?`")


def _iter_blocks(markdown_text: str) -> list[str]:
    """Split Markdown text into blank-line-separated logical blocks outside code fences."""
    blocks: list[str] = []
    current: list[str] = []
    in_fence = False

    for line in markdown_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            if current:
                blocks.append("\n".join(current))
                current = []
            continue
        if in_fence:
            continue
        if not stripped:
            if current:
                blocks.append("\n".join(current))
                current = []
            continue
        current.append(line)

    if current:
        blocks.append("\n".join(current))
    return blocks


def check_docs_readme_command_count(
    docs_readme: Path,
    expected_count: int,
    *,
    doc_label: str = "docs/README.md",
) -> list[str]:
    """Verify `docs/README.md` reports the exact visible `ord` command count."""
    if not docs_readme.is_file():
        return [f"Documentation hub not found: {docs_readme.as_posix()}"]

    text = docs_readme.read_text(encoding="utf-8")
    matches = list(DOCS_COMMAND_COUNT_RE.finditer(text))
    if not matches:
        return [
            f"{doc_label} must state the visible `ord` command count "
            f"(expected {expected_count} visible `ord` commands)."
        ]

    errors: list[str] = []
    for match in matches:
        stated = int(match.group(1))
        if stated != expected_count:
            errors.append(
                f"{doc_label} states {stated} visible `ord` commands, "
                f"but cli.rs exposes {expected_count} visible top-level commands."
            )
    return errors


def check_readme_command_count_and_visibility(
    readme_text: str,
    visible_commands: set[str],
    hidden_commands: set[str],
    *,
    doc_label: str = "README.md",
) -> list[str]:
    """Verify `README.md` command-count overview and hidden-command visibility notes."""
    errors: list[str] = []
    expected_count = len(visible_commands)

    heading = README_COMMAND_OVERVIEW_HEADING_RE.search(readme_text)
    if heading:
        after = readme_text[heading.end() :]
        next_h2 = NEXT_H2_RE.search(after)
        section = after[: next_h2.start()] if next_h2 else after
        for match in DOCS_COMMAND_COUNT_RE.finditer(section):
            stated = int(match.group(1))
            if stated != expected_count:
                errors.append(
                    f"{doc_label} `## Command overview` states {stated} commands, "
                    f"but cli.rs exposes {expected_count} visible top-level commands."
                )

        in_fence = False
        table_lines: list[str] = []
        for line in section.splitlines():
            stripped = line.strip()
            if stripped.startswith(("```", "~~~")):
                in_fence = not in_fence
                continue
            if not in_fence and stripped.startswith("|"):
                table_lines.append(stripped)

        if table_lines:
            overview_commands: set[str] = set()
            for row in table_lines:
                for cmd_match in ORD_COMMAND_REF_RE.finditer(row):
                    overview_commands.add(cmd_match.group(1))
            for cmd in sorted(visible_commands - overview_commands):
                errors.append(
                    f"{doc_label} `## Command overview` table is missing visible "
                    f"command `ord {cmd}`."
                )
            for cmd in sorted(overview_commands - visible_commands):
                if cmd in hidden_commands:
                    errors.append(
                        f"{doc_label} `## Command overview` table must not list hidden "
                        f"preview command `ord {cmd}`."
                    )
                else:
                    errors.append(
                        f"{doc_label} `## Command overview` table lists removed or "
                        f"unknown command `ord {cmd}`."
                    )

    for block in _iter_blocks(readme_text):
        if not HIDDEN_CLAIM_RE.search(block) or HIDDEN_NEGATION_RE.search(block):
            continue
        reported: set[str] = set()
        for cmd_match in ORD_COMMAND_REF_RE.finditer(block):
            cmd = cmd_match.group(1)
            if cmd in visible_commands and cmd not in hidden_commands and cmd not in reported:
                reported.add(cmd)
                errors.append(
                    f"{doc_label} describes visible command `ord {cmd}` as hidden from "
                    f"default `ord --help`, but cli.rs exposes `ord {cmd}` visibly."
                )

    return errors


_RUST_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_RUST_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_JSON_SECTION_HEADING_RE = re.compile(
    r"^###\s+`ordinality\.cli\.v1`\s+envelope\s+commands\s*$",
    re.MULTILINE,
)
_CONFIG_SECTION_HEADING_RE = re.compile(r"^###\s+`ord\s+config\b[^\n]*$", re.MULTILINE)
_NEXT_H3_OR_HIGHER_RE = re.compile(r"^#{1,3}\s+", re.MULTILINE)
_BACKTICK_TOKEN_RE = re.compile(r"`([^`\n]+)`")
_CFG_ATTR_RE = re.compile(r"#\[cfg\([^)]*\)\]")
_REVSETS_HELP_START_RE = re.compile(r'\bconst\s+REVSETS_HELP\s*:\s*&str\s*=\s*"')
_REVSETS_PATH_RE = re.compile(
    r"(?:files\(\s*([^)\s,'\"]+)\s*\)|\b((?:crates|docs|scripts|actions)/[A-Za-z0-9_./-]+))"
)


def _strip_comments(source: str) -> str:
    text = _RUST_BLOCK_COMMENT_RE.sub("", source) if "/*" in source else source
    return _RUST_LINE_COMMENT_RE.sub("", text) if "//" in text else text


def _to_kebab(name: str) -> str:
    step1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", step1).lower()


def _extract_balanced(text: str, open_idx: int, open_ch: str = "{", close_ch: str = "}") -> str:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx]
    return ""


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    paren = bracket = brace = 0
    for ch in text:
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        if ch == sep and paren == 0 and bracket == 0 and brace == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if "".join(buf).strip():
        parts.append("".join(buf))
    return parts


def _extract_section(markdown_text: str, heading_re: re.Pattern[str]) -> str | None:
    match = heading_re.search(markdown_text)
    if not match:
        return None
    after = markdown_text[match.end() :]
    stop = _NEXT_H3_OR_HIGHER_RE.search(after)
    return after[: stop.start()] if stop else after


def _visible_subcommands_for(commands: Mapping[str, Any] | None, cmd: str) -> set[str]:
    if not commands or cmd not in commands:
        return set()
    spec = commands[cmd]
    return {
        sub
        for sub, sspec in getattr(spec, "subcommands", {}).items()
        if not getattr(sspec, "hidden", False) and not getattr(sspec, "is_alias", False)
    }


def _parse_supports_json(
    metadata_text: str,
    commands: Mapping[str, Any] | None = None,
) -> tuple[set[tuple[str, str | None]], dict[str, set[str]], set[str]]:
    """Parse `supports_json` in metadata.rs -> (excluded_pairs, supported_subs_by_cmd, full_true_cmds)."""
    stripped = _strip_comments(metadata_text)
    fn_match = re.search(r"\bfn\s+supports_json\b[^{]*\{", stripped)
    if not fn_match:
        raise ValueError("could not locate `fn supports_json` in metadata.rs")
    fn_body = _extract_balanced(stripped, fn_match.end() - 1)
    match_hdr = re.search(r"\bmatch\s+command\s*\{", fn_body)
    if not match_hdr:
        raise ValueError("could not locate `match command {` in supports_json")
    match_body = _extract_balanced(fn_body, match_hdr.end() - 1)

    excluded: set[tuple[str, str | None]] = set()
    supported_subs: dict[str, set[str]] = {}
    full_true_cmds: set[str] = set()

    for raw_arm in _split_top_level(match_body, ","):
        arm = _CFG_ATTR_RE.sub("", raw_arm).strip()
        if not arm or "=>" not in arm:
            continue
        pat, rhs = arm.split("=>", 1)
        pat, rhs = pat.strip(), rhs.strip()
        if pat == "_":
            continue

        if rhs == "false":
            for cm in re.finditer(r"\bCommand::([A-Z][A-Za-z0-9_]*)\s*\(", pat):
                cmd = _to_kebab(cm.group(1))
                inner = _extract_balanced(pat, cm.end() - 1, "(", ")")
                sub_variants = re.findall(r"\b[A-Z][A-Za-z0-9_]*Command::([A-Z][A-Za-z0-9_]*)", inner)
                if sub_variants:
                    for sv in sub_variants:
                        excluded.add((cmd, _to_kebab(sv)))
                else:
                    excluded.add((cmd, None))
            continue

        if rhs == "true":
            for cm in re.finditer(r"\bCommand::([A-Z][A-Za-z0-9_]*)", pat):
                full_true_cmds.add(_to_kebab(cm.group(1)))
            continue

        cmd_m = re.search(r"\bCommand::([A-Z][A-Za-z0-9_]*)", pat)
        if not cmd_m:
            continue
        cmd = _to_kebab(cmd_m.group(1))

        if rhs.startswith("matches!("):
            inner = _extract_balanced(rhs, rhs.index("("), "(", ")")
            subs = {
                _to_kebab(sv)
                for sv in re.findall(r"[A-Z][A-Za-z0-9_]*Command::([A-Z][A-Za-z0-9_]*)", inner)
            }
            supported_subs.setdefault(cmd, set()).update(subs)
            all_subs = _visible_subcommands_for(commands, cmd)
            for sub in all_subs - subs:
                excluded.add((cmd, sub))
        elif rhs.startswith("match "):
            brace_idx = rhs.find("{")
            if brace_idx == -1:
                continue
            inner_body = _extract_balanced(rhs, brace_idx)
            for sub_arm_raw in _split_top_level(inner_body, ","):
                sub_arm = _CFG_ATTR_RE.sub("", sub_arm_raw).strip()
                if not sub_arm or "=>" not in sub_arm:
                    continue
                spat, srhs = sub_arm.split("=>", 1)
                srhs = srhs.strip()
                variants = [
                    _to_kebab(v)
                    for v in re.findall(r"[A-Z][A-Za-z0-9_]*Command::([A-Z][A-Za-z0-9_]*)", spat)
                ]
                if srhs == "true":
                    supported_subs.setdefault(cmd, set()).update(variants)
                elif srhs == "false":
                    for v in variants:
                        excluded.add((cmd, v))

    return excluded, supported_subs, full_true_cmds


def _parse_ord_tokens(text: str) -> tuple[set[tuple[str, str | None]], str | None]:
    """Extract (cmd, sub_or_none) pairs from backticked `ord ...` tokens."""
    pairs: set[tuple[str, str | None]] = set()
    last_cmd: str | None = None
    for tok in _BACKTICK_TOKEN_RE.findall(text):
        tok = tok.strip()
        if not tok.startswith("ord "):
            continue
        parts = tok.split()
        if len(parts) < 2:
            continue
        cmd = parts[1]
        last_cmd = cmd
        if len(parts) == 2 or parts[2] == "--":
            pairs.add((cmd, None))
            continue
        third = parts[2]
        if third.startswith("<") and third.endswith(">"):
            for sub in third[1:-1].split("|"):
                sub = sub.strip()
                if sub:
                    pairs.add((cmd, sub))
        elif third.startswith("[") and third.endswith("]"):
            sub = third[1:-1].strip()
            if sub:
                pairs.add((cmd, sub))
        elif re.match(r"^[a-z][a-z0-9-]*$", third):
            pairs.add((cmd, third))
        else:
            pairs.add((cmd, None))
    return pairs, last_cmd


def _parse_doc_json_exclusions(
    m2_text: str,
) -> tuple[set[tuple[str, str | None]], dict[str, set[str]], list[str]]:
    """Parse the `--json` exclusion bullet list in `docs/m2/README.md`."""
    section = _extract_section(m2_text, _JSON_SECTION_HEADING_RE)
    if section is None:
        return set(), {}, ["docs/m2/README.md is missing `### `ordinality.cli.v1` envelope commands`."]

    bullets: list[str] = []
    in_list = False
    for line in section.splitlines():
        stripped = line.strip()
        if not in_list:
            if "excluded from `--json`" in stripped:
                in_list = True
            continue
        if stripped.startswith("- "):
            bullets.append(stripped[2:])
        elif bullets and not stripped:
            break

    if not bullets:
        return set(), {}, ["docs/m2/README.md `--json` section is missing the exclusion bullet list."]

    doc_excluded: set[tuple[str, str | None]] = set()
    doc_supported: dict[str, set[str]] = {}

    for bullet in bullets:
        parens = re.findall(r"\(([^()]*)\)", bullet)
        outside = re.sub(r"\([^()]*\)", "", bullet)
        excl_pairs, _ = _parse_ord_tokens(outside)
        doc_excluded.update(excl_pairs)

        for paren in parens:
            if "support" not in paren or "--json" not in paren:
                continue
            sup_pairs, paren_cmd = _parse_ord_tokens(paren)
            for cmd, sub in sup_pairs:
                if sub is not None:
                    doc_supported.setdefault(cmd, set()).add(sub)
            if paren_cmd is not None:
                for tok in _BACKTICK_TOKEN_RE.findall(paren):
                    tok = tok.strip()
                    if re.match(r"^[a-z][a-z0-9-]*$", tok):
                        doc_supported.setdefault(paren_cmd, set()).add(tok)

    return doc_excluded, doc_supported, []


def check_json_exclusions_parity(
    metadata_rs: Path,
    m2_readme: Path,
    *,
    commands: Mapping[str, Any] | None = None,
) -> list[str]:
    """Validate `docs/m2/README.md` `--json` exclusions against `metadata.rs` `supports_json`."""
    errors: list[str] = []
    if not metadata_rs.is_file():
        return [f"CLI metadata source not found: {metadata_rs.as_posix()}"]
    if not m2_readme.is_file():
        return [f"M2 user guide not found: {m2_readme.as_posix()}"]

    expected_excluded, expected_supported, full_true_cmds = _parse_supports_json(
        metadata_rs.read_text(encoding="utf-8"), commands=commands
    )
    doc_excluded, doc_supported, parse_errors = _parse_doc_json_exclusions(
        m2_readme.read_text(encoding="utf-8")
    )
    if parse_errors:
        return parse_errors

    def _fmt(pair: tuple[str, str | None]) -> str:
        return f"ord {pair[0]} {pair[1]}" if pair[1] else f"ord {pair[0]}"

    for pair in sorted(expected_excluded, key=lambda p: (p[0], p[1] or "")):
        if pair not in doc_excluded:
            errors.append(
                f"docs/m2/README.md `--json` exclusion list is missing `{_fmt(pair)}` "
                f"(excluded in metadata.rs `supports_json`)."
            )

    for pair in sorted(doc_excluded, key=lambda p: (p[0], p[1] or "")):
        if pair not in expected_excluded:
            errors.append(
                f"docs/m2/README.md `--json` exclusion list wrongly excludes `{_fmt(pair)}`, "
                f"which supports `--json` in metadata.rs."
            )
        elif pair[0] in full_true_cmds:
            errors.append(
                f"docs/m2/README.md `--json` exclusion list wrongly excludes `{_fmt(pair)}` "
                f"(all `ord {pair[0]}` subcommands support `--json`)."
            )

    for cmd, doc_subs in sorted(doc_supported.items()):
        exp_subs = set(expected_supported.get(cmd, set()))
        if not exp_subs:
            all_subs = _visible_subcommands_for(commands, cmd)
            excl_subs = {sub for c, sub in expected_excluded if c == cmd and sub is not None}
            exp_subs = all_subs - excl_subs
        for sub in sorted(exp_subs):
            if sub not in doc_subs:
                errors.append(
                    f"docs/m2/README.md `--json` supported list for `ord {cmd}` omits `{sub}`."
                )

    return errors


def _parse_config_storage_keys(config_text: str) -> tuple[list[str], set[str], set[str]]:
    """Parse ALL_STORAGE_KEYS, immutable keys, and mutable keys from config.rs."""
    stripped = _strip_comments(config_text)
    arr_m = re.search(
        r"const\s+ALL_STORAGE_KEYS\s*:\s*\[ConfigKey;\s*\d+\]\s*=\s*\[(.*?)\];",
        stripped,
        re.DOTALL,
    )
    if not arr_m:
        raise ValueError("could not locate `ALL_STORAGE_KEYS` in config.rs")
    variants = re.findall(r"ConfigKey::([A-Z][A-Za-z0-9_]*)", arr_m.group(1))

    as_str_m = re.search(r"fn\s+as_str\b[^{]*\{", stripped)
    if not as_str_m:
        raise ValueError("could not locate `ConfigKey::as_str` in config.rs")
    as_str_body = _extract_balanced(stripped, as_str_m.end() - 1)
    variant_to_name = dict(
        re.findall(r'Self::([A-Z][A-Za-z0-9_]*)\s*=>\s*"([a-z0-9_]+)"', as_str_body)
    )

    mut_m = re.search(r"fn\s+is_mutable\b[^{]*\{", stripped)
    if not mut_m:
        raise ValueError("could not locate `ConfigKey::is_mutable` in config.rs")
    mut_body = _extract_balanced(stripped, mut_m.end() - 1)
    mutable_variants = set(re.findall(r"Self::([A-Z][A-Za-z0-9_]*)", mut_body))

    all_keys: list[str] = []
    mutable_keys: set[str] = set()
    immutable_keys: set[str] = set()
    for v in variants:
        name = variant_to_name.get(v)
        if not name:
            continue
        all_keys.append(name)
        if v in mutable_variants:
            mutable_keys.add(name)
        else:
            immutable_keys.add(name)
    return all_keys, immutable_keys, mutable_keys


def _parse_pref_keys(prefs_text: str) -> tuple[list[str], list[str]]:
    """Parse `PrefKey::KNOWN_KEYS` and `AgentProfileField::as_str` values from prefs.rs."""
    stripped = _strip_comments(prefs_text)
    known_m = re.search(r"const\s+KNOWN_KEYS\s*:[^=]*=\s*&\[(.*?)\];", stripped, re.DOTALL)
    if not known_m:
        raise ValueError("could not locate `PrefKey::KNOWN_KEYS` in prefs.rs")
    known_keys = re.findall(r'\(\s*"([a-z0-9_.-]+)"\s*,', known_m.group(1))

    apf_m = re.search(r"impl\s+AgentProfileField\s*\{", stripped)
    profile_fields: list[str] = []
    if apf_m:
        apf_body = _extract_balanced(stripped, apf_m.end() - 1)
        as_str_m = re.search(r"fn\s+as_str\b[^{]*\{", apf_body)
        if as_str_m:
            as_str_body = _extract_balanced(apf_body, as_str_m.end() - 1)
            profile_fields = re.findall(
                r'Self::[A-Z][A-Za-z0-9_]*\s*=>\s*"([a-z0-9_]+)"', as_str_body
            )
    return known_keys, profile_fields


def check_config_and_pref_keys_parity(
    config_rs: Path,
    prefs_rs: Path,
    m2_readme: Path,
) -> list[str]:
    """Validate `ord config` storage and preference key catalogs in `docs/m2/README.md`."""
    errors: list[str] = []
    for label, path in (
        ("config.rs", config_rs),
        ("prefs.rs", prefs_rs),
        ("docs/m2/README.md", m2_readme),
    ):
        if not path.is_file():
            return [f"Expected file not found for config parity check ({label}): {path.as_posix()}"]

    all_storage, immutable_keys, mutable_keys = _parse_config_storage_keys(
        config_rs.read_text(encoding="utf-8")
    )
    known_prefs, profile_fields = _parse_pref_keys(prefs_rs.read_text(encoding="utf-8"))

    section = _extract_section(m2_readme.read_text(encoding="utf-8"), _CONFIG_SECTION_HEADING_RE)
    if section is None:
        return ["docs/m2/README.md is missing the `### `ord config ...`` section."]

    for m in re.finditer(r"\b(\d+)\s+(?:repository\s+storage\s+keys|`\.ord/config`\s+keys)\b", section):
        stated = int(m.group(1))
        if stated != len(all_storage):
            errors.append(
                f"docs/m2/README.md `ord config` states {stated} `.ord/config` keys, "
                f"but config.rs defines {len(all_storage)}."
            )
    for m in re.finditer(r"\b(\d+)\s+mutable\b", section):
        stated = int(m.group(1))
        if stated != len(mutable_keys):
            errors.append(
                f"docs/m2/README.md `ord config` states {stated} mutable keys, "
                f"but config.rs defines {len(mutable_keys)}."
            )
    for m in re.finditer(r"\b(\d+)\s+immutable\b", section):
        stated = int(m.group(1))
        if stated != len(immutable_keys):
            errors.append(
                f"docs/m2/README.md `ord config` states {stated} immutable keys, "
                f"but config.rs defines {len(immutable_keys)}."
            )

    tokens = {t.strip() for t in _BACKTICK_TOKEN_RE.findall(section)}
    for key in all_storage:
        if key not in tokens:
            errors.append(
                f"docs/m2/README.md `ord config` is missing `.ord/config` storage key `{key}`."
            )
    for pref in known_prefs:
        if pref not in tokens:
            errors.append(
                f"docs/m2/README.md `ord config` is missing preference key `{pref}`."
            )
    for dyn in ("alias.<name>", "revset-alias.<name>"):
        if dyn not in tokens:
            errors.append(
                f"docs/m2/README.md `ord config` is missing dynamic preference key `{dyn}`."
            )
    if profile_fields:
        profile_tok = next((t for t in tokens if t.startswith("agent.profile.<name>.")), None)
        if profile_tok is None:
            errors.append(
                "docs/m2/README.md `ord config` is missing `agent.profile.<name>.<...>` preference pattern."
            )
        else:
            documented_fields = set(re.findall(r"[a-z0-9_]+", profile_tok.split("<name>.", 1)[1]))
            for field in profile_fields:
                if field not in documented_fields:
                    errors.append(
                        f"docs/m2/README.md `ord config` `agent.profile.<name>` pattern omits field `{field}`."
                    )

    return errors


def check_revsets_help_paths(help_rs: Path, root: Path) -> list[str]:
    """Verify every repository path cited in `REVSETS_HELP` in `help.rs` exists on disk."""
    if not help_rs.is_file():
        return [f"CLI help source not found: {help_rs.as_posix()}"]

    text = help_rs.read_text(encoding="utf-8")
    start_m = _REVSETS_HELP_START_RE.search(text)
    if not start_m:
        return [f"Could not locate `const REVSETS_HELP` in {help_rs.as_posix()}."]

    pos = start_m.end()
    chars: list[str] = []
    while pos < len(text):
        ch = text[pos]
        if ch == "\\" and pos + 1 < len(text):
            chars.append(text[pos + 1])
            pos += 2
            continue
        if ch == '"':
            break
        chars.append(ch)
        pos += 1
    revsets_body = "".join(chars)

    errors: list[str] = []
    seen: set[str] = set()
    for m in _REVSETS_PATH_RE.finditer(revsets_body):
        rel_path = (m.group(1) or m.group(2) or "").strip()
        if not rel_path or rel_path in seen or rel_path in ("path", "<path>"):
            continue
        seen.add(rel_path)
        if not (root / rel_path).exists():
            errors.append(
                f"REVSETS_HELP in crates/pqvcs-cli/src/cli/help.rs cites non-existent path `{rel_path}`."
            )
    return errors


REVERSE_FLAG_PARITY_COMMANDS: tuple[str, ...] = (
    "doctor", "merge", "agent", "agent promote", "rebase", "next", "prev", "edit", "push", "apply", "op log", "op restore", "undo",
    "verify", "key import", "restore", "squash", "split", "who", "pr check", "pr create", "pr checkout", "diff", "log", "hosted unenroll", "hosted logout", "proof create", "proof verify", "blame", "file annotate", "resolve",
)

try:
    from scripts.cli_docs_hosted_checks import check_agent_workflows_policy_precedence, check_command_section_standalone_flags, scope_subcommand_section
    from scripts.cli_docs_guide_checks import (
        check_agent_base_default, check_agent_exit_status_subcommands, check_agent_promote_drift_merge_docs,
        check_agent_readonly_lock_classification, check_agent_scope_violation_modes, check_agent_workflows_pref_keys,
        check_agent_workflows_shipped_flags, check_context_min_max_bytes, check_diff_exit_codes,
        check_docs_editor_links_parity, check_hosted_diagnostics_docs_parity, check_hosted_guide_subcommands_parity,
        check_log_format_variants, check_m2_global_flags_parity, check_m2_op_subcommands_parity, check_op_log_format_variants,
        check_m3_git_surface_and_push_flags, check_ord_mcp_guide_parity, check_ord_tui_cli_flags, check_ord_tui_keymap_coverage, extract_ord_tui_cli_flags, extract_ord_tui_keymap, resolve_and_check_ord_tui_cli_flags, resolve_and_check_ord_tui_keymap,
    )
except ModuleNotFoundError:
    from cli_docs_hosted_checks import check_agent_workflows_policy_precedence, check_command_section_standalone_flags, scope_subcommand_section  # type: ignore[import-not-found,no-redef]
    from cli_docs_guide_checks import (  # type: ignore[import-not-found,no-redef]
        check_agent_base_default, check_agent_exit_status_subcommands, check_agent_promote_drift_merge_docs,
        check_agent_readonly_lock_classification, check_agent_scope_violation_modes, check_agent_workflows_pref_keys,
        check_agent_workflows_shipped_flags, check_context_min_max_bytes, check_diff_exit_codes,
        check_docs_editor_links_parity, check_hosted_diagnostics_docs_parity, check_hosted_guide_subcommands_parity,
        check_log_format_variants, check_m2_global_flags_parity, check_m2_op_subcommands_parity, check_op_log_format_variants,
        check_m3_git_surface_and_push_flags, check_ord_mcp_guide_parity, check_ord_tui_cli_flags, check_ord_tui_keymap_coverage, extract_ord_tui_cli_flags, extract_ord_tui_keymap, resolve_and_check_ord_tui_cli_flags, resolve_and_check_ord_tui_keymap,
    )


def check_reverse_primary_flags(
    cmd_sections: Mapping[str, list[str]],
    commands: Mapping[str, Any],
    *,
    checked_commands: tuple[str, ...] = REVERSE_FLAG_PARITY_COMMANDS,
) -> list[str]:
    """Verify every primary long flag in `checked_commands` appears in its guide section."""
    errors: list[str] = []
    for cmd in checked_commands:
        parts = cmd.split()
        spec = commands.get(parts[0])
        if spec is None or parts[0] not in cmd_sections:
            continue
        for sub in parts[1:]:
            spec = getattr(spec, "subcommands", {}).get(sub)
            if spec is None:
                break
        if spec is None:
            continue
        section_blob = scope_subcommand_section(cmd, "\n".join(cmd_sections[parts[0]])) if len(parts) > 1 else "\n".join(cmd_sections[parts[0]])
        for flag in getattr(spec, "primary_longs", ()):
            if not re.search(rf"(?<![a-z0-9-]){re.escape(flag)}(?![a-z0-9-])", section_blob):
                errors.append(f"Primary flag `{flag}` for `ord {cmd}` is missing from the `ord {cmd}` user guide documentation.")
    return errors


def check_guide_detail_parity(root: Path, *, commands: Mapping[str, Any] | None = None) -> list[str]:
    """Run detailed guide and built-in help parity checks against CLI Rust sources."""
    errors: list[str] = []
    m2_readme, m3_readme = root / "docs/m2/README.md", root / "docs/m3/README.md"
    agent_workflows_md, prefs_rs = root / "docs/guides/agent-workflows.md", root / "crates/pqvcs-cli-core/src/prefs.rs"
    agent_dir, inspect_cmds = root / "crates/pqvcs-cli-agent/src/commands/agent", root / "crates/pqvcs-cli-inspect/src/commands"
    agent_args_rs = agent_dir / "args.rs"

    errors.extend(check_json_exclusions_parity(root / "crates/pqvcs-cli/src/cli/metadata.rs", m2_readme, commands=commands))
    errors.extend(check_config_and_pref_keys_parity(inspect_cmds / "config/storage.rs", prefs_rs, m2_readme))
    errors.extend(check_revsets_help_paths(root / "crates/pqvcs-cli/src/cli/help.rs", root))
    errors.extend(check_m2_global_flags_parity(root / "crates/pqvcs-cli/src/cli/help/top_level.rs", m2_readme))
    if commands is not None:
        errors.extend(check_agent_exit_status_subcommands(m2_readme, _visible_subcommands_for(commands, "agent")))
        errors.extend(check_m2_op_subcommands_parity(m2_readme, commands))
        errors.extend(check_m3_git_surface_and_push_flags(m3_readme, commands))
        errors.extend(check_agent_workflows_shipped_flags(agent_workflows_md, commands))
        errors.extend(check_hosted_guide_subcommands_parity(root / "docs/guides/proofs-and-hosted.md", m2_readme, root / "crates/pqvcs-cli-hosted/src/hosted.rs", commands))
    errors.extend(check_agent_scope_violation_modes(agent_args_rs, agent_workflows_md))
    errors.extend(check_agent_workflows_pref_keys(prefs_rs, root / "crates/pqvcs-cli-core/src/prefs/agent.rs", agent_workflows_md) + check_agent_workflows_policy_precedence(root / "crates/pqvcs-cli-core/src/agent_policy.rs", root / "crates/pqvcs-cli-core/src/prefs/agent.rs", agent_workflows_md, commands=commands))
    errors.extend(check_ord_mcp_guide_parity(root / "sidecars/ord-mcp/src/main.rs", root / "sidecars/ord-mcp/src/resources.rs", agent_workflows_md) + check_docs_editor_links_parity(root / "docs/index.md", root / "docs/README.md"))
    errors.extend(check_context_min_max_bytes(inspect_cmds / "context.rs", m2_readme) + check_agent_base_default(agent_args_rs, m2_readme))
    errors.extend(check_agent_readonly_lock_classification(m2_readme, agent_dir / "close.rs", agent_dir / "review.rs"))
    errors.extend(check_hosted_diagnostics_docs_parity(inspect_cmds / "doctor/hosted.rs", inspect_cmds / "bugreport/hosted.rs", m2_readme, m3_readme) + check_agent_promote_drift_merge_docs(m2_readme, agent_workflows_md) + check_log_format_variants(inspect_cmds / "log/format.rs", m2_readme) + check_op_log_format_variants(inspect_cmds / "log/format.rs", m2_readme) + check_diff_exit_codes(inspect_cmds / "diff.rs", m2_readme))
    return errors


_USER_GUIDE_REL_PATHS: frozenset[str] = frozenset({
    "docs/m2/README.md", "docs/m3/README.md", "docs/guides/agent-workflows.md",
    "docs/guides/integration-and-conflicts.md", "docs/guides/proofs-and-hosted.md",
})
_EXTRA_CLI_DOC_REL_PATHS: frozenset[str] = frozenset({"AGENTS.md", "deploy/appliance/README.md", "deploy/helm/ordinality-appliance/README.md", "editors/vscode/README.md", "editors/neovim/README.md"})
_FULL_SCOPE_SCRIPTS: frozenset[str] = frozenset({
    "scripts/check-cli-docs-coverage.py", "scripts/check_cli_docs_coverage.py",
    "scripts/cli_docs_parity.py", "scripts/cli_docs_drift.py",
    "scripts/cli_docs_guide_checks.py", "scripts/cli_docs_hosted_checks.py",
})


@dataclass(frozen=True)
class CliDocsCheckScope:
    load_ord_full: bool = True
    load_ord_top_level: bool = True
    check_guides: bool = True
    check_extra_docs: tuple[str, ...] | None = None
    check_readme: bool = True
    check_cmd_ref: bool = True
    check_docs_readme: bool = True
    check_pqvcs_sign: bool = True
    check_actions: bool = True
    check_guide_detail: bool = True
    check_ord_tui: bool = True


def plan_cli_docs_scope(changed_files: Sequence[str] | None) -> CliDocsCheckScope:
    """Compute minimal CLI-docs validation scope for a set of changed repo-relative paths."""
    if not changed_files:
        return CliDocsCheckScope()

    load_ord_full = load_ord_top_level = check_guides = check_all_extra_docs = False
    check_readme = check_cmd_ref = check_docs_readme = check_pqvcs_sign = False
    check_actions = check_guide_detail = check_ord_tui = matched_any = False
    extra_docs_set: set[str] = set()

    for raw in changed_files:
        p = raw.strip().replace("\\", "/")
        while p.startswith("./"):
            p = p[2:]
        if not p:
            continue
        if p in _FULL_SCOPE_SCRIPTS or p.startswith(".github/workflows/"):
            return CliDocsCheckScope()
        if (p.startswith("crates/pqvcs-cli/src/") or (p.startswith("crates/pqvcs-cli-") and "/src/" in p)):
            matched_any = True
            load_ord_full = load_ord_top_level = True
            check_guides = check_all_extra_docs = check_readme = check_cmd_ref = True
            check_docs_readme = check_guide_detail = True
        elif p.startswith(("crates/pqvcs-sign/src/", "crates/pqvcs-sign-cli-schema/src/")) or p == "docs/onramp/README.md":
            matched_any = True
            check_pqvcs_sign = True
        elif p in ("sidecars/ord-tui/src/cli.rs", "sidecars/ord-tui/src/keymap.rs", "sidecars/ord-tui/src/keymap_meta.rs", "sidecars/ord-tui/README.md"):
            matched_any = True
            check_ord_tui = True
        elif p.startswith("actions/") and p.endswith(("/README.md", "/action.yml", "/action.yaml")):
            matched_any = True
            check_actions = True
            if p.endswith("/README.md"):
                load_ord_top_level = True
                check_readme = True
        elif p == "README.md":
            matched_any = True
            load_ord_top_level = True
            check_readme = True
        elif p in ("docs/README.md", "docs/index.md"):
            matched_any = True
            load_ord_top_level = True
            check_docs_readme = True
        elif p == "docs/reference/cli-commands.md":
            matched_any = True
            load_ord_full = load_ord_top_level = True
            check_cmd_ref = True
        elif p.startswith("sidecars/ord-mcp/src/"):
            matched_any = True
            load_ord_full = load_ord_top_level = True
            check_guide_detail = True
        elif p in _USER_GUIDE_REL_PATHS:
            matched_any = True
            load_ord_full = load_ord_top_level = True
            check_guides = check_guide_detail = True
        elif p in _EXTRA_CLI_DOC_REL_PATHS:
            matched_any = True
            load_ord_full = load_ord_top_level = True
            extra_docs_set.add(p)

    if not matched_any:
        return CliDocsCheckScope()

    extra_docs: tuple[str, ...] | None = None if check_all_extra_docs else tuple(sorted(extra_docs_set))
    return CliDocsCheckScope(
        load_ord_full=load_ord_full, load_ord_top_level=load_ord_top_level,
        check_guides=check_guides, check_extra_docs=extra_docs,
        check_readme=check_readme, check_cmd_ref=check_cmd_ref,
        check_docs_readme=check_docs_readme, check_pqvcs_sign=check_pqvcs_sign,
        check_actions=check_actions, check_guide_detail=check_guide_detail,
        check_ord_tui=check_ord_tui,
    )


ACTION_TABLE_ROW_RE = re.compile(r"^\|\s*`([a-z][a-z0-9-]*)`\s*\|", re.MULTILINE)
YAML_SECTION_RE = re.compile(r"^([A-Za-z0-9_-]+):\s*(?:#.*)?$")
YAML_ITEM_RE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$")
ACTION_PARITY_NAMES: tuple[str, ...] = ("sign", "verify-proof", "verify-provenance")


def extract_markdown_section_by_heading(
    text: str, heading_re: re.Pattern[str], level: int
) -> str | None:
    match = heading_re.search(text)
    if not match:
        return None
    after = text[match.end() :]
    stop = re.compile(rf"^#{{1,{level}}}\s+", re.MULTILINE).search(after)
    return after[: stop.start()] if stop else after


def extract_action_yaml_io(action_yml_text: str) -> tuple[list[str], list[str]]:
    """Extract top-level input and output names from a GitHub Action action.yml."""
    inputs: list[str] = []
    outputs: list[str] = []
    section: str | None = None
    for line in action_yml_text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        top_match = YAML_SECTION_RE.match(line)
        if top_match:
            key = top_match.group(1)
            section = key if key in ("inputs", "outputs") else None
            continue
        if section is not None:
            item_match = YAML_ITEM_RE.match(line)
            if item_match:
                (inputs if section == "inputs" else outputs).append(item_match.group(1))
    return inputs, outputs


def extract_action_readme_io(readme_text: str) -> tuple[list[str], list[str]]:
    """Extract documented input and output names from an Action README.md."""
    inputs_section = extract_markdown_section_by_heading(readme_text, re.compile(r"^##\s+Inputs\s*$", re.MULTILINE), level=2) or ""
    outputs_section = extract_markdown_section_by_heading(readme_text, re.compile(r"^##\s+Outputs\s*$", re.MULTILINE), level=2) or ""
    return ACTION_TABLE_ROW_RE.findall(inputs_section), ACTION_TABLE_ROW_RE.findall(outputs_section)
