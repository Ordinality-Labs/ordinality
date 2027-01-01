#!/usr/bin/env python3
"""Shared static CLI and JSON contract verifier for `site/` and `docs/prototypes/`.

Validates:
  1. `ord` CLI invocations across `site/` and `docs/prototypes/` against the
     parsed Rust clap schema (`crates/pqvcs-cli/src/cli.rs` and `crates/pqvcs-cli*/src`).
  2. Bare commands missing required flags/positionals (unless `-h` / `--help`).
  3. Full concatenated JS strings and template literals (including trailing
     flags and `# hunk` comment substitutes on `ord resolve`).
  4. Imperative JS handler flag checks (`args.indexOf('--...')`,
     `startsWith('--...')`, `includes('--...')`, `=== '--...'`).
  5. Runtime constraints (`ord proof verify` requires `--trust-anchors` or
     `--repo`; `ord undo --run --json` requires `--yes` unless `--dry-run`),
     unconditionally hidden commands (`#[command(hide = true)]`, e.g. `ord sparse`),
     and `--json` support (`crates/pqvcs-cli/src/cli/metadata.rs`).
  6. Simulated JSON envelopes (`ordinality.cli.v1`), inner proof schema tags,
     and wire-constant parity (`PCC_MAX_BYTES`).
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
from pathlib import Path
import re
import shlex
import sys

try:
    from scripts.cli_contract_json import (
        JsonContract,
        audit_json_and_wire_contracts,
        command_supports_json,
        load_json_contract,
    )
    from scripts.cli_contract_schema import (
        CLI_COMMAND_DIRS,
        CLI_RS,
        REPO_ROOT,
        CommandSpec,
        extract_brace_block,
        load_ord_cli_schema,
    )
except ModuleNotFoundError:
    from cli_contract_json import (  # type: ignore[import-not-found,no-redef]
        JsonContract,
        audit_json_and_wire_contracts,
        command_supports_json,
        load_json_contract,
    )
    from cli_contract_schema import (  # type: ignore[import-not-found,no-redef]
        CLI_COMMAND_DIRS,
        CLI_RS,
        REPO_ROOT,
        CommandSpec,
        extract_brace_block,
        load_ord_cli_schema,
    )

SITE_DIR = REPO_ROOT / "site"
PROTOTYPE_DIR = REPO_ROOT / "docs" / "prototypes"
SCAN_EXTENSIONS = (".html", ".js", ".md")

_NON_COMMAND_ORD_SECOND_TOKENS = frozenset({
    "is", "are", "was", "were", "will", "can", "could", "does", "do", "has", "have",
    "in", "on", "to", "for", "with", "and", "or", "the", "a", "an", "of", "at", "by", "from",
    "binary", "cli", "command", "commands", "verb", "verbs", "workflow", "workflows",
    "prototype", "prototypes", "repository", "repositories", "repo", "operation", "operations",
    "output", "outputs", "snapshot", "snapshots", "working", "local", "proofs", "receipt",
    "change", "changes", "tree", "graph", "bridge", "colocation", "colocated", "syntax",
    "unknown-cmd", "signers", "runs", "history", "metadata", "policy", "placeholder",
})
_PROSE_ORD_STOP_RE = re.compile(
    r"\s+(?:or|and|to|for|with|from|into|below|above|in|on|at|as|if|when|while|before|after|"
    r"without|instead|then|that|which|completed|finished|succeeded|failed|"
    r"output|command|commands|Resolve|to\s+clear|does\s+not\s+support)\b"
    r"|\s+[\u2014(]|\s+--\s+|`|[.,;:?!)]+(?:\s|$)"
)
_DYNAMIC_SUBCMD_PARENTS = frozenset({
    "agent", "branch", "config", "file", "git", "hosted", "key", "op", "pr",
    "proof", "rehearse", "shelve", "stash", "tag", "workspace",
})


def _expand_help_brackets(cmd: str) -> list[str]:
    variants = [cmd]
    while True:
        nxt: list[str] = []
        changed = False
        for variant in variants:
            bm = re.search(r"\[([^\[\]]+)\]|\(([^()]*\|[^()]*)\)", variant)
            if not bm:
                nxt.append(variant)
                continue
            changed = True
            inner = bm.group(1) if bm.group(1) is not None else bm.group(2)
            parts = [p.strip() for p in inner.split("|") if p.strip()]
            choices = parts if len(parts) > 1 and any(p.startswith(("-", "<")) for p in parts[1:]) else parts[:1] or [""]
            nxt.extend(variant[: bm.start()] + c + variant[bm.end() :] for c in choices)
        variants = nxt
        if not changed:
            return variants


def _unescape_js(raw: str) -> str:
    out: list[str] = []
    idx = 0
    length = len(raw)
    while idx < length:
        ch = raw[idx]
        if ch == "\\" and idx + 1 < length:
            nxt = raw[idx + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            elif nxt in ("'", '"', "`", "\\"):
                out.append(nxt)
            else:
                out.append("\\")
                out.append(nxt)
            idx += 2
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _read_js_string_literal(text: str, start: int) -> tuple[str, int] | None:
    quote = text[start]
    if quote not in ("'", '"', "`"):
        return None
    idx = start + 1
    n = len(text)
    buf: list[str] = []
    while idx < n:
        ch = text[idx]
        if ch == "\\" and idx + 1 < n:
            buf.append(ch)
            buf.append(text[idx + 1])
            idx += 2
            continue
        if ch == quote:
            return _unescape_js("".join(buf)), idx + 1
        if ch == "\n" and quote != "`":
            return None
        buf.append(ch)
        idx += 1
    return None


def _skip_js_regex(text: str, pos: int) -> int | None:
    """If `text[pos]` starts a JS regex literal `/.../`, return index after flags; else None."""
    n = len(text)
    if pos >= n or text[pos] != "/" or (pos + 1 < n and text[pos + 1] in ("/", "*")):
        return None
    prev = pos - 1
    while prev >= 0 and text[prev] in " \t\r\n":
        prev -= 1
    prev_ch = text[prev] if prev >= 0 else ""
    if prev_ch not in ("", "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";") and text[max(0, prev - 5) : prev + 1] != "return":
        return None
    r_pos = pos + 1
    in_class = False
    while r_pos < n and text[r_pos] != "\n":
        rc = text[r_pos]
        if rc == "\\" and r_pos + 1 < n:
            r_pos += 2
            continue
        if rc == "[":
            in_class = True
        elif rc == "]":
            in_class = False
        elif rc == "/" and not in_class:
            r_pos += 1
            while r_pos < n and text[r_pos].isalpha():
                r_pos += 1
            return r_pos
        r_pos += 1
    return None


def _parse_js_concat_chain(text: str, start: int) -> tuple[str, int, bool]:
    """Parse a full JS `+`-concatenated string expression starting at a string literal."""
    first = _read_js_string_literal(text, start)
    if first is None:
        return "", start, False
    parts: list[str] = [first[0]]
    pos = first[1]
    n = len(text)
    had_concat = False

    while pos < n:
        ws_end = pos
        while ws_end < n and text[ws_end] in " \t\r\n":
            ws_end += 1
        if ws_end >= n or text[ws_end] != "+":
            break
        if ws_end + 1 < n and text[ws_end + 1] == "+":
            break
        had_concat = True
        rhs = ws_end + 1
        while rhs < n and text[rhs] in " \t\r\n":
            rhs += 1
        if rhs >= n:
            break
        if text[rhs] in ("'", '"', "`"):
            lit = _read_js_string_literal(text, rhs)
            if lit is None:
                break
            parts.append(lit[0])
            pos = lit[1]
        else:
            paren = 0
            bracket = 0
            brace = 0
            in_q: str | None = None
            expr_end = rhs
            while expr_end < n:
                ch = text[expr_end]
                if in_q:
                    if ch == "\\" and expr_end + 1 < n:
                        expr_end += 2
                        continue
                    if ch == in_q:
                        in_q = None
                    expr_end += 1
                    continue
                if ch == "/":
                    reg_end = _skip_js_regex(text, expr_end)
                    if reg_end is not None:
                        expr_end = reg_end
                        continue
                if ch in ("'", '"', "`"):
                    in_q = ch
                elif ch == "(":
                    paren += 1
                elif ch == ")":
                    if paren == 0:
                        break
                    paren -= 1
                elif ch == "[":
                    bracket += 1
                elif ch == "]":
                    if bracket == 0:
                        break
                    bracket -= 1
                elif ch == "{":
                    brace += 1
                elif ch == "}":
                    if brace == 0:
                        break
                    brace -= 1
                elif paren == 0 and bracket == 0 and brace == 0 and ch in "+,;:\n":
                    if ch == "\n":
                        nxt = expr_end + 1
                        while nxt < n and text[nxt] in " \t\r\n":
                            nxt += 1
                        if nxt < n and text[nxt] in "+.":
                            expr_end += 1
                            continue
                    break
                expr_end += 1
            prev_text = parts[-1] if parts else ""
            # Only emit PLACEHOLDER when preceded by a value separator (space, /, =, quotes);
            # omit optional-flag suffix expressions glued right onto a token (e.g. `'ord agent policy' + flag`).
            if not prev_text or prev_text[-1] in " \t\n/=\"'":
                parts.append("PLACEHOLDER")
            pos = expr_end
    return "".join(parts), pos, had_concat


_HTML_TAG_RE = re.compile(r"</?(?:div|p|pre|li|tr|td|th|ul|ol|span|code|button|a|br|strong|em|small|h[1-6]|section|article|header|footer|nav|main|label|input|select|option|form|table|thead|tbody|svg)\b", re.IGNORECASE)


def _strip_html_to_lines(raw: str) -> str:
    decoded = re.sub(r"</(?:div|p|pre|li|tr|button|span|code|td|th)>|<br\s*/?>", "\n", raw, flags=re.IGNORECASE)
    return re.sub(r"<[^>]+>", "", decoded)


def extract_ord_commands_from_text(path: Path, text: str) -> list[tuple[int, str]]:
    """Extract `ord ...` CLI invocations from HTML, JS, or Markdown files."""
    ext = path.suffix.lower()
    extracted: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()

    def record(line_no: int, raw: str, *, preserve_resolve_hunk_comment: bool = False) -> None:
        cleaned = raw.strip()
        cleaned = re.sub(r"^\$\s*", "", cleaned)
        cleaned = cleaned.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"')
        cleaned = re.sub(r"\$\{[^}]+\}", "PLACEHOLDER", cleaned)
        for segment in re.split(r"\s*(?:&&|;|\|)\s*", cleaned):
            seg_raw = segment.strip()
            if (
                preserve_resolve_hunk_comment
                and re.match(r"^ord\s+resolve\b", seg_raw)
                and re.search(r"\s+#\s*(?:combined\s+)?hunk\b", seg_raw)
            ):
                seg = seg_raw
            else:
                seg = re.sub(r"\s+#.*$", "", seg_raw).strip()
            if not re.match(r"^ord\s+", seg):
                continue
            seg = seg.rstrip(".,;:)").strip()
            if seg.endswith("'") and seg.count("'") % 2 == 1:
                seg = seg[:-1].strip()
            if seg.endswith('"') and seg.count('"') % 2 == 1:
                seg = seg[:-1].strip()
            parts = seg.split()
            if len(parts) < 2:
                continue
            second = parts[1].lower()
            if second in _NON_COMMAND_ORD_SECOND_TOKENS:
                continue
            if re.search(r"\bexited\s+\d+\b", seg):
                continue
            if second.startswith(("<", "...")) or re.match(r"^\d+\.\d+", second):
                continue
            key = (line_no, seg)
            if key not in seen:
                seen.add(key)
                extracted.append(key)

    if ext == ".html":
        for m in re.finditer(r"""data-(?:(?:ord-|quick-)?(?:cmd|command)|example)\s*=\s*(["'])([^"']+)\1""", text):
            line_no = text.count("\n", 0, m.start()) + 1
            record(line_no, m.group(2))
        for m in re.finditer(r"""\bplaceholder\s*=\s*(["'])([^"']+)\1""", text, flags=re.IGNORECASE):
            line_no = text.count("\n", 0, m.start()) + 1
            for frag in re.split(r"[,()]+", m.group(2)):
                cleaned_frag = re.sub(r"^(?:e\.g\.|for\s+example:?)\s*", "", frag.strip(), flags=re.IGNORECASE)
                cleaned_frag = re.sub(r"\.\.\.$", "", cleaned_frag).strip()
                if re.match(r"^(?:\$\s*)?ord\s+", cleaned_frag):
                    record(line_no, cleaned_frag)
        for m in re.finditer(r"<(code|pre)\b[^>]*>(.*?)</\1>", text, flags=re.DOTALL | re.IGNORECASE):
            base_line = text.count("\n", 0, m.start()) + 1
            inner = re.sub(r"<[^>]+>", "", m.group(2))
            for offset, line in enumerate(inner.splitlines()):
                stripped = line.strip()
                if re.match(r"^(?:\$\s*)?ord\s+", stripped):
                    record(base_line + offset, stripped)
        for m in re.finditer(
            r"""<(?:span|div)\b[^>]*\bclass\s*=\s*(["'])[^"']*\b(?:code-chip|cli-cmd)\b[^"']*\1[^>]*>(.*?)</(?:span|div)>""",
            text,
            flags=re.DOTALL | re.IGNORECASE,
        ):
            base_line = text.count("\n", 0, m.start()) + 1
            inner = re.sub(r"<[^>]+>", "", m.group(2)).strip()
            if re.match(r"^(?:\$\s*)?ord\s+", inner):
                record(base_line, inner)
        js_lit_re = re.compile(r"""'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\]|\\.)*)`""")
        for sm in re.finditer(r"<script\b[^>]*>(.*?)</script>", text, flags=re.DOTALL | re.IGNORECASE):
            script_base = text.count("\n", 0, sm.start()) + 1
            script_body = sm.group(1)
            for lm in js_lit_re.finditer(script_body):
                raw_lit = lm.group(1) if lm.group(1) is not None else (lm.group(2) if lm.group(2) is not None else lm.group(3))
                if not raw_lit or "ord " not in raw_lit:
                    continue
                lit_line = script_base + script_body.count("\n", 0, lm.start())
                decoded = _unescape_js(raw_lit)
                if "<" in decoded and ">" in decoded:
                    decoded = _strip_html_to_lines(decoded)
                for offset, sub_line in enumerate(decoded.splitlines()):
                    stripped = sub_line.strip()
                    if re.match(r"^(?:\$\s*)?ord\s+", stripped) or re.search(r"(?:&&|;)\s*ord\s+", stripped):
                        record(lit_line + (offset if "\n" in raw_lit else 0), stripped)

    elif ext == ".js":
        idx = 0
        n = len(text)
        while idx < n:
            ch = text[idx]
            if ch == "/" and idx + 1 < n and text[idx + 1] == "/":
                nl = text.find("\n", idx)
                idx = n if nl == -1 else nl + 1
                continue
            if ch == "/" and idx + 1 < n and text[idx + 1] == "*":
                end_c = text.find("*/", idx + 2)
                idx = n if end_c == -1 else end_c + 2
                continue
            if ch == "/":
                reg_end = _skip_js_regex(text, idx)
                if reg_end is not None:
                    idx = reg_end
                    continue
            if ch not in ("'", '"', "`"):
                idx += 1
                continue
            lit_start = idx
            line_no = text.count("\n", 0, lit_start) + 1
            assembled, end_idx, had_concat = _parse_js_concat_chain(text, lit_start)
            if end_idx <= lit_start:
                idx += 1
                continue
            idx = end_idx
            if not assembled or "ord " not in assembled:
                continue

            before = text[max(0, lit_start - 30) : lit_start].rstrip()
            stripped_lit = assembled.strip()
            if re.match(r"^(?:\$\s*)?ord\s+", stripped_lit):
                candidate = _strip_html_to_lines(assembled) if _HTML_TAG_RE.search(assembled) else assembled
                tokens_so_far = re.sub(r"^\$\s*", "", candidate.strip()).split()
                if (
                    had_concat
                    and len(tokens_so_far) >= 3
                    and tokens_so_far[1] in _DYNAMIC_SUBCMD_PARENTS
                    and tokens_so_far[2] == "PLACEHOLDER"
                ):
                    continue
                if candidate.endswith(" ") and len(tokens_so_far) == 2 and tokens_so_far[1] in _DYNAMIC_SUBCMD_PARENTS:
                    continue
                if before.endswith("indexOf(") or before.endswith("startsWith("):
                    if candidate.endswith(" ") and tokens_so_far and tokens_so_far[-1].startswith("-"):
                        candidate = candidate + "PLACEHOLDER"
                    elif len(tokens_so_far) == 2 and tokens_so_far[1] in _DYNAMIC_SUBCMD_PARENTS:
                        continue
                for offset, sub_line in enumerate(candidate.splitlines()):
                    sub_s = sub_line.strip()
                    if re.match(r"^(?:\$\s*)?ord\s+", sub_s):
                        record(line_no + offset, sub_s, preserve_resolve_hunk_comment=True)
            elif re.search(r"(?:commands|try|executed|usage)\s*:\s*(?:\$\s*)?ord\s+|\s\|\s+ord\s+", assembled, flags=re.IGNORECASE):
                first_line = assembled.splitlines()[0]
                for part in re.split(r"\s+\|\s+(?=ord\s+)|,\s+(?=ord\s+)", first_line):
                    om = re.search(r"\bord\s+.+$", part)
                    if om:
                        seg = re.sub(r"\s*\([^)]*\)\s*$", "", om.group(0)).strip()
                        for expanded in _expand_help_brackets(seg):
                            record(line_no, expanded)
            else:
                clean_lit = _strip_html_to_lines(assembled) if _HTML_TAG_RE.search(assembled) else assembled
                for sub_line in clean_lit.splitlines():
                    for pm in re.finditer(r"(?<![A-Za-z0-9_.-])(?:\$\s*)?(ord\s+[a-z][a-z0-9-]*[^\n]*)", sub_line):
                        frag = pm.group(1)
                        q = sub_line[pm.start() - 1] if pm.start() > 0 and sub_line[pm.start() - 1] in "'\"`" else ""
                        frag = frag[: frag.index(q)] if q and q in frag else frag
                        stop = _PROSE_ORD_STOP_RE.search(frag)
                        frag = frag[: stop.start()] if stop else frag
                        if re.match(r"""^[`'"]?\s+does\s+not\s+support\b""", sub_line[pm.start(1) + len(frag) :]):
                            continue
                        frag = frag.strip()
                        if frag and "[" not in frag:
                            record(line_no, frag)

    elif ext == ".md":
        in_fence = False
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                if re.match(r"^(?:\$\s*)?ord\s+", stripped):
                    record(line_no, stripped)
            else:
                for bm in re.finditer(r"`([^`\n]+)`", line):
                    inner = bm.group(1).strip()
                    if re.match(r"^(?:\$\s*)?ord\s+", inner):
                        record(line_no, inner)

    return extracted


_HANDLER_CMD_BLOCK_RE = re.compile(r"""if\s*\(\s*cmdHead\s*===\s*(['"])([a-z][a-z0-9-]*)\1\s*\)\s*\{""")
_IMPERATIVE_FLAG_RE = re.compile(
    r"""(?:\.(?:indexOf|startsWith|includes)\s*\(\s*|===\s*|==\s*)(['"])(--[a-z][a-z0-9-]*|-[a-zA-Z])(?:=)?\1"""
)


def extract_imperative_handler_flags(text: str) -> list[tuple[int, str, str]]:
    """Extract (line_no, cmd_name, flag) from JS imperative command handlers."""
    hits: list[tuple[int, str, str]] = []
    seen: set[tuple[int, str, str]] = set()
    for bm in _HANDLER_CMD_BLOCK_RE.finditer(text):
        cmd_name = bm.group(2)
        brace_idx = bm.end() - 1
        body = extract_brace_block(text, brace_idx)
        if not body:
            continue
        body_start = brace_idx + 1
        for fm in _IMPERATIVE_FLAG_RE.finditer(body):
            if re.search(r"\bunknownFlag\s*$", body[max(0, fm.start() - 32) : fm.start()]):
                continue
            key = (text.count("\n", 0, body_start + fm.start()) + 1, cmd_name, fm.group(2))
            if key not in seen:
                seen.add(key)
                hits.append(key)
    return hits


def _is_warranted_proof_target(positionals: list[str], *, warranted: bool = False) -> bool:
    if warranted:
        return True
    return any(
        re.search(r"(?:warrant|agent|\.acw\b)", pos, re.IGNORECASE)
        for pos in positionals
    )


def validate_ord_command(
    command: str,
    global_flags: dict[str, bool],
    commands: dict[str, CommandSpec],
    json_contract: JsonContract | None = None,
    reject_hidden: bool = True,
    warranted: bool = False,
) -> str | None:
    """Validate a single `ord ...` invocation against the parsed CLI schema and runtime rules."""
    if re.match(r"^ord\s+resolve\b", command) and re.search(r"\s+#\s*(?:combined\s+)?hunk\b", command):
        return (
            f"shell comment `# hunk` used instead of `--hunk <N>` on `ord resolve` in `{command}`"
        )

    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()

    if not tokens or tokens[0] != "ord":
        return None
    args = tokens[1:]
    if not args:
        return None

    global_seen: set[str] = set()
    idx = 0
    while idx < len(args) and args[idx].startswith("-"):
        tok = args[idx]
        if tok in ("-h", "--help", "-V", "--version"):
            return None
        flag_name = tok.split("=", 1)[0]
        if flag_name not in global_flags:
            return f"unknown global flag `{flag_name}` in `{command}`"
        global_seen.add(flag_name)
        takes_value = global_flags[flag_name]
        if takes_value and "=" not in tok:
            if idx + 1 >= len(args):
                return f"global flag `{flag_name}` requires a value in `{command}`"
            idx += 2
        else:
            idx += 1

    if idx >= len(args):
        return None

    sub_name = args[idx]
    if sub_name not in commands:
        return f"unknown `ord` subcommand `{sub_name}` in `{command}`"
    spec = commands[sub_name]
    if reject_hidden and spec.hidden:
        return f"hidden `ord` subcommand `{sub_name}` (`#[command(hide = true)]`) in `{command}`"
    cmd_path = [sub_name]
    idx += 1

    while spec.subcommands and idx < len(args) and not args[idx].startswith("-"):
        child_name = args[idx]
        if child_name not in spec.subcommands:
            if spec.has_positional:
                break
            return f"unknown `{' '.join(cmd_path)}` subcommand `{child_name}` in `{command}`"
        spec = spec.subcommands[child_name]
        if reject_hidden and spec.hidden:
            return f"hidden `{' '.join(cmd_path)}` subcommand `{child_name}` in `{command}`"
        cmd_path.append(child_name)
        idx += 1

    if spec.subcommands and not spec.flags and not spec.has_positional:
        if idx < len(args) and args[idx] not in ("-h", "--help"):
            return f"missing `{' '.join(cmd_path)}` subcommand before `{args[idx]}` in `{command}`"
        if idx >= len(args):
            return f"missing required subcommand for `ord {' '.join(cmd_path)}` in `{command}`"

    allowed_flags = dict(global_flags)
    allowed_flags.update(spec.flags)
    seen_flags: set[str] = set(global_seen)
    positionals: list[str] = []

    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            positionals.extend(args[idx + 1 :])
            break
        if tok.startswith("--"):
            flag_name = tok.split("=", 1)[0]
            if flag_name not in allowed_flags:
                return f"unknown flag `{flag_name}` for `ord {' '.join(cmd_path)}` in `{command}`"
            seen_flags.add(flag_name)
            takes_value = allowed_flags[flag_name]
            if takes_value and "=" not in tok:
                if idx + 1 >= len(args) or args[idx + 1] == "--":
                    return f"flag `{flag_name}` requires a value in `{command}`"
                idx += 2
            else:
                idx += 1
        elif tok.startswith("-") and len(tok) > 1:
            flag_name = tok[:2]
            if flag_name not in allowed_flags:
                return f"unknown short flag `{flag_name}` for `ord {' '.join(cmd_path)}` in `{command}`"
            seen_flags.add(flag_name)
            takes_value = allowed_flags[flag_name]
            if takes_value and len(tok) == 2:
                if idx + 1 >= len(args) or args[idx + 1] == "--":
                    return f"flag `{flag_name}` requires a value in `{command}`"
                idx += 2
            else:
                idx += 1
        else:
            if spec.subcommands and tok in spec.subcommands:
                spec = spec.subcommands[tok]
                if reject_hidden and spec.hidden:
                    return f"hidden `{' '.join(cmd_path)}` subcommand `{tok}` in `{command}`"
                cmd_path.append(tok)
                allowed_flags = dict(global_flags)
                allowed_flags.update(spec.flags)
                idx += 1
                continue
            if not spec.has_positional:
                return f"unexpected positional argument `{tok}` for `ord {' '.join(cmd_path)}` in `{command}`"
            positionals.append(tok)
            idx += 1

    if "-h" in seen_flags or "--help" in seen_flags:
        return None

    if positionals and spec.positional_requires and spec.positional_requires not in seen_flags:
        return (
            f"positional argument `{positionals[0]}` for `ord {' '.join(cmd_path)}` requires "
            f"`{spec.positional_requires}` in `{command}`"
        )

    for req_group in spec.required_flags:
        if not (req_group & seen_flags):
            flag_label = sorted(req_group)[0]
            return f"missing required flag `{flag_label}` for `ord {' '.join(cmd_path)}` in `{command}`"

    if spec.requires_positional and not positionals:
        return f"missing required positional argument for `ord {' '.join(cmd_path)}` in `{command}`"

    path_tuple = tuple(cmd_path)
    if path_tuple == ("proof", "verify"):
        if "--trust-anchors" not in seen_flags and "--repo" not in seen_flags:
            return (
                f"runtime constraint: `ord proof verify` requires `--trust-anchors <PATH>` or `--repo <PATH>` in `{command}`"
            )
        if _is_warranted_proof_target(positionals, warranted=warranted) and "--evaluation-time" not in seen_flags:
            return (
                f"runtime constraint: warranted `ord proof verify` requires `--evaluation-time <UNIX_SECONDS>` in `{command}`"
            )
    elif path_tuple == ("proof", "create"):
        if warranted and "--warrant" not in seen_flags:
            return (
                f"runtime constraint: warranted `ord proof create` requires `--warrant <PATH>` in `{command}`"
            )
    elif path_tuple == ("undo",):
        if "--run" in seen_flags and "--json" in seen_flags and "--dry-run" not in seen_flags and "-n" not in seen_flags:
            if "--yes" not in seen_flags and "-y" not in seen_flags:
                return (
                    f"runtime constraint: `ord undo --run --json` requires `--yes` (or `--dry-run`) in `{command}`"
                )

    if json_contract is not None and "--json" in seen_flags:
        if not command_supports_json(path_tuple, seen_flags, json_contract):
            return (
                f"`ord {' '.join(cmd_path)}` does not support `--json` (per crates/pqvcs-cli/src/cli/metadata.rs) in `{command}`"
            )

    return None


def collect_target_files(target_dir: Path, extensions: tuple[str, ...] = SCAN_EXTENSIONS) -> list[Path]:
    if not target_dir.is_dir():
        return []
    files: list[Path] = []
    for path in sorted(target_dir.rglob("*"), key=lambda p: p.relative_to(target_dir).as_posix()):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(target_dir).parts
        if "dist" in rel_parts or "__pycache__" in rel_parts:
            continue
        if path.suffix.lower() in extensions:
            files.append(path)
    return files


def audit_directory(
    target_dir: Path,
    *,
    repo_root: Path = REPO_ROOT,
    cli_rs: Path | None = None,
    commands_dir: Path | Sequence[Path] | None = None,
    rel_prefix: str = "",
    strict: bool = False,
) -> dict[str, object]:
    """Run full static CLI, handler-flag, JSON-envelope, and wire-limit verification on a directory."""
    resolved_cli_rs = cli_rs if cli_rs is not None else repo_root / "crates" / "pqvcs-cli" / "src" / "cli.rs"
    resolved_cmd_dirs = commands_dir if commands_dir is not None else tuple(
        repo_root / p.relative_to(REPO_ROOT) for p in CLI_COMMAND_DIRS
    )
    global_flags, commands = load_ord_cli_schema(resolved_cli_rs, resolved_cmd_dirs)
    json_contract = load_json_contract(repo_root)

    files = collect_target_files(target_dir)
    cli_errors: list[dict[str, object]] = []
    handler_errors: list[dict[str, object]] = []
    checked_commands = 0
    checked_handler_flags = 0

    for path in files:
        rel = rel_prefix + path.relative_to(target_dir).as_posix()
        text = path.read_text(encoding="utf-8", errors="ignore")
        for line_no, cmd in extract_ord_commands_from_text(path, text):
            checked_commands += 1
            err = validate_ord_command(
                cmd, global_flags, commands, json_contract=json_contract, reject_hidden=path.suffix.lower() != ".md"
            )
            if err is not None:
                cli_errors.append({"file": rel, "line": line_no, "command": cmd, "error": err})

        if path.suffix.lower() == ".js":
            for line_no, cmd_name, flag in extract_imperative_handler_flags(text):
                if cmd_name not in commands:
                    continue
                checked_handler_flags += 1
                spec = commands[cmd_name]
                allowed = set(global_flags.keys()) | set(spec.flags.keys())
                for sub_spec in spec.subcommands.values():
                    allowed.update(sub_spec.flags.keys())
                if flag not in allowed:
                    handler_errors.append(
                        {
                            "file": rel,
                            "line": line_no,
                            "command": f"ord {cmd_name}",
                            "flag": flag,
                            "error": f"imperative handler checks unknown flag `{flag}` for `ord {cmd_name}`",
                        }
                    )

    json_report = audit_json_and_wire_contracts(
        target_dir, files, json_contract, rel_prefix=rel_prefix, strict=strict
    )
    all_errors: list[dict[str, object]] = cli_errors + handler_errors + list(json_report["errors"])  # type: ignore[arg-type]

    return {
        "passed": len(all_errors) == 0,
        "files_checked": len(files),
        "checked_command_count": checked_commands,
        "checked_handler_flag_count": checked_handler_flags,
        "checked_envelope_count": json_report["checked_envelope_count"],
        "checked_wire_limit_count": json_report["checked_wire_limit_count"],
        "cli_error_count": len(cli_errors),
        "handler_error_count": len(handler_errors),
        "json_error_count": json_report["error_count"],
        "error_count": len(all_errors),
        "errors": all_errors,
    }


def audit_cli_and_json_contract(
    *,
    scope: str = "all",
    site_dir: Path = SITE_DIR,
    prototype_dir: Path = PROTOTYPE_DIR,
    repo_root: Path = REPO_ROOT,
    strict: bool = False,
) -> dict[str, object]:
    """Run unified static CLI and JSON contract audit over `site/`, `docs/prototypes/`, or both."""
    targets: dict[str, dict[str, object]] = {}
    if scope in ("all", "site"):
        targets["site"] = audit_directory(site_dir, repo_root=repo_root, rel_prefix="site/", strict=strict)
    if scope in ("all", "prototypes"):
        targets["prototypes"] = audit_directory(
            prototype_dir, repo_root=repo_root, rel_prefix="docs/prototypes/", strict=strict
        )

    all_errors = [err for rep in targets.values() for err in rep["errors"]]  # type: ignore[union-attr]
    return {
        "passed": len(all_errors) == 0,
        "scope": scope,
        "error_count": len(all_errors),
        "targets": targets,
        "errors": all_errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Shared static CLI and JSON contract verifier.")
    parser.add_argument("--scope", choices=("all", "site", "prototypes"), default="all")
    parser.add_argument("--site-dir", type=Path, default=SITE_DIR)
    parser.add_argument("--prototype-dir", type=Path, default=PROTOTYPE_DIR)
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--strict", action="store_true", help="Fail on known rollout drift items as well.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON report.")
    args = parser.parse_args(argv)

    report = audit_cli_and_json_contract(
        scope=args.scope,
        site_dir=args.site_dir,
        prototype_dir=args.prototype_dir,
        repo_root=args.repo_root,
        strict=args.strict,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for name, sub in report["targets"].items():  # type: ignore[union-attr]
            print(
                f"CLI CONTRACT [{name}]: files={sub['files_checked']}, "
                f"commands={sub['checked_command_count']}, "
                f"handler_flags={sub['checked_handler_flag_count']}, "
                f"envelopes={sub['checked_envelope_count']}, "
                f"wire_limits={sub['checked_wire_limit_count']}, "
                f"errors={sub['error_count']}"
            )
        for err in report["errors"]:  # type: ignore[union-attr]
            print(f"  FAIL: {err['file']}:{err['line']}: {err['error']}", file=sys.stderr)
        if not report["passed"]:
            print(f"AUDIT FAILED: {report['error_count']} error(s)", file=sys.stderr)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
