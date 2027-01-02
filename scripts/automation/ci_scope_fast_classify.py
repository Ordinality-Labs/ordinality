"""Fast in-process evaluator for `classify_paths()` parsed from `scripts/ci-scope.sh`.

Parses the `classify_paths()` function body directly from `scripts/ci-scope.sh`
and compiles its `case "$path"` arms into O(1) exact-match sets and compiled
regexes so classifying ~1,400+ tracked paths completes in milliseconds without
drifting from `scripts/ci-scope.sh`. Returns `None` if an unrecognized bash
construct is encountered so callers can cleanly fall back to the bash worker.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_FIELDS: tuple[str, ...] = (
    "rust", "rust_compile", "linux_rust", "linux_rust_static", "cli_smoke",
    "windows_rust", "macos_rust", "macos_specific", "rust_workspace",
    "local_rust", "local_rust_workspace", "static_scripts", "conformance_static",
    "docs_static", "prototype_browser", "binary_replay", "deps", "actions",
    "action_pins", "automation", "m8_lab", "cache_pruning", "sign_action",
    "verify_proof_action", "verify_provenance_action", "action_cold", "sentry_sidecar", "ord_tui", "ord_mcp",
    "vscode_extension", "neovim_plugin", "pulumi", "site", "appliance_container", "tier", "affected_crates",
)
_BOOL_FIELDS: tuple[str, ...] = _FIELDS[:-2]
_FILTER_KEYS: frozenset[str] = frozenset({
    "rust", "linux_rust", "windows_rust", "deps", "actions",
    "action_pins", "automation", "m8_lab", "cache_pruning", "sign_action",
})
_TIER_RANKS: dict[str, int] = {
    "docs": 0,
    "automation": 1,
    "milestone-python": 2,
    "tests-only": 3,
    "crate-local": 4,
}
_GLOB_META = frozenset("*?[")
_ASSIGN_RE = re.compile(r'^([a-z_][a-z0-9_]*)=("([^"]*)"|([^\s;]+))$')
_NOT_REGEX_AND_RE = re.compile(r'^\[\[\s*!\s*"\$path"\s*=~\s*(.+?)\s*\]\]\s*&&\s*(.+)$')
_IF_NOT_REGEX_RE = re.compile(
    r'^if\s+\[\[\s*!\s*"\$path"\s*=~\s*(.+?)\s*\]\]\s*;\s*then\s+(.+?)(?:\s*;\s*|\s+)fi$',
    re.DOTALL,
)
_GUARD_CASE_RE = re.compile(r'^\[\[\s*(.+?)\s*\]\]\s*&&\s*(case\s+"\$path"\s+in\b.*)$')
_GUARD_NEQ_TRUE_RE = re.compile(r'^"\$([a-z_][a-z0-9_]*)"\s*!=\s*true$')
_CRATE_PREFIX_RE = re.compile(r'^crates/([^/]+)/')


@dataclass(frozen=True)
class _PatternMatcher:
    match_all: bool
    exact: frozenset[str]
    regex: re.Pattern[str] | None

    def matches(self, path: str) -> bool:
        if self.match_all:
            return True
        if path in self.exact:
            return True
        return self.regex is not None and self.regex.match(path) is not None


def _compile_patterns(raw_patterns: str) -> _PatternMatcher:
    exact: list[str] = []
    globs: list[str] = []
    for raw in raw_patterns.split("|"):
        pat = raw.strip()
        if pat == "*":
            return _PatternMatcher(True, frozenset(), None)
        if any(ch in _GLOB_META for ch in pat):
            globs.append(fnmatch.translate(pat))
        else:
            exact.append(pat)
    compiled = re.compile("|".join(globs)) if globs else None
    return _PatternMatcher(False, frozenset(exact), compiled)


def _split_top_level_semicolons(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_quote = False
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"' and (i == 0 or text[i - 1] != "\\"):
            in_quote = not in_quote
            buf.append(ch)
            i += 1
            continue
        if not in_quote:
            if text.startswith("case ", i) and (i == 0 or text[i - 1].isspace() or text[i - 1] == ";"):
                depth += 1
            elif text.startswith("esac", i) and (i == 0 or text[i - 1].isspace() or text[i - 1] == ";"):
                if i + 4 == n or text[i + 4].isspace() or text[i + 4] == ";":
                    depth = max(0, depth - 1)
            elif text.startswith("if ", i) and (i == 0 or text[i - 1].isspace() or text[i - 1] == ";"):
                depth += 1
            elif text.startswith("fi", i) and (i == 0 or text[i - 1].isspace() or text[i - 1] == ";"):
                if i + 2 == n or text[i + 2].isspace() or text[i + 2] == ";":
                    depth = max(0, depth - 1)
            elif ch in (";", "\n") and depth == 0:
                piece = "".join(buf).strip()
                if piece:
                    parts.append(piece)
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    piece = "".join(buf).strip()
    if piece:
        parts.append(piece)
    return parts


def _parse_case_arms(body: str) -> list[tuple[_PatternMatcher, str]] | None:
    """Parse the inside of `case "$path" in ... esac` into (matcher, action_str) arms."""
    arms: list[tuple[_PatternMatcher, str]] = []
    i = 0
    n = len(body)
    while i < n:
        while i < n and body[i].isspace():
            i += 1
        if i >= n:
            break
        paren = body.find(")", i)
        if paren == -1:
            return None
        pat_str = body[i:paren].strip()
        i = paren + 1
        # Scan until matching `;;` at case depth 0.
        depth = 0
        in_quote = False
        start = i
        found = -1
        while i < n:
            ch = body[i]
            if ch == '"' and (i == 0 or body[i - 1] != "\\"):
                in_quote = not in_quote
                i += 1
                continue
            if not in_quote:
                if body.startswith("case ", i) and (i == start or body[i - 1].isspace() or body[i - 1] == ";"):
                    depth += 1
                elif body.startswith("esac", i) and (i == start or body[i - 1].isspace() or body[i - 1] == ";"):
                    if i + 4 == n or body[i + 4].isspace() or body[i + 4] == ";":
                        depth = max(0, depth - 1)
                elif depth == 0 and body.startswith(";;", i):
                    found = i
                    break
            i += 1
        if found == -1:
            return None
        action_str = body[start:found].strip()
        arms.append((_compile_patterns(pat_str), action_str))
        i = found + 2
    return arms


def _compile_action(action_str: str) -> Callable[[str, dict[str, Any]], None] | None:
    if not action_str:
        return lambda _path, _state: None
    if action_str.startswith('case "$path" in') and action_str.endswith("esac"):
        inner = action_str[len('case "$path" in') : -len("esac")].strip()
        return _compile_case_body(inner)
    m_and = _NOT_REGEX_AND_RE.match(action_str)
    if m_and:
        rx = re.compile(m_and.group(1).strip())
        sub = _compile_action(m_and.group(2).strip())
        if sub is None:
            return None
        return lambda path, state, _rx=rx, _sub=sub: _sub(path, state) if not _rx.search(path) else None
    m_if = _IF_NOT_REGEX_RE.match(action_str)
    if m_if:
        rx = re.compile(m_if.group(1).strip())
        sub = _compile_action(m_if.group(2).strip())
        if sub is None:
            return None
        return lambda path, state, _rx=rx, _sub=sub: _sub(path, state) if not _rx.search(path) else None

    stmts = _split_top_level_semicolons(action_str)
    if not stmts:
        return lambda _path, _state: None
    assignments: list[tuple[str, Any]] = []
    for stmt in stmts:
        m = _ASSIGN_RE.match(stmt)
        if not m:
            return None
        var = m.group(1)
        val_raw = m.group(3) if m.group(3) is not None else m.group(4)
        val: Any = True if val_raw == "true" else (False if val_raw == "false" else val_raw)
        assignments.append((var, val))

    if len(assignments) == 1:
        k0, v0 = assignments[0]

        def _set_one(_path: str, state: dict[str, Any], _k: str = k0, _v: Any = v0) -> None:
            state[_k] = _v

        return _set_one

    assign_tuple = tuple(assignments)

    def _set_many(_path: str, state: dict[str, Any], _pairs: tuple[tuple[str, Any], ...] = assign_tuple) -> None:
        for k, v in _pairs:
            state[k] = v

    return _set_many


def _compile_case_body(inner: str) -> Callable[[str, dict[str, Any]], None] | None:
    parsed = _parse_case_arms(inner)
    if parsed is None:
        return None
    compiled_arms: list[tuple[_PatternMatcher, Callable[[str, dict[str, Any]], None]]] = []
    for matcher, action_str in parsed:
        action = _compile_action(action_str)
        if action is None:
            return None
        compiled_arms.append((matcher, action))
    arms_tuple = tuple(compiled_arms)

    def _run_case(path: str, state: dict[str, Any]) -> None:
        for matcher, action in arms_tuple:
            if matcher.matches(path):
                action(path, state)
                return

    return _run_case


def _extract_classify_paths_lines(script_text: str) -> list[str] | None:
    lines = script_text.splitlines()
    start_idx = -1
    end_idx = -1
    for idx, line in enumerate(lines):
        if line.strip() == "classify_paths() {":
            start_idx = idx + 1
            continue
        if start_idx != -1 and line == "}":
            end_idx = idx
            break
    if start_idx == -1 or end_idx == -1:
        return None
    # Join backslash-continued lines.
    joined: list[str] = []
    buf = ""
    for raw in lines[start_idx:end_idx]:
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            buf += stripped[:-1]
        else:
            joined.append(buf + raw)
            buf = ""
    if buf:
        joined.append(buf)
    return joined


def _collect_case_block(lines: list[str], idx: int) -> tuple[str, int] | None:
    first = lines[idx].strip()
    if first.endswith("esac"):
        return first, idx + 1
    buf = [first]
    depth = 1
    idx += 1
    while idx < len(lines):
        s = lines[idx].strip()
        buf.append(s)
        if s.startswith('case "$path" in') and not s.endswith("esac"):
            depth += 1
        elif s == "esac":
            depth -= 1
            if depth == 0:
                return "\n".join(buf), idx + 1
        idx += 1
    return None


def _compile_case_statement(stmt: str) -> Callable[[str, dict[str, Any]], None] | None:
    s = stmt.strip()
    if not (s.startswith('case "$path" in') and s.endswith("esac")):
        return None
    inner = s[len('case "$path" in') : -len("esac")].strip()
    return _compile_case_body(inner)


@dataclass(frozen=True)
class _CompiledClassifier:
    pre_mode_steps: tuple[Callable[[str, dict[str, Any]], None], ...]
    codeql_step: Callable[[str, dict[str, Any]], None]
    check_step: Callable[[str, dict[str, Any]], None]
    post_mode_steps: tuple[Callable[[str, dict[str, Any]], None], ...]
    crate_fallback_step: Callable[[str, dict[str, Any]], None]
    crate_override_step: Callable[[str, dict[str, Any]], None]
    tier_tests_only_re: re.Pattern[str]
    tier_high_risk_re: re.Pattern[str]
    tier_crate_local_re: re.Pattern[str]

    def classify(self, changed: str, mode: str = "check") -> dict[str, str]:
        if not changed:
            return _fail_closed_dict()
        state: dict[str, Any] = {k: False for k in _BOOL_FIELDS}
        tier = "docs"
        tier_rank = 0
        saw_path = False
        first_crate = ""
        multi_crates = False
        crates_arr: list[str] = []
        mode_step = self.codeql_step if mode == "codeql" else self.check_step

        for raw_line in changed.splitlines():
            path = raw_line.rstrip("\r")
            if not path.strip():
                continue
            saw_path = True
            state["path_automation"] = False
            state["path_static_script"] = False
            state["path_rust"] = False
            state["path_local_rust"] = False
            state["path_deps"] = False
            state["path_wildcard"] = False
            state["crate_names"] = ""

            for step in self.pre_mode_steps:
                step(path, state)
            mode_step(path, state)
            for step in self.post_mode_steps:
                step(path, state)

            m_crate = _CRATE_PREFIX_RE.match(path)
            if m_crate:
                state["crate_names"] = m_crate.group(1)
            else:
                self.crate_fallback_step(path, state)
            self.crate_override_step(path, state)

            if state["path_local_rust"]:
                state["local_rust"] = True

            crate_names: str = state["crate_names"]
            if crate_names:
                for crate in crate_names.split():
                    if not first_crate:
                        first_crate = crate
                    elif crate != first_crate:
                        multi_crates = True
                    crates_arr.append(crate)
            else:
                if state["path_rust"]:
                    state["rust_workspace"] = True
                if state["path_local_rust"]:
                    state["local_rust_workspace"] = True

            if state["path_deps"] or state["path_wildcard"]:
                cand = "high-risk-core"
            elif self.tier_tests_only_re.search(path):
                cand = "tests-only"
            elif self.tier_high_risk_re.search(path):
                cand = "high-risk-core"
            elif self.tier_crate_local_re.search(path):
                cand = "crate-local"
            elif (
                fnmatch.fnmatchcase(path, "scripts/m[4-8]*")
                or path in ("scripts/qualify_common.py", "docs/wire_cursor_common.py", "docs/harness_common.py")
                or (fnmatch.fnmatchcase(path, "docs/m[4-9]/*") and path.endswith(".py"))
                or path.startswith("docs/prototypes/")
            ):
                cand = "milestone-python"
            elif state["path_automation"] or state["path_static_script"]:
                cand = "automation"
            elif state["path_rust"]:
                cand = "high-risk-core"
            else:
                cand = "docs"
            cand_rank = _TIER_RANKS.get(cand, 5)
            if cand_rank > tier_rank:
                tier = cand
                tier_rank = cand_rank

        if not saw_path:
            return _fail_closed_dict()

        if state["linux_rust"] or state["windows_rust"] or state["macos_rust"]:
            state["rust"] = True

        affected_crates = ""
        if first_crate:
            affected_crates = ",".join(sorted(set(crates_arr))) if multi_crates else first_crate

        out = {k: ("true" if state[k] else "false") for k in _BOOL_FIELDS}
        out["tier"] = tier
        out["affected_crates"] = affected_crates
        return out


def _fail_closed_dict() -> dict[str, str]:
    out = {k: "true" for k in _BOOL_FIELDS}
    out["tier"] = "high-risk-core"
    out["affected_crates"] = ""
    return out


def _compile_from_script(script_text: str) -> _CompiledClassifier | None:
    lines = _extract_classify_paths_lines(script_text)
    if lines is None:
        return None
    # Locate the loop body between `while IFS= read -r path; do` and `done <<< "$changed"`.
    loop_start = -1
    loop_end = -1
    for i, ln in enumerate(lines):
        s = ln.strip()
        if s == "while IFS= read -r path; do":
            loop_start = i + 1
        elif loop_start != -1 and s == 'done <<< "$changed"':
            loop_end = i
            break
    if loop_start == -1 or loop_end == -1:
        return None

    body = lines[loop_start:loop_end]
    pre_mode: list[Callable[[str, dict[str, Any]], None]] = []
    codeql_step: Callable[[str, dict[str, Any]], None] | None = None
    check_step: Callable[[str, dict[str, Any]], None] | None = None
    post_mode: list[Callable[[str, dict[str, Any]], None]] = []
    crate_fallback: Callable[[str, dict[str, Any]], None] | None = None
    crate_override: Callable[[str, dict[str, Any]], None] | None = None
    tier_tests_only_re: re.Pattern[str] | None = None
    tier_high_risk_re: re.Pattern[str] | None = None
    tier_crate_local_re: re.Pattern[str] | None = None

    section = "pre"
    idx = 0
    while idx < len(body):
        s = body[idx].strip()
        if not s or s.startswith("#") or s.startswith("path=") or s.startswith("[[ -z") or s == "saw_path=true" or s.startswith("local "):
            idx += 1
            continue
        if s == 'if [[ "$mode" == "codeql" ]]; then':
            idx += 1
            collected = _collect_case_block(body, idx)
            if collected is None:
                return None
            stmt, idx = collected
            codeql_step = _compile_case_statement(stmt)
            if codeql_step is None or idx >= len(body) or body[idx].strip() != "else":
                return None
            idx += 1
            collected = _collect_case_block(body, idx)
            if collected is None:
                return None
            stmt, idx = collected
            check_step = _compile_case_statement(stmt)
            if check_step is None or idx >= len(body) or body[idx].strip() != "fi":
                return None
            idx += 1
            section = "post"
            continue
        if s.startswith('if [[ "$path" =~ ^crates/([^/]+)/ ]]; then'):
            # Skip to `else` and parse the fallback case block.
            idx += 1
            while idx < len(body) and body[idx].strip() != "else":
                idx += 1
            if idx >= len(body):
                return None
            idx += 1
            collected = _collect_case_block(body, idx)
            if collected is None:
                return None
            stmt, idx = collected
            crate_fallback = _compile_case_statement(stmt)
            if crate_fallback is None or idx >= len(body) or body[idx].strip() != "fi":
                return None
            idx += 1
            collected = _collect_case_block(body, idx)
            if collected is None:
                return None
            stmt, idx = collected
            crate_override = _compile_case_statement(stmt)
            if crate_override is None:
                return None
            section = "after_crate"
            continue
        if section in ("pre", "post") and s.startswith('case "$path" in'):
            collected = _collect_case_block(body, idx)
            if collected is None:
                return None
            stmt, idx = collected
            compiled = _compile_case_statement(stmt)
            if compiled is None:
                return None
            (pre_mode if section == "pre" else post_mode).append(compiled)
            continue
        if section == "post":
            m_guard = _GUARD_CASE_RE.match(s)
            if m_guard:
                cond_parts = [p.strip() for p in m_guard.group(1).split("&&")]
                guard_vars: list[str] = []
                for cp in cond_parts:
                    mv = _GUARD_NEQ_TRUE_RE.match(cp)
                    if not mv:
                        return None
                    guard_vars.append(mv.group(1))
                case_fn = _compile_case_statement(m_guard.group(2))
                if case_fn is None:
                    return None
                gv_tuple = tuple(guard_vars)

                def _guarded(
                    path: str,
                    state: dict[str, Any],
                    _vars: tuple[str, ...] = gv_tuple,
                    _fn: Callable[[str, dict[str, Any]], None] = case_fn,
                ) -> None:
                    if not any(state[v] for v in _vars):
                        _fn(path, state)

                post_mode.append(_guarded)
                idx += 1
                continue
        if section == "after_crate":
            if s.startswith('elif [[ "$path" =~ ') and s.endswith(" ]]; then"):
                rx_str = s[len('elif [[ "$path" =~ ') : -len(" ]]; then")].strip()
                if idx + 1 < len(body):
                    nxt = body[idx + 1].strip()
                    if 'promote_tier "tests-only"' in nxt:
                        tier_tests_only_re = re.compile(rx_str)
                    elif 'promote_tier "high-risk-core"' in nxt:
                        tier_high_risk_re = re.compile(rx_str)
                    elif 'promote_tier "crate-local"' in nxt:
                        tier_crate_local_re = re.compile(rx_str)
            idx += 1
            continue
        return None

    if (
        codeql_step is None
        or check_step is None
        or crate_fallback is None
        or crate_override is None
        or tier_tests_only_re is None
        or tier_high_risk_re is None
        or tier_crate_local_re is None
    ):
        return None

    return _CompiledClassifier(
        pre_mode_steps=tuple(pre_mode),
        codeql_step=codeql_step,
        check_step=check_step,
        post_mode_steps=tuple(post_mode),
        crate_fallback_step=crate_fallback,
        crate_override_step=crate_override,
        tier_tests_only_re=tier_tests_only_re,
        tier_high_risk_re=tier_high_risk_re,
        tier_crate_local_re=tier_crate_local_re,
    )


_CACHE_KEY: tuple[str, int, int] | None = None
_CACHE_VAL: _CompiledClassifier | None = None


def load_fast_classifier(script_path: Path) -> _CompiledClassifier | None:
    global _CACHE_KEY, _CACHE_VAL
    try:
        st = script_path.stat()
    except OSError:
        return None
    key = (str(script_path), st.st_mtime_ns, st.st_size)
    if key == _CACHE_KEY:
        return _CACHE_VAL
    try:
        text = script_path.read_text(encoding="utf-8")
    except OSError:
        return None
    compiled = _compile_from_script(text)
    _CACHE_KEY = key
    _CACHE_VAL = compiled
    return compiled


def classify_items_fast(
    items: Sequence[str],
    *,
    mode: str | None = None,
    include_metadata: bool = False,
    script_path: Path,
) -> list[dict[str, str]] | None:
    if not items:
        return []
    classifier = load_fast_classifier(script_path)
    if classifier is None:
        return None
    effective_mode = mode or "check"
    if include_metadata:
        return [classifier.classify(item, mode=effective_mode) for item in items]
    return [
        {k: row[k] for k in _FILTER_KEYS}
        for row in (classifier.classify(item, mode=effective_mode) for item in items)
    ]
