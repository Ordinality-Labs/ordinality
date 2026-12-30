#!/usr/bin/env python3
"""Offline parity, CSS cascade, 404, and build audit gate for site/.

Checks:
  1. `node site/build.mjs` succeeds and produces `site/dist/worker.mjs`.
  2. Status and preview honesty: forbids "1.0 format approved", hardcoded commit
     snapshots, and unsupported compliance claims; requires early developer
     preview, unfrozen draft format, and macOS ad-hoc signing notices.
  3. Platform and install parity: requires Linux, macOS, and Windows plus
     prebuilt v0.1.0-preview.N archives, Homebrew, collision-aware installer
     scripts, GHCR container, and aws-lc-sys native build prerequisites.
  4. Documentation links: verifies hosted mdBook links against docs/SUMMARY.md,
     forbids raw GitHub blob links for hosted mdBook pages, and requires the
     onboarding tutorial, five-minute proof demo, CLI command reference,
     ord-tui, and ordinality-vscode entries.
  5. Mobile CSS cascade: verifies @media (max-width: 36rem) sets nav ul with
     justify-content: space-between and gap: 0 .25rem and is not overridden by
     a later @media (max-width: 54rem) nav ul rule.
  6. Worker runtime: verifies GET/HEAD 404 HTML responses, sitemap exclusion of
     404, valid 200 HTML routes with no unexpanded template placeholders, and
     405 for unsupported HTTP methods.
  7. Tablist ARIA: verifies every role="tablist" has role="tab" elements whose
     aria-controls IDs target role="tabpanel" elements with valid
     aria-labelledby references.
  8. Try CLI sandbox contract: validates site/cli-fixtures.json envelopes
     (`ordinality.cli.v1` with `schema`, `command`, `ok`, `data`/`error`),
     forbids `schema_version` and top-level `result`, verifies site/try.html
     initial output parity, checks `agent` scope consistency, and validates all
     `ord` commands against Rust Clap definitions via `load_ord_cli_schema`.

Usage:
    python3 site/site_audit.py
    python3 site/site_audit.py --json
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import shlex
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
REPO_URL = "https://github.com/Ordinality-Labs/ordinality"
DOCS_URL = "https://ordinality-labs.github.io/ordinality"

HTML_SOURCE_FILES = (
    "home.html",
    "workflow.html",
    "try.html",
    "docs.html",
    "status.html",
    "404.html",
)

FORBIDDEN_STATUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("false 1.0 format approval claim", re.compile(r"1\.0\s+format\s+approved", re.IGNORECASE)),
    ("stale 2026-12-20 snapshot date", re.compile(r"2026-12-20")),
    ("hardcoded stale commit hash 65a673b8", re.compile(r"\b65a673b8\b", re.IGNORECASE)),
    ("hardcoded stale commit hash d9228a2a", re.compile(r"\bd9228a2a", re.IGNORECASE)),
    ("hardcoded GitHub tree commit snapshot", re.compile(r"/tree/[0-9a-f]{7,40}\b", re.IGNORECASE)),
)

FORBIDDEN_TRY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("contradicts README prebuilt binaries", re.compile(r"no\s+published\s+prebuilt\s+binaries", re.IGNORECASE)),
    ("contradicts README Intel macOS releases", re.compile(r"intel\s+macos\s+native\s+builds\s+are\s+not\s+supported", re.IGNORECASE)),
)


def _expand_templates(text: str) -> str:
    return text.replace("{{repo}}", REPO_URL).replace("{{docs}}", DOCS_URL)


def parse_summary_hosted_pages(summary_md: Path) -> set[str]:
    """Return the set of hosted mdBook HTML paths derived from docs/SUMMARY.md."""
    hosted: set[str] = set()
    if not summary_md.is_file():
        return hosted
    content = summary_md.read_text(encoding="utf-8")
    for match in re.finditer(r"\[[^\]]+\]\(([^)]+\.md)\)", content):
        rel = match.group(1).strip()
        if rel.startswith("http://") or rel.startswith("https://"):
            continue
        if rel.endswith("/README.md"):
            hosted.add(rel[: -len("README.md")] + "index.html")
        elif rel == "README.md":
            hosted.add("index.html")
        else:
            hosted.add(rel[:-3] + ".html")
    # pages.yml stages docs/prototypes/ under /prototypes/.
    hosted.add("prototypes/index.html")
    return hosted


def audit_status_and_honesty(site_dir: Path) -> list[str]:
    errors: list[str] = []
    status_path = site_dir / "status.html"
    if not status_path.is_file():
        return ["missing site/status.html"]

    for name in HTML_SOURCE_FILES + ("build.mjs",):
        path = site_dir / name
        if not path.is_file():
            errors.append(f"missing site/{name}")
            continue
        text = path.read_text(encoding="utf-8")
        for label, pattern in FORBIDDEN_STATUS_PATTERNS:
            if pattern.search(text):
                errors.append(f"site/{name}: contains {label}")

    status_text = status_path.read_text(encoding="utf-8").lower()
    required_status_markers = (
        ("early developer preview", "early developer preview notice"),
        ("draft", "draft file format notice"),
        ("not frozen", "unfrozen file format notice"),
        ("ad-hoc signed", "macOS ad-hoc signing notice"),
        ("notarized", "macOS notarization disclaimer"),
        ("linux", "Linux platform mention"),
        ("macos", "macOS platform mention"),
        ("windows", "Windows platform mention"),
    )
    for needle, label in required_status_markers:
        if needle not in status_text:
            errors.append(f"site/status.html: missing {label} ({needle!r})")

    return errors


def audit_install_parity(site_dir: Path) -> list[str]:
    errors: list[str] = []
    try_path = site_dir / "try.html"
    build_path = site_dir / "build.mjs"
    if not try_path.is_file():
        return ["missing site/try.html"]
    if not build_path.is_file():
        return ["missing site/build.mjs"]

    try_text = try_path.read_text(encoding="utf-8")
    try_lower = try_text.lower()
    build_lower = build_path.read_text(encoding="utf-8").lower()

    for label, pattern in FORBIDDEN_TRY_PATTERNS:
        if pattern.search(try_text):
            errors.append(f"site/try.html: {label}")

    required_try_markers = (
        ("linux", "Linux platform coverage"),
        ("macos", "macOS platform coverage"),
        ("windows", "Windows platform coverage"),
        ("v0.1.0-preview.n", "prebuilt v0.1.0-preview.N archive mention"),
        ("aarch64-apple-darwin", "Apple Silicon macOS target"),
        ("x86_64-apple-darwin", "Intel macOS target"),
        ("ad-hoc signed", "macOS ad-hoc signing disclaimer"),
        ("notarized", "macOS notarization disclaimer"),
        ("brew tap ordinality-labs/tap", "Homebrew tap command"),
        ("brew install ordinality", "Homebrew install command"),
        ("scripts/install-ord.sh", "POSIX collision-aware installer script"),
        ("scripts/install-ord.ps1", "Windows collision-aware installer script"),
        ("ghcr.io/ordinality-labs/ordinality:preview", "GHCR evaluation container"),
        ("aws-lc-sys", "aws-lc-sys native prerequisite mention"),
        ("cmake", "cmake build prerequisite"),
        ("c compiler", "C compiler build prerequisite"),
    )
    for needle, label in required_try_markers:
        if needle not in try_lower:
            errors.append(f"site/try.html: missing {label} ({needle!r})")

    for platform in ("linux", "macos", "windows"):
        if platform not in build_lower:
            errors.append(f"site/build.mjs: missing {platform} metadata coverage")
    for install_term in ("prebuilt", "homebrew", "ghcr"):
        if install_term not in build_lower:
            errors.append(f"site/build.mjs: missing {install_term!r} in page metadata")

    return errors


def audit_docs_links(site_dir: Path, summary_md: Path) -> list[str]:
    errors: list[str] = []
    docs_path = site_dir / "docs.html"
    if not docs_path.is_file():
        return ["missing site/docs.html"]

    hosted_pages = parse_summary_hosted_pages(summary_md)
    raw_html = docs_path.read_text(encoding="utf-8")
    expanded = _expand_templates(raw_html)
    hrefs = re.findall(r'href="([^"]+)"', expanded)

    if not any(href.startswith(DOCS_URL) for href in hrefs):
        errors.append(f"site/docs.html: no links point to hosted mdBook at {DOCS_URL}/")

    required_hrefs = (
        (f"{DOCS_URL}/guides/tutorial.html", "onboarding tutorial"),
        (f"{DOCS_URL}/guides/five-minute-demo.html", "five-minute proof demo"),
        (f"{DOCS_URL}/reference/cli-commands.html", "CLI command reference"),
        (f"{DOCS_URL}/m2/index.html", "Local CLI guide"),
        (f"{DOCS_URL}/m3/index.html", "Git colocation guide"),
        (f"{DOCS_URL}/format-spec/index.html", "Core format specification"),
        (f"{REPO_URL}/blob/main/sidecars/ord-tui/README.md", "ord-tui sidecar"),
        (f"{REPO_URL}/blob/main/editors/vscode/README.md", "ordinality-vscode extension"),
    )
    href_set = set(hrefs)
    for expected, label in required_hrefs:
        if expected not in href_set:
            errors.append(f"site/docs.html: missing {label} link ({expected})")

    blob_docs_prefix = f"{REPO_URL}/blob/main/docs/"
    for href in hrefs:
        if href.startswith(blob_docs_prefix):
            rel_md = href[len(blob_docs_prefix) :]
            if rel_md.endswith("/README.md"):
                candidate = rel_md[: -len("README.md")] + "index.html"
            elif rel_md.endswith(".md"):
                candidate = rel_md[:-3] + ".html"
            else:
                candidate = rel_md
            if candidate in hosted_pages:
                errors.append(
                    f"site/docs.html: links raw GitHub blob {href} instead of hosted mdBook {DOCS_URL}/{candidate}"
                )
        elif href.startswith(DOCS_URL + "/"):
            rel_html = href[len(DOCS_URL) + 1 :].split("#", 1)[0]
            if rel_html and hosted_pages and rel_html not in hosted_pages:
                errors.append(f"site/docs.html: hosted mdBook link {href} not found in docs/SUMMARY.md")

    return errors


def _extract_media_blocks(css_text: str) -> list[tuple[str, str]]:
    """Return ordered list of (media_query, block_body) from CSS text."""
    blocks: list[tuple[str, str]] = []
    # Strip CSS block comments before scanning.
    cleaned = re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)
    idx = 0
    length = len(cleaned)
    while idx < length:
        match = re.search(r"@media\s*([^{]+)\{", cleaned[idx:])
        if not match:
            break
        query = re.sub(r"\s+", " ", match.group(1)).strip()
        body_start = idx + match.end()
        depth = 1
        pos = body_start
        while pos < length and depth > 0:
            ch = cleaned[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            pos += 1
        blocks.append((query, cleaned[body_start : pos - 1]))
        idx = pos
    return blocks


def audit_mobile_css(site_dir: Path) -> list[str]:
    errors: list[str] = []
    css_path = site_dir / "site.css"
    if not css_path.is_file():
        return ["missing site/site.css"]

    blocks = _extract_media_blocks(css_path.read_text(encoding="utf-8"))
    narrow_index: int | None = None
    narrow_nav_ok = False

    for i, (query, body) in enumerate(blocks):
        if "(max-width: 36rem)" in query:
            nav_match = re.search(r"\bnav\s+ul\s*\{([^}]*)\}", body)
            if nav_match:
                narrow_index = i
                decls = re.sub(r"\s+", " ", nav_match.group(1)).strip()
                if "justify-content: space-between" in decls and "gap: 0 .25rem" in decls:
                    narrow_nav_ok = True
                else:
                    errors.append(
                        f"site/site.css: @media (max-width: 36rem) nav ul missing expected spacing ({decls})"
                    )
        elif "(max-width: 54rem)" in query and narrow_index is not None and i > narrow_index:
            if re.search(r"\bnav\s+ul\s*\{", body):
                errors.append(
                    "site/site.css: @media (max-width: 54rem) defines nav ul after @media (max-width: 36rem), overriding narrow mobile navigation"
                )

    if narrow_index is None:
        errors.append("site/site.css: missing @media (max-width: 36rem) nav ul rule")
    elif not narrow_nav_ok and not any("36rem" in e for e in errors):
        errors.append("site/site.css: @media (max-width: 36rem) nav ul rule incomplete")

    return errors


_HTML_VOID_ELEMENTS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


class _TablistAriaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements_by_id: dict[str, dict[str, str]] = {}
        self.tablists: list[list[dict[str, str]]] = []
        self._stack: list[tuple[str, int | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._process_start(tag, attrs, is_self_closing=tag in _HTML_VOID_ELEMENTS)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._process_start(tag, attrs, is_self_closing=True)

    def _process_start(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
        *,
        is_self_closing: bool,
    ) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        elem_id = attr_map.get("id", "").strip()
        if elem_id:
            self.elements_by_id[elem_id] = {
                "tag": tag,
                "role": attr_map.get("role", "").strip(),
                "aria-labelledby": attr_map.get("aria-labelledby", "").strip(),
            }

        role = attr_map.get("role", "").strip()
        current_tablist_idx = self._current_tablist_idx()
        if role == "tab" and current_tablist_idx is not None:
            self.tablists[current_tablist_idx].append(
                {
                    "tag": tag,
                    "id": elem_id,
                    "aria-controls": attr_map.get("aria-controls", "").strip(),
                }
            )

        new_tablist_idx: int | None = None
        if role == "tablist":
            new_tablist_idx = len(self.tablists)
            self.tablists.append([])

        if not is_self_closing:
            self._stack.append((tag, new_tablist_idx))

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                del self._stack[i:]
                break

    def _current_tablist_idx(self) -> int | None:
        for _, tablist_idx in reversed(self._stack):
            if tablist_idx is not None:
                return tablist_idx
        return None


def audit_tablist_aria(site_dir: Path) -> list[str]:
    errors: list[str] = []
    for name in HTML_SOURCE_FILES:
        path = site_dir / name
        if not path.is_file():
            errors.append(f"missing site/{name}")
            continue

        parser = _TablistAriaParser()
        parser.feed(path.read_text(encoding="utf-8"))
        parser.close()

        for tablist_index, tabs in enumerate(parser.tablists, start=1):
            if not tabs:
                errors.append(f'site/{name}: role="tablist" #{tablist_index} has no role="tab" elements')
                continue

            checked_panels: set[str] = set()
            for tab_index, tab in enumerate(tabs, start=1):
                tab_label = f"#{tab['id']}" if tab["id"] else f"tab #{tab_index}"
                controls_id = tab["aria-controls"]
                if not controls_id:
                    errors.append(f'site/{name}: role="tab" ({tab_label}) missing aria-controls')
                    continue

                panel = parser.elements_by_id.get(controls_id)
                if panel is None:
                    errors.append(
                        f'site/{name}: role="tab" ({tab_label}) aria-controls="{controls_id}" '
                        "does not match any element id"
                    )
                    continue

                if controls_id in checked_panels:
                    continue
                checked_panels.add(controls_id)

                if panel["role"] != "tabpanel":
                    errors.append(
                        f'site/{name}: element #{controls_id} controlled by {tab_label} missing role="tabpanel"'
                    )

                labelledby = panel["aria-labelledby"]
                if not labelledby:
                    errors.append(f"site/{name}: tabpanel #{controls_id} missing aria-labelledby")
                    continue

                for ref_id in labelledby.split():
                    if ref_id not in parser.elements_by_id:
                        errors.append(
                            f'site/{name}: tabpanel #{controls_id} aria-labelledby="{ref_id}" '
                            "does not match any element id"
                        )

    return errors


_PROTO_CLI_AUDIT_CACHE: dict[Path, Any] = {}
_TRY_INIT_PLACEHOLDERS = {
    "cmd-status-pill": "{{try_init_status}}",
    "cmd-diff-output": "{{try_init_diff}}",
    "cmd-json-pill": "{{try_init_ok}}",
    "cmd-json-output": "{{try_init_json}}",
}


def _load_prototype_cli_audit(repo_root: Path) -> Any:
    resolved = repo_root.resolve()
    cached = _PROTO_CLI_AUDIT_CACHE.get(resolved)
    if cached is not None:
        return cached
    module_path = resolved / "docs" / "prototypes" / "prototype_content_audit.py"
    if not module_path.is_file():
        raise FileNotFoundError(f"missing {module_path}")
    spec = importlib.util.spec_from_file_location("_ord_prototype_content_audit", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load module spec from {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    proto_dir_str = str(module_path.parent)
    added_path = proto_dir_str not in sys.path
    if added_path:
        sys.path.insert(0, proto_dir_str)
    try:
        spec.loader.exec_module(module)
    finally:
        if added_path and proto_dir_str in sys.path:
            sys.path.remove(proto_dir_str)
    _PROTO_CLI_AUDIT_CACHE[resolved] = module
    return module


def _path_matches_scope_glob(path: str, pattern: str) -> bool:
    norm_path = path.replace("\\", "/").lstrip("./")
    norm_pat = pattern.replace("\\", "/").lstrip("./")
    regex_parts: list[str] = ["^"]
    idx = 0
    length = len(norm_pat)
    while idx < length:
        if norm_pat.startswith("**/", idx):
            regex_parts.append("(?:.*/)?")
            idx += 3
        elif norm_pat.startswith("/**", idx) and idx + 3 == length:
            regex_parts.append("/.*")
            idx += 3
        elif norm_pat.startswith("**", idx):
            regex_parts.append(".*")
            idx += 2
        elif norm_pat[idx] == "*":
            regex_parts.append("[^/]*")
            idx += 1
        elif norm_pat[idx] == "?":
            regex_parts.append("[^/]")
            idx += 1
        else:
            regex_parts.append(re.escape(norm_pat[idx]))
            idx += 1
    regex_parts.append("$")
    return re.match("".join(regex_parts), norm_path) is not None


class _TrySandboxParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.buttons: list[dict[str, str]] = []
        self.elements: dict[str, str] = {}
        self._capture_ids = frozenset(
            {"example", "cmd-status-pill", "cmd-diff-output", "cmd-json-pill", "cmd-json-output"}
        )
        self._active_capture: list[tuple[str, str, list[str]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "button" and "data-cmd" in attr_map:
            self.buttons.append(
                {
                    "cmd": attr_map.get("data-cmd", "").strip(),
                    "example": attr_map.get("data-example", "").strip(),
                    "note": attr_map.get("data-note", "").strip(),
                }
            )
        elem_id = attr_map.get("id", "").strip()
        if elem_id in self._capture_ids and tag not in _HTML_VOID_ELEMENTS:
            self._active_capture.append((tag, elem_id, []))

    def handle_data(self, data: str) -> None:
        if self._active_capture:
            self._active_capture[-1][2].append(data)

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self._active_capture) - 1, -1, -1):
            if self._active_capture[i][0] == tag:
                _, elem_id, chunks = self._active_capture.pop(i)
                self.elements[elem_id] = "".join(chunks)
                break


def _validate_cli_v1_envelope(payload: Any, label: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(payload, dict):
        return [f"{label}: JSON payload must be an object"]

    if "schema_version" in payload:
        errors.append(f"{label}: forbidden legacy key 'schema_version' (use 'schema')")
    if "result" in payload:
        errors.append(f"{label}: forbidden legacy top-level key 'result' (use 'data' or 'error')")

    if payload.get("schema") != "ordinality.cli.v1":
        errors.append(
            f"{label}: expected schema='ordinality.cli.v1', got {payload.get('schema')!r}"
        )

    command = payload.get("command")
    if not isinstance(command, str) or not command.strip():
        errors.append(f"{label}: 'command' must be a non-empty string")

    ok = payload.get("ok")
    if not isinstance(ok, bool):
        errors.append(f"{label}: 'ok' must be a boolean")
        return errors

    expected_keys = {"schema", "command", "ok", "data" if ok else "error"}
    actual_keys = set(payload.keys())
    extra = sorted(actual_keys - expected_keys - {"schema_version", "result"})
    missing = sorted(expected_keys - actual_keys)
    if missing:
        errors.append(f"{label}: missing required envelope key(s): {', '.join(missing)}")
    if extra:
        errors.append(f"{label}: unexpected top-level envelope key(s): {', '.join(extra)}")

    if ok:
        if "data" in payload and not isinstance(payload["data"], dict):
            errors.append(f"{label}: 'data' must be an object when ok is true")
    else:
        err_obj = payload.get("error")
        if not isinstance(err_obj, dict):
            errors.append(f"{label}: 'error' must be an object when ok is false")
        else:
            if not isinstance(err_obj.get("kind"), str) or not err_obj["kind"].strip():
                errors.append(f"{label}: error.kind must be a non-empty string")
            if not isinstance(err_obj.get("message"), str) or not err_obj["message"].strip():
                errors.append(f"{label}: error.message must be a non-empty string")

    return errors


def _extract_fixture_diff_commands(diff_text: str) -> list[str]:
    commands: list[str] = []
    for raw_line in diff_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        usage_match = re.match(r"^Usage:\s*(ord\s+.+)$", line, flags=re.IGNORECASE)
        if usage_match:
            commands.append(usage_match.group(1).strip())
            continue
        if re.match(r"^(?:\$\s*)?ord\s+", line):
            commands.append(re.sub(r"^\$\s*", "", line).strip())
            continue
        for backtick in re.finditer(r"`([^`\n]+)`", line):
            inner = backtick.group(1).strip()
            if re.match(r"^(?:\$\s*)?ord\s+", inner):
                commands.append(re.sub(r"^\$\s*", "", inner).strip())
    return commands


def audit_try_cli_sandbox(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    fixtures_path = site_dir / "cli-fixtures.json"
    try_path = site_dir / "try.html"
    site_js_path = site_dir / "site.js"
    build_path = site_dir / "build.mjs"

    for name, path in (
        ("cli-fixtures.json", fixtures_path),
        ("try.html", try_path),
        ("site.js", site_js_path),
    ):
        if not path.is_file():
            errors.append(f"missing site/{name}")
    if errors:
        return errors

    fixtures_text = fixtures_path.read_text(encoding="utf-8")
    try_text = try_path.read_text(encoding="utf-8")
    site_js_text = site_js_path.read_text(encoding="utf-8")

    for name, text in (
        ("cli-fixtures.json", fixtures_text),
        ("try.html", try_text),
        ("site.js", site_js_text),
    ):
        if re.search(r"\bschema_version\b", text):
            errors.append(f"site/{name}: contains forbidden legacy key 'schema_version'")

    if re.search(r"""(?:"result"|\bresult)\s*:""", site_js_text):
        errors.append("site/site.js: contains forbidden legacy 'result:' fixture key")
    if "/*__CLI_FIXTURES__*/ {}" not in site_js_text:
        errors.append("site/site.js: missing /*__CLI_FIXTURES__*/ {} build injection marker")

    try:
        fixtures = json.loads(fixtures_text)
    except json.JSONDecodeError as exc:
        return errors + [f"site/cli-fixtures.json: invalid JSON ({exc})"]

    if not isinstance(fixtures, dict) or not fixtures:
        return errors + ["site/cli-fixtures.json: root must be a non-empty JSON object"]

    parser = _TrySandboxParser()
    parser.feed(try_text)
    parser.close()

    button_cmds = [b["cmd"] for b in parser.buttons if b["cmd"]]
    button_cmd_set = set(button_cmds)
    fixture_keys = set(fixtures.keys())

    missing_fixtures = sorted(button_cmd_set - fixture_keys)
    extra_fixtures = sorted(fixture_keys - button_cmd_set)
    if missing_fixtures:
        errors.append(
            f"site/cli-fixtures.json: missing fixture(s) for try.html buttons: {', '.join(missing_fixtures)}"
        )
    if extra_fixtures:
        errors.append(
            f"site/cli-fixtures.json: unused fixture(s) not referenced in try.html: {', '.join(extra_fixtures)}"
        )

    cli_audit = _load_prototype_cli_audit(repo_root)
    global_flags, commands = cli_audit.load_ord_cli_schema()

    agent_example_scopes: list[str] = []
    for btn in parser.buttons:
        example = btn["example"]
        if not example:
            errors.append(f"site/try.html: button data-cmd={btn['cmd']!r} missing data-example")
            continue
        cmd_err = cli_audit.validate_ord_command(example, global_flags, commands)
        if cmd_err is not None:
            errors.append(f"site/try.html: button {btn['cmd']!r} invalid CLI example: {cmd_err}")
        if btn["cmd"] == "agent":
            try:
                tokens = shlex.split(example)
            except ValueError:
                tokens = example.split()
            for idx, tok in enumerate(tokens):
                if tok == "--scope" and idx + 1 < len(tokens):
                    agent_example_scopes.append(tokens[idx + 1])
                elif tok.startswith("--scope="):
                    agent_example_scopes.append(tok.split("=", 1)[1])

    initial_example = parser.elements.get("example", "").strip()
    if initial_example:
        cmd_err = cli_audit.validate_ord_command(initial_example, global_flags, commands)
        if cmd_err is not None:
            errors.append(f"site/try.html: #example invalid CLI command: {cmd_err}")

    for key, fx in fixtures.items():
        label = f"site/cli-fixtures.json[{key}]"
        if not isinstance(fx, dict):
            errors.append(f"{label}: fixture entry must be an object")
            continue
        for field in ("status", "diff"):
            if not isinstance(fx.get(field), str) or not fx[field].strip():
                errors.append(f"{label}: {field!r} must be a non-empty string")
        payload = fx.get("json")
        errors.extend(_validate_cli_v1_envelope(payload, label))

        if isinstance(fx.get("diff"), str):
            for raw_cmd in _extract_fixture_diff_commands(fx["diff"]):
                for expanded in cli_audit._expand_help_brackets(raw_cmd):
                    cmd_err = cli_audit.validate_ord_command(expanded, global_flags, commands)
                    if cmd_err is not None:
                        errors.append(f"{label}: invalid CLI command in diff: {cmd_err}")

        if isinstance(payload, dict) and payload.get("ok") is True and isinstance(payload.get("data"), dict):
            data = payload["data"]
            if key == "git-mapping":
                if "mappings" in data:
                    errors.append(f"{label}: use data.entries instead of data.mappings for ord git mapping")
                if not isinstance(data.get("entries"), list):
                    errors.append(f"{label}: ord git mapping must emit data.entries list")
            elif key == "restore":
                default_source = data.get("default_source")
                if default_source is not None and default_source != "@-":
                    errors.append(
                        f"{label}: restore default_source must be '@-', got {default_source!r}"
                    )
            elif key == "agent":
                scopes = data.get("scope")
                touched = data.get("touched_paths")
                if not isinstance(scopes, list) or not scopes or not all(isinstance(s, str) for s in scopes):
                    errors.append(f"{label}: agent ok:true fixture must include non-empty data.scope list")
                if not isinstance(touched, list) or not touched or not all(isinstance(p, str) for p in touched):
                    errors.append(
                        f"{label}: agent ok:true fixture must include non-empty data.touched_paths list"
                    )
                if isinstance(scopes, list) and isinstance(touched, list):
                    for expected_scope in agent_example_scopes:
                        if expected_scope not in scopes:
                            errors.append(
                                f"{label}: data.scope {scopes!r} missing scope {expected_scope!r} from site/try.html"
                            )
                    for path in touched:
                        if not any(_path_matches_scope_glob(path, glob) for glob in scopes):
                            errors.append(
                                f"{label}: ok:true reports out-of-scope path {path!r} outside {scopes!r}"
                            )

    init_fx = fixtures.get("init")
    if isinstance(init_fx, dict):
        build_text = build_path.read_text(encoding="utf-8") if build_path.is_file() else ""
        uses_placeholders = False
        expected_literal = {
            "cmd-status-pill": init_fx.get("status", ""),
            "cmd-diff-output": init_fx.get("diff", ""),
            "cmd-json-pill": "ok: true" if isinstance(init_fx.get("json"), dict) and init_fx["json"].get("ok") else "ok: false",
        }
        for elem_id, placeholder in _TRY_INIT_PLACEHOLDERS.items():
            if elem_id not in parser.elements:
                errors.append(f"site/try.html: missing #{elem_id} initial sandbox element")
                continue
            actual = parser.elements[elem_id].strip()
            if actual == placeholder:
                uses_placeholders = True
                if placeholder not in build_text:
                    errors.append(f"site/build.mjs: does not expand {placeholder} for site/try.html")
            elif elem_id == "cmd-json-output":
                try:
                    parsed_initial = json.loads(actual)
                except json.JSONDecodeError as exc:
                    errors.append(f"site/try.html: #cmd-json-output is not valid JSON ({exc})")
                else:
                    errors.extend(_validate_cli_v1_envelope(parsed_initial, "site/try.html#cmd-json-output"))
                    if parsed_initial != init_fx.get("json"):
                        errors.append(
                            "site/try.html: #cmd-json-output does not match site/cli-fixtures.json[init]"
                        )
            elif actual != expected_literal[elem_id]:
                errors.append(
                    f"site/try.html: #{elem_id} does not match site/cli-fixtures.json[init]"
                )
        if uses_placeholders and "cli-fixtures.json" not in build_text:
            errors.append("site/build.mjs: must read cli-fixtures.json to populate try.html placeholders")

    return errors


def audit_build_and_worker(site_dir: Path) -> list[str]:
    errors: list[str] = []
    build_script = site_dir / "build.mjs"
    if not build_script.is_file():
        return ["missing site/build.mjs"]

    build_proc = subprocess.run(
        ["node", str(build_script)],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if build_proc.returncode != 0:
        detail = (build_proc.stderr or build_proc.stdout).strip()
        return [f"node site/build.mjs failed (exit {build_proc.returncode}): {detail}"]

    worker_path = site_dir / "dist" / "worker.mjs"
    if not worker_path.is_file():
        return ["site/dist/worker.mjs was not generated by site/build.mjs"]

    node_probe = """
import { pathToFileURL } from 'node:url';
const workerMod = await import(pathToFileURL(process.argv[1]).href);
const worker = workerMod.default;
const errors = [];

async function check(path, method = 'GET') {
  const res = await worker.fetch(new Request('https://ordinality.dev' + path, { method }));
  const text = await res.text();
  return {
    status: res.status,
    ct: res.headers.get('content-type') || '',
    allow: res.headers.get('allow') || '',
    location: res.headers.get('location') || '',
    xcto: res.headers.get('x-content-type-options') || '',
    text
  };
}

for (const route of ['/', '/how-it-works/', '/try/', '/docs/', '/status/']) {
  const r = await check(route, 'GET');
  if (r.status !== 200) errors.push(`${route}: expected 200, got ${r.status}`);
  if (r.ct !== 'text/html; charset=utf-8') errors.push(`${route}: unexpected content-type ${r.ct}`);
  if (/\\{\\{\\w+\\}\\}/.test(r.text)) errors.push(`${route}: unexpanded template placeholder`);
  if (r.text.includes('/404.html')) errors.push(`${route}: nav or page references /404.html`);
  if (!r.text.includes('href="/workbench/"')) errors.push(`${route}: missing Workbench nav link`);
}

const wbRoot = await check('/workbench/', 'GET');
if (wbRoot.status !== 200) errors.push(`GET /workbench/: expected 200, got ${wbRoot.status}`);
if (wbRoot.ct !== 'text/html; charset=utf-8') errors.push(`GET /workbench/: unexpected content-type ${wbRoot.ct}`);
if (!wbRoot.text.includes('href="/how-it-works/"')) errors.push('GET /workbench/: missing rewritten /how-it-works/ link');
if (!wbRoot.text.includes('href="/try/"')) errors.push('GET /workbench/: missing rewritten /try/ link');

const wbSlash = await check('/workbench', 'GET');
if (wbSlash.status !== 308 || wbSlash.location !== '/workbench/') {
  errors.push(`GET /workbench: expected 308 -> /workbench/, got ${wbSlash.status} -> ${wbSlash.location}`);
}

const homeRedirect = await check('/Home.html', 'GET');
if (homeRedirect.status !== 308 || homeRedirect.location !== '/workbench/#working-copy') {
  errors.push(`GET /Home.html: expected 308 -> /workbench/#working-copy, got ${homeRedirect.status} -> ${homeRedirect.location}`);
}

const wbCss = await check('/workbench/tokens.css', 'GET');
if (wbCss.status !== 200 || wbCss.ct !== 'text/css; charset=utf-8' || wbCss.xcto !== 'nosniff') {
  errors.push(`GET /workbench/tokens.css: unexpected response ${wbCss.status} ${wbCss.ct}`);
}

const wbJs = await check('/workbench/app.js', 'GET');
if (wbJs.status !== 200 || wbJs.ct !== 'text/javascript; charset=utf-8' || wbJs.xcto !== 'nosniff') {
  errors.push(`GET /workbench/app.js: unexpected response ${wbJs.status} ${wbJs.ct}`);
}

const nfGet = await check('/definitely-not-a-route', 'GET');
if (nfGet.status !== 404) errors.push(`GET 404: expected 404, got ${nfGet.status}`);
if (nfGet.ct !== 'text/html; charset=utf-8') errors.push(`GET 404: expected text/html; charset=utf-8, got ${nfGet.ct}`);
if (!nfGet.text.includes('<!doctype html>')) errors.push('GET 404: response does not use site/layout.html');
if (!nfGet.text.includes('href="/"')) errors.push('GET 404: missing link back to /');
if (!nfGet.text.includes('href="/docs/"')) errors.push('GET 404: missing link to /docs/');

const nfHead = await check('/definitely-not-a-route', 'HEAD');
if (nfHead.status !== 404) errors.push(`HEAD 404: expected 404, got ${nfHead.status}`);
if (nfHead.ct !== 'text/html; charset=utf-8') errors.push(`HEAD 404: expected text/html; charset=utf-8, got ${nfHead.ct}`);
if (nfHead.text.length !== 0) errors.push(`HEAD 404: expected empty body, got ${nfHead.text.length} bytes`);

const direct404 = await check('/404.html', 'GET');
if (direct404.status !== 404) errors.push(`GET /404.html: expected 404, got ${direct404.status}`);

const sitemap = await check('/sitemap.xml', 'GET');
if (sitemap.status !== 200) errors.push(`GET /sitemap.xml: expected 200, got ${sitemap.status}`);
if (sitemap.text.includes('404')) errors.push('GET /sitemap.xml: must not include 404 route');

const tryPage = await check('/try/', 'GET');
if (tryPage.text.includes('schema_version')) errors.push('GET /try/: contains legacy schema_version');
if (tryPage.text.includes('"result":')) errors.push('GET /try/: contains legacy top-level "result"');
if (!tryPage.text.includes('"schema": "ordinality.cli.v1"')) errors.push('GET /try/: missing ordinality.cli.v1 initial JSON');

const siteJs = await check('/assets/site.js', 'GET');
if (siteJs.status !== 200) errors.push(`GET /assets/site.js: expected 200, got ${siteJs.status}`);
if (siteJs.text.includes('__CLI_FIXTURES__')) errors.push('GET /assets/site.js: unexpanded __CLI_FIXTURES__ placeholder');
if (siteJs.text.includes('schema_version')) errors.push('GET /assets/site.js: contains legacy schema_version');
if (!siteJs.text.includes('"ordinality.cli.v1"')) errors.push('GET /assets/site.js: missing injected cli-fixtures.json payload');

const method405 = await check('/', 'POST');
if (method405.status !== 405) errors.push(`POST /: expected 405, got ${method405.status}`);

console.log(JSON.stringify({ errors }));
"""
    probe_proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_probe, str(worker_path)],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if probe_proc.returncode != 0:
        detail = (probe_proc.stderr or probe_proc.stdout).strip()
        return [f"worker runtime probe failed (exit {probe_proc.returncode}): {detail}"]

    try:
        payload = json.loads(probe_proc.stdout)
    except json.JSONDecodeError as exc:
        return [f"worker runtime probe emitted invalid JSON: {exc}"]

    for err in payload.get("errors", []):
        errors.append(f"worker runtime: {err}")
    return errors


def run_audit(site_dir: Path = SITE_DIR, summary_md: Path | None = None) -> dict[str, Any]:
    if summary_md is None:
        summary_md = site_dir.parent / "docs" / "SUMMARY.md"
    checks = {
        "status_and_honesty": audit_status_and_honesty(site_dir),
        "install_parity": audit_install_parity(site_dir),
        "docs_links": audit_docs_links(site_dir, summary_md),
        "mobile_css": audit_mobile_css(site_dir),
        "tablist_aria": audit_tablist_aria(site_dir),
        "try_cli_sandbox": audit_try_cli_sandbox(site_dir),
        "build_and_worker": audit_build_and_worker(site_dir),
    }
    all_errors = [err for errs in checks.values() for err in errs]
    return {
        "passed": not all_errors,
        "error_count": len(all_errors),
        "checks": checks,
        "errors": all_errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit site/ parity, CSS cascade, 404, and Worker build.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON report.")
    args = parser.parse_args(argv)

    report = run_audit()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for name, errs in report["checks"].items():
            status = "PASS" if not errs else f"FAIL ({len(errs)})"
            print(f"SITE AUDIT [{name}]: {status}")
            for err in errs:
                print(f"  FAIL: {err}", file=sys.stderr)
        if not report["passed"]:
            print(f"AUDIT FAILED: {report['error_count']} error(s)", file=sys.stderr)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
