#!/usr/bin/env python3
"""Extract and execute runnable snippets from site/try.html against ord.

Designed with a clean HTML snippet extractor keyed by (section_id, system) so
future Windows CI jobs can reuse the same extractor for PowerShell snippets.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TRY_HTML = ROOT / "site" / "try.html"
DEFAULT_DOCS_HTML = ROOT / "site" / "docs.html"
UNIX_ORD_LINES = (
    'ORD="${ORD:-$([ -x "$PWD/target/release/ord" ] && printf \'%s\' "$PWD/target/release/ord" || command -v ordinality || command -v ord)}"',
    'ORD="${ORD:-$PWD/target/release/ord}"',
    'ORD="$PWD/target/release/ord"',
)
REQUIRED_SECTIONS = ("quickstart", "verify")
REQUIRED_SYSTEMS = ("macos", "linux", "windows")
POSIX_SYSTEMS = ("linux", "macos")
PROOF_VERIFY_RE = re.compile(r"ord\s+proof\s+verify\b[^\n\"'<]*")


class _SiteSnippetParser(HTMLParser):
    """Extract <pre><code> snippets scoped by <section id=...> and data-system."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._section_stack: list[str | None] = []
        self._system_stack: list[str | None] = []
        self._in_pre = False
        self._in_code = False
        self._buf: list[str] = []
        self.snippets: dict[tuple[str, str], str] = {}

    def _current_section(self) -> str | None:
        for sec in reversed(self._section_stack):
            if sec is not None:
                return sec
        return None

    def _current_system(self) -> str | None:
        for sys_name in reversed(self._system_stack):
            if sys_name is not None:
                return sys_name
        return None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "section":
            self._section_stack.append(attr_map.get("id"))
        elif tag == "div":
            self._system_stack.append(attr_map.get("data-system"))
        elif tag == "pre":
            self._in_pre = True
        elif tag == "code" and self._in_pre:
            self._in_code = True
            self._buf = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "code" and self._in_code:
            self._in_code = False
            section = self._current_section()
            system = self._current_system()
            if section is not None and system is not None:
                self.snippets[(section, system)] = "".join(self._buf)
            self._buf = []
        elif tag == "pre":
            self._in_pre = False
        elif tag == "div" and self._system_stack:
            self._system_stack.pop()
        elif tag == "section" and self._section_stack:
            self._section_stack.pop()

    def handle_data(self, data: str) -> None:
        if self._in_code:
            self._buf.append(data)


def extract_snippets(html_text: str) -> dict[tuple[str, str], str]:
    """Return {(section_id, system): snippet_source} from site/try.html."""
    parser = _SiteSnippetParser()
    parser.feed(html_text)
    parser.close()
    return parser.snippets


def validate_trust_anchors(try_html: str, docs_html: str) -> list[str]:
    """Ensure every `ord proof verify` example in site HTML passes --trust-anchors."""
    errors: list[str] = []
    for label, text in (("site/try.html", try_html), ("site/docs.html", docs_html)):
        matches = PROOF_VERIFY_RE.findall(text)
        if not matches:
            errors.append(f"{label}: expected at least one `ord proof verify` example")
            continue
        for match in matches:
            if "--trust-anchors" not in match:
                errors.append(f"{label}: `ord proof verify` example missing --trust-anchors: {match!r}")
    return errors


def prepare_linux_snippet(snippet: str, ord_bin: Path) -> str:
    """Substitute the default release ord path with the test binary path."""
    quoted = str(ord_bin).replace("'", "'\"'\"'")
    for ord_line in UNIX_ORD_LINES:
        if ord_line in snippet:
            return snippet.replace(ord_line, f"ORD='{quoted}'", 1)
    raise ValueError(f"Expected one of {UNIX_ORD_LINES!r} in Unix Bash snippet")


def parse_verify_json(stdout: str) -> dict[str, object]:
    """Parse the JSON verdict printed by `ord proof verify ... --json`."""
    candidates = [line.strip() for line in stdout.splitlines() if line.strip().startswith("{")]
    for candidate in reversed(candidates):
        try:
            payload = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        data = payload.get("data")
        if isinstance(data, dict) and "accepted" in data:
            return payload
        if "accepted" in payload:
            return payload
    raise ValueError(f"Could not locate proof verify JSON object in stdout:\n{stdout}")


def run_linux_snippets(
    snippets: dict[tuple[str, str], str],
    ord_bin: Path,
    *,
    repo_root: Path = ROOT,
    systems: tuple[str, ...] = POSIX_SYSTEMS,
) -> None:
    """Run Section 02 (quickstart) and Section 03 (verify) POSIX shell snippets."""
    bash = shutil.which("bash")
    if bash is None:
        raise RuntimeError("bash executable not found on PATH")

    with tempfile.TemporaryDirectory(prefix="ord-site-try-smoke-") as tmp_root:
        tmp_path = Path(tmp_root)
        env = os.environ.copy()
        env["TMPDIR"] = str(tmp_path / "tmp")
        env["HOME"] = str(tmp_path / "home")
        env["XDG_CONFIG_HOME"] = str(tmp_path / "xdg-config")
        env["XDG_DATA_HOME"] = str(tmp_path / "xdg-data")
        for key in ("TMPDIR", "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME"):
            Path(env[key]).mkdir(parents=True, exist_ok=True)

        for system in systems:
            for section in REQUIRED_SECTIONS:
                key = (section, system)
                if key not in snippets:
                    raise ValueError(f"Missing {system} snippet for section {section!r}")
                script = prepare_linux_snippet(snippets[key], ord_bin)
                print(f"==> Running site/try.html #{section} ({system})")
                proc = subprocess.run(
                    [bash, "-c", script],
                    cwd=repo_root,
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"site/try.html #{section} ({system}) exited {proc.returncode}\n"
                        f"stdout:\n{proc.stdout}\n"
                        f"stderr:\n{proc.stderr}"
                    )
                if section == "verify":
                    payload = parse_verify_json(proc.stdout)
                    verdict = payload.get("data") if isinstance(payload.get("data"), dict) else payload
                    if verdict.get("accepted") is not True or verdict.get("code") != "OK":
                        raise RuntimeError(
                            f"site/try.html #verify ({system}) expected accepted=true and code=OK, got: {payload!r}\n"
                            f"stdout:\n{proc.stdout}"
                        )
                    if '"accepted":true' not in proc.stdout.replace(" ", "") or '"code":"OK"' not in proc.stdout.replace(" ", ""):
                        raise RuntimeError(f"site/try.html #verify ({system}) stdout missing expected JSON fields:\n{proc.stdout}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Extract and execute runnable Linux Bash snippets from site/try.html against ord."
    )
    parser.add_argument(
        "--ord",
        default=os.environ.get("ORD", "target/debug/ord"),
        help="Path to the compiled ord binary (default: $ORD or target/debug/ord).",
    )
    parser.add_argument(
        "--try-html",
        type=Path,
        default=DEFAULT_TRY_HTML,
        help="Path to site/try.html.",
    )
    parser.add_argument(
        "--docs-html",
        type=Path,
        default=DEFAULT_DOCS_HTML,
        help="Path to site/docs.html.",
    )
    parser.add_argument(
        "--system",
        choices=("all", "linux", "macos"),
        default="all",
        help="POSIX snippet platform(s) to execute (default: all).",
    )
    args = parser.parse_args(argv)

    ord_bin = Path(args.ord).resolve()
    if not (ord_bin.is_file() and os.access(ord_bin, os.X_OK)):
        print(f"error: ord binary not found or not executable: {ord_bin}", file=sys.stderr)
        return 1

    try_html_text = args.try_html.read_text(encoding="utf-8")
    docs_html_text = args.docs_html.read_text(encoding="utf-8")

    errors = validate_trust_anchors(try_html_text, docs_html_text)
    snippets = extract_snippets(try_html_text)
    for section in REQUIRED_SECTIONS:
        for system in REQUIRED_SYSTEMS:
            if (section, system) not in snippets:
                errors.append(f"{args.try_html}: missing {system} snippet for section #{section}")
    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return 1

    systems = POSIX_SYSTEMS if args.system == "all" else (args.system,)
    run_linux_snippets(snippets, ord_bin, systems=systems)

    print("Site try.html snippet smoke test passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
