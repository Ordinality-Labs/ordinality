#!/usr/bin/env python3
"""Automated build, preview-honesty, and onboarding coverage audit for site/.

Verifies that the ordinality.dev Cloudflare Worker source under `site/`:
- builds cleanly via `node site/build.mjs` into a lightweight `dist/worker.mjs`
  without bundling `mdBook` output,
- preserves preview-honesty rules (no stale `65a673b8` snapshot, no `1.0 format
  approved` label, and no unqualified FIPS, CNSA 2.0, certification,
  hardware-backed key, or frozen format claims),
- keeps Cloudflare account/zone IDs outside the repository, and
- covers macOS, Linux, Windows, Git colocation (`ord init` + `--no-git`),
  `ord-tui`, `editors/vscode`, `docs/prototypes/`, and direct links to the
  repository docs under `blob/main/docs/` and built-in `/workbench/` walkthrough.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SITE_DIR = REPO_ROOT / "site"
REPO_URL = "https://github.com/Ordinality-Labs/ordinality"
REPO_DOCS_URL = f"{REPO_URL}/blob/main/docs"
WALKTHROUGH_URL = "/workbench/"
DISABLED_PAGES_HOST = "ordinality-labs.github.io"
MAX_WORKER_BUNDLE_BYTES = 512 * 1024

SITE_SOURCE_FILES: tuple[str, ...] = (
    "home.html",
    "workflow.html",
    "try.html",
    "pricing.html",
    "portal.html",
    "docs.html",
    "status.html",
    "layout.html",
    "build.mjs",
    "site.js",
)

HTML_TAG_RE = re.compile(r"<[^>]+>")
BLOCK_SPLIT_RE = re.compile(
    r"</?(?:p|li|dd|dt|td|th|figcaption|h[1-6]|div|section|aside|caption|title)\b[^>]*>",
    re.IGNORECASE,
)

ALLOWED_FIPS_STD_RE = re.compile(
    r"\bFIPS\s+(?:180-4|186-5|197|198-1|202|203|204|205)\b",
    re.IGNORECASE,
)

_CLAUSE_CHAR = r"(?:[^.;\n]|\.\d)"

NEGATED_HONESTY_RULES: tuple[tuple[str, re.Pattern[str], re.Pattern[str]], ...] = (
    (
        "FIPS validation claim",
        re.compile(r"\bfips\b", re.IGNORECASE),
        re.compile(rf"\b(?:no|not|without|non[- ]){_CLAUSE_CHAR}{{0,60}}\bfips\b", re.IGNORECASE),
    ),
    (
        "CNSA 2.0 compliance claim",
        re.compile(r"\bcnsa\s*2\.0\b|\bcnsa\b", re.IGNORECASE),
        re.compile(
            rf"\b(?:no|not|neither|without|non[- ]){_CLAUSE_CHAR}{{0,120}}\bcnsa(?:\s*2\.0)?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "cryptographic certification claim",
        re.compile(r"\b(?:cryptographic\s+)?certif(?:ied|ication)\b", re.IGNORECASE),
        re.compile(
            rf"\b(?:no|not|without){_CLAUSE_CHAR}{{0,80}}\bcertif(?:ied|ication)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "hardware-backed key claim",
        re.compile(r"\bhardware[- ]backed\b", re.IGNORECASE),
        re.compile(
            rf"\b(?:no|not|without){_CLAUSE_CHAR}{{0,60}}\bhardware[- ]backed\b",
            re.IGNORECASE,
        ),
    ),
    (
        "frozen file format claim",
        re.compile(r"\bfrozen\s+(?:file\s+|wire\s+)?formats?\b", re.IGNORECASE),
        re.compile(
            r"\b(?:unfrozen|not\s+frozen|no\s+frozen)\b",
            re.IGNORECASE,
        ),
    ),
)

FORBIDDEN_STALE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("stale 65a673b8 commit snapshot", re.compile(r"\b65a673b8\b", re.IGNORECASE)),
    (
        "stale 1.0 format approved label",
        re.compile(r"\b1\.0\s+format\s+approved\b", re.IGNORECASE),
    ),
    (
        "embedded Cloudflare account/zone identifier",
        re.compile(
            r"(?:cloudflare_account_id|cloudflare_zone_id|\b(?:account_id|zone_id)\s*[:=]\s*['\"][0-9a-f]{32}['\"])",
            re.IGNORECASE,
        ),
    ),
    (
        "disabled GitHub Pages URL (ordinality-labs.github.io)",
        re.compile(r"ordinality-labs\.github\.io", re.IGNORECASE),
    ),
)


def _iter_text_blocks(raw: str) -> list[str]:
    blocks: list[str] = []
    for chunk in BLOCK_SPLIT_RE.split(raw):
        cleaned = re.sub(r"\s+", " ", HTML_TAG_RE.sub(" ", chunk)).strip()
        if cleaned:
            blocks.append(cleaned)
    return blocks


def check_site_honesty(site_dir: Path = DEFAULT_SITE_DIR) -> list[str]:
    """Audit site/ source files for preview-honesty, stale pins, and secret hygiene."""
    findings: list[str] = []
    for name in SITE_SOURCE_FILES:
        path = site_dir / name
        if not path.is_file():
            findings.append(f"site/{name}: required source file is missing")
            continue
        raw = path.read_text(encoding="utf-8")
        for label, pattern in FORBIDDEN_STALE_PATTERNS:
            if pattern.search(raw):
                findings.append(f"site/{name}: forbidden {label}")

        if name.endswith(".html"):
            blocks = _iter_text_blocks(raw)
        else:
            blocks = [line.strip() for line in raw.splitlines() if line.strip()]

        for block in blocks:
            sanitized = ALLOWED_FIPS_STD_RE.sub("", block)
            for label, trigger_re, negation_re in NEGATED_HONESTY_RULES:
                if trigger_re.search(sanitized) and not negation_re.search(sanitized):
                    snippet = block[:120]
                    findings.append(
                        f"site/{name}: preview-honesty violation ({label}) in {snippet!r}"
                    )
    return findings


def check_site_content(site_dir: Path = DEFAULT_SITE_DIR) -> list[str]:
    """Verify required onboarding coverage across site/try.html, status.html, docs.html, and build.mjs."""
    findings: list[str] = []

    try_path = site_dir / "try.html"
    if try_path.is_file():
        try_html = try_path.read_text(encoding="utf-8")
        for needle, desc in (
            ('value="macos"', "macOS platform picker button"),
            ('value="linux"', "Linux platform picker button"),
            ('value="windows"', "Windows platform picker button"),
            ('data-system="macos"', "macOS quickstart/verify snippet"),
            ('data-system="linux"', "Linux quickstart/verify snippet"),
            ('data-system="windows"', "Windows quickstart/verify snippet"),
            ("ord init", "Git-colocated ord init command"),
            ("--no-git", "standalone --no-git option"),
            ("ord-mcp", "ord-mcp prebuilt archive reference"),
        ):
            if needle not in try_html:
                findings.append(f"site/try.html: missing {desc} ({needle!r})")
        if not re.search(r"git[- ]colocat", try_html, re.IGNORECASE):
            findings.append("site/try.html: missing Git colocation reference")
        for block in re.findall(r'<div[^>]*class="[^"]*\bsnippet\b[^"]*"[^>]*>.*?</div>\s*<pre>.*?</pre>|<p\b[^>]*>.*?</p>', try_html, re.IGNORECASE | re.DOTALL):
            plain = re.sub(r"\s+", " ", HTML_TAG_RE.sub(" ", block)).strip()
            if (
                "bash scripts/m5-demo-contract.sh" in plain
                and re.search(r"\bmacos\b", plain, re.IGNORECASE)
                and not re.search(r"--offline-runner|ORD_M5_OFFLINE_RUNNER|\bord-demo\b", plain)
            ):
                findings.append(
                    "site/try.html: labels bare `bash scripts/m5-demo-contract.sh` for macOS without `--offline-runner`, `ORD_M5_OFFLINE_RUNNER`, or `ord-demo` guidance"
                )
        if "{{docs}}" not in try_html and REPO_DOCS_URL not in try_html:
            findings.append("site/try.html: missing repository docs link")
        if "{{walkthrough}}" not in try_html and WALKTHROUGH_URL not in try_html:
            findings.append("site/try.html: missing /workbench/ walkthrough link")

    status_path = site_dir / "status.html"
    if status_path.is_file():
        status_html = status_path.read_text(encoding="utf-8")
        for needle, desc in (
            ("early developer preview", "early developer preview status"),
            ("macOS", "macOS platform coverage"),
            ("Linux", "Linux platform coverage"),
            ("Windows", "Windows platform coverage"),
            ("ord-tui", "ord-tui reference"),
            ("ord-mcp", "ord-mcp reference"),
            ("sidecars/ord-mcp/README.md", "ord-mcp sidecar README link"),
            ("editors/vscode", "editors/vscode reference"),
            ("docs/prototypes/", "docs/prototypes/ reference"),
        ):
            if needle.lower() not in status_html.lower():
                findings.append(f"site/status.html: missing {desc} ({needle!r})")
        if not re.search(r"git[- ]colocat", status_html, re.IGNORECASE):
            findings.append("site/status.html: missing Git colocation reference")
        if "{{docs}}" not in status_html and REPO_DOCS_URL not in status_html:
            findings.append("site/status.html: missing repository docs link")
        if "{{walkthrough}}" not in status_html and WALKTHROUGH_URL not in status_html:
            findings.append("site/status.html: missing /workbench/ walkthrough link")

    docs_path = site_dir / "docs.html"
    if docs_path.is_file():
        docs_html = docs_path.read_text(encoding="utf-8")
        for needle, desc in (
            ("ord-tui", "ord-tui reference"),
            ("ord-mcp", "ord-mcp reference"),
            ("sidecars/ord-mcp/README.md", "ord-mcp sidecar README link"),
            ("editors/vscode", "editors/vscode reference"),
            ("docs/prototypes/", "docs/prototypes/ reference"),
        ):
            if needle.lower() not in docs_html.lower():
                findings.append(f"site/docs.html: missing {desc} ({needle!r})")
        if not re.search(r"git[- ]colocat", docs_html, re.IGNORECASE):
            findings.append("site/docs.html: missing Git colocation reference")
        if "{{docs}}" not in docs_html and REPO_DOCS_URL not in docs_html:
            findings.append("site/docs.html: missing repository docs link")
        if "{{walkthrough}}" not in docs_html and WALKTHROUGH_URL not in docs_html:
            findings.append("site/docs.html: missing /workbench/ walkthrough link")

    docs_dir = site_dir.parent / "docs"
    blob_docs_prefix = f"{REPO_DOCS_URL}/"
    for name in ("docs.html", "status.html", "try.html"):
        page_path = site_dir / name
        if not page_path.is_file():
            continue
        expanded = (
            page_path.read_text(encoding="utf-8")
            .replace("{{repo}}", REPO_URL)
            .replace("{{docs}}", REPO_DOCS_URL)
            .replace("{{walkthrough}}", WALKTHROUGH_URL)
        )
        for href in re.findall(r'href="([^"]+)"', expanded):
            if DISABLED_PAGES_HOST in href.lower():
                findings.append(f"site/{name}: links to disabled GitHub Pages URL ({href})")
            elif href.startswith(blob_docs_prefix):
                rel_doc = href[len(blob_docs_prefix) :].split("#", 1)[0].split("?", 1)[0]
                if not rel_doc:
                    findings.append(f"site/{name}: empty docs path in {href}")
                elif docs_dir.is_dir() and not (docs_dir / rel_doc).is_file():
                    findings.append(
                        f"site/{name}: linked doc does not exist at docs/{rel_doc} ({href})"
                    )

    build_path = site_dir / "build.mjs"
    if build_path.is_file():
        build_js = build_path.read_text(encoding="utf-8")
        if DISABLED_PAGES_HOST in build_js.lower():
            findings.append(
                f"site/build.mjs: hardcodes disabled GitHub Pages host ({DISABLED_PAGES_HOST!r})"
            )
        if REPO_DOCS_URL not in build_js:
            findings.append(
                f"site/build.mjs: missing repository docs URL ({REPO_DOCS_URL!r})"
            )
        if not re.search(r"\bwalkthrough\s*=\s*['\"]/workbench/['\"]", build_js):
            findings.append(
                f"site/build.mjs: missing walkthrough URL ({WALKTHROUGH_URL!r})"
            )

    return findings


def check_site_build(
    site_dir: Path = DEFAULT_SITE_DIR,
    *,
    node_bin: str | None = None,
) -> list[str]:
    """Run `node site/build.mjs` and verify the generated Worker bundle is valid and lightweight."""
    resolved_node = node_bin or shutil.which("node")
    if not resolved_node:
        return ["site/build.mjs: `node` executable not found on PATH"]

    build_script = site_dir / "build.mjs"
    if not build_script.is_file():
        return [f"site/build.mjs: missing build script at {build_script}"]

    proc = subprocess.run(
        [resolved_node, str(build_script)],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return [f"site/build.mjs: build failed (exit {proc.returncode}): {detail}"]

    worker_path = site_dir / "dist" / "worker.mjs"
    if not worker_path.is_file():
        return ["site/dist/worker.mjs: build succeeded but worker bundle was not created"]

    size = worker_path.stat().st_size
    if size > MAX_WORKER_BUNDLE_BYTES:
        return [
            f"site/dist/worker.mjs: bundle size {size} bytes exceeds lightweight limit "
            f"of {MAX_WORKER_BUNDLE_BYTES} bytes (do not bundle mdBook into Worker)"
        ]

    bundle = worker_path.read_text(encoding="utf-8")
    findings: list[str] = []
    for route in ('"/"', '"/try/"', '"/docs/"', '"/status/"'):
        if route not in bundle:
            findings.append(f"site/dist/worker.mjs: missing packaged route {route}")
    if "mdbook" in bundle.lower():
        findings.append("site/dist/worker.mjs: unexpected mdBook asset reference in Worker bundle")
    return findings


def find_live_site_drift(origin: str = "https://ordinality.dev") -> list[str]:
    """Run live-site drift and external link checks against ordinality.dev."""
    live_audit_script = DEFAULT_SITE_DIR / "live_audit.py"
    proc = subprocess.run(
        [sys.executable, str(live_audit_script), "--origin", origin, "--json"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError:
        detail = (proc.stderr or proc.stdout).strip()
        return [
            f"site/live_audit.py: failed to parse JSON output (exit {proc.returncode}): {detail}"
        ]
    if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
        return [f"site/live_audit.py: unexpected JSON output shape: {parsed!r}"]
    return parsed


def find_site_drift(
    site_dir: Path = DEFAULT_SITE_DIR,
    *,
    run_build: bool = True,
    node_bin: str | None = None,
    check_live: bool = False,
    live_origin: str = "https://ordinality.dev",
) -> list[str]:
    """Run all site/ honesty, onboarding coverage, build, and optional live-site checks."""
    findings: list[str] = []
    findings.extend(check_site_honesty(site_dir))
    findings.extend(check_site_content(site_dir))
    if run_build:
        findings.extend(check_site_build(site_dir, node_bin=node_bin))
    if check_live:
        findings.extend(find_live_site_drift(origin=live_origin))
    return findings


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Audit site/ Worker build, preview honesty, and onboarding coverage."
    )
    parser.add_argument(
        "--site-dir",
        type=Path,
        default=DEFAULT_SITE_DIR,
        help=f"Path to site source directory (default: {DEFAULT_SITE_DIR}).",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Skip running `node site/build.mjs` (check source files only).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    findings = find_site_drift(args.site_dir, run_build=not args.skip_build)
    if findings:
        print(f"Site audit failed ({len(findings)} finding(s)):", file=sys.stderr)
        for item in findings:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print(f"Site audit passed for {args.site_dir}: 0 findings.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
