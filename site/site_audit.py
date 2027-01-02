#!/usr/bin/env python3
"""Offline parity, CSS cascade, 404, and build audit gate for site/.

Checks:
  1. `node site/build.mjs` succeeds and produces `site/dist/worker.mjs`.
  2. Status and preview honesty: forbids "1.0 format approved", hardcoded commit
     snapshots, and unsupported compliance claims; requires early developer
     preview, unfrozen draft format, and macOS ad-hoc signing notices.
  3. Platform and install parity: requires Linux, macOS, and Windows plus
     prebuilt v0.1.0-preview.N archives, collision-aware installer scripts,
     GHCR container, and aws-lc-sys native build prerequisites, and ensures
     any Homebrew mention is scoped to numbered stable releases.
  4. Documentation links: verifies repository docs/ links against
     docs/SUMMARY.md, requires /workbench/ walkthrough links, forbids dead
     ordinality-labs.github.io URLs, and requires the onboarding tutorial,
     five-minute proof demo, CLI command reference, ord-tui, and
     ordinality-vscode entries.
  5. Mobile CSS cascade: verifies @media (max-width: 36rem) sets nav ul with
     justify-content: space-between and gap: 0 .25rem and is not overridden by
     a later @media (max-width: 54rem) nav ul rule.
  6. Worker runtime: verifies GET/HEAD 404 HTML responses, sitemap exclusion of
     404, valid 200 HTML routes with no unexpanded template placeholders or
     dead GitHub Pages URLs, and 405 for unsupported HTTP methods.
  7. Tablist ARIA: verifies every role="tablist" has role="tab" elements whose
     aria-controls IDs target role="tabpanel" elements with valid
     aria-labelledby references.
  8. Try CLI sandbox contract: validates site/try-fixtures.generated.json envelopes
     (`ordinality.cli.v1` with `schema`, `command`, `ok`, `data`/`error`),
     forbids `schema_version` and top-level `result`, verifies site/try.html
     initial output parity, checks `agent` scope consistency, and validates all
     `ord` commands against Rust Clap definitions via `load_ord_cli_schema`.
  9. CLI sandbox parity: verifies site/try.html and site/try-fixtures.generated.json match
     the Rust CLI ordinality.cli.v1 envelope, supports_json rules, clap flags,
     config keys, version fields, restore defaults, and refs/ord/parked rules.
 10. CLI fixtures & scopes: verifies interactive CLI fixtures and workflow
     steps in site/try-fixtures.generated.json, site/site.js, site/try.html, and
     site/workflow.html match real ord CLI flags, defaults, agent scopes,
     proof provenance, and undo confirmation requirements.
 11. Metadata and social card: verifies primary route <title> (<= 60 chars),
     <meta name="description"> (120-155 chars), uniqueness across routes,
     route-specific Open Graph / Twitter tags (og:type, og:locale,
     og:image:type, unique og:image:alt and twitter:image:alt), 404 noindex
     without leaked social tags, and 1200x630 JPEG dimensions for site/social.jpg.
 12. External links (opt-in via `--check-external-links`): verifies every
     external HTTP(S) anchor rendered in `site/dist/worker.mjs` returns HTTP 200.

Usage:
    python3 site/site_audit.py
    python3 site/site_audit.py --json
    python3 site/site_audit.py --check-external-links
    python3 site/site_audit.py --check-links
    python3 site/site_audit.py --check-live
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from site_audit_css import (
    _extract_media_blocks,
    audit_control_border_contrast_check,
    audit_control_states_completeness,
    audit_css_layer_order,
    audit_mobile_css,
    audit_undefined_css_vars,
)
from site_audit_links import (
    DEFAULT_EXTERNAL_LINK_TIMEOUT,
    MAX_WORKER_BUNDLE_BYTES,
    _AnchorHrefParser,
    _audit_markdown_relative_links,
    _build_worker_bundle,
    _expand_docs_links,
    _extract_markdown_link_targets,
    _extract_status_limitations_pairs,
    _probe_external_url,
    _strip_markdown_code,
    audit_external_links,
    audit_workbench_handoff_links,
    extract_worker_external_links,
)
from site_audit_worker import audit_build_and_worker
from site_audit_metadata import (
    DESCRIPTION_MAX_LEN,
    DESCRIPTION_MIN_LEN,
    HTML_SOURCE_FILES,
    PRIMARY_ROUTES,
    SOCIAL_IMAGE_DIMENSIONS,
    TITLE_MAX_LEN,
    _HeadMetadataParser,
    _TablistAriaParser,
    _read_jpeg_dimensions,
    audit_cli_contract,
    audit_metadata_and_social,
    audit_tablist_aria,
)
from site_audit_sandbox import (
    _FIXTURE_RUST_FIELD_SPECS,
    _CliSandboxParityParser,
    _TryCommandsParser,
    _extract_js_object,
    _extract_js_string_list,
    _extract_rust_brace_block,
    _extract_scope_globs,
    _glob_matches,
    _load_try_fixtures,
    _parse_clap_struct_flags,
    audit_cli_fixtures_and_scopes,
    audit_cli_sandbox_parity,
)
from site_audit_try import (
    FORBIDDEN_TRY_PATTERNS,
    _HTML_VOID_ELEMENTS,
    _TrySandboxParser,
    _extract_element_text_by_id,
    _extract_fixture_diff_commands,
    _load_prototype_cli_audit,
    _path_matches_scope_glob,
    _validate_cli_v1_envelope,
    audit_copy_and_snippets,
    audit_proof_refusal_codes,
    audit_standalone_prototypes,
    audit_try_cli_sandbox,
    audit_try_fixtures,
    audit_try_simulator_engine,
    extract_wire_proof_refusal_codes,
)

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent

try:
    from scripts.audit_root import add_root_arguments, resolve_audit_root
except ModuleNotFoundError:
    _tool_root_str = str(REPO_ROOT)
    if _tool_root_str not in sys.path:
        sys.path[:0] = [_tool_root_str]
    from scripts.audit_root import add_root_arguments, resolve_audit_root
REPO_URL = "https://github.com/Ordinality-Labs/ordinality"
DOCS_URL = f"{REPO_URL}/blob/main/docs"
WALKTHROUGH_URL = "/workbench/"
FORBIDDEN_PAGES_HOST = "ordinality-labs.github.io"

FORBIDDEN_STATUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("false 1.0 format approval claim", re.compile(r"1\.0\s+format\s+approved", re.IGNORECASE)),
    ("stale 2026-12-20 snapshot date", re.compile(r"2026-12-20")),
    ("hardcoded stale commit hash 65a673b8", re.compile(r"\b65a673b8\b", re.IGNORECASE)),
    ("hardcoded stale commit hash d9228a2a", re.compile(r"\bd9228a2a", re.IGNORECASE)),
    ("hardcoded GitHub tree commit snapshot", re.compile(r"/tree/[0-9a-f]{7,40}\b", re.IGNORECASE)),
)


def _expand_templates(text: str) -> str:
    return (
        _expand_docs_links(text, DOCS_URL)
        .replace("{{repo}}", REPO_URL)
        .replace("{{walkthrough}}", WALKTHROUGH_URL)
    )


def parse_summary_docs_paths(summary_md: Path) -> set[str]:
    """Return the set of canonical relative Markdown paths listed in docs/SUMMARY.md."""
    paths: set[str] = set()
    if not summary_md.is_file():
        return paths
    content = summary_md.read_text(encoding="utf-8")
    for match in re.finditer(r"\[[^\]]+\]\(([^)]+\.md)\)", content):
        rel = match.group(1).strip()
        if rel.startswith("http://") or rel.startswith("https://"):
            continue
        paths.add(rel)
    return paths


def audit_status_and_honesty(site_dir: Path) -> list[str]:
    errors: list[str] = []
    status_path = site_dir / "status.html"
    if not status_path.is_file():
        return ["missing site/status.html"]

    for name in HTML_SOURCE_FILES + ("build.mjs", "site.js"):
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
        ("ord-mcp", "ord-mcp capability mention"),
        ("sidecars/ord-mcp/readme.md", "ord-mcp sidecar link"),
        ("ordinality.nvim", "ordinality.nvim capability mention"),
        ("editors/neovim/readme.md", "ordinality.nvim plugin link"),
        ("actions/verify-proof/readme.md", "actions/verify-proof Action link"),
        ("actions/verify-provenance/readme.md", "actions/verify-provenance Action link"),
        ("examples/parallel-agents-demo/readme.md", "parallel-agents-demo link"),
        ("tree/main/examples/ci", "examples/ci starter workflows link"),
        ('data-caveat-id="agent-sandbox"', "agent OS sandboxing caveat entry"),
        ("userns", "Linux userns sandbox prerequisite"),
        ("bwrap", "Linux bwrap sandbox prerequisite"),
        ("seatbelt", "macOS Seatbelt sandbox backend"),
        ("appcontainer", "Windows AppContainer sandbox backend"),
        ("--sandbox off", "explicit --sandbox off opt-out flag"),
        ("--network", "agent --network control flag"),
    )
    for needle, label in required_status_markers:
        if needle not in status_text:
            errors.append(f"site/status.html: missing {label} ({needle!r})")

    required_billing_preview_markers = (
        ("early developer preview", "early developer preview notice"),
        ("draft", "draft file format notice"),
        ("not frozen", "unfrozen file format notice"),
        ("compliance", "no-compliance disclaimer"),
        ("certification", "no cryptographic certification disclaimer"),
    )
    for page_name in ("pricing.html", "portal.html"):
        page_path = site_dir / page_name
        if not page_path.is_file():
            errors.append(f"missing site/{page_name}")
            continue
        page_text = page_path.read_text(encoding="utf-8")
        page_lower = page_text.lower()
        for needle, label in required_billing_preview_markers:
            if needle not in page_lower:
                errors.append(f"site/{page_name}: missing {label} ({needle!r})")
        if page_name == "pricing.html":
            forbidden_pricing_patterns = (
                (
                    "unqualified production self-hosted-single-tenant claim",
                    re.compile(r"\bproduction\s+(?:<code>)?self-hosted-single-tenant\b", re.IGNORECASE),
                ),
                (
                    "unqualified production appliance claim",
                    re.compile(r"\bproduction\s+appliance\b", re.IGNORECASE),
                ),
                (
                    "unqualified support SLA promise",
                    re.compile(r"\bdedicated\s+onboarding\s+and\s+support\s+slas\b", re.IGNORECASE),
                ),
                (
                    "hardcoded live-only automated Pilot trial card claim",
                    re.compile(r"\bautomated\s+30-day\b[^<]*\btrial\s+license\b", re.IGNORECASE),
                ),
                (
                    "hardcoded live-only Stripe Checkout tier card claim",
                    re.compile(r"\binstant\s+stripe\s+checkout\b", re.IGNORECASE),
                ),
                (
                    "hardcoded live-only Team self-serve eyebrow",
                    re.compile(r"\bself-serve\s+annual\b", re.IGNORECASE),
                ),
                (
                    "hardcoded live-only Team checkout CTA",
                    re.compile(r"\bconfigure\s+team\s+plan\b", re.IGNORECASE),
                ),
            )
            for label, pattern in forbidden_pricing_patterns:
                if pattern.search(page_text):
                    errors.append(f"site/{page_name}: contains {label}")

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
        ("ord-mcp", "ord-mcp prebuilt archive mention"),
        ("aarch64-apple-darwin", "Apple Silicon macOS target"),
        ("x86_64-apple-darwin", "Intel macOS target"),
        ("ad-hoc signed", "macOS ad-hoc signing disclaimer"),
        ("notarized", "macOS notarization disclaimer"),
        ("scripts/install-ord.sh", "POSIX collision-aware installer script"),
        ("scripts/install-ord.ps1", "Windows collision-aware installer script"),
        ("ghcr.io/ordinality-labs/ordinality:preview", "GHCR evaluation container"),
        ("aws-lc-sys", "aws-lc-sys native prerequisite mention"),
        ("cmake", "cmake build prerequisite"),
        ("c compiler", "C compiler build prerequisite"),
        ("userns", "Linux userns sandbox backend mention"),
        ("bwrap", "Linux bwrap sandbox backend mention"),
        ("seatbelt", "macOS Seatbelt sandbox backend mention"),
        ("appcontainer", "Windows AppContainer sandbox backend mention"),
        ("--sandbox", "agent --sandbox flag mention"),
        ("--network", "agent --network flag mention"),
    )
    for needle, label in required_try_markers:
        if needle not in try_lower:
            errors.append(f"site/try.html: missing {label} ({needle!r})")

    if "homebrew" in try_lower and "numbered stable releases" not in try_lower:
        errors.append("site/try.html: Homebrew mention must be scoped to numbered stable releases")

    container_match = re.search(
        r'id="panel-container".*?(?=<div\s+class="setup-panel"|\Z)',
        try_lower,
        re.DOTALL,
    )
    if not container_match:
        errors.append('site/try.html: missing GHCR container tabpanel (id="panel-container")')
    else:
        container_panel = container_match.group(0)
        for needle, label in (
            ("ord-tui", "ord-tui in GHCR container docs"),
            ("ord-mcp", "ord-mcp in GHCR container docs"),
        ):
            if needle not in container_panel:
                errors.append(f"site/try.html: missing {label} ({needle!r})")

    for platform in ("linux", "macos", "windows"):
        if platform not in build_lower:
            errors.append(f"site/build.mjs: missing {platform} metadata coverage")
    for install_term in ("prebuilt", "installer", "ghcr"):
        if install_term not in build_lower:
            errors.append(f"site/build.mjs: missing {install_term!r} in page metadata")
    if "homebrew" in build_lower:
        errors.append("site/build.mjs: preview page metadata must not advertise Homebrew as an active preview install path")

    return errors


class _DirectoryLinkParser(HTMLParser):
    """Find `.directory li a` links that place `<code>` directly inside `<a>`."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._stack: list[tuple[str, frozenset[str], str]] = []
        self.unwrapped_code_hrefs: list[str] = []
        self._recorded_anchors: set[int] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        classes = frozenset(attr_map.get("class", "").split())
        href = attr_map.get("href", "").strip()

        if tag == "code" and self._stack and self._stack[-1][0] == "a":
            anchor_depth = len(self._stack) - 1
            in_li = any(t == "li" for t, _, _ in self._stack[:anchor_depth])
            in_directory = any("directory" in cls for _, cls, _ in self._stack[:anchor_depth])
            if in_li and in_directory and anchor_depth not in self._recorded_anchors:
                self._recorded_anchors.add(anchor_depth)
                self.unwrapped_code_hrefs.append(self._stack[anchor_depth][2] or "<missing href>")

        if tag not in _HTML_VOID_ELEMENTS:
            self._stack.append((tag, classes, href))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in _HTML_VOID_ELEMENTS and self._stack and self._stack[-1][0] == tag:
            self._stack.pop()

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                for depth in list(self._recorded_anchors):
                    if depth >= i:
                        self._recorded_anchors.discard(depth)
                del self._stack[i:]
                break


def audit_docs_links(site_dir: Path, summary_md: Path) -> list[str]:
    errors: list[str] = []
    docs_path = site_dir / "docs.html"
    if not docs_path.is_file():
        return ["missing site/docs.html"]

    for name in HTML_SOURCE_FILES + ("build.mjs",):
        path = site_dir / name
        if path.is_file():
            raw = path.read_text(encoding="utf-8")
            if FORBIDDEN_PAGES_HOST in raw.lower():
                errors.append(
                    f"site/{name}: contains dead GitHub Pages host {FORBIDDEN_PAGES_HOST}"
                )

    summary_docs = parse_summary_docs_paths(summary_md)
    allowed_docs = summary_docs | {"README.md"} if summary_docs else set()
    docs_tree_present = (summary_md.parent / "README.md").is_file() or (
        summary_md.parent / "index.md"
    ).is_file()
    linked_docs_files: set[str] = set()

    for page_name in ("docs.html", "status.html", "try.html"):
        page_path = site_dir / page_name
        if not page_path.is_file():
            errors.append(f"missing site/{page_name}")
            continue
        raw_html = page_path.read_text(encoding="utf-8")
        raw_hrefs = re.findall(r'href="([^"]+)"', raw_html)
        expanded_hrefs = [_expand_templates(href) for href in raw_hrefs]

        if not any(href.startswith(DOCS_URL + "/") for href in expanded_hrefs):
            errors.append(
                f"site/{page_name}: no links point to repository docs at {DOCS_URL}/"
            )
        if not any(
            href == WALKTHROUGH_URL or href.startswith(WALKTHROUGH_URL + "#")
            for href in expanded_hrefs
        ):
            errors.append(
                f"site/{page_name}: missing {WALKTHROUGH_URL} walkthrough link"
            )

        for raw_href, expanded_href in zip(raw_hrefs, expanded_hrefs):
            if FORBIDDEN_PAGES_HOST in expanded_href.lower():
                errors.append(
                    f"site/{page_name}: links to disabled GitHub Pages URL {expanded_href}"
                )
            elif expanded_href.startswith(DOCS_URL + "/"):
                rel_path = expanded_href[len(DOCS_URL) + 1 :].split("#", 1)[0].split("?", 1)[0]
                if not rel_path:
                    errors.append(
                        f"site/{page_name}: docs link {raw_href} must target a Markdown file in docs/SUMMARY.md"
                    )
                    continue
                if (
                    (raw_href.startswith("{{docs}}/") or raw_href.startswith(DOCS_URL + "/"))
                    and allowed_docs
                    and rel_path not in allowed_docs
                ):
                    errors.append(
                        f"site/{page_name}: repository docs link {expanded_href} not found in docs/SUMMARY.md"
                    )
                if docs_tree_present:
                    doc_file = summary_md.parent / rel_path
                    if not doc_file.is_file():
                        errors.append(
                            f"site/{page_name}: repository docs link {expanded_href} targets missing file docs/{rel_path}"
                        )
                    elif doc_file.suffix.lower() == ".md":
                        linked_docs_files.add(rel_path)

    if docs_tree_present:
        for rel_doc in sorted(linked_docs_files):
            errors.extend(_audit_markdown_relative_links(summary_md.parent, rel_doc))

    docs_raw = docs_path.read_text(encoding="utf-8")
    docs_expanded = _expand_templates(docs_raw)
    docs_href_set = set(re.findall(r'href="([^"]+)"', docs_expanded))

    dir_parser = _DirectoryLinkParser()
    dir_parser.feed(docs_raw)
    dir_parser.close()
    for bad_href in dir_parser.unwrapped_code_hrefs:
        errors.append(
            f"site/docs.html: .directory li a ({bad_href}) contains direct <code> child; "
            'wrap label text and inline code in <span class="dir-label">'
        )

    required_hrefs = (
        (f"{DOCS_URL}/README.md", "documentation index"),
        (f"{DOCS_URL}/guides/tutorial.md", "onboarding tutorial"),
        (f"{DOCS_URL}/guides/five-minute-demo.md", "five-minute proof demo"),
        (f"{DOCS_URL}/reference/cli-commands.md", "CLI command reference"),
        (f"{DOCS_URL}/m2/README.md", "Local CLI guide"),
        (f"{DOCS_URL}/m3/README.md", "Git colocation guide"),
        (f"{DOCS_URL}/format-spec/README.md", "Core format specification"),
        (f"{REPO_URL}/blob/main/sidecars/ord-tui/README.md", "ord-tui sidecar"),
        (f"{REPO_URL}/blob/main/sidecars/ord-mcp/README.md", "ord-mcp sidecar"),
        (f"{REPO_URL}/blob/main/editors/vscode/README.md", "ordinality-vscode extension"),
        (f"{REPO_URL}/blob/main/editors/neovim/README.md", "ordinality.nvim plugin"),
        (f"{REPO_URL}/blob/main/actions/sign/README.md", "actions/sign GitHub Action"),
        (f"{REPO_URL}/blob/main/actions/verify-proof/README.md", "actions/verify-proof GitHub Action"),
        (f"{REPO_URL}/blob/main/actions/verify-provenance/README.md", "actions/verify-provenance GitHub Action"),
        (f"{REPO_URL}/blob/main/examples/parallel-agents-demo/README.md", "parallel-agents-demo example"),
        (f"{REPO_URL}/tree/main/examples/ci", "examples/ci starter workflows"),
        (f"{REPO_URL}/blob/main/deploy/appliance/README.md", "self-hosted appliance guide"),
        (f"{REPO_URL}/blob/main/deploy/helm/ordinality-appliance/README.md", "Kubernetes Helm chart guide"),
        (f"{REPO_URL}/blob/main/LICENSE-COMMERCIAL", "commercial license terms"),
        (f"{REPO_URL}/blob/main/SUPPORT.md", "support and contact paths"),
        (WALKTHROUGH_URL, "built-in browser walkthrough"),
    )
    for expected, label in required_hrefs:
        if expected not in docs_href_set:
            errors.append(f"site/docs.html: missing {label} link ({expected})")

    return errors


def audit_pricing_parity(site_dir: Path) -> list[str]:
    """Verify Community tier pricing lists shipped companion tools and tier cards are mode-aware."""
    pricing_path = site_dir / "pricing.html"
    if not pricing_path.is_file():
        return ["missing site/pricing.html"]
    pricing_text = pricing_path.read_text(encoding="utf-8")
    pricing_lower = pricing_text.lower()
    errors: list[str] = []
    for needle, label in (
        ("ord-mcp", "ord-mcp mention"),
        ("ordinality.nvim", "ordinality.nvim mention"),
    ):
        if needle not in pricing_lower:
            errors.append(f"site/pricing.html: missing {label} ({needle!r})")
    for placeholder, label in (
        ("{{pilot_trial_feature}}", "mode-aware Pilot trial feature placeholder"),
        ("{{team_card_eyebrow}}", "mode-aware Team card eyebrow placeholder"),
        ("{{team_checkout_feature}}", "mode-aware Team checkout feature placeholder"),
        ("{{team_card_cta}}", "mode-aware Team card CTA placeholder"),
        ('id="team-estimator"', "visible Team seat estimator container"),
        ('id="team-preview-mailto"', "preview Team mailto CTA"),
    ):
        if placeholder not in pricing_text:
            errors.append(f"site/pricing.html: missing {label} ({placeholder!r})")

    required_enterprise_hrefs = (
        (f"{REPO_URL}/blob/main/deploy/appliance/README.md", "self-hosted appliance guide"),
        (f"{REPO_URL}/blob/main/deploy/helm/ordinality-appliance/README.md", "Kubernetes Helm chart guide"),
        (f"{REPO_URL}/blob/main/LICENSE-COMMERCIAL", "commercial license terms"),
        (f"{REPO_URL}/blob/main/SUPPORT.md", "support and contact paths"),
    )
    for page_name in ("pricing.html", "portal.html"):
        page_path = site_dir / page_name
        if not page_path.is_file():
            errors.append(f"missing site/{page_name}")
            continue
        expanded = _expand_templates(page_path.read_text(encoding="utf-8"))
        hrefs = set(re.findall(r'href="([^"]+)"', expanded))
        for expected, label in required_enterprise_hrefs:
            if expected not in hrefs:
                errors.append(f"site/{page_name}: missing {label} link ({expected})")
    return errors


def audit_sandbox_and_metadata_parity(site_dir: Path) -> list[str]:
    """Verify build.mjs route metadata / llms.txt entries and site-pages.js OS sandboxing summaries."""
    errors: list[str] = []
    build_path = site_dir / "build.mjs"
    pages_js_path = site_dir / "site-pages.js"
    if not build_path.is_file():
        return ["missing site/build.mjs"]
    if not pages_js_path.is_file():
        return ["missing site/site-pages.js"]

    build_text = build_path.read_text(encoding="utf-8")
    for route in ("/docs/", "/status/"):
        route_match = re.search(
            rf"\['{re.escape(route)}',\s*'[^']+',\s*\"[^\"]+\",\s*\"([^\"]+)\"",
            build_text,
        )
        if not route_match:
            errors.append(f"site/build.mjs: could not find page metadata description for {route}")
            continue
        desc_lower = route_match.group(1).lower()
        for keyword in ("ord-mcp", "editors/neovim", "ci verification actions"):
            if keyword not in desc_lower:
                errors.append(
                    f"site/build.mjs: {route} meta description missing {keyword!r}"
                )

    for surface_path, label in (
        ("actions/verify-proof/README.md", "actions/verify-proof llms.txt entry"),
        ("actions/verify-provenance/README.md", "actions/verify-provenance llms.txt entry"),
        ("examples/parallel-agents-demo/README.md", "parallel-agents-demo llms.txt entry"),
        ("tree/main/examples/ci", "examples/ci llms.txt entry"),
        ("deploy/appliance/README.md", "self-hosted appliance llms.txt entry"),
        ("deploy/helm/ordinality-appliance/README.md", "Kubernetes Helm chart llms.txt entry"),
        ("LICENSE-COMMERCIAL", "LICENSE-COMMERCIAL llms.txt entry"),
        ("SUPPORT.md", "SUPPORT.md llms.txt entry"),
    ):
        if surface_path not in build_text:
            errors.append(f"site/build.mjs: missing {label} ({surface_path!r})")

    pages_js_text = pages_js_path.read_text(encoding="utf-8")
    pages_js_lower = pages_js_text.lower()
    for platform in ("macos", "linux", "windows"):
        plat_match = re.search(rf"\b{platform}\s*:\s*\[([^\]]+)\]", pages_js_text)
        if not plat_match or "agent-sandbox" not in plat_match.group(1):
            errors.append(
                f"site/site-pages.js: platformCaveats.{platform} must highlight 'agent-sandbox'"
            )
    for needle, label in (
        ("seatbelt", "macOS Seatbelt readiness summary"),
        ("userns", "Linux userns readiness summary"),
        ("bwrap", "Linux bwrap readiness summary"),
        ("appcontainer", "Windows AppContainer readiness summary"),
        ("--sandbox off", "explicit --sandbox off opt-out in readiness summaries"),
    ):
        if needle not in pages_js_lower:
            errors.append(f"site/site-pages.js: missing {label} ({needle!r})")

    return errors


def audit_portal_appliance_cli(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    """Validate `pqvcs-appliance license-install` flags and loopback `--server-name` in site/portal.html."""
    portal_path = site_dir / "portal.html"
    if not portal_path.is_file():
        return ["missing site/portal.html"]
    from scripts.doc_honesty_appliance_cli import check_html_appliance_commands

    return check_html_appliance_commands(portal_path, "site/portal.html", repo_root)


def audit_commercial_billing_parity(repo_root: Path = REPO_ROOT) -> list[str]:
    """Verify commercial docs match the billing mode configured in .github/workflows/site-deploy.yml."""
    from scripts.doc_honesty_billing import check_commercial_billing_doc_parity

    return check_commercial_billing_doc_parity(repo_root)


def run_audit(
    site_dir: Path = SITE_DIR,
    summary_md: Path | None = None,
    repo_root: Path | None = None,
    *,
    skip_build: bool = False,
    reuse_build: bool = False,
    check_external_links: bool = False,
    external_link_timeout: float = DEFAULT_EXTERNAL_LINK_TIMEOUT,
    external_link_fetcher: Callable[[str, float], tuple[int | None, str | None]] | None = None,
    check_links: bool = False,
    check_live: bool = False,
    live_origin: str = "https://ordinality.dev",
) -> dict[str, Any]:
    if summary_md is None:
        summary_md = site_dir.parent / "docs" / "SUMMARY.md"
    if repo_root is None:
        repo_root = site_dir.parent if (site_dir.parent / "crates").is_dir() else REPO_ROOT
    checks = {
        "status_and_honesty": audit_status_and_honesty(site_dir),
        "install_parity": audit_install_parity(site_dir),
        "docs_links": audit_docs_links(site_dir, summary_md),
        "workbench_handoff_links": audit_workbench_handoff_links(site_dir, repo_root),
        "pricing_parity": audit_pricing_parity(site_dir),
        "sandbox_and_metadata_parity": audit_sandbox_and_metadata_parity(site_dir),
        "mobile_css": audit_mobile_css(site_dir),
        "css_layer_order": audit_css_layer_order(site_dir),
        "undefined_css_vars": audit_undefined_css_vars(site_dir),
        "tablist_aria": audit_tablist_aria(site_dir),
        "try_fixtures": audit_try_fixtures(site_dir),
        "appliance_cli_parity": audit_portal_appliance_cli(site_dir, repo_root),
        "commercial_billing_parity": audit_commercial_billing_parity(repo_root),
    }
    if not skip_build:
        checks["cli_contract"] = audit_cli_contract(site_dir, repo_root)
        checks["copy_and_snippets"] = audit_copy_and_snippets(site_dir)
        checks["control_states"] = audit_control_states_completeness(site_dir)
        checks["control_border_contrast"] = audit_control_border_contrast_check(site_dir)
        checks["try_cli_sandbox"] = audit_try_cli_sandbox(site_dir, repo_root)
        checks["cli_sandbox_parity"] = audit_cli_sandbox_parity(site_dir, repo_root)
        checks["cli_fixtures_and_scopes"] = audit_cli_fixtures_and_scopes(site_dir)
        checks["standalone_prototypes"] = audit_standalone_prototypes(site_dir, repo_root)
        checks["proof_refusal_codes"] = audit_proof_refusal_codes(site_dir, repo_root)
        checks["build_and_worker"] = audit_build_and_worker(site_dir, reuse_build=reuse_build)
        checks["metadata_and_social"] = audit_metadata_and_social(site_dir, reuse_build=reuse_build)
    if check_external_links:
        checks["external_links"] = audit_external_links(
            site_dir,
            timeout=external_link_timeout,
            fetcher=external_link_fetcher,
        )
    if check_links or check_live:
        import live_audit

        if check_links and "external_links" not in checks:
            checks["external_links"] = live_audit.audit_rendered_external_links(site_dir)
        if check_live:
            checks["live_site"] = live_audit.audit_live_site(origin=live_origin)
    all_errors = [err for errs in checks.values() for err in errs]
    return {
        "passed": not all_errors,
        "error_count": len(all_errors),
        "checks": checks,
        "errors": all_errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit site/ parity, CSS cascade, 404, and Worker build.")
    add_root_arguments(parser, default=None)
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON report.")
    parser.add_argument("--skip-build", action="store_true", help="Run static parity checks only and skip Node build/Worker runtime probe.")
    parser.add_argument("--reuse-build", action="store_true", help="Reuse existing site/dist/worker.mjs and site/dist/public/ instead of rebuilding with node site/build.mjs.")
    parser.add_argument("--check-external-links", action="store_true", help="Verify every external HTTP(S) anchor rendered in site/dist/worker.mjs returns HTTP 200.")
    parser.add_argument("--external-link-timeout", type=float, default=DEFAULT_EXTERNAL_LINK_TIMEOUT, help=f"Per-request timeout in seconds for --check-external-links (default: {DEFAULT_EXTERNAL_LINK_TIMEOUT}).")
    parser.add_argument("--check-links", action="store_true", help="Probe rendered external links on /docs/, /status/, and /try/ for HTTP 2xx.")
    parser.add_argument("--check-live", action="store_true", help="Audit live ordinality.dev routes and external links for production drift.")
    parser.add_argument("--live-origin", default="https://ordinality.dev", help="Origin to audit when --check-live is enabled (default: https://ordinality.dev).")
    args = parser.parse_args(argv)

    if args.root is not None:
        try:
            target_root = resolve_audit_root(args.root, REPO_ROOT)
        except ValueError as exc:
            print(f"AUDIT FAILED: {exc}", file=sys.stderr)
            return 2
        target_site_dir = target_root / "site"
    else:
        target_root = REPO_ROOT
        target_site_dir = SITE_DIR

    report = run_audit(
        site_dir=target_site_dir,
        repo_root=target_root,
        skip_build=args.skip_build,
        reuse_build=args.reuse_build,
        check_external_links=args.check_external_links,
        external_link_timeout=args.external_link_timeout,
        check_links=args.check_links,
        check_live=args.check_live,
        live_origin=args.live_origin,
    )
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
