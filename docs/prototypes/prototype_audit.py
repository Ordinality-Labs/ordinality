#!/usr/bin/env python3
"""Zero-clutter, CLI naming, crypto honesty, and core workflow coverage audit gate for 1280px Ordinality prototypes.

Checks:
  1. HTML prototype clutter classes (`backdrop-blur*`, `animate-pulse-dot`, `bg-hero-aura`, `shadow-2xl`),
     legacy CLI naming, unshipped `forge --port` commands, and unverified compliance labels across
     all HTML files recursively under `docs/prototypes/`.
  2. Core workflow prototype suite (`index.html`, `styles.css`, `fixtures.js`, `app.js`, `README.md`):
     - Zero legacy naming mentions.
     - Zero unsupported compliance claims.
     - Zero decorative clutter patterns (gradients, box-shadow, backdrop-filter, animations, emojis).
     - 100% (10/10) core view prototype coverage across all `ord` CLI workflow families.
     - Baseline accessibility landmarks and semantic attributes.
  3. Home workbench (`Home.html`, `home-fixtures.js`, `home-workbench.js`):
     - Zero Git-style staging UI tokens (`Stage Hunk`, `stage-checkbox`, `staged`, `unstaged`).
     - Zero canned swap controls; all direct-manipulation controls present.
  4. Recursive prototype content integrity (`docs/prototypes/` including `action-log-workbench/`):
     - Zero forbidden secondary crypto tokens parsed from `crates/pqvcs-build-firewall/src/firewall.rs`.
     - Zero invalid `ord` CLI subcommands, flags, or unexpected positional args compared against
       `crates/pqvcs-cli/src/cli.rs` and the split `crates/pqvcs-cli*/src` command crates.

Usage:
    python3 docs/prototypes/prototype_audit.py [PATH ...]
    python3 docs/prototypes/prototype_audit.py --json
"""

from __future__ import annotations

import sys
from pathlib import Path

PROTOTYPE_DIR = Path(__file__).resolve().parent

if __name__ == "__main__" and "--cli-only" in sys.argv[1:] and "--exec-ord-bin" not in sys.argv[1:]:
    try:
        from prototype_cli_coverage import run_cli_only_audit as _fast_run_cli_only_audit  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        from docs.prototypes.prototype_cli_coverage import run_cli_only_audit as _fast_run_cli_only_audit
    raise SystemExit(_fast_run_cli_only_audit(PROTOTYPE_DIR, emit_json="--json" in sys.argv[1:]))

if __name__ == "__main__" and "--readme-anchors-only" in sys.argv[1:]:
    try:
        from prototype_docs_audit import README_MD as _FAST_README_MD, audit_readme_anchors as _fast_audit_readme_anchors  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        from docs.prototypes.prototype_docs_audit import README_MD as _FAST_README_MD, audit_readme_anchors as _fast_audit_readme_anchors
    _report = _fast_audit_readme_anchors(PROTOTYPE_DIR, _FAST_README_MD)
    if "--json" in sys.argv[1:]:
        import json
        print(json.dumps(_report, indent=2))
        raise SystemExit(0 if _report["passed"] else 1)
    print(f"README ANCHORS: checked={_report['checked_anchor_count']}, errors={_report['error_count']}")
    for _err in _report["errors"]:
        print(f"  FAIL: {_err['file']}:{_err['line']}: {_err['error']}", file=sys.stderr)
    if not _report["passed"]:
        print(f"AUDIT FAILED: Prototype README anchor audit failed: {_report['error_count']} error(s)", file=sys.stderr)
        raise SystemExit(1)
    raise SystemExit(0)

if __name__ == "__main__" and "--site-only" in sys.argv[1:]:
    try:
        from prototype_site_audit import run_site_only_audit as _fast_run_site_only_audit  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        from docs.prototypes.prototype_site_audit import run_site_only_audit as _fast_run_site_only_audit
    raise SystemExit(_fast_run_site_only_audit(emit_json="--json" in sys.argv[1:]))

import argparse
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass

try:
    from docs.prototypes.prototype_audit_a11y import (
        StructuralA11yParser, _IconAndWordmarkA11yParser, audit_control_border_contrast,
        audit_core_suite_structure, audit_html_icon_and_wordmark_a11y, audit_page_structural_a11y,
        audit_prototype_css, audit_prototype_html_a11y, audit_target_size_rules, audit_walkthrough_chrome_css,
        audit_walkthrough_structural_a11y, index_panel_interactive_controls, panel_has_interactive_controls,
    )
    from docs.prototypes.prototype_cli_coverage import (
        CLI_FAMILY_PROTOTYPE_EXCLUSIONS, audit_cli_family_prototype_coverage, run_cli_only_audit,
    )
    from docs.prototypes.prototype_dag_viewer_audit import audit_html_dag_viewer, audit_html_rehearse_viewer
    from docs.prototypes.prototype_control_states_audit import CONTROL_STATE_CONTRAST_PAIRS, audit_control_states
    from docs.prototypes.prototype_site_audit import (
        SITE_EXTERNAL_CDN_PATTERNS as EXTERNAL_CDN_PATTERNS, audit_prototype_cli_contract, audit_site_assets, run_site_only_audit,
    )
    from docs.prototypes.prototype_token_audit import audit_design_tokens
    from docs.prototypes.prototype_content_audit import (
        CLI_COMMAND_DIRS, CLI_COMMANDS_DIR, CLI_RS, FIREWALL_RS, HOME_STAGING_PATTERNS, README_MD,
        audit_cli_commands, audit_distribution_honesty, audit_forbidden_crypto,
        audit_json_envelopes, audit_live_prototype_execution, audit_readme_anchors,
        collect_prototype_files, extract_ord_commands_from_text, github_heading_slugs,
        load_forbidden_crypto_tokens, load_ord_cli_schema, validate_ord_command,
    )
except ModuleNotFoundError:
    from prototype_audit_a11y import (  # type: ignore[import-not-found,no-redef]
        StructuralA11yParser, _IconAndWordmarkA11yParser, audit_control_border_contrast,
        audit_core_suite_structure, audit_html_icon_and_wordmark_a11y, audit_page_structural_a11y,
        audit_prototype_css, audit_prototype_html_a11y, audit_target_size_rules, audit_walkthrough_chrome_css,
        audit_walkthrough_structural_a11y, index_panel_interactive_controls, panel_has_interactive_controls,
    )
    from prototype_cli_coverage import (  # type: ignore[import-not-found,no-redef]
        CLI_FAMILY_PROTOTYPE_EXCLUSIONS, audit_cli_family_prototype_coverage, run_cli_only_audit,
    )
    from prototype_dag_viewer_audit import audit_html_dag_viewer, audit_html_rehearse_viewer  # type: ignore[import-not-found,no-redef]
    from prototype_control_states_audit import CONTROL_STATE_CONTRAST_PAIRS, audit_control_states  # type: ignore[import-not-found,no-redef]
    from prototype_site_audit import (  # type: ignore[import-not-found,no-redef]
        SITE_EXTERNAL_CDN_PATTERNS as EXTERNAL_CDN_PATTERNS, audit_prototype_cli_contract, audit_site_assets, run_site_only_audit,
    )
    from prototype_token_audit import audit_design_tokens  # type: ignore[import-not-found,no-redef]
    from prototype_content_audit import (  # type: ignore[import-not-found,no-redef]
        CLI_COMMAND_DIRS, CLI_COMMANDS_DIR, CLI_RS, FIREWALL_RS, HOME_STAGING_PATTERNS, README_MD,
        audit_cli_commands, audit_distribution_honesty, audit_forbidden_crypto,
        audit_json_envelopes, audit_live_prototype_execution, audit_readme_anchors,
        collect_prototype_files, extract_ord_commands_from_text, github_heading_slugs,
        load_forbidden_crypto_tokens, load_ord_cli_schema, validate_ord_command,
    )

def discover_prototype_files(prototype_dir: Path = PROTOTYPE_DIR, pattern: str = "*.js") -> tuple[str, ...]:
    """Deterministically discover all matching prototype asset files under prototype_dir."""
    return tuple(
        sorted(
            path.relative_to(prototype_dir).as_posix()
            for path in prototype_dir.rglob(pattern)
            if path.is_file()
        )
    )


# One app, split across files: structural and target-size checks read all discovered CSS/JS modules.
APP_SCRIPT_FILES = discover_prototype_files(PROTOTYPE_DIR, "*.js")
APP_STYLE_FILES = discover_prototype_files(PROTOTYPE_DIR, "*.css")


def read_prototype_sources(names: tuple[str, ...]) -> str:
    paths = [PROTOTYPE_DIR / name for name in names]
    return "\n".join(path.read_text(encoding="utf-8") for path in paths if path.exists())


ASSET_FILES = ("index.html", *APP_STYLE_FILES, *APP_SCRIPT_FILES, "README.md")
HOME_WORKBENCH_FILES = ("index.html", "home-fixtures.js", "home-workbench.js")
LIVE_ANNOUNCER_PAGES = (
    "index.html",
)
WALKTHROUGH_PAGES = (
    "HowItWorks.html",
    "TryIt.html",
    "index.html",
)
GITHUB_REPO_URL = "https://github.com/Ordinality-Labs/ordinality"
_HREF_ATTR_RE = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_DISCLOSURE_MARKER = 'data-prototype-disclosure="static-preview"'

WCAG_AA_MIN_CONTRAST = 4.5
WCAG_NON_TEXT_MIN_CONTRAST = 3.0

CONTRAST_TOKEN_PAIRS: tuple[tuple[str, str, float], ...] = (
    ("--ink", "--panel", WCAG_AA_MIN_CONTRAST),
    ("--ink", "--canvas", WCAG_AA_MIN_CONTRAST),
    ("--ink-secondary", "--panel", WCAG_AA_MIN_CONTRAST),
    ("--ink-muted", "--panel", WCAG_AA_MIN_CONTRAST),
    ("--ink-muted", "--canvas", WCAG_AA_MIN_CONTRAST),
    ("--ink-muted", "--surface-low", WCAG_AA_MIN_CONTRAST),
    ("--ink-subtle", "--panel", WCAG_AA_MIN_CONTRAST),
    ("--ink-subtle", "--canvas", WCAG_AA_MIN_CONTRAST),
    ("--ink-subtle", "--surface", WCAG_AA_MIN_CONTRAST),
    ("--ink-subtle", "--surface-low", WCAG_AA_MIN_CONTRAST),
    ("--line-num", "--panel", WCAG_AA_MIN_CONTRAST),
    ("--line-num", "--canvas", WCAG_AA_MIN_CONTRAST),
    ("--add-num", "--add-bg", WCAG_AA_MIN_CONTRAST),
    ("--add-num", "--canvas", WCAG_AA_MIN_CONTRAST),
    ("--add-num", "--panel", WCAG_AA_MIN_CONTRAST),
    ("--del-num", "--del-bg", WCAG_AA_MIN_CONTRAST),
    ("--del-num", "--canvas", WCAG_AA_MIN_CONTRAST),
    ("--del-num", "--panel", WCAG_AA_MIN_CONTRAST),
    ("--add-fg", "--add-bg", WCAG_AA_MIN_CONTRAST),
    ("--del-fg", "--del-bg", WCAG_AA_MIN_CONTRAST),
    ("--ok", "--ok-tint", WCAG_AA_MIN_CONTRAST),
    ("--cobalt", "--panel", WCAG_AA_MIN_CONTRAST),
    ("--cobalt", "--cobalt-tint", WCAG_AA_MIN_CONTRAST),
    ("--accent", "--accent-tint", WCAG_AA_MIN_CONTRAST),
    ("--accent", "--accent-fixed", WCAG_AA_MIN_CONTRAST),
    ("--warn", "--warn-tint", WCAG_AA_MIN_CONTRAST),
    ("--warn", "--warn-fixed", WCAG_AA_MIN_CONTRAST),
    ("--accent-border", "--panel", WCAG_NON_TEXT_MIN_CONTRAST),
    ("--accent-border", "--accent-tint", WCAG_NON_TEXT_MIN_CONTRAST),
    ("--accent-border", "--accent-fixed", WCAG_NON_TEXT_MIN_CONTRAST),
    ("--accent-border", "--canvas", WCAG_NON_TEXT_MIN_CONTRAST),
    ("--control-border", "--surface", WCAG_NON_TEXT_MIN_CONTRAST),
    ("--control-border", "--panel", WCAG_NON_TEXT_MIN_CONTRAST),
    ("--control-border", "--canvas", WCAG_NON_TEXT_MIN_CONTRAST),
    *CONTROL_STATE_CONTRAST_PAIRS,
    ("--reverted-fg", "--reverted-bg", WCAG_AA_MIN_CONTRAST),
    ("--reverted-num", "--reverted-bg", WCAG_AA_MIN_CONTRAST),
    ("--reverted-label", "--canvas", WCAG_AA_MIN_CONTRAST),
    ("--reverted-label", "--panel", WCAG_AA_MIN_CONTRAST),
    ("--reverted-dot-stroke", "--reverted-dot-bg", WCAG_NON_TEXT_MIN_CONTRAST),
    ("--reverted-dot-stroke", "--canvas", WCAG_NON_TEXT_MIN_CONTRAST),
    ("--reverted-dot-stroke", "--panel", WCAG_NON_TEXT_MIN_CONTRAST),
    ("--reverted-dot-mark", "--reverted-dot-bg", WCAG_NON_TEXT_MIN_CONTRAST),
    ("--reverted-dot-mark", "--canvas", WCAG_NON_TEXT_MIN_CONTRAST),
    ("--panel", "--cobalt", WCAG_NON_TEXT_MIN_CONTRAST),
    ("--on-accent", "--cobalt", WCAG_AA_MIN_CONTRAST), ("--danger", "--danger-tint", WCAG_AA_MIN_CONTRAST),
    ("--danger-strong", "--danger-tint", WCAG_AA_MIN_CONTRAST), ("--danger-strong", "--panel", WCAG_AA_MIN_CONTRAST),
    ("--cobalt", "--accent-hover-tint", WCAG_AA_MIN_CONTRAST),
)

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_ROOT_BLOCK_RE = re.compile(r":root\s*\{([^}]*)\}", re.DOTALL)
_CUSTOM_PROP_RE = re.compile(r"(--[a-zA-Z0-9-]+)\s*:\s*([^;]+);")
_VAR_REF_RE = re.compile(r"^var\(\s*(--[a-zA-Z0-9-]+)\s*\)$")
_HEX_COLOR_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")

CANNED_SWAP_PATTERNS = (
    ("canned_sim_tab", re.compile(r"(?<![a-zA-Z0-9-])sim-tab(?![a-zA-Z0-9-])")),
    ("canned_verb_btn", re.compile(r"(?<![a-zA-Z0-9-])verb-btn(?![a-zA-Z0-9-])")),
    ("canned_graph_toggle", re.compile(r"(?<![a-zA-Z0-9-])graph-toggle-btn(?![a-zA-Z0-9-])")),
    ("canned_sim_data", re.compile(r"\bsimData\b")),
    ("canned_verb_copy", re.compile(r"\bverbCopy\b")),
)

HOME_DIRECT_CONTROLS = (
    ("repo-selector", 'id="repo-selector"'),
    ("command-palette", 'id="command-palette-input"'),
    ("working-copy-list", 'id="file-tree-list"'),
    ("unified-diff-view", 'id="diff-container"'),
    ("ord-verb-toolbar", 'class="ord-verb-btn'),
    ("clickable-dag-nodes", 'id="dag-svg"'),
    ("timeline-scrubber", 'id="timeline-scrubber"'),
)

CLUTTER_PATTERNS: dict[str, re.Pattern[str]] = {
    "backdrop-blur": re.compile(r"backdrop-blur[\w-]*"),
    "animate-pulse-dot": re.compile(r"animate-pulse-dot"),
    "bg-hero-aura": re.compile(r"bg-hero-aura"),
    "shadow-2xl": re.compile(r"shadow-2xl"),
}

_LEGACY_TOKEN = "s" + "or"
_LEGACY_BRAND_A = "successor-" + "ordinal"
_LEGACY_BRAND_B = "ordinality" + "labs"
LEGACY_NAMING_PATTERN = re.compile(
    rf"(?:\b{_LEGACY_TOKEN}\b|\.{_LEGACY_TOKEN}\b|refs/{_LEGACY_TOKEN}/|{_LEGACY_TOKEN}-change|{re.escape(_LEGACY_BRAND_A)}|{re.escape(_LEGACY_BRAND_B)})",
    re.IGNORECASE,
)

UNSHIPPED_PATTERNS: dict[str, re.Pattern[str]] = {
    "forge-server": re.compile(r"\bforge\s+--port\b", re.IGNORECASE),
    "unverified-compliance": re.compile(
        r"\b(?:CNSA\s*2\.0|FIPS\s*140|BSI\s*&amp;\s*ANSSI)\b",
        re.IGNORECASE,
    ),
    "outdated-crypto": re.compile(
        r"(?:\bEd25519\b|\bBLAKE3\b|(?<![#\w])b3:)",
        re.IGNORECASE,
    ),
}

LEGACY_PATTERNS = (
    (f"legacy_{_LEGACY_TOKEN}_word", re.compile(rf"\b{_LEGACY_TOKEN}\b", re.IGNORECASE)),
    (f"legacy_dot_{_LEGACY_TOKEN}", re.compile(rf"\.{_LEGACY_TOKEN}\b", re.IGNORECASE)),
    (f"legacy_refs_{_LEGACY_TOKEN}", re.compile(rf"refs/{_LEGACY_TOKEN}", re.IGNORECASE)),
    (f"legacy_{_LEGACY_TOKEN}_change", re.compile(rf"{_LEGACY_TOKEN}-change", re.IGNORECASE)),
    (
        f"legacy_{_LEGACY_BRAND_A.replace('-', '_')}",
        re.compile(re.escape(_LEGACY_BRAND_A), re.IGNORECASE),
    ),
    (f"legacy_{_LEGACY_BRAND_B}", re.compile(re.escape(_LEGACY_BRAND_B), re.IGNORECASE)),
)

HONESTY_PATTERNS = (
    ("unsupported_fips", re.compile(r"\bFIPS\b", re.IGNORECASE)),
    ("unsupported_cnsa", re.compile(r"\bCNSA\b", re.IGNORECASE)),
    ("unsupported_hsm", re.compile(r"\bHSM\b|\bhardware-backed\b", re.IGNORECASE)),
    ("unsupported_soc2", re.compile(r"\bSOC\s*2\b|\bISO\s*27001\b|\bFedRAMP\b", re.IGNORECASE)),
    ("outdated_ed25519", re.compile(r"\bEd25519\b", re.IGNORECASE)),
    ("outdated_blake3", re.compile(r"\bBLAKE3\b", re.IGNORECASE)),
    ("outdated_b3_prefix", re.compile(r"(?<![#\w])b3:", re.IGNORECASE)),
)

SUITE_CLUTTER_PATTERNS = (
    ("css_gradient", re.compile(r"(?:linear|radial|conic)-gradient\s*\(", re.IGNORECASE)),
    ("css_box_shadow", re.compile(r"box-shadow\s*:", re.IGNORECASE)),
    ("css_backdrop_filter", re.compile(r"backdrop-filter\s*:", re.IGNORECASE)),
    ("css_keyframes", re.compile(r"@keyframes\b|\banimation\s*:", re.IGNORECASE)),
    (
        "emoji_glyph",
        re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]"),
    ),
)

INLINE_STYLE_PATTERNS = (
    ("inline_style_attr", re.compile(r"""(?<![a-zA-Z0-9_-])style\s*=\s*\\?["']""", re.IGNORECASE)),
    ("inline_style_tag", re.compile(r"<\s*style\b", re.IGNORECASE)),
    ("set_attribute_style", re.compile(r"""setAttribute\s*\(\s*['"]style['"]""", re.IGNORECASE)),
    ("css_text_mutation", re.compile(r"\.cssText\b")),
)

CORE_VIEWS = (
    ("working-copy", 'data-view-panel="working-copy"'),
    ("action-log", 'data-view-panel="action-log"'),
    ("conflict-resolver", 'data-view-panel="conflict-resolver"'),
    ("offline-proofs", 'data-view-panel="offline-proofs"'),
    ("git-bridge", 'data-view-panel="git-bridge"'),
    ("pr-workbench", 'data-view-panel="pr-workbench"'),
    ("rehearsal-matrix", 'data-view-panel="rehearsal-matrix"'),
    ("agent-guardrails", 'data-view-panel="agent-guardrails"'),
    ("op-diff-evolog", 'data-view-panel="op-diff-evolog"'),
    ("key-trust-blame", 'data-view-panel="key-trust-blame"'),
    ("hosted-policy-gates", 'data-view-panel="hosted-policy-gates"'),
    ("cli-command-drawer", 'id="cli-drawer"'),
)

CLI_DRAWER_INTERACTIVE_HTML_MARKERS = (
    'id="cli-drawer"',
    'id="cli-command-input"',
    'id="cli-run-btn"',
    'id="cli-quick-chips"',
    'id="cli-filter-btn"',
    'id="cli-clear-btn"',
)
CLI_DRAWER_INTERACTIVE_JS_MARKERS = (
    "cli-replay-btn",
    "cli-copy-btn",
)


def is_core_view_covered(
    name: str, marker: str, html_text: str, app_js_text: str,
    *, panel_index: Mapping[str, tuple[bool, tuple[str, ...]]] | None = None,
) -> bool:
    """Return True when a core view has its panel marker and required interactive controls."""
    if marker not in html_text:
        return False
    if name == "cli-command-drawer":
        return all(t in html_text for t in CLI_DRAWER_INTERACTIVE_HTML_MARKERS) and all(t in app_js_text for t in CLI_DRAWER_INTERACTIVE_JS_MARKERS)
    if marker.startswith('data-view-panel="'):
        return panel_has_interactive_controls(name, html_text, app_js_text, panel_index=panel_index)
    return True


@dataclass(frozen=True)
class FileAudit:
    path: Path
    clutter_counts: dict[str, int]
    legacy_naming: int
    unshipped_counts: dict[str, int]
    findings: list[str]

    @property
    def clutter_total(self) -> int:
        return sum(self.clutter_counts.values())

    @property
    def unshipped_total(self) -> int:
        return sum(self.unshipped_counts.values())


def audit_html_text(path: Path, text: str) -> FileAudit:
    clutter_counts = {
        name: len(pattern.findall(text))
        for name, pattern in CLUTTER_PATTERNS.items()
    }
    for name, pattern in SUITE_CLUTTER_PATTERNS:
        clutter_counts[name] = len(pattern.findall(text))
    for name, pattern in EXTERNAL_CDN_PATTERNS:
        clutter_counts[name] = len(pattern.findall(text))

    legacy_naming = len(LEGACY_NAMING_PATTERN.findall(text))
    unshipped_counts = {
        name: len(pattern.findall(text))
        for name, pattern in UNSHIPPED_PATTERNS.items()
    }

    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, pattern in CLUTTER_PATTERNS.items():
            for match in pattern.finditer(line):
                findings.append(f"{path}:{line_no}: clutter[{name}]: {match.group(0)}")
        for name, pattern in SUITE_CLUTTER_PATTERNS:
            for match in pattern.finditer(line):
                findings.append(f"{path}:{line_no}: clutter[{name}]: {match.group(0)}")
        for name, pattern in EXTERNAL_CDN_PATTERNS:
            for match in pattern.finditer(line):
                findings.append(f"{path}:{line_no}: external_asset[{name}]: {match.group(0)}")
        for match in LEGACY_NAMING_PATTERN.finditer(line):
            findings.append(f"{path}:{line_no}: legacy_naming: {match.group(0)}")
        for name, pattern in UNSHIPPED_PATTERNS.items():
            for match in pattern.finditer(line):
                findings.append(f"{path}:{line_no}: unshipped[{name}]: {match.group(0)}")

    return FileAudit(
        path=path,
        clutter_counts=clutter_counts,
        legacy_naming=legacy_naming,
        unshipped_counts=unshipped_counts,
        findings=findings,
    )


def collect_html_files(targets: list[Path]) -> list[Path]:
    files: list[Path] = []
    for target in targets:
        if target.is_dir():
            files.extend(
                sorted(
                    target.rglob("*.html"),
                    key=lambda path: path.relative_to(target).as_posix(),
                )
            )
        elif target.is_file():
            files.append(target)
        else:
            raise FileNotFoundError(f"Prototype path not found: {target}")
    return files


def collect_css_files(targets: list[Path]) -> list[Path]:
    files: list[Path] = []
    for target in targets:
        if target.is_dir():
            files.extend(sorted(target.rglob("*.css"), key=lambda path: path.as_posix()))
        elif target.is_file() and target.suffix.lower() == ".css":
            files.append(target)
        elif not target.exists():
            raise FileNotFoundError(f"Prototype path not found: {target}")
    return files


def run_audit(targets: list[Path]) -> tuple[list[FileAudit], int, int, int]:
    files = collect_html_files(targets)
    if not files:
        raise ValueError("No HTML prototype files found to audit.")

    results: list[FileAudit] = []
    for html_path in files:
        text = html_path.read_text(encoding="utf-8")
        results.append(audit_html_text(html_path, text))

    total_clutter = sum(r.clutter_total for r in results)
    total_legacy_naming = sum(r.legacy_naming for r in results)
    total_unshipped = sum(r.unshipped_total for r in results)
    return results, total_clutter, total_legacy_naming, total_unshipped


def audit_home_workbench(prototype_dir: Path = PROTOTYPE_DIR) -> dict[str, object]:
    legacy_hits: list[dict[str, object]] = []
    honesty_hits: list[dict[str, object]] = []
    clutter_hits: list[dict[str, object]] = []
    canned_swap_hits: list[dict[str, object]] = []
    staging_hits: list[dict[str, object]] = []
    missing_files: list[str] = []

    for rel_name in HOME_WORKBENCH_FILES:
        path = prototype_dir / rel_name
        if not path.exists():
            missing_files.append(rel_name)
            continue
        text = path.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in LEGACY_PATTERNS:
                if pattern.search(line):
                    legacy_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            for rule, pattern in HONESTY_PATTERNS:
                if pattern.search(line):
                    honesty_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            for rule, pattern in CANNED_SWAP_PATTERNS:
                if pattern.search(line):
                    canned_swap_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            for rule, pattern in HOME_STAGING_PATTERNS:
                match = pattern.search(line)
                if match:
                    staging_hits.append(
                        {
                            "file": rel_name,
                            "line": line_no,
                            "rule": rule,
                            "match": match.group(0),
                        }
                    )
            if rel_name == "index.html":
                for rule, pattern in SUITE_CLUTTER_PATTERNS:
                    if pattern.search(line):
                        clutter_hits.append({"file": rel_name, "line": line_no, "rule": rule})

    home_path = prototype_dir / "index.html"
    home_text = home_path.read_text(encoding="utf-8") if home_path.exists() else ""
    present_controls = [name for name, marker in HOME_DIRECT_CONTROLS if marker in home_text]
    missing_controls = [name for name, marker in HOME_DIRECT_CONTROLS if marker not in home_text]

    passed = (
        len(missing_files) == 0
        and len(legacy_hits) == 0
        and len(honesty_hits) == 0
        and len(clutter_hits) == 0
        and len(canned_swap_hits) == 0
        and len(staging_hits) == 0
        and len(missing_controls) == 0
    )

    return {
        "passed": passed,
        "missing_files": missing_files,
        "direct_controls_present": present_controls,
        "direct_controls_missing": missing_controls,
        "canned_swap_count": len(canned_swap_hits),
        "canned_swap_hits": canned_swap_hits,
        "staging_violation_count": len(staging_hits),
        "staging_violations": staging_hits,
        "legacy_naming_count": len(legacy_hits),
        "honesty_violation_count": len(honesty_hits),
        "decorative_clutter_count": len(clutter_hits),
    }


def parse_root_tokens(css_text: str) -> dict[str, str]:
    """Extract custom properties declared inside `:root { ... }` blocks."""
    cleaned = _CSS_COMMENT_RE.sub("", css_text)
    tokens: dict[str, str] = {}
    for block in _ROOT_BLOCK_RE.findall(cleaned):
        for name, value in _CUSTOM_PROP_RE.findall(block):
            tokens[name.strip()] = value.strip()
    return tokens


def resolve_token_hex(
    token_name: str,
    tokens: dict[str, str],
    _seen: set[str] | None = None,
) -> str | None:
    """Resolve a CSS custom property (following `var(--alias)` chains) to `#RRGGBB`."""
    seen = set() if _seen is None else set(_seen)
    if token_name in seen or token_name not in tokens:
        return None
    seen.add(token_name)
    raw = tokens[token_name].strip()
    var_match = _VAR_REF_RE.match(raw)
    if var_match:
        return resolve_token_hex(var_match.group(1), tokens, seen)
    hex_match = _HEX_COLOR_RE.match(raw)
    if not hex_match:
        return None
    digits = hex_match.group(1)
    if len(digits) == 3:
        digits = "".join(ch * 2 for ch in digits)
    return f"#{digits.upper()}"


def relative_luminance(hex_color: str) -> float:
    """Compute WCAG 2.2 relative luminance for a `#RRGGBB` sRGB color."""
    digits = hex_color.lstrip("#")
    r, g, b = (int(digits[i : i + 2], 16) / 255.0 for i in (0, 2, 4))

    def linearize(channel: float) -> float:
        return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4

    return 0.2126 * linearize(r) + 0.7152 * linearize(g) + 0.0722 * linearize(b)


def contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    """Compute WCAG 2.2 contrast ratio between two `#RRGGBB` colors."""
    l1 = relative_luminance(fg_hex)
    l2 = relative_luminance(bg_hex)
    lighter, darker = (l1, l2) if l1 >= l2 else (l2, l1)
    return (lighter + 0.05) / (darker + 0.05)


def audit_token_contrast(
    tokens_path: Path = PROTOTYPE_DIR / "tokens.css",
    pairs: tuple[tuple[str, str, float], ...] = CONTRAST_TOKEN_PAIRS,
) -> dict[str, object]:
    """Verify WCAG 2.2 contrast ratios for registered `:root` token pairs."""
    if not tokens_path.exists():
        return {
            "passed": False,
            "checked_count": 0,
            "error_count": 1,
            "errors": [f"missing required tokens file: {tokens_path.name}"],
            "pairs": [],
        }

    tokens = parse_root_tokens(tokens_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    checked_pairs: list[dict[str, object]] = []

    for fg_token, bg_token, min_ratio in pairs:
        fg_hex = resolve_token_hex(fg_token, tokens)
        bg_hex = resolve_token_hex(bg_token, tokens)
        if fg_hex is None or bg_hex is None:
            missing = []
            if fg_hex is None:
                missing.append(fg_token)
            if bg_hex is None:
                missing.append(bg_token)
            errors.append(
                f"{tokens_path.name}: unresolved hex color for token(s) {', '.join(missing)} "
                f"in pair ({fg_token} on {bg_token})"
            )
            checked_pairs.append(
                {
                    "fg": fg_token,
                    "bg": bg_token,
                    "fg_hex": fg_hex,
                    "bg_hex": bg_hex,
                    "ratio": None,
                    "min_ratio": min_ratio,
                    "passed": False,
                }
            )
            continue

        ratio = contrast_ratio(fg_hex, bg_hex)
        pair_passed = ratio >= min_ratio
        if not pair_passed:
            errors.append(
                f"{tokens_path.name}: contrast {ratio:.2f}:1 < {min_ratio:.1f}:1 for "
                f"{fg_token} ({fg_hex}) on {bg_token} ({bg_hex})"
            )
        checked_pairs.append(
            {
                "fg": fg_token,
                "bg": bg_token,
                "fg_hex": fg_hex,
                "bg_hex": bg_hex,
                "ratio": round(ratio, 2),
                "min_ratio": min_ratio,
                "passed": pair_passed,
            }
        )

    return {
        "passed": len(errors) == 0,
        "checked_count": len(checked_pairs),
        "error_count": len(errors),
        "errors": errors,
        "pairs": checked_pairs,
    }


def audit_walkthrough_pages(prototype_dir: Path = PROTOTYPE_DIR) -> dict[str, object]:
    """Audit all five prototype pages for offline zero-CDN assets, cross-page nav, and static-preview disclosure."""
    missing_files: list[str] = []
    cdn_hits: list[dict[str, object]] = []
    nav_errors: list[str] = []
    disclosure_errors: list[str] = []
    html_errors: list[str] = []
    standalone_targets = ("index.html#working-copy", "HowItWorks.html", "TryIt.html")
    shell_targets = ("#working-copy", "HowItWorks.html", "#action-log", "TryIt.html")
    top_level_targets = ("index.html#working-copy", "HowItWorks.html", "index.html", "index.html#action-log", "TryIt.html")
    nested_targets = ("../index.html#working-copy", "../HowItWorks.html", "../index.html", "../index.html#action-log", "../TryIt.html")

    for rel_name in WALKTHROUGH_PAGES:
        path = prototype_dir / rel_name
        if not path.exists():
            missing_files.append(rel_name)
            continue

        text = path.read_text(encoding="utf-8")

        # 1. Zero external CDN URLs or remote script/link assets
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in EXTERNAL_CDN_PATTERNS:
                if pattern.search(line):
                    cdn_hits.append({"file": rel_name, "line": line_no, "rule": rule})

        # 2. Relative cross-page navigation to prototype views + GitHub repository link
        hrefs = set(_HREF_ATTR_RE.findall(text))
        expected_targets = (
            nested_targets if "/" in rel_name else
            standalone_targets if rel_name in ("HowItWorks.html", "TryIt.html") else
            shell_targets if rel_name == "index.html" else top_level_targets
        )
        for target in expected_targets:
            if target not in hrefs:
                nav_errors.append(f"{rel_name}: missing relative navigation link to '{target}'")
        if GITHUB_REPO_URL not in hrefs:
            nav_errors.append(f"{rel_name}: missing GitHub repository link '{GITHUB_REPO_URL}'")

        # 3. Static-preview and simulated-fixture disclosure banner
        lower_text = text.lower()
        if _DISCLOSURE_MARKER not in text:
            disclosure_errors.append(
                f"{rel_name}: missing static-preview disclosure marker ({_DISCLOSURE_MARKER})"
            )
        if "static prototype" not in lower_text or "simulated" not in lower_text:
            disclosure_errors.append(
                f"{rel_name}: disclosure must state static prototype with simulated fixtures"
            )

        # 4. Standard clutter / legacy / unshipped checks across nested pages as well
        file_audit = audit_html_text(path, text)
        if file_audit.findings:
            html_errors.extend(file_audit.findings)

    all_errors = (
        [f"missing walkthrough page: {name}" for name in missing_files]
        + [f"{hit['file']}:{hit['line']}: {hit['rule']}" for hit in cdn_hits]
        + nav_errors
        + disclosure_errors
        + html_errors
    )

    return {
        "passed": len(all_errors) == 0,
        "pages_checked": len(WALKTHROUGH_PAGES) - len(missing_files),
        "pages_expected": len(WALKTHROUGH_PAGES),
        "missing_files": missing_files,
        "external_cdn_count": len(cdn_hits),
        "external_cdn_hits": cdn_hits,
        "nav_error_count": len(nav_errors),
        "nav_errors": nav_errors,
        "disclosure_error_count": len(disclosure_errors),
        "disclosure_errors": disclosure_errors,
        "error_count": len(all_errors),
        "errors": all_errors,
    }


def audit_inline_styles(prototype_dir: Path = PROTOTYPE_DIR) -> dict[str, object]:
    """Fail on inline style= attributes, <style> tags, setAttribute('style', ...), or .cssText in index.html and *.js."""
    targets: list[Path] = []
    index_html = prototype_dir / "index.html"
    if index_html.is_file():
        targets.append(index_html)
    targets.extend(sorted(p for p in prototype_dir.glob("*.js") if p.is_file()))

    errors: list[str] = []
    for path in targets:
        rel_name = path.relative_to(prototype_dir).as_posix()
        text = path.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in INLINE_STYLE_PATTERNS:
                if pattern.search(line):
                    errors.append(
                        f"{rel_name}:{line_no}: forbidden {rule}; use shared CSS utility classes in interactive-readouts.css instead"
                    )

    return {
        "passed": len(errors) == 0,
        "files_checked": len(targets),
        "error_count": len(errors),
        "errors": errors,
    }


def audit(exec_ord_bin: Path | None = None) -> dict[str, object]:
    legacy_hits: list[dict[str, object]] = []
    honesty_hits: list[dict[str, object]] = []
    clutter_hits: list[dict[str, object]] = []
    a11y_errors: list[str] = []

    for rel_name in ASSET_FILES:
        path = PROTOTYPE_DIR / rel_name
        if not path.exists():
            a11y_errors.append(f"missing required prototype file: {rel_name}")
            continue
        text = path.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in LEGACY_PATTERNS:
                if pattern.search(line):
                    legacy_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            for rule, pattern in HONESTY_PATTERNS:
                if pattern.search(line):
                    honesty_hits.append({"file": rel_name, "line": line_no, "rule": rule})

    for asset_path in collect_html_files([PROTOTYPE_DIR]) + collect_css_files([PROTOTYPE_DIR]):
        rel_name = asset_path.relative_to(PROTOTYPE_DIR).as_posix()
        text = asset_path.read_text(encoding="utf-8")
        is_html = asset_path.suffix.lower() == ".html"
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in SUITE_CLUTTER_PATTERNS:
                if pattern.search(line):
                    clutter_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            if is_html:
                for rule, pattern in EXTERNAL_CDN_PATTERNS:
                    if pattern.search(line):
                        clutter_hits.append({"file": rel_name, "line": line_no, "rule": rule})

    scanned_rel = set(ASSET_FILES)
    for extra_path in sorted(PROTOTYPE_DIR.rglob("*")):
        if not extra_path.is_file() or extra_path.suffix.lower() not in {".html", ".js"}:
            continue
        rel_name = extra_path.relative_to(PROTOTYPE_DIR).as_posix()
        if rel_name in scanned_rel:
            continue
        text = extra_path.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in LEGACY_PATTERNS:
                if pattern.search(line):
                    legacy_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            for rule, pattern in HONESTY_PATTERNS:
                if pattern.search(line):
                    honesty_hits.append({"file": rel_name, "line": line_no, "rule": rule})

    html_path = PROTOTYPE_DIR / "index.html"
    html_text = html_path.read_text(encoding="utf-8") if html_path.exists() else ""
    app_js_text = read_prototype_sources(APP_SCRIPT_FILES)
    layout_css_path = PROTOTYPE_DIR / "workbench-layout.css"
    layout_css_text = layout_css_path.read_text(encoding="utf-8") if layout_css_path.exists() else ""

    panel_index = index_panel_interactive_controls(html_text)
    view_coverage = [(n, is_core_view_covered(n, m, html_text, app_js_text, panel_index=panel_index)) for n, m in CORE_VIEWS]
    covered_views = [n for n, ok in view_coverage if ok]
    missing_views = [n for n, ok in view_coverage if not ok]

    for required_token in (
        '<html lang="en"',
        "<header",
        '<nav aria-label="Primary"',
        '<main id="main-content" tabindex="-1">',
        'aria-current="page"',
    ):
        if required_token not in html_text:
            a11y_errors.append(f"missing accessibility/semantic token in index.html: {required_token}")

    a11y_errors.extend(audit_core_suite_structure(html_text, app_js_text, layout_css_text))
    tokens_css_text = (PROTOTYPE_DIR / "tokens.css").read_text(encoding="utf-8") if (PROTOTYPE_DIR / "tokens.css").exists() else ""
    a11y_errors.extend(audit_target_size_rules(tokens_css_text, read_prototype_sources(APP_STYLE_FILES), app_js_text))
    a11y_errors.extend(audit_prototype_css(PROTOTYPE_DIR, APP_STYLE_FILES, tokens_css_text))

    sync_feedback_match = re.search(r'<[^>]*\bid="sync-rail-feedback"[^>]*>', html_text)
    if not sync_feedback_match:
        a11y_errors.append("missing #sync-rail-feedback element in index.html")
    else:
        sync_tag = sync_feedback_match.group(0)
        if 'aria-live=' in sync_tag or 'role="status"' in sync_tag:
            a11y_errors.append(
                "index.html #sync-rail-feedback must route speech via OrdLiveAnnouncer without inline aria-live or role=\"status\""
            )

    for feedback_id in (
        "resolver-save-feedback", "proof-verify-feedback", "undo-feedback", "proof-run-status",
    ):
        fb_match = re.search(rf'<[^>]*\bid="{feedback_id}"[^>]*>', html_text)
        if not fb_match:
            a11y_errors.append(f"missing #{feedback_id} element in index.html")
        elif "aria-live=" in fb_match.group(0) or 'role="status"' in fb_match.group(0):
            a11y_errors.append(
                f'index.html #{feedback_id} must not declare inline aria-live or role="status"'
            )

    announcer_path = PROTOTYPE_DIR / "live-announcer.js"
    if announcer_path.exists():
        announcer_text = announcer_path.read_text(encoding="utf-8")
        for token in (
            "OrdLiveAnnouncer",
            "announceStatus",
            "announceAlert",
            "'status'",
            "'polite'",
            "'alert'",
            "'assertive'",
            "aria-atomic",
        ):
            if token not in announcer_text:
                a11y_errors.append(f"live-announcer.js missing required live-region token: {token}")

    for page_name in LIVE_ANNOUNCER_PAGES:
        page_path = PROTOTYPE_DIR / page_name
        if not page_path.exists():
            a11y_errors.append(f"missing prototype page for live-announcer check: {page_name}")
            continue
        page_text = page_path.read_text(encoding="utf-8")
        if "live-announcer.js" not in page_text:
            a11y_errors.append(f"{page_name} must load live-announcer.js")

    a11y_errors.extend(audit_prototype_html_a11y(PROTOTYPE_DIR))
    a11y_errors.extend(audit_walkthrough_structural_a11y(PROTOTYPE_DIR, WALKTHROUGH_PAGES))

    home_report = audit_home_workbench(PROTOTYPE_DIR)
    contrast_report = audit_token_contrast(PROTOTYPE_DIR / "tokens.css")
    crypto_report = audit_forbidden_crypto(PROTOTYPE_DIR, FIREWALL_RS)
    cli_contract_report = audit_prototype_cli_contract(PROTOTYPE_DIR)
    cli_report = audit_cli_commands(PROTOTYPE_DIR, CLI_RS, CLI_COMMAND_DIRS, exec_ord_bin=exec_ord_bin, cli_contract_report=cli_contract_report)
    cli_family_report = audit_cli_family_prototype_coverage(PROTOTYPE_DIR, CLI_RS, CLI_COMMAND_DIRS)
    json_envelope_report = audit_json_envelopes(PROTOTYPE_DIR)
    readme_anchor_report = audit_readme_anchors(PROTOTYPE_DIR, README_MD)
    walkthrough_report = audit_walkthrough_pages(PROTOTYPE_DIR)
    dag_viewer_report, rehearse_viewer_report = audit_html_dag_viewer(SUITE_CLUTTER_PATTERNS), audit_html_rehearse_viewer(SUITE_CLUTTER_PATTERNS)
    site_report = audit_site_assets(external_cdn_patterns=EXTERNAL_CDN_PATTERNS)
    token_report = audit_design_tokens(PROTOTYPE_DIR, PROTOTYPE_DIR.parent.parent / "site" / "site.css")
    control_states_report = audit_control_states(PROTOTYPE_DIR)
    inline_styles_report = audit_inline_styles(PROTOTYPE_DIR)
    honesty_hits.extend(audit_distribution_honesty(PROTOTYPE_DIR))

    reports = (
        home_report, contrast_report, crypto_report, cli_report, cli_contract_report, cli_family_report,
        json_envelope_report, readme_anchor_report, walkthrough_report, dag_viewer_report, rehearse_viewer_report, site_report, token_report, control_states_report, inline_styles_report,
    )
    passed = not (legacy_hits or honesty_hits or clutter_hits or missing_views or a11y_errors) and all(bool(r["passed"]) for r in reports)

    return {
        "passed": passed,
        "core_view_prototype_coverage": {
            "covered": len(covered_views), "total": len(CORE_VIEWS), "percent": round(100.0 * len(covered_views) / len(CORE_VIEWS), 1),
            "views": covered_views, "missing": missing_views,
        },
        "home_workbench": home_report, "token_contrast": contrast_report, "forbidden_crypto": crypto_report, "cli_commands": cli_report, "cli_contract": cli_contract_report,
        "cli_family_prototype_coverage": cli_family_report, "json_envelopes": json_envelope_report, "readme_anchors": readme_anchor_report,
        "walkthrough": walkthrough_report, "html_dag_viewer": dag_viewer_report, "html_rehearse_viewer": rehearse_viewer_report, "site_audit": site_report, "design_tokens": token_report, "control_states": control_states_report, "inline_styles": inline_styles_report,
        "legacy_naming_count": len(legacy_hits), "legacy_naming_hits": legacy_hits,
        "honesty_violation_count": len(honesty_hits), "honesty_violations": honesty_hits,
        "decorative_clutter_count": len(clutter_hits), "decorative_clutter_hits": clutter_hits,
        "a11y_error_count": len(a11y_errors), "a11y_errors": a11y_errors,
        "contrast_error_count": contrast_report["error_count"], "contrast_errors": contrast_report["errors"],
        "crypto_violation_count": crypto_report["violation_count"], "crypto_violations": crypto_report["violations"],
        "cli_error_count": cli_report["error_count"], "cli_errors": cli_report["errors"],
        "cli_contract_error_count": cli_contract_report["error_count"], "cli_contract_errors": cli_contract_report["errors"],
        "json_envelope_error_count": json_envelope_report["error_count"], "json_envelope_errors": json_envelope_report["errors"],
        "cli_family_uncategorized_count": cli_family_report["uncategorized_count"],
        "readme_anchor_error_count": readme_anchor_report["error_count"], "readme_anchor_errors": readme_anchor_report["errors"],
        "staging_violation_count": home_report["staging_violation_count"], "staging_violations": home_report["staging_violations"],
        "walkthrough_error_count": walkthrough_report["error_count"], "walkthrough_errors": walkthrough_report["errors"],
        "site_error_count": site_report["error_count"], "site_errors": site_report["errors"],
        "design_token_error_count": token_report["error_count"], "design_token_errors": token_report["errors"],
        "control_states_error_count": control_states_report["error_count"], "control_states_errors": control_states_report["errors"],
        "inline_style_error_count": inline_styles_report["error_count"], "inline_style_errors": inline_styles_report["errors"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit 1280px Ordinality HTML prototypes for decorative clutter, legacy naming, and core workflow coverage.")
    parser.add_argument("--json", action="store_true", help="Emit the JSON audit report for the core workflow prototype suite.")
    parser.add_argument("--readme-anchors-only", action="store_true", help="Audit only prototype README.md fragment anchors (fast path for README.md edits).")
    parser.add_argument("--cli-only", action="store_true", help="Audit only prototype `ord` CLI commands and CLI-family coverage (fast path for CLI edits).")
    parser.add_argument("--site-only", action="store_true", help="Audit only public site/ assets and shared tokens.css (fast path for site/ edits).")
    parser.add_argument("--exec-ord-bin", type=Path, default=None, help="Optional path to a compiled `ord` binary for live execution of TryIt.html sequences and installer invocations.")
    parser.add_argument("paths", nargs="*", type=Path, help="HTML files or directories to audit (defaults to docs/prototypes/).")
    args = parser.parse_args(argv)

    if args.cli_only:
        return run_cli_only_audit(
            PROTOTYPE_DIR, CLI_RS, CLI_COMMAND_DIRS, exec_ord_bin=args.exec_ord_bin, emit_json=args.json)

    if args.site_only:
        return run_site_only_audit(
            emit_json=args.json,
            external_cdn_patterns=EXTERNAL_CDN_PATTERNS,
            audit_fn=audit_site_assets,
        )

    if args.readme_anchors_only:
        report = audit_readme_anchors(PROTOTYPE_DIR, README_MD)
        if args.json:
            print(json.dumps(report, indent=2))
            return 0 if report["passed"] else 1
        print(
            f"README ANCHORS: checked={report['checked_anchor_count']}, "
            f"errors={report['error_count']}"
        )
        for err in report["errors"]:
            print(f"  FAIL: {err['file']}:{err['line']}: {err['error']}", file=sys.stderr)
        assert report["passed"], f"Prototype README anchor audit failed: {json.dumps(report)}"
        return 0

    if args.json:
        report = audit(exec_ord_bin=args.exec_ord_bin)
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1

    targets = args.paths if args.paths else [PROTOTYPE_DIR]

    results, total_clutter, total_legacy_naming, total_unshipped = run_audit(targets)
    for res in results:
        print(
            f"{res.path.name}: clutter={res.clutter_total} "
            f"(backdrop-blur={res.clutter_counts['backdrop-blur']}, "
            f"animate-pulse-dot={res.clutter_counts['animate-pulse-dot']}, "
            f"bg-hero-aura={res.clutter_counts['bg-hero-aura']}, "
            f"shadow-2xl={res.clutter_counts['shadow-2xl']}), "
            f"legacy_naming={res.legacy_naming}, unshipped={res.unshipped_total}"
        )
        for finding in res.findings:
            print(f"  FAIL: {finding}", file=sys.stderr)

    print(f"TOTAL: clutter={total_clutter}, legacy_naming={total_legacy_naming}")
    assert total_clutter == 0, f"Expected total_clutter == 0, found {total_clutter}"
    assert total_legacy_naming == 0, f"Expected total_legacy_naming == 0, found {total_legacy_naming}"
    assert total_unshipped == 0, f"Expected total_unshipped == 0, found {total_unshipped}"

    if any(target.resolve() == PROTOTYPE_DIR for target in targets):
        report = audit(exec_ord_bin=args.exec_ord_bin)
        cov = report["core_view_prototype_coverage"]
        print(
            f"CORE SUITE: coverage={cov['covered']}/{cov['total']} ({cov['percent']}%), "
            f"legacy={report['legacy_naming_count']}, honesty={report['honesty_violation_count']}, "
            f"clutter={report['decorative_clutter_count']}, a11y={report['a11y_error_count']}, "
            f"contrast={report['contrast_error_count']}, crypto={report['crypto_violation_count']}, "
            f"cli={report['cli_error_count']}, json_env={report['json_envelope_error_count']}, anchors={report['readme_anchor_error_count']}, "
            f"staging={report['staging_violation_count']}, walkthrough={report['walkthrough_error_count']}, site={report['site_error_count']}, "
            f"tokens={report['design_token_error_count']}, control_states={report['control_states_error_count']}, "
            f"inline_styles={report['inline_style_error_count']}"
        )
        assert report["passed"], f"Core workflow prototype suite audit failed: {json.dumps(report)}"

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print(f"AUDIT FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)
