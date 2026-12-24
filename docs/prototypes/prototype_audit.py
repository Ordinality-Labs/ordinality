#!/usr/bin/env python3
"""Zero-clutter, CLI naming, and core workflow coverage audit gate for 1280px Ordinality prototypes.

Checks:
  1. HTML prototype clutter classes (`backdrop-blur*`, `animate-pulse-dot`, `bg-hero-aura`, `shadow-2xl`),
     legacy `sor` naming, unshipped `forge --port` commands, and unverified compliance labels.
  2. Core workflow prototype suite (`index.html`, `styles.css`, `fixtures.js`, `app.js`, `README.md`):
     - Zero legacy naming mentions.
     - Zero unsupported compliance claims.
     - Zero decorative clutter patterns (gradients, box-shadow, backdrop-filter, animations, emojis).
     - 100% (10/10) core view prototype coverage across all `ord` CLI workflow families.
     - Baseline accessibility landmarks and semantic attributes.

Usage:
    python3 docs/prototypes/prototype_audit.py [PATH ...]
    python3 docs/prototypes/prototype_audit.py --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path

PROTOTYPE_DIR = Path(__file__).resolve().parent
ASSET_FILES = (
    "index.html",
    "styles.css",
    "tokens.css",
    "workbench-layout.css",
    "walkthrough-chrome.css",
    "fixtures.js",
    "app.js",
    "live-announcer.js",
    "README.md",
)
HOME_WORKBENCH_FILES = ("Home.html", "home-fixtures.js", "home-workbench.js")
LIVE_ANNOUNCER_PAGES = ("Home.html", "HowItWorks.html", "TryIt.html", "index.html")
WALKTHROUGH_PAGES = (
    "Home.html",
    "HowItWorks.html",
    "TryIt.html",
    "index.html",
    "action-log-workbench/index.html",
)
GITHUB_REPO_URL = "https://github.com/Ordinality-Labs/ordinality"
EXTERNAL_CDN_PATTERNS = (
    (
        "external_cdn_url",
        re.compile(
            r"https?://(?:cdn\.tailwindcss\.com|fonts\.googleapis\.com|fonts\.gstatic\.com|unpkg\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "external_script_tag",
        re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"']https?://", re.IGNORECASE),
    ),
    (
        "external_link_asset",
        re.compile(
            r"<link\b[^>]*\bhref\s*=\s*[\"']https?://",
            re.IGNORECASE,
        ),
    ),
)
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
    ("clickable-dag-nodes", 'class="dag-node'),
    ("timeline-scrubber", 'id="timeline-scrubber"'),
)

CLUTTER_PATTERNS: dict[str, re.Pattern[str]] = {
    "backdrop-blur": re.compile(r"backdrop-blur[\w-]*"),
    "animate-pulse-dot": re.compile(r"animate-pulse-dot"),
    "bg-hero-aura": re.compile(r"bg-hero-aura"),
    "shadow-2xl": re.compile(r"shadow-2xl"),
}

_LEGACY_TOKEN = "s" + "or"
LEGACY_SOR_PATTERN = re.compile(
    rf"(?:\b{_LEGACY_TOKEN}\b|\.{_LEGACY_TOKEN}\b|refs/{_LEGACY_TOKEN}/|{_LEGACY_TOKEN}-change|successor-ordinal|ordinalitylabs)",
    re.IGNORECASE,
)

UNSHIPPED_PATTERNS: dict[str, re.Pattern[str]] = {
    "forge-server": re.compile(r"\bforge\s+--port\b", re.IGNORECASE),
    "unverified-compliance": re.compile(
        r"\b(?:CNSA\s*2\.0|FIPS\s*140|BSI\s*&amp;\s*ANSSI)\b",
        re.IGNORECASE,
    ),
}

LEGACY_PATTERNS = (
    (f"legacy_{_LEGACY_TOKEN}_word", re.compile(rf"\b{_LEGACY_TOKEN}\b", re.IGNORECASE)),
    (f"legacy_dot_{_LEGACY_TOKEN}", re.compile(rf"\.{_LEGACY_TOKEN}\b", re.IGNORECASE)),
    (f"legacy_refs_{_LEGACY_TOKEN}", re.compile(rf"refs/{_LEGACY_TOKEN}", re.IGNORECASE)),
    (f"legacy_{_LEGACY_TOKEN}_change", re.compile(rf"{_LEGACY_TOKEN}-change", re.IGNORECASE)),
    ("legacy_successor_ordinal", re.compile(r"successor-ordinal", re.IGNORECASE)),
    ("legacy_ordinalitylabs", re.compile(r"ordinalitylabs", re.IGNORECASE)),
)

HONESTY_PATTERNS = (
    ("unsupported_fips", re.compile(r"\bFIPS\b", re.IGNORECASE)),
    ("unsupported_cnsa", re.compile(r"\bCNSA\b", re.IGNORECASE)),
    ("unsupported_hsm", re.compile(r"\bHSM\b|\bhardware-backed\b", re.IGNORECASE)),
    ("unsupported_soc2", re.compile(r"\bSOC\s*2\b|\bISO\s*27001\b|\bFedRAMP\b", re.IGNORECASE)),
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

CORE_VIEWS = (
    ("action-log", 'data-view-panel="action-log"'),
    ("conflict-resolver", 'data-view-panel="conflict-resolver"'),
    ("offline-proofs", 'data-view-panel="offline-proofs"'),
    ("git-bridge", 'data-view-panel="git-bridge"'),
    ("rehearsal-matrix", 'data-view-panel="rehearsal-matrix"'),
    ("agent-guardrails", 'data-view-panel="agent-guardrails"'),
    ("op-diff-evolog", 'data-view-panel="op-diff-evolog"'),
    ("key-trust-blame", 'data-view-panel="key-trust-blame"'),
    ("hosted-policy-gates", 'data-view-panel="hosted-policy-gates"'),
    ("cli-command-drawer", 'id="cli-drawer"'),
)


@dataclass(frozen=True)
class FileAudit:
    path: Path
    clutter_counts: dict[str, int]
    legacy_sor: int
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
    legacy_sor = len(LEGACY_SOR_PATTERN.findall(text))
    unshipped_counts = {
        name: len(pattern.findall(text))
        for name, pattern in UNSHIPPED_PATTERNS.items()
    }

    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, pattern in CLUTTER_PATTERNS.items():
            for match in pattern.finditer(line):
                findings.append(f"{path}:{line_no}: clutter[{name}]: {match.group(0)}")
        for match in LEGACY_SOR_PATTERN.finditer(line):
            findings.append(f"{path}:{line_no}: legacy_sor: {match.group(0)}")
        for name, pattern in UNSHIPPED_PATTERNS.items():
            for match in pattern.finditer(line):
                findings.append(f"{path}:{line_no}: unshipped[{name}]: {match.group(0)}")

    return FileAudit(
        path=path,
        clutter_counts=clutter_counts,
        legacy_sor=legacy_sor,
        unshipped_counts=unshipped_counts,
        findings=findings,
    )


def collect_html_files(targets: list[Path]) -> list[Path]:
    files: list[Path] = []
    for target in targets:
        if target.is_dir():
            files.extend(sorted(target.glob("*.html"), key=lambda path: path.name))
        elif target.is_file():
            files.append(target)
        else:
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
    total_sor = sum(r.legacy_sor for r in results)
    total_unshipped = sum(r.unshipped_total for r in results)
    return results, total_clutter, total_sor, total_unshipped


def audit_home_workbench(prototype_dir: Path = PROTOTYPE_DIR) -> dict[str, object]:
    legacy_hits: list[dict[str, object]] = []
    honesty_hits: list[dict[str, object]] = []
    clutter_hits: list[dict[str, object]] = []
    canned_swap_hits: list[dict[str, object]] = []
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
            if rel_name == "Home.html":
                for rule, pattern in SUITE_CLUTTER_PATTERNS:
                    if pattern.search(line):
                        clutter_hits.append({"file": rel_name, "line": line_no, "rule": rule})

    home_path = prototype_dir / "Home.html"
    home_text = home_path.read_text(encoding="utf-8") if home_path.exists() else ""
    present_controls = [name for name, marker in HOME_DIRECT_CONTROLS if marker in home_text]
    missing_controls = [name for name, marker in HOME_DIRECT_CONTROLS if marker not in home_text]

    passed = (
        len(missing_files) == 0
        and len(legacy_hits) == 0
        and len(honesty_hits) == 0
        and len(clutter_hits) == 0
        and len(canned_swap_hits) == 0
        and len(missing_controls) == 0
    )

    return {
        "passed": passed,
        "missing_files": missing_files,
        "direct_controls_present": present_controls,
        "direct_controls_missing": missing_controls,
        "canned_swap_count": len(canned_swap_hits),
        "canned_swap_hits": canned_swap_hits,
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

    top_level_targets = (
        "Home.html",
        "HowItWorks.html",
        "index.html",
        "action-log-workbench/index.html",
        "TryIt.html",
    )
    nested_targets = (
        "../Home.html",
        "../HowItWorks.html",
        "../index.html",
        "index.html",
        "../TryIt.html",
    )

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

        # 2. Relative cross-page navigation to all five prototype views + GitHub repository link
        hrefs = set(_HREF_ATTR_RE.findall(text))
        expected_targets = nested_targets if "/" in rel_name else top_level_targets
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


class StructuralA11yParser(HTMLParser):
    """Inspects skip links, landmarks, headings, button phrasing, and div/span section-labels."""

    _HEADING_TAGS = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "h5": 5, "h6": 6}
    _VOID_TAGS = {
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    }

    def __init__(self) -> None:
        super().__init__()
        self._in_body = False
        self._depth = 0
        self._main_depth = 0
        self._button_depth = 0
        self._nav_stack: list[dict[str, object]] = []
        self._panel_stack: list[tuple[int, str, list[int]]] = []

        self.first_focusable: dict[str, str] | None = None
        self.main_elements: list[dict[str, str]] = []
        self.aside_in_main_count = 0
        self.div_in_button_count = 0
        self.linkless_navs: list[str] = []
        self.section_label_non_headings: list[str] = []
        self.all_headings: list[int] = []
        self.view_panel_headings: list[tuple[str, list[int]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        classes = set(attr_map.get("class", "").split())

        if tag_l == "body":
            self._in_body = True

        if self._in_body and self.first_focusable is None:
            tabindex = attr_map.get("tabindex", "")
            is_focusable = (
                (tag_l == "a" and "href" in attr_map)
                or tag_l in {"button", "input", "select", "textarea"}
                or (tabindex != "" and tabindex != "-1")
            )
            if is_focusable:
                self.first_focusable = {
                    "tag": tag_l,
                    "class": attr_map.get("class", ""),
                    "href": attr_map.get("href", ""),
                }

        if tag_l == "main":
            self.main_elements.append(
                {
                    "id": attr_map.get("id", ""),
                    "tabindex": attr_map.get("tabindex", ""),
                }
            )
            self._main_depth += 1

        if tag_l == "aside" and self._main_depth > 0:
            self.aside_in_main_count += 1

        if tag_l == "div" and self._button_depth > 0:
            self.div_in_button_count += 1

        if tag_l == "button":
            self._button_depth += 1

        if tag_l == "nav":
            self._nav_stack.append(
                {
                    "label": attr_map.get("aria-label", "") or attr_map.get("class", "") or "nav",
                    "has_interactive": False,
                }
            )
        elif self._nav_stack and ((tag_l == "a" and "href" in attr_map) or tag_l == "button"):
            for nav in self._nav_stack:
                nav["has_interactive"] = True

        if tag_l in {"div", "span"} and "section-label" in classes:
            self.section_label_non_headings.append(
                f"<{tag_l} class=\"{attr_map.get('class', '')}\">"
            )

        if tag_l in self._HEADING_TAGS:
            level = self._HEADING_TAGS[tag_l]
            self.all_headings.append(level)
            if self._panel_stack:
                self._panel_stack[-1][2].append(level)

        if tag_l not in self._VOID_TAGS:
            self._depth += 1
            if "view-panel" in classes:
                panel_name = attr_map.get("data-view-panel") or attr_map.get("id") or "view-panel"
                self._panel_stack.append((self._depth, panel_name, []))

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in self._VOID_TAGS:
            return
        if self._panel_stack and self._panel_stack[-1][0] == self._depth:
            _, panel_name, headings = self._panel_stack.pop()
            self.view_panel_headings.append((panel_name, headings))
        self._depth = max(0, self._depth - 1)
        if tag_l == "main" and self._main_depth > 0:
            self._main_depth -= 1
        elif tag_l == "button" and self._button_depth > 0:
            self._button_depth -= 1
        elif tag_l == "nav" and self._nav_stack:
            nav = self._nav_stack.pop()
            if not nav["has_interactive"]:
                self.linkless_navs.append(str(nav["label"]))
        elif tag_l == "body":
            self._in_body = False


def audit_core_suite_structure(
    html_text: str,
    app_js_text: str,
    layout_css_text: str | None = None,
) -> list[str]:
    """Verify WCAG 2.2 structural requirements on index.html, app.js, and workbench-layout.css."""
    errors: list[str] = []
    parser = StructuralA11yParser()
    parser.feed(html_text)

    first = parser.first_focusable
    if (
        first is None
        or first["tag"] != "a"
        or "skip-link" not in first["class"].split()
        or first["href"] != "#main-content"
    ):
        errors.append(
            "index.html: first focusable element in <body> must be "
            '<a class="skip-link" href="#main-content">'
        )

    if len(parser.main_elements) != 1:
        errors.append(f"index.html: expected exactly 1 <main>, found {len(parser.main_elements)}")
    else:
        main_el = parser.main_elements[0]
        if main_el["id"] != "main-content" or main_el["tabindex"] != "-1":
            errors.append('index.html: <main> must have id="main-content" and tabindex="-1"')

    if parser.linkless_navs:
        errors.append(f"index.html: linkless <nav> found: {', '.join(parser.linkless_navs)}")

    if parser.section_label_non_headings:
        errors.append(
            f"index.html: found {len(parser.section_label_non_headings)} non-heading "
            ".section-label <div>/<span> elements (use semantic <h2>/<h3>)"
        )

    if not parser.view_panel_headings:
        errors.append("index.html: no .view-panel sections found for heading audit")
    for panel_name, headings in parser.view_panel_headings:
        h1_count = headings.count(1)
        if h1_count != 1:
            errors.append(
                f"index.html: view panel '{panel_name}' must contain exactly 1 <h1>, found {h1_count}"
            )
        if headings and headings[0] != 1:
            errors.append(
                f"index.html: view panel '{panel_name}' must start with <h1>, starts with <h{headings[0]}>"
            )
        for prev, curr in zip(headings, headings[1:]):
            if curr > prev + 1:
                errors.append(
                    f"index.html: view panel '{panel_name}' skips heading level <h{prev}> -> <h{curr}>"
                )

    if re.search(r"<(?:div|span)\b[^>]*class=[\"'][^\"']*\bsection-label\b", app_js_text):
        errors.append("app.js: dynamic .section-label markup must use semantic headings, not <div>/<span>")

    switch_view_match = re.search(r"function\s+switchView\s*\([^)]*\)\s*\{", app_js_text)
    switch_view_body = ""
    if switch_view_match:
        depth = 1
        idx = switch_view_match.end()
        while idx < len(app_js_text) and depth > 0:
            ch = app_js_text[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            idx += 1
        switch_view_body = app_js_text[switch_view_match.end() : idx]
    if not switch_view_body or "document.title" not in switch_view_body:
        errors.append("app.js: switchView() must update document.title for the active view")

    if layout_css_text is not None:
        for css_token in (".sr-only", ".skip-link", ".skip-link:focus", ".skip-link:focus-visible"):
            if css_token not in layout_css_text:
                errors.append(f"workbench-layout.css: missing required accessibility selector '{css_token}'")

    return errors


_VOID_HTML_TAGS = frozenset(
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


class _IconAndWordmarkA11yParser(HTMLParser):
    """Detect unhidden Material Symbols ligatures and truncated 'rdinality' wordmarks."""

    def __init__(self, rel_name: str) -> None:
        super().__init__(convert_charrefs=True)
        self.rel_name = rel_name
        self.errors: list[str] = []
        self._stack: list[dict[str, object]] = []

    def _check_icon_tag(self, attr_map: dict[str, str], line_no: int) -> None:
        classes = set(attr_map.get("class", "").split())
        if "material-symbols-outlined" not in classes:
            return
        aria_hidden = attr_map.get("aria-hidden", "").strip().lower() == "true"
        semantic_img = (
            attr_map.get("role", "").strip().lower() == "img"
            and bool(attr_map.get("aria-label", "").strip())
        )
        if not aria_hidden and not semantic_img:
            self.errors.append(
                f"{self.rel_name}:{line_no}: decorative .material-symbols-outlined "
                'icon missing aria-hidden="true"'
            )

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {key.lower(): (value or "") for key, value in attrs}
        line_no = self.getpos()[0]
        self._check_icon_tag(attr_map, line_no)
        if tag_lower not in _VOID_HTML_TAGS:
            self._stack.append(
                {
                    "tag": tag_lower,
                    "line": line_no,
                    "attrs": attr_map,
                    "text_parts": [],
                    "has_sr_only_ordinality": False,
                    "rdinality_lines": [],
                }
            )

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {key.lower(): (value or "") for key, value in attrs}
        self._check_icon_tag(attr_map, self.getpos()[0])

    def handle_data(self, data: str) -> None:
        if self._stack:
            text_parts = self._stack[-1]["text_parts"]
            assert isinstance(text_parts, list)
            text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        idx: int | None = None
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i]["tag"] == tag_lower:
                idx = i
                break
        if idx is None:
            return
        while len(self._stack) > idx:
            self._finalize_frame(self._stack.pop())

    def finish(self) -> None:
        while self._stack:
            self._finalize_frame(self._stack.pop())

    def _finalize_frame(self, frame: dict[str, object]) -> None:
        text_parts = frame["text_parts"]
        attrs = frame["attrs"]
        rdinality_lines = frame["rdinality_lines"]
        assert isinstance(text_parts, list)
        assert isinstance(attrs, dict)
        assert isinstance(rdinality_lines, list)

        text = "".join(text_parts).strip()
        classes = set(str(attrs.get("class", "")).split())
        parent = self._stack[-1] if self._stack else None

        if frame["tag"] == "span":
            if "sr-only" in classes and text == "Ordinality" and parent is not None:
                parent["has_sr_only_ordinality"] = True
            if text.lower() == "rdinality":
                line_no = frame["line"]
                if str(attrs.get("aria-hidden", "")).strip().lower() != "true":
                    self.errors.append(
                        f"{self.rel_name}:{line_no}: visual 'rdinality' span "
                        'missing aria-hidden="true"'
                    )
                if parent is not None:
                    parent_rd_lines = parent["rdinality_lines"]
                    assert isinstance(parent_rd_lines, list)
                    parent_rd_lines.append(line_no)
                else:
                    self.errors.append(
                        f"{self.rel_name}:{line_no}: 'rdinality' wordmark "
                        'missing <span class="sr-only">Ordinality</span>'
                    )

        if rdinality_lines and not frame["has_sr_only_ordinality"]:
            for rd_line in rdinality_lines:
                self.errors.append(
                    f"{self.rel_name}:{rd_line}: 'rdinality' wordmark "
                    'missing <span class="sr-only">Ordinality</span>'
                )


def audit_html_icon_and_wordmark_a11y(rel_name: str, text: str) -> list[str]:
    """Audit a single HTML document for unhidden icon ligatures and truncated wordmarks."""
    parser = _IconAndWordmarkA11yParser(rel_name)
    parser.feed(text)
    parser.close()
    parser.finish()
    return parser.errors


def audit_prototype_html_a11y(prototype_dir: Path = PROTOTYPE_DIR) -> list[str]:
    """Audit all prototype HTML files for icon ligature and brand wordmark accessibility."""
    errors: list[str] = []
    for html_path in sorted(prototype_dir.rglob("*.html")):
        rel_name = html_path.relative_to(prototype_dir).as_posix()
        text = html_path.read_text(encoding="utf-8")
        errors.extend(audit_html_icon_and_wordmark_a11y(rel_name, text))
    return errors


def audit() -> dict[str, object]:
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
            if rel_name in (
                "index.html",
                "styles.css",
                "tokens.css",
                "workbench-layout.css",
                "walkthrough-chrome.css",
            ):
                for rule, pattern in SUITE_CLUTTER_PATTERNS:
                    if pattern.search(line):
                        clutter_hits.append({"file": rel_name, "line": line_no, "rule": rule})

    html_path = PROTOTYPE_DIR / "index.html"
    html_text = html_path.read_text(encoding="utf-8") if html_path.exists() else ""
    app_js_path = PROTOTYPE_DIR / "app.js"
    app_js_text = app_js_path.read_text(encoding="utf-8") if app_js_path.exists() else ""
    layout_css_path = PROTOTYPE_DIR / "workbench-layout.css"
    layout_css_text = layout_css_path.read_text(encoding="utf-8") if layout_css_path.exists() else ""

    covered_views = [name for name, marker in CORE_VIEWS if marker in html_text]
    missing_views = [name for name, marker in CORE_VIEWS if marker not in html_text]

    for required_token in (
        '<html lang="en">',
        "<header",
        '<nav aria-label="Primary"',
        '<main id="main-content" tabindex="-1">',
        'aria-current="page"',
    ):
        if required_token not in html_text:
            a11y_errors.append(f"missing accessibility/semantic token in index.html: {required_token}")

    a11y_errors.extend(audit_core_suite_structure(html_text, app_js_text, layout_css_text))

    sync_feedback_match = re.search(r'<[^>]*\bid="sync-rail-feedback"[^>]*>', html_text)
    if not sync_feedback_match:
        a11y_errors.append("missing #sync-rail-feedback element in index.html")
    else:
        sync_tag = sync_feedback_match.group(0)
        if 'role="status"' not in sync_tag or 'aria-live="polite"' not in sync_tag:
            a11y_errors.append(
                'index.html #sync-rail-feedback must include role="status" and aria-live="polite"'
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

    home_report = audit_home_workbench(PROTOTYPE_DIR)
    contrast_report = audit_token_contrast(PROTOTYPE_DIR / "tokens.css")
    walkthrough_report = audit_walkthrough_pages(PROTOTYPE_DIR)

    passed = (
        len(legacy_hits) == 0
        and len(honesty_hits) == 0
        and len(clutter_hits) == 0
        and len(missing_views) == 0
        and len(a11y_errors) == 0
        and bool(home_report["passed"])
        and bool(contrast_report["passed"])
        and bool(walkthrough_report["passed"])
    )

    return {
        "passed": passed,
        "core_view_prototype_coverage": {
            "covered": len(covered_views),
            "total": len(CORE_VIEWS),
            "percent": round(100.0 * len(covered_views) / len(CORE_VIEWS), 1),
            "views": covered_views,
            "missing": missing_views,
        },
        "home_workbench": home_report,
        "token_contrast": contrast_report,
        "walkthrough": walkthrough_report,
        "legacy_naming_count": len(legacy_hits),
        "legacy_naming_hits": legacy_hits,
        "honesty_violation_count": len(honesty_hits),
        "honesty_violations": honesty_hits,
        "decorative_clutter_count": len(clutter_hits),
        "decorative_clutter_hits": clutter_hits,
        "a11y_error_count": len(a11y_errors),
        "a11y_errors": a11y_errors,
        "contrast_error_count": contrast_report["error_count"],
        "contrast_errors": contrast_report["errors"],
        "walkthrough_error_count": walkthrough_report["error_count"],
        "walkthrough_errors": walkthrough_report["errors"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit 1280px Ordinality HTML prototypes for decorative clutter, legacy naming, and core workflow coverage."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the JSON audit report for the core workflow prototype suite.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="HTML files or directories to audit (defaults to docs/prototypes/).",
    )
    args = parser.parse_args(argv)

    if args.json:
        report = audit()
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1

    targets = args.paths if args.paths else [PROTOTYPE_DIR]

    results, total_clutter, total_sor, total_unshipped = run_audit(targets)
    for res in results:
        print(
            f"{res.path.name}: clutter={res.clutter_total} "
            f"(backdrop-blur={res.clutter_counts['backdrop-blur']}, "
            f"animate-pulse-dot={res.clutter_counts['animate-pulse-dot']}, "
            f"bg-hero-aura={res.clutter_counts['bg-hero-aura']}, "
            f"shadow-2xl={res.clutter_counts['shadow-2xl']}), "
            f"legacy_sor={res.legacy_sor}, unshipped={res.unshipped_total}"
        )
        for finding in res.findings:
            print(f"  FAIL: {finding}", file=sys.stderr)

    print(f"TOTAL: clutter={total_clutter}, legacy_sor={total_sor}")
    assert total_clutter == 0, f"Expected total_clutter == 0, found {total_clutter}"
    assert total_sor == 0, f"Expected total_sor == 0, found {total_sor}"
    assert total_unshipped == 0, f"Expected total_unshipped == 0, found {total_unshipped}"

    if any(target.resolve() == PROTOTYPE_DIR for target in targets):
        report = audit()
        cov = report["core_view_prototype_coverage"]
        print(
            f"CORE SUITE: coverage={cov['covered']}/{cov['total']} ({cov['percent']}%), "
            f"legacy={report['legacy_naming_count']}, "
            f"honesty={report['honesty_violation_count']}, "
            f"clutter={report['decorative_clutter_count']}, "
            f"a11y={report['a11y_error_count']}, "
            f"contrast={report['contrast_error_count']}, "
            f"walkthrough={report['walkthrough_error_count']}"
        )
        assert report["passed"], f"Core workflow prototype suite audit failed: {json.dumps(report)}"

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print(f"AUDIT FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)
