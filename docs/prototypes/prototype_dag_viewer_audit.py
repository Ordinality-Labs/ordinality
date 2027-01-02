"""CI audit checks for the shipped offline HTML DAG viewer (`ord log --format html`).

Validates `crates/pqvcs-cli-inspect/src/commands/log_export_html/assets.rs` and
`crates/pqvcs-cli-inspect/src/commands/log_export_html.rs` against:
  - Zero decorative clutter (`SUITE_CLUTTER_PATTERNS`) and zero translucent `rgba()`.
  - Flat Cobalt `#2151DA` token parity and zero off-brand indigo `#4f46e5`.
  - WCAG 2.2 AA contrast (`>= 4.5:1` text, `>= 3.0:1` interactive borders) in light & dark themes.
  - Explicit `:focus-visible` focus rings and zero `outline: none` suppression.
  - Ready-to-copy `ord` CLI action previews in the detail sidebar.
  - WCAG 2.2 structural ARIA, heading hierarchy, zoom labels, shortcut toggle, and 320px reflow rules.
"""

from __future__ import annotations

from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parents[2]
DAG_VIEWER_ASSETS_RS = (
    REPO_ROOT / "crates" / "pqvcs-cli-inspect" / "src" / "commands" / "log_export_html" / "assets.rs"
)
DAG_VIEWER_HTML_RS = (
    REPO_ROOT / "crates" / "pqvcs-cli-inspect" / "src" / "commands" / "log_export_html.rs"
)
REHEARSE_VIEWER_DIR = (
    REPO_ROOT / "crates" / "pqvcs-cli-rehearse" / "src" / "rehearse" / "html_export"
)
REHEARSE_VIEWER_STYLES_RS = REHEARSE_VIEWER_DIR / "styles.rs"
REHEARSE_VIEWER_VIEWS_RS = REHEARSE_VIEWER_DIR / "script_views.rs"
REHEARSE_VIEWER_CORE_RS = REHEARSE_VIEWER_DIR / "script_core.rs"
REHEARSE_VIEWER_HTML_RS = (
    REPO_ROOT / "crates" / "pqvcs-cli-rehearse" / "src" / "rehearse" / "html_export.rs"
)
OP_TIMELINE_VIEWER_DIR = (
    REPO_ROOT / "crates" / "pqvcs-cli-inspect" / "src" / "commands" / "op_export_html"
)
OP_TIMELINE_VIEWER_STYLES_RS = OP_TIMELINE_VIEWER_DIR / "styles.rs"
OP_TIMELINE_VIEWER_SCRIPT_RS = OP_TIMELINE_VIEWER_DIR / "script.rs"
OP_TIMELINE_VIEWER_HTML_RS = (
    REPO_ROOT / "crates" / "pqvcs-cli-inspect" / "src" / "commands" / "op_export_html.rs"
)
_TRANSITION_RE = re.compile(r"\btransition\s*:", re.IGNORECASE)

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_LIGHT_ROOT_RE = re.compile(r"(?<![a-zA-Z0-9_\]])(?<!:not\()\:root\s*\{([^}]*)\}", re.DOTALL)
_DARK_ROOT_RE = re.compile(r':root\[data-theme="dark"\]\s*\{([^}]*)\}', re.DOTALL)
_CUSTOM_PROP_RE = re.compile(r"(--[a-zA-Z0-9-]+)\s*:\s*([^;]+);")
_VAR_REF_RE = re.compile(r"^var\(\s*(--[a-zA-Z0-9-]+)\s*\)$")
_HEX_COLOR_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
_RGBA_RE = re.compile(r"\brgba\s*\(", re.IGNORECASE)
_OUTLINE_NONE_RE = re.compile(r"\boutline\s*:\s*(?:none|0)\b", re.IGNORECASE)
_OFFBRAND_INDIGO_RE = re.compile(r"#4f46e5\b", re.IGNORECASE)
_SVG_ROLE_IMG_RE = re.compile(r'<svg\b[^>]*\brole\s*=\s*\\?["\']img\\?["\']', re.IGNORECASE)
_SVG_INTERACTIVE_CHILD_RE = re.compile(
    r'<g\b[^>]*\b(?:role\s*=\s*\\?["\']button\\?["\']|tabindex\s*=\s*\\?["\']0\\?["\'])',
    re.IGNORECASE,
)

_REQUIRED_FOCUS_MARKERS = (
    ".dag-node:focus-visible", ".run-cluster-pill:focus-visible", ".controls button:focus-visible",
    ".conflict-chip:focus-visible", ".legend-btn:focus-visible", ".filter-pill:focus-visible",
    ".range-clear-btn:focus-visible", ".copy-btn:focus-visible", ".parent-btn:focus-visible",
    ".file-patch-toggle:focus-visible", ".cli-copy-btn:focus-visible",
)

_REQUIRED_CLI_ACTION_MARKERS = (
    "'ord resolve --show '", "'ord diff -r '", "'ord diff --from '", "'ord range-diff '",
    "'ord evolog -r '", "'ord rebase -s '", "'ord proof show '", "'ord undo --run '",
)

_WCAG_TEXT = 4.5
_WCAG_NON_TEXT = 3.0

DAG_VIEWER_CONTRAST_PAIRS: tuple[tuple[str, str, float], ...] = (
    ("--text", "--bg", _WCAG_TEXT), ("--text", "--surface", _WCAG_TEXT), ("--text", "--surface-subtle", _WCAG_TEXT),
    ("--text", "--card-bg", _WCAG_TEXT), ("--text", "--card-selected-bg", _WCAG_TEXT),
    ("--desc-text", "--card-bg", _WCAG_TEXT), ("--desc-text", "--card-selected-bg", _WCAG_TEXT),
    ("--desc-empty", "--card-bg", _WCAG_TEXT), ("--desc-empty", "--card-selected-bg", _WCAG_TEXT),
    ("--muted", "--surface", _WCAG_TEXT), ("--muted", "--surface-subtle", _WCAG_TEXT),
    ("--muted", "--card-bg", _WCAG_TEXT), ("--muted", "--card-selected-bg", _WCAG_TEXT),
    ("--accent", "--surface", _WCAG_TEXT), ("--accent", "--card-selected-bg", _WCAG_TEXT),
    ("--ref-conflict", "--card-bg", _WCAG_TEXT), ("--ref-conflict", "--card-selected-bg", _WCAG_TEXT),
    ("--ref-default", "--card-bg", _WCAG_TEXT), ("--ref-default", "--card-selected-bg", _WCAG_TEXT),
    ("--badge-wc-fg", "--badge-wc-bg", _WCAG_TEXT), ("--badge-conflict-fg", "--badge-conflict-bg", _WCAG_TEXT),
    ("--badge-agent-fg", "--badge-agent-bg", _WCAG_TEXT), ("--badge-regular-fg", "--badge-regular-bg", _WCAG_TEXT),
    ("--badge-branch-fg", "--badge-branch-bg", _WCAG_TEXT), ("--badge-tag-fg", "--badge-tag-bg", _WCAG_TEXT),
    ("--badge-remote-fg", "--badge-remote-bg", _WCAG_TEXT), ("--copied-fg", "--copied-bg", _WCAG_TEXT),
    ("--control-border", "--surface", _WCAG_NON_TEXT), ("--control-border", "--bg", _WCAG_NON_TEXT),
    ("--control-border", "--surface-subtle", _WCAG_NON_TEXT), ("--card-border-regular", "--bg", _WCAG_NON_TEXT),
    ("--card-border-regular", "--card-bg", _WCAG_NON_TEXT), ("--card-border-wc", "--bg", _WCAG_NON_TEXT),
    ("--card-border-conflict", "--bg", _WCAG_NON_TEXT),
    ("--card-border-agent", "--bg", _WCAG_NON_TEXT),
    ("--accent", "--bg", _WCAG_NON_TEXT),
    ("--accent", "--card-bg", _WCAG_NON_TEXT),
    ("--run-accent-0", "--bg", _WCAG_NON_TEXT),
    ("--run-accent-1", "--bg", _WCAG_NON_TEXT),
    ("--run-accent-2", "--bg", _WCAG_NON_TEXT),
    ("--run-accent-3", "--bg", _WCAG_NON_TEXT),
    ("--run-accent-4", "--bg", _WCAG_NON_TEXT),
    ("--run-accent-5", "--bg", _WCAG_NON_TEXT),
    ("--lane-color-0", "--bg", _WCAG_NON_TEXT),
    ("--lane-color-1", "--bg", _WCAG_NON_TEXT),
    ("--lane-color-2", "--bg", _WCAG_NON_TEXT),
    ("--lane-color-3", "--bg", _WCAG_NON_TEXT),
    ("--lane-color-4", "--bg", _WCAG_NON_TEXT),
    ("--lane-color-5", "--bg", _WCAG_NON_TEXT),
    ("--compare-accent", "--bg", _WCAG_NON_TEXT),
    ("--compare-accent", "--compare-bg", _WCAG_NON_TEXT),
    ("--text", "--compare-bg", _WCAG_TEXT),
    ("--text", "--range-path-bg", _WCAG_TEXT),
    ("--text", "--range-lca-bg", _WCAG_TEXT),
    ("--muted", "--range-path-bg", _WCAG_TEXT),
    ("--muted", "--range-lca-bg", _WCAG_TEXT),
    ("--range-path", "--bg", _WCAG_NON_TEXT),
    ("--range-path", "--card-bg", _WCAG_NON_TEXT),
    ("--range-path", "--range-path-bg", _WCAG_NON_TEXT),
    ("--range-lca", "--bg", _WCAG_NON_TEXT),
    ("--range-lca", "--card-bg", _WCAG_NON_TEXT),
    ("--range-lca", "--range-lca-bg", _WCAG_NON_TEXT),
    ("--card-dimmed-text", "--card-dimmed-bg", _WCAG_TEXT),
    ("--card-dimmed-muted", "--card-dimmed-bg", _WCAG_TEXT),
    ("--card-dimmed-border", "--bg", _WCAG_NON_TEXT),
    ("--card-dimmed-border", "--card-dimmed-bg", _WCAG_NON_TEXT),
    ("--diff-add-fg", "--diff-add-bg", _WCAG_TEXT),
    ("--diff-del-fg", "--diff-del-bg", _WCAG_TEXT),
    ("--diff-hunk-fg", "--diff-hunk-bg", _WCAG_TEXT),
)

_INDEXED_TOKEN_COUNT = 6


def _extract_rust_const(source: str, name: str) -> str:
    pattern = re.compile(rf'const\s+{name}\s*:\s*&str\s*=\s*r#"(.*?)"#;', re.DOTALL)
    match = pattern.search(source)
    return match.group(1) if match else ""


def _extract_indexed_css_colors(
    tokens: dict[str, str], prefix: str, count: int = _INDEXED_TOKEN_COUNT
) -> list[tuple[str, str | None]]:
    return [(f"{prefix}{idx}", _resolve_hex(f"{prefix}{idx}", tokens)) for idx in range(count)]


def _parse_tokens(css_text: str, block_re: re.Pattern[str]) -> dict[str, str]:
    cleaned = _CSS_COMMENT_RE.sub("", css_text)
    tokens: dict[str, str] = {}
    for block in block_re.findall(cleaned):
        for prop_name, prop_val in _CUSTOM_PROP_RE.findall(block):
            tokens[prop_name.strip()] = prop_val.strip()
    return tokens


def _resolve_hex(name: str, tokens: dict[str, str], seen: set[str] | None = None) -> str | None:
    visited = set() if seen is None else set(seen)
    if name in visited or name not in tokens:
        return None
    visited.add(name)
    raw = tokens[name].strip()
    var_match = _VAR_REF_RE.match(raw)
    if var_match:
        return _resolve_hex(var_match.group(1), tokens, visited)
    hex_match = _HEX_COLOR_RE.match(raw)
    if not hex_match:
        return None
    digits = hex_match.group(1)
    if len(digits) == 3:
        digits = "".join(ch * 2 for ch in digits)
    return f"#{digits.upper()}"


def _luminance(hex_color: str) -> float:
    digits = hex_color.lstrip("#")
    r, g, b = (int(digits[i : i + 2], 16) / 255.0 for i in (0, 2, 4))

    def lin(c: float) -> float:
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def _contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    l1, l2 = _luminance(fg_hex), _luminance(bg_hex)
    lighter, darker = (l1, l2) if l1 >= l2 else (l2, l1)
    return (lighter + 0.05) / (darker + 0.05)


def _build_viewer_report(
    clutter_hits: list[dict[str, object]],
    rgba_hits: list[dict[str, object]],
    focus_errors: list[str],
    contrast_errors: list[str],
    token_errors: list[str],
    aria_errors: list[str],
    a11y_errors: list[str],
) -> dict[str, object]:
    passed = not (
        clutter_hits or rgba_hits or focus_errors or contrast_errors or token_errors or aria_errors or a11y_errors
    )
    return {
        "passed": passed,
        "clutter_count": len(clutter_hits), "clutter_hits": clutter_hits,
        "rgba_count": len(rgba_hits), "rgba_hits": rgba_hits,
        "focus_error_count": len(focus_errors), "focus_errors": focus_errors,
        "contrast_error_count": len(contrast_errors), "contrast_errors": contrast_errors,
        "token_error_count": len(token_errors), "token_errors": token_errors,
        "aria_error_count": len(aria_errors), "aria_errors": aria_errors,
        "a11y_error_count": len(a11y_errors), "a11y_errors": a11y_errors,
    }


def _check_contrast_pairs(
    label: str,
    light_tokens: dict[str, str],
    dark_tokens: dict[str, str],
    pairs: tuple[tuple[str, str, float], ...],
    contrast_errors: list[str],
) -> None:
    for theme_name, theme_tokens in (("light", light_tokens), ("dark", dark_tokens)):
        for fg_tok, bg_tok, min_ratio in pairs:
            fg_hex = _resolve_hex(fg_tok, theme_tokens)
            bg_hex = _resolve_hex(bg_tok, theme_tokens)
            if fg_hex is None or bg_hex is None:
                contrast_errors.append(f"{label} ({theme_name}): unresolved token in ({fg_tok}, {bg_tok})")
                continue
            ratio = _contrast_ratio(fg_hex, bg_hex)
            if ratio < min_ratio:
                contrast_errors.append(
                    f"{label} ({theme_name}): contrast {ratio:.2f}:1 < {min_ratio:.1f}:1 "
                    f"for {fg_tok} ({fg_hex}) on {bg_tok} ({bg_hex})"
                )


def audit_html_dag_viewer(
    clutter_patterns: tuple[tuple[str, re.Pattern[str]], ...],
    assets_rs: Path = DAG_VIEWER_ASSETS_RS,
    html_rs: Path = DAG_VIEWER_HTML_RS,
) -> dict[str, object]:
    """Audit shipped HTML DAG viewer sources for flat tokens, contrast, focus, and CLI actions."""
    clutter_hits: list[dict[str, object]] = []
    rgba_hits: list[dict[str, object]] = []
    focus_errors: list[str] = []
    contrast_errors: list[str] = []
    token_errors: list[str] = []
    aria_errors: list[str] = []
    a11y_errors: list[str] = []

    if not assets_rs.exists():
        token_errors.append(f"missing HTML DAG viewer assets file: {assets_rs}")
    if not html_rs.exists():
        token_errors.append(f"missing HTML DAG viewer source file: {html_rs}")
    if token_errors:
        return {
            "passed": False,
            "clutter_count": 0,
            "clutter_hits": clutter_hits,
            "rgba_count": 0,
            "rgba_hits": rgba_hits,
            "focus_error_count": 0,
            "focus_errors": focus_errors,
            "contrast_error_count": 0,
            "contrast_errors": contrast_errors,
            "token_error_count": len(token_errors),
            "token_errors": token_errors,
            "aria_error_count": 0,
            "aria_errors": aria_errors,
            "a11y_error_count": 0,
            "a11y_errors": a11y_errors,
        }

    assets_text = assets_rs.read_text(encoding="utf-8")
    html_text = html_rs.read_text(encoding="utf-8")

    for label, text in (("log_export_html/assets.rs", assets_text), ("log_export_html.rs", html_text)):
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in clutter_patterns:
                if pattern.search(line):
                    clutter_hits.append({"file": label, "line": line_no, "rule": rule})
            if _OFFBRAND_INDIGO_RE.search(line):
                token_errors.append(f"{label}:{line_no}: off-brand indigo #4f46e5 found")

    css_text = _extract_rust_const(assets_text, "CSS")
    js_text = _extract_rust_const(assets_text, "JS")

    if not css_text:
        token_errors.append("log_export_html/assets.rs: missing CSS constant")
    if not js_text:
        token_errors.append("log_export_html/assets.rs: missing JS constant")

    for line_no, line in enumerate(css_text.splitlines(), start=1):
        if _RGBA_RE.search(line):
            rgba_hits.append({"file": "log_export_html/assets.rs", "line": line_no, "rule": "css_rgba"})
        if _OUTLINE_NONE_RE.search(line):
            focus_errors.append(f"log_export_html/assets.rs:CSS:{line_no}: outline suppression found")

    for marker in _REQUIRED_FOCUS_MARKERS:
        if marker not in css_text:
            focus_errors.append(f"log_export_html/assets.rs: missing :focus-visible rule '{marker}'")

    if "--target-size-min: 24px" not in css_text:
        token_errors.append("log_export_html/assets.rs: missing '--target-size-min: 24px'")

    for marker in _REQUIRED_CLI_ACTION_MARKERS:
        if marker not in js_text:
            token_errors.append(f"log_export_html/assets.rs: missing CLI action preview {marker}")

    # WCAG 2.2 structural ARIA, heading, zoom labels, shortcut toggle, evolog, and 320px reflow checks.
    if 'role=\\"group\\" aria-label=\\"{svg_aria_label}\\"' not in html_text or (
        '"Ordinality revision DAG"' not in html_text or '"Ordinality evolution DAG"' not in html_text
    ):
        a11y_errors.append(
            'log_export_html.rs: #dag-svg must use role="group" with mode-aware Log and Evolog aria-labels'
        )
    if 'role=\\"img\\" aria-label=\\"Ordinality revision DAG\\"' in html_text:
        a11y_errors.append('log_export_html.rs: #dag-svg must not use role="img" around interactive buttons')
    if '<h1 class=\\"brand-title\\">Ordinality DAG Viewer</h1>' not in html_text:
        a11y_errors.append('log_export_html.rs: viewer header must render <h1 class="brand-title"> for Log mode')
    if '<h1 class=\\"brand-title\\">Ordinality Evolution DAG Viewer</h1>' not in html_text:
        a11y_errors.append(
            'log_export_html.rs: viewer header must render <h1 class="brand-title">Ordinality Evolution DAG Viewer</h1> for Evolog mode'
        )
    if 'role=\\"button\\" aria-pressed=\\"false\\"' not in html_text:
        a11y_errors.append('log_export_html.rs: .dag-node buttons must initialize aria-pressed="false"')
    if 'class=\\"run-cluster-pill ' not in html_text or 'role=\\"button\\" tabindex=\\"0\\" aria-pressed=\\"false\\"' not in html_text:
        a11y_errors.append(
            'log_export_html.rs: .run-cluster-pill elements must be keyboard-focusable filter buttons with role="button" tabindex="0" aria-pressed="false"'
        )
    if "makeFilterPill(node.opType" not in js_text:
        a11y_errors.append(
            "log_export_html/assets.rs: Evolog opType/opTag controls must use interactive makeFilterPill() buttons"
        )
    if "setAttribute('aria-pressed'" not in js_text:
        a11y_errors.append("log_export_html/assets.rs: selectNode() must update aria-pressed on .dag-node elements")
    if 'aria-hidden=\\"true\\"' not in html_text:
        a11y_errors.append('log_export_html.rs: decorative @/! glyph <text> elements must set aria-hidden="true"')
    for zoom_marker in (
        'id=\\"zoom-out\\" type=\\"button\\" title=\\"Zoom out (-)\\" aria-label=\\"Zoom out\\"',
        'id=\\"zoom-in\\" type=\\"button\\" title=\\"Zoom in (+)\\" aria-label=\\"Zoom in\\"',
        'id=\\"zoom-reset\\" type=\\"button\\" title=\\"Reset zoom (0)\\" aria-label=\\"Reset zoom, 100%\\"',
    ):
        if zoom_marker not in html_text:
            a11y_errors.append(f"log_export_html.rs: missing descriptive zoom button aria-label ({zoom_marker})")
    if "'Reset zoom, '" not in js_text:
        a11y_errors.append("log_export_html/assets.rs: applyTransform() must sync #zoom-reset aria-label")
    if 'id=\\"shortcuts-toggle\\"' not in html_text or '>Keys</button>' not in html_text or 'aria-pressed=\\"true\\"' not in html_text:
        a11y_errors.append('log_export_html.rs: missing compact #shortcuts-toggle button with aria-pressed="true"')
    if "if (!shortcutsEnabled) return;" not in js_text:
        a11y_errors.append("log_export_html/assets.rs: single-key shortcuts must be gated by shortcutsEnabled")
    if not re.search(r"\.brand\s*\{[^}]*flex-wrap\s*:\s*wrap", css_text, re.DOTALL):
        a11y_errors.append("log_export_html/assets.rs: .brand must set flex-wrap: wrap for 320px reflow")
    if "min(230px, 100%)" not in css_text:
        a11y_errors.append("log_export_html/assets.rs: .controls input must use width: min(230px, 100%) for 320px reflow")
    if 'aria-label=\\"{conflict_count} {conflict_word}, filter conflicted revisions\\"' not in html_text:
        a11y_errors.append("log_export_html.rs: #conflict-filter aria-label must start with visible conflict count text")
    if 'aria-label=\\"Filter conflicted revisions (' in html_text:
        a11y_errors.append("log_export_html.rs: #conflict-filter must not wrap visible text in parentheses at end of aria-label")
    if '<h2 id=\\"detail-heading\\" tabindex=\\"-1\\">Revision Details</h2>' not in html_text:
        a11y_errors.append('log_export_html.rs: detail panel heading must set id="detail-heading" tabindex="-1"')
    if "detailBody.contains(document.activeElement)" not in js_text or "detailHeading.focus()" not in js_text:
        a11y_errors.append("log_export_html/assets.rs: selectNode() must restore focus to #detail-heading when rebuilding focused #detail-body")
    if "detailPanel.contains(target)" not in js_text or "shortcutGuide.contains(target)" not in js_text:
        a11y_errors.append("log_export_html/assets.rs: ArrowDown/ArrowUp must return early inside #detail-panel and #shortcut-guide")
    if "preventScroll: true" not in js_text or "el.addEventListener('focus'" not in js_text:
        a11y_errors.append("log_export_html/assets.rs: stepSelection() must focus .dag-node with preventScroll and .dag-node must center on focus")
    if 'id=\\"dag-status\\" class=\\"sr-only\\" role=\\"status\\" aria-live=\\"polite\\" aria-atomic=\\"true\\"' not in html_text:
        a11y_errors.append("log_export_html.rs: missing #dag-status polite live region")
    if ".sr-only" not in css_text or "function announceStatus(" not in js_text:
        a11y_errors.append("log_export_html/assets.rs: missing .sr-only utility CSS or announceStatus() live-region helper")
    if "A: 'Added', M: 'Modified', D: 'Deleted', C: 'Conflicted'" not in js_text or "vis.setAttribute('aria-hidden', 'true')" not in js_text:
        a11y_errors.append("log_export_html/assets.rs: .file-status badges must map A/M/D/C to full words with aria-hidden letter and .sr-only text")

    cleaned_css = _CSS_COMMENT_RE.sub("", css_text)
    for selector_raw, body in re.findall(r"([^{}@]+)\{([^{}]*)\}", cleaned_css):
        selectors = [s.strip() for s in selector_raw.split(",")]
        if any(
            re.search(r"\.dag-node\.(?:lineage-dimmed|dimmed)\b", sel)
            for sel in selectors
        ):
            for op_val in re.findall(r"\bopacity\s*:\s*([0-9]*\.?[0-9]+)", body):
                if float(op_val) < 1.0:
                    a11y_errors.append(
                        f"log_export_html/assets.rs: dimmed .dag-node must not use opacity < 1 (found opacity: {op_val})"
                    )

    shortcut_guide_blocks = re.findall(r"(?<![a-zA-Z0-9_-])\.shortcut-guide\s*\{([^}]*)\}", cleaned_css)
    shortcut_guide_css = "\n".join(shortcut_guide_blocks)
    if not re.search(r"\bmax-height\s*:", shortcut_guide_css) or not re.search(
        r"\boverflow-y\s*:\s*auto\b", shortcut_guide_css
    ):
        a11y_errors.append(
            "log_export_html/assets.rs: .shortcut-guide must declare max-height and overflow-y: auto"
        )

    narrow_media_match = re.search(
        r"@media\s*\(\s*max-width\s*:\s*900px\s*\)\s*\{((?:[^{}]|\{[^{}]*\})*)\}",
        cleaned_css,
        re.DOTALL,
    )
    if not narrow_media_match:
        a11y_errors.append("log_export_html/assets.rs: missing @media (max-width: 900px) reflow block")
    else:
        narrow_css = narrow_media_match.group(1)
        if re.search(r"grid-template-rows\s*:\s*1fr\s+260px\b", narrow_css):
            a11y_errors.append(
                "log_export_html/assets.rs: @media (max-width: 900px) must not lock grid-template-rows: 1fr 260px"
            )
        if not re.search(r"\.workspace\s*\{[^}]*overflow\s*:\s*visible\b", narrow_css, re.DOTALL):
            a11y_errors.append(
                "log_export_html/assets.rs: @media (max-width: 900px) .workspace must set overflow: visible for reflow"
            )

    light_tokens = _parse_tokens(css_text, _LIGHT_ROOT_RE)
    dark_tokens = {**light_tokens, **_parse_tokens(css_text, _DARK_ROOT_RE)}

    light_accent = _resolve_hex("--accent", light_tokens)
    if light_accent != "#2151DA":
        token_errors.append(
            f"log_export_html/assets.rs: light --accent must resolve to #2151DA, got {light_accent}"
        )

    _check_contrast_pairs(
        "log_export_html/assets.rs", light_tokens, dark_tokens, DAG_VIEWER_CONTRAST_PAIRS, contrast_errors
    )

    for theme_name, theme_tokens in (("light", light_tokens), ("dark", dark_tokens)):
        bg_hex = _resolve_hex("--bg", theme_tokens)
        pill_fg_hex = _resolve_hex("--run-pill-fg", theme_tokens)
        if bg_hex is None:
            contrast_errors.append(f"log_export_html/assets.rs ({theme_name}): unresolved --bg token")
            continue
        if pill_fg_hex is None:
            contrast_errors.append(f"log_export_html/assets.rs ({theme_name}): unresolved --run-pill-fg token")

        lane_colors = _extract_indexed_css_colors(theme_tokens, "--lane-color-")
        run_accents = _extract_indexed_css_colors(theme_tokens, "--run-accent-")
        run_pill_bgs = _extract_indexed_css_colors(theme_tokens, "--run-pill-bg-")

        for tok_name, color_hex in lane_colors + run_accents:
            if color_hex is None:
                contrast_errors.append(
                    f"log_export_html/assets.rs ({theme_name}): unresolved CSS token {tok_name}"
                )
                continue
            ratio = _contrast_ratio(color_hex, bg_hex)
            if ratio < _WCAG_NON_TEXT:
                contrast_errors.append(
                    f"log_export_html/assets.rs ({theme_name}): {tok_name} ({color_hex}) contrast "
                    f"{ratio:.2f}:1 < {_WCAG_NON_TEXT:.1f}:1 against --bg ({bg_hex})"
                )

        for tok_name, pill_bg_hex in run_pill_bgs:
            if pill_bg_hex is None:
                contrast_errors.append(
                    f"log_export_html/assets.rs ({theme_name}): unresolved CSS token {tok_name}"
                )
                continue
            bg_ratio = _contrast_ratio(pill_bg_hex, bg_hex)
            if bg_ratio < _WCAG_NON_TEXT:
                contrast_errors.append(
                    f"log_export_html/assets.rs ({theme_name}): {tok_name} ({pill_bg_hex}) contrast "
                    f"{bg_ratio:.2f}:1 < {_WCAG_NON_TEXT:.1f}:1 against --bg ({bg_hex})"
                )
            if pill_fg_hex is not None:
                pill_ratio = _contrast_ratio(pill_fg_hex, pill_bg_hex)
                if pill_ratio < _WCAG_TEXT:
                    contrast_errors.append(
                        f"log_export_html/assets.rs ({theme_name}): --run-pill-fg ({pill_fg_hex}) on "
                        f"{tok_name} ({pill_bg_hex}) contrast {pill_ratio:.2f}:1 < {_WCAG_TEXT:.1f}:1"
                    )

    if _SVG_ROLE_IMG_RE.search(html_text) and _SVG_INTERACTIVE_CHILD_RE.search(html_text):
        aria_errors.append(
            'log_export_html.rs: <svg role="img"> hides interactive descendants (<g role="button">); '
            'use role="group" on the interactive SVG container'
        )

    return _build_viewer_report(
        clutter_hits, rgba_hits, focus_errors, contrast_errors, token_errors, aria_errors, a11y_errors
    )


REHEARSE_VIEWER_CONTRAST_PAIRS: tuple[tuple[str, str, float], ...] = (
    ("--text", "--bg", _WCAG_TEXT),
    ("--text", "--surface", _WCAG_TEXT),
    ("--text", "--surface-subtle", _WCAG_TEXT),
    ("--text", "--accent-soft", _WCAG_TEXT),
    ("--muted", "--bg", _WCAG_TEXT),
    ("--muted", "--surface", _WCAG_TEXT),
    ("--muted", "--surface-subtle", _WCAG_TEXT),
    ("--subtle-text", "--surface", _WCAG_TEXT),
    ("--accent", "--surface", _WCAG_TEXT),
    ("--accent", "--accent-soft", _WCAG_TEXT),
    ("--accent", "--accent-bg", _WCAG_TEXT),
    ("--conflict-fg", "--conflict-bg", _WCAG_TEXT),
    ("--conflict-fg", "--conflict-soft", _WCAG_TEXT),
    ("--overlap-fg", "--overlap-bg", _WCAG_TEXT),
    ("--overlap-fg", "--overlap-soft", _WCAG_TEXT),
    ("--ok-fg", "--ok-bg", _WCAG_TEXT),
    ("--order-effect", "--order-effect-bg", _WCAG_TEXT),
    ("--dimmed-text", "--dimmed-bg", _WCAG_TEXT),
    ("--dimmed-muted", "--dimmed-bg", _WCAG_TEXT),
    ("--dimmed-muted", "--surface", _WCAG_TEXT),
    ("--border", "--surface", _WCAG_NON_TEXT),
    ("--border", "--bg", _WCAG_NON_TEXT),
    ("--border", "--surface-subtle", _WCAG_NON_TEXT),
    ("--control-border", "--surface", _WCAG_NON_TEXT),
    ("--control-border", "--bg", _WCAG_NON_TEXT),
    ("--dimmed-border", "--bg", _WCAG_NON_TEXT),
    ("--dimmed-border", "--dimmed-bg", _WCAG_NON_TEXT),
    ("--dimmed-stroke", "--bg", _WCAG_NON_TEXT),
    ("--accent", "--bg", _WCAG_NON_TEXT),
    ("--conflict", "--bg", _WCAG_NON_TEXT),
    ("--overlap", "--bg", _WCAG_NON_TEXT),
    ("--ok", "--bg", _WCAG_NON_TEXT),
)


def _extract_rust_raw_const(source: str, name: str) -> str:
    pattern = re.compile(rf'const\s+{name}\s*:\s*&str\s*=\s*r(#+)"(.*?)"\1;', re.DOTALL)
    match = pattern.search(source)
    return match.group(2) if match else ""


def audit_html_rehearse_viewer(
    clutter_patterns: tuple[tuple[str, re.Pattern[str]], ...],
    styles_rs: Path = REHEARSE_VIEWER_STYLES_RS,
    views_rs: Path = REHEARSE_VIEWER_VIEWS_RS,
    core_rs: Path = REHEARSE_VIEWER_CORE_RS,
    html_rs: Path = REHEARSE_VIEWER_HTML_RS,
) -> dict[str, object]:
    """Audit shipped HTML rehearsal viewer sources for flat tokens, contrast, ARIA, and reflow."""
    clutter_hits: list[dict[str, object]] = []
    rgba_hits: list[dict[str, object]] = []
    focus_errors: list[str] = []
    contrast_errors: list[str] = []
    token_errors: list[str] = []
    aria_errors: list[str] = []
    a11y_errors: list[str] = []

    sources = (
        ("rehearse/html_export/styles.rs", styles_rs),
        ("rehearse/html_export/script_views.rs", views_rs),
        ("rehearse/html_export/script_core.rs", core_rs),
        ("rehearse/html_export.rs", html_rs),
    )
    for label, path in sources:
        if not path.exists():
            token_errors.append(f"missing HTML rehearsal viewer file: {label} ({path})")
    if token_errors:
        return _build_viewer_report(
            clutter_hits, rgba_hits, focus_errors, contrast_errors, token_errors, aria_errors, a11y_errors
        )

    styles_text = styles_rs.read_text(encoding="utf-8")
    views_text = views_rs.read_text(encoding="utf-8")
    core_text = core_rs.read_text(encoding="utf-8")
    html_text = html_rs.read_text(encoding="utf-8")

    for label, text in (
        ("rehearse/html_export/styles.rs", styles_text),
        ("rehearse/html_export/script_views.rs", views_text),
        ("rehearse/html_export/script_core.rs", core_text),
        ("rehearse/html_export.rs", html_text),
    ):
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in clutter_patterns:
                if pattern.search(line):
                    clutter_hits.append({"file": label, "line": line_no, "rule": rule})
            if _OFFBRAND_INDIGO_RE.search(line):
                token_errors.append(f"{label}:{line_no}: off-brand indigo #4f46e5 found")

    css_text = _extract_rust_raw_const(styles_text, "CSS")
    views_js = _extract_rust_raw_const(views_text, "JS_VIEWS")
    core_js = _extract_rust_raw_const(core_text, "JS_CORE")

    if not css_text:
        token_errors.append("rehearse/html_export/styles.rs: missing CSS constant")
    if not views_js:
        token_errors.append("rehearse/html_export/script_views.rs: missing JS_VIEWS constant")
    if not core_js:
        token_errors.append("rehearse/html_export/script_core.rs: missing JS_CORE constant")

    for line_no, line in enumerate(css_text.splitlines(), start=1):
        if _RGBA_RE.search(line):
            rgba_hits.append({"file": "rehearse/html_export/styles.rs", "line": line_no, "rule": "css_rgba"})
        if _TRANSITION_RE.search(line):
            clutter_hits.append({"file": "rehearse/html_export/styles.rs", "line": line_no, "rule": "css_transition"})
        if _OUTLINE_NONE_RE.search(line):
            focus_errors.append(f"rehearse/html_export/styles.rs:CSS:{line_no}: outline suppression found")

    if ":focus-visible" not in css_text:
        focus_errors.append("rehearse/html_export/styles.rs: missing :focus-visible focus ring rule")
    if "--target-size-min: 24px" not in css_text:
        token_errors.append("rehearse/html_export/styles.rs: missing '--target-size-min: 24px'")

    light_tokens = _parse_tokens(css_text, _LIGHT_ROOT_RE)
    dark_tokens = {**light_tokens, **_parse_tokens(css_text, _DARK_ROOT_RE)}

    for tok_name in ("--accent", "--accent-container"):
        val = _resolve_hex(tok_name, light_tokens)
        if val != "#2151DA":
            token_errors.append(
                f"rehearse/html_export/styles.rs: light {tok_name} must resolve to #2151DA, got {val}"
            )

    _check_contrast_pairs(
        "rehearse/html_export/styles.rs", light_tokens, dark_tokens, REHEARSE_VIEWER_CONTRAST_PAIRS, contrast_errors
    )

    cleaned_css = _CSS_COMMENT_RE.sub("", css_text)
    for selector_raw, body in re.findall(r"([^{}@]+)\{([^{}]*)\}", cleaned_css):
        if ".dimmed" in selector_raw:
            for op_val in re.findall(r"\bopacity\s*:\s*([0-9]*\.?[0-9]+)", body):
                if float(op_val) < 1.0:
                    a11y_errors.append(
                        f"rehearse/html_export/styles.rs: dimmed selector must not use opacity < 1 (found opacity: {op_val})"
                    )

    if not re.search(r"(?<![a-zA-Z0-9_-])\.topbar\s*\{[^}]*flex-wrap\s*:\s*wrap", cleaned_css, re.DOTALL):
        a11y_errors.append("rehearse/html_export/styles.rs: .topbar must declare flex-wrap: wrap")
    if re.search(r"(?<![a-zA-Z0-9_-])\.topbar\s*\{[^}]*overflow\s*:\s*hidden", cleaned_css, re.DOTALL):
        a11y_errors.append("rehearse/html_export/styles.rs: .topbar must not clip controls with overflow: hidden")
    if "min(140px, 100%)" not in css_text:
        a11y_errors.append("rehearse/html_export/styles.rs: .search-input must use width: min(140px, 100%)")

    shortcut_guide_blocks = re.findall(r"(?<![a-zA-Z0-9_-])\.shortcut-guide\s*\{([^}]*)\}", cleaned_css)
    shortcut_guide_css = "\n".join(shortcut_guide_blocks)
    if not re.search(r"\bmax-height\s*:", shortcut_guide_css) or not re.search(
        r"\boverflow-y\s*:\s*auto\b", shortcut_guide_css
    ):
        a11y_errors.append(
            "rehearse/html_export/styles.rs: .shortcut-guide must declare max-height and overflow-y: auto"
        )

    narrow_media_match = re.search(
        r"@media\s*\(\s*max-width\s*:\s*960px\s*\)\s*\{((?:[^{}]|\{[^{}]*\})*)\}",
        cleaned_css,
        re.DOTALL,
    )
    if not narrow_media_match:
        a11y_errors.append("rehearse/html_export/styles.rs: missing @media (max-width: 960px) reflow block")
    else:
        narrow_css = narrow_media_match.group(1)
        if not re.search(r"\.workspace\s*\{[^}]*overflow\s*:\s*visible\b", narrow_css, re.DOTALL):
            a11y_errors.append(
                "rehearse/html_export/styles.rs: @media (max-width: 960px) .workspace must set overflow: visible"
            )

    if '<svg id="rehearsal-svg" role="group"' not in views_js:
        aria_errors.append(
            'rehearse/html_export/script_views.rs: #rehearsal-svg must use role="group" around interactive children'
        )
    if _SVG_ROLE_IMG_RE.search(views_js):
        aria_errors.append(
            'rehearse/html_export/script_views.rs: #rehearsal-svg must not use role="img" around interactive buttons'
        )
    if 'tabindex="0" role="button" aria-label=' not in views_js:
        a11y_errors.append(
            'rehearse/html_export/script_views.rs: .g-edge elements must set tabindex="0" role="button" aria-label'
        )
    if views_js.count('addEventListener("keydown"') < 2:
        a11y_errors.append(
            "rehearse/html_export/script_views.rs: both .g-node and .g-edge must bind keydown handlers"
        )

    if 'id=\\"shortcuts-toggle\\"' not in html_text or 'aria-pressed=\\"true\\"' not in html_text or ">Keys</button>" not in html_text:
        a11y_errors.append(
            'rehearse/html_export.rs: missing #shortcuts-toggle button labeled Keys with aria-pressed="true"'
        )
    if "if (!shortcutsEnabled) return;" not in core_js:
        a11y_errors.append(
            "rehearse/html_export/script_core.rs: single-key shortcuts must be gated by shortcutsEnabled"
        )

    return _build_viewer_report(
        clutter_hits, rgba_hits, focus_errors, contrast_errors, token_errors, aria_errors, a11y_errors
    )


OP_TIMELINE_CONTRAST_PAIRS: tuple[tuple[str, str, float], ...] = (
    ("--text", "--bg", _WCAG_TEXT), ("--text", "--surface", _WCAG_TEXT), ("--text", "--surface-subtle", _WCAG_TEXT),
    ("--text", "--card-bg", _WCAG_TEXT), ("--text", "--card-selected-bg", _WCAG_TEXT),
    ("--desc-text", "--card-bg", _WCAG_TEXT), ("--desc-text", "--card-selected-bg", _WCAG_TEXT),
    ("--muted", "--surface", _WCAG_TEXT), ("--muted", "--surface-subtle", _WCAG_TEXT), ("--muted", "--card-bg", _WCAG_TEXT),
    ("--accent", "--surface", _WCAG_TEXT), ("--accent", "--card-selected-bg", _WCAG_TEXT),
    ("--actor-human-fg", "--actor-human-bg", _WCAG_TEXT), ("--actor-agent-fg", "--actor-agent-bg", _WCAG_TEXT),
    ("--actor-bridge-fg", "--actor-bridge-bg", _WCAG_TEXT), ("--undone-fg", "--undone-bg", _WCAG_TEXT),
    ("--copied-fg", "--copied-bg", _WCAG_TEXT), ("--delta-add-fg", "--delta-add-bg", _WCAG_TEXT),
    ("--delta-move-fg", "--delta-move-bg", _WCAG_TEXT), ("--delta-del-fg", "--delta-del-bg", _WCAG_TEXT),
    ("--control-border", "--surface", _WCAG_NON_TEXT), ("--control-border", "--bg", _WCAG_NON_TEXT),
    ("--actor-agent-border", "--bg", _WCAG_NON_TEXT), ("--undone-border", "--bg", _WCAG_NON_TEXT),
    ("--rail-spine", "--bg", _WCAG_NON_TEXT), ("--rail-link", "--bg", _WCAG_NON_TEXT),
    ("--text", "--compare-bg", _WCAG_TEXT), ("--compare-accent", "--compare-bg", _WCAG_TEXT),
    ("--compare-accent", "--surface", _WCAG_NON_TEXT), ("--compare-accent", "--bg", _WCAG_NON_TEXT),
)
_OP_TIMELINE_FOCUS_MARKERS = (
    ".op-row:focus-visible", ".filter-pill:focus-visible", ".controls button:focus-visible",
    ".copy-btn:focus-visible", ".cli-copy-btn:focus-visible", ".link-btn:focus-visible",
    ".run-chip:focus-visible", ".splitter:focus-visible", ".rail-node:focus-visible",
    ".rail-link:focus-visible", ".range-swap-btn:focus-visible", ".range-clear-btn:focus-visible",
    ".compare-pick-btn:focus-visible", "#detail-heading:focus-visible",
)
_OP_TIMELINE_CLI_MARKERS = ("'ord op show '", "'ord op diff --from '", "'ord op restore '", "'ord undo --run '")
_OP_TIMELINE_HTML_CONTROLS = (
    'id=\\"actor-filter\\"', 'id=\\"export-svg\\"', 'id=\\"copy-link\\"',
    'id=\\"sidebar-splitter\\"', 'role=\\"separator\\"', 'aria-valuemin=\\"320\\"', 'aria-valuemax=\\"640\\"',
)
_OP_TIMELINE_JS_INTERACTIVE_MARKERS = (
    "rail-node", "rail-link", "setAttribute('role', 'button')", "setAttribute('tabindex', '0')",
    "range-banner", "compare-pick-btn", "range-swap-btn", "range-clear-btn",
)


def audit_html_op_timeline_viewer(
    clutter_patterns: tuple[tuple[str, re.Pattern[str]], ...],
    styles_rs: Path = OP_TIMELINE_VIEWER_STYLES_RS,
    script_rs: Path = OP_TIMELINE_VIEWER_SCRIPT_RS,
    html_rs: Path = OP_TIMELINE_VIEWER_HTML_RS,
) -> dict[str, object]:
    """Audit shipped HTML operation timeline viewer sources for tokens, contrast, focus, ARIA, and reflow."""
    clutter_hits, rgba_hits = [], []
    focus_errors, contrast_errors, token_errors, aria_errors, a11y_errors = [], [], [], [], []
    for label, path in (("op_export_html/styles.rs", styles_rs), ("op_export_html/script.rs", script_rs), ("op_export_html.rs", html_rs)):
        if not path.exists():
            token_errors.append(f"missing HTML op timeline viewer file: {label} ({path})")
    if token_errors:
        return _build_viewer_report(clutter_hits, rgba_hits, focus_errors, contrast_errors, token_errors, aria_errors, a11y_errors)

    styles_text, script_text, html_text = styles_rs.read_text(encoding="utf-8"), script_rs.read_text(encoding="utf-8"), html_rs.read_text(encoding="utf-8")
    for label, text in (("op_export_html/styles.rs", styles_text), ("op_export_html/script.rs", script_text), ("op_export_html.rs", html_text)):
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in clutter_patterns:
                if pattern.search(line):
                    clutter_hits.append({"file": label, "line": line_no, "rule": rule})
            if _OFFBRAND_INDIGO_RE.search(line):
                token_errors.append(f"{label}:{line_no}: off-brand indigo #4f46e5 found")

    css_text, js_text = _extract_rust_const(styles_text, "CSS"), _extract_rust_const(script_text, "JS")
    if not css_text:
        token_errors.append("op_export_html/styles.rs: missing CSS constant")
    if not js_text:
        token_errors.append("op_export_html/script.rs: missing JS constant")
    for line_no, line in enumerate(css_text.splitlines(), start=1):
        if _RGBA_RE.search(line):
            rgba_hits.append({"file": "op_export_html/styles.rs", "line": line_no, "rule": "css_rgba"})
        if _TRANSITION_RE.search(line):
            clutter_hits.append({"file": "op_export_html/styles.rs", "line": line_no, "rule": "css_transition"})
        if _OUTLINE_NONE_RE.search(line):
            focus_errors.append(f"op_export_html/styles.rs:CSS:{line_no}: outline suppression found")
    for marker in _OP_TIMELINE_FOCUS_MARKERS:
        if marker not in css_text:
            focus_errors.append(f"op_export_html/styles.rs: missing :focus-visible rule '{marker}'")
    if "--target-size-min: 24px" not in css_text:
        token_errors.append("op_export_html/styles.rs: missing '--target-size-min: 24px'")
    if "@media (min-width: 1240px)" not in css_text or "flex-wrap: nowrap" not in css_text:
        token_errors.append("op_export_html/styles.rs: missing @media (min-width: 1240px) single-row topbar rule")
    if "--sidebar-width" not in css_text or ".splitter" not in css_text or ".range-banner" not in css_text:
        token_errors.append("op_export_html/styles.rs: missing splitter or range-banner styles")
    for marker in _OP_TIMELINE_CLI_MARKERS:
        if marker not in js_text:
            token_errors.append(f"op_export_html/script.rs: missing CLI recovery command {marker}")
    for marker in _OP_TIMELINE_JS_INTERACTIVE_MARKERS:
        if marker not in js_text:
            a11y_errors.append(f"op_export_html/script.rs: missing interactive rail/range marker '{marker}'")

    light_tokens = _parse_tokens(css_text, _LIGHT_ROOT_RE)
    dark_tokens = {**light_tokens, **_parse_tokens(css_text, _DARK_ROOT_RE)}
    if _resolve_hex("--accent", light_tokens) != "#2151DA":
        token_errors.append(f"op_export_html/styles.rs: light --accent must resolve to #2151DA, got {_resolve_hex('--accent', light_tokens)}")
    _check_contrast_pairs("op_export_html/styles.rs", light_tokens, dark_tokens, OP_TIMELINE_CONTRAST_PAIRS, contrast_errors)

    if '<h1 class=\\"brand-title\\">Ordinality Operation Timeline</h1>' not in html_text:
        a11y_errors.append('op_export_html.rs: missing <h1 class="brand-title">Ordinality Operation Timeline</h1>')
    if 'id=\\"op-rail-svg\\"' not in html_text or 'role=\\"group\\"' not in html_text:
        aria_errors.append('op_export_html.rs: #op-rail-svg must use role="group"')
    if _SVG_ROLE_IMG_RE.search(html_text):
        aria_errors.append('op_export_html.rs: #op-rail-svg must not use role="img"')
    for marker in _OP_TIMELINE_HTML_CONTROLS:
        if marker not in html_text:
            a11y_errors.append(f"op_export_html.rs: missing required control/splitter markup '{marker}'")
    if '<h2 id=\\"detail-heading\\" tabindex=\\"-1\\">Operation Details</h2>' not in html_text:
        a11y_errors.append('op_export_html.rs: missing <h2 id="detail-heading" tabindex="-1">Operation Details</h2>')
    if 'id=\\"op-status\\" class=\\"sr-only\\" role=\\"status\\" aria-live=\\"polite\\" aria-atomic=\\"true\\"' not in html_text:
        a11y_errors.append("op_export_html.rs: missing #op-status polite live region")
    if 'id=\\"shortcuts-toggle\\"' not in html_text or "if (!shortcutsEnabled) return;" not in js_text:
        a11y_errors.append("op_export_html: missing #shortcuts-toggle or shortcutsEnabled gate")
    if "detailBody.contains(document.activeElement)" not in js_text or "detailHeading.focus()" not in js_text:
        a11y_errors.append("op_export_html/script.rs: missing detail-heading focus restoration")
    if "detailPanel.contains(target)" not in js_text or "shortcutGuide.contains(target)" not in js_text:
        a11y_errors.append("op_export_html/script.rs: ArrowDown/ArrowUp must return early inside detail/guide")
    if "min(230px, 100%)" not in css_text or "@media (max-width: 900px)" not in css_text or "overflow: visible" not in css_text:
        a11y_errors.append("op_export_html/styles.rs: missing 320px narrow reflow rules")
    return _build_viewer_report(clutter_hits, rgba_hits, focus_errors, contrast_errors, token_errors, aria_errors, a11y_errors)
