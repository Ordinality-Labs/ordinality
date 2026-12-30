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

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_LIGHT_ROOT_RE = re.compile(r"(?<![a-zA-Z0-9_\]])(?<!:not\()\:root\s*\{([^}]*)\}", re.DOTALL)
_DARK_ROOT_RE = re.compile(r':root\[data-theme="dark"\]\s*\{([^}]*)\}', re.DOTALL)
_CUSTOM_PROP_RE = re.compile(r"(--[a-zA-Z0-9-]+)\s*:\s*([^;]+);")
_VAR_REF_RE = re.compile(r"^var\(\s*(--[a-zA-Z0-9-]+)\s*\)$")
_HEX_COLOR_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
_RGBA_RE = re.compile(r"\brgba\s*\(", re.IGNORECASE)
_OUTLINE_NONE_RE = re.compile(r"\boutline\s*:\s*(?:none|0)\b", re.IGNORECASE)
_OFFBRAND_INDIGO_RE = re.compile(r"#4f46e5\b", re.IGNORECASE)
_RUST_HEX_LITERAL_RE = re.compile(r'"(#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3})?)"')
_SVG_ROLE_IMG_RE = re.compile(r'<svg\b[^>]*\brole\s*=\s*\\?["\']img\\?["\']', re.IGNORECASE)
_SVG_INTERACTIVE_CHILD_RE = re.compile(
    r'<g\b[^>]*\b(?:role\s*=\s*\\?["\']button\\?["\']|tabindex\s*=\s*\\?["\']0\\?["\'])',
    re.IGNORECASE,
)

_REQUIRED_FOCUS_MARKERS = (
    ".dag-node:focus-visible",
    ".controls button:focus-visible",
    ".conflict-chip:focus-visible",
    ".legend-btn:focus-visible",
    ".filter-pill:focus-visible",
    ".range-clear-btn:focus-visible",
    ".copy-btn:focus-visible",
    ".parent-btn:focus-visible",
    ".cli-copy-btn:focus-visible",
)

_REQUIRED_CLI_ACTION_MARKERS = (
    "'ord resolve --show '",
    "'ord diff -r '",
    "'ord range-diff '",
    "'ord evolog -r '",
    "'ord rebase -s '",
    "'ord proof show '",
    "'ord undo --run '",
)

_WCAG_TEXT = 4.5
_WCAG_NON_TEXT = 3.0

DAG_VIEWER_CONTRAST_PAIRS: tuple[tuple[str, str, float], ...] = (
    ("--text", "--bg", _WCAG_TEXT),
    ("--text", "--surface", _WCAG_TEXT),
    ("--text", "--surface-subtle", _WCAG_TEXT),
    ("--text", "--card-bg", _WCAG_TEXT),
    ("--text", "--card-selected-bg", _WCAG_TEXT),
    ("--desc-text", "--card-bg", _WCAG_TEXT),
    ("--desc-text", "--card-selected-bg", _WCAG_TEXT),
    ("--desc-empty", "--card-bg", _WCAG_TEXT),
    ("--desc-empty", "--card-selected-bg", _WCAG_TEXT),
    ("--muted", "--surface", _WCAG_TEXT),
    ("--muted", "--surface-subtle", _WCAG_TEXT),
    ("--muted", "--card-bg", _WCAG_TEXT),
    ("--muted", "--card-selected-bg", _WCAG_TEXT),
    ("--accent", "--surface", _WCAG_TEXT),
    ("--accent", "--card-selected-bg", _WCAG_TEXT),
    ("--ref-conflict", "--card-bg", _WCAG_TEXT),
    ("--ref-conflict", "--card-selected-bg", _WCAG_TEXT),
    ("--ref-default", "--card-bg", _WCAG_TEXT),
    ("--ref-default", "--card-selected-bg", _WCAG_TEXT),
    ("--badge-wc-fg", "--badge-wc-bg", _WCAG_TEXT),
    ("--badge-conflict-fg", "--badge-conflict-bg", _WCAG_TEXT),
    ("--badge-agent-fg", "--badge-agent-bg", _WCAG_TEXT),
    ("--badge-regular-fg", "--badge-regular-bg", _WCAG_TEXT),
    ("--badge-branch-fg", "--badge-branch-bg", _WCAG_TEXT),
    ("--badge-tag-fg", "--badge-tag-bg", _WCAG_TEXT),
    ("--badge-remote-fg", "--badge-remote-bg", _WCAG_TEXT),
    ("--copied-fg", "--copied-bg", _WCAG_TEXT),
    ("--control-border", "--surface", _WCAG_NON_TEXT),
    ("--control-border", "--bg", _WCAG_NON_TEXT),
    ("--control-border", "--surface-subtle", _WCAG_NON_TEXT),
    ("--card-border-regular", "--bg", _WCAG_NON_TEXT),
    ("--card-border-regular", "--card-bg", _WCAG_NON_TEXT),
    ("--card-border-wc", "--bg", _WCAG_NON_TEXT),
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
    ("--card-dimmed-text", "--card-dimmed-bg", _WCAG_TEXT),
    ("--card-dimmed-muted", "--card-dimmed-bg", _WCAG_TEXT),
    ("--card-dimmed-border", "--bg", _WCAG_NON_TEXT),
    ("--card-dimmed-border", "--card-dimmed-bg", _WCAG_NON_TEXT),
)


def _extract_rust_const(source: str, name: str) -> str:
    pattern = re.compile(rf'const\s+{name}\s*:\s*&str\s*=\s*r#"(.*?)"#;', re.DOTALL)
    match = pattern.search(source)
    return match.group(1) if match else ""


def _extract_rust_hex_array(source: str, name: str) -> list[str]:
    pattern = re.compile(rf"const\s+{name}\s*:\s*\[&str;\s*\d+\]\s*=\s*\[(.*?)\];", re.DOTALL)
    match = pattern.search(source)
    if not match:
        return []
    colors: list[str] = []
    for raw in _RUST_HEX_LITERAL_RE.findall(match.group(1)):
        digits = raw.lstrip("#")
        if len(digits) == 3:
            digits = "".join(ch * 2 for ch in digits)
        colors.append(f"#{digits.upper()}")
    return colors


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

    # WCAG 2.2 structural ARIA, heading, zoom labels, shortcut toggle, and 320px reflow checks.
    if 'role=\\"group\\" aria-label=\\"Ordinality revision DAG\\"' not in html_text:
        a11y_errors.append('log_export_html.rs: #dag-svg must use role="group" around focusable .dag-node buttons')
    if 'role=\\"img\\" aria-label=\\"Ordinality revision DAG\\"' in html_text:
        a11y_errors.append('log_export_html.rs: #dag-svg must not use role="img" around interactive buttons')
    if '<h1 class=\\"brand-title\\">Ordinality DAG Viewer</h1>' not in html_text:
        a11y_errors.append('log_export_html.rs: viewer header must render <h1 class="brand-title">')
    if 'role=\\"button\\" aria-pressed=\\"false\\"' not in html_text:
        a11y_errors.append('log_export_html.rs: .dag-node buttons must initialize aria-pressed="false"')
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
    if 'id=\\"shortcuts-toggle\\"' not in html_text or 'aria-pressed=\\"true\\">Keys: On</button>' not in html_text:
        a11y_errors.append('log_export_html.rs: missing #shortcuts-toggle button with aria-pressed="true"')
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

    for theme_name, theme_tokens in (("light", light_tokens), ("dark", dark_tokens)):
        for fg_tok, bg_tok, min_ratio in DAG_VIEWER_CONTRAST_PAIRS:
            fg_hex = _resolve_hex(fg_tok, theme_tokens)
            bg_hex = _resolve_hex(bg_tok, theme_tokens)
            if fg_hex is None or bg_hex is None:
                contrast_errors.append(
                    f"log_export_html/assets.rs ({theme_name}): unresolved token in ({fg_tok}, {bg_tok})"
                )
                continue
            ratio = _contrast_ratio(fg_hex, bg_hex)
            if ratio < min_ratio:
                contrast_errors.append(
                    f"log_export_html/assets.rs ({theme_name}): contrast {ratio:.2f}:1 < {min_ratio:.1f}:1 "
                    f"for {fg_tok} ({fg_hex}) on {bg_tok} ({bg_hex})"
                )

    dark_bg_hex = _resolve_hex("--bg", dark_tokens) or "#0F172A"
    light_bg_hex = _resolve_hex("--bg", light_tokens) or "#F8FAFC"
    lane_colors = _extract_rust_hex_array(html_text, "LANE_COLORS")
    run_accents = _extract_rust_hex_array(html_text, "RUN_ACCENTS")

    for idx, color_hex in enumerate(lane_colors):
        dark_ratio = _contrast_ratio(color_hex, dark_bg_hex)
        if dark_ratio < _WCAG_NON_TEXT:
            contrast_errors.append(
                f"log_export_html.rs (dark): LANE_COLORS[{idx}] ({color_hex}) contrast "
                f"{dark_ratio:.2f}:1 < {_WCAG_NON_TEXT:.1f}:1 against --bg ({dark_bg_hex})"
            )
        light_ratio = _contrast_ratio(color_hex, light_bg_hex)
        if light_ratio < _WCAG_NON_TEXT:
            contrast_errors.append(
                f"log_export_html.rs (light): LANE_COLORS[{idx}] ({color_hex}) contrast "
                f"{light_ratio:.2f}:1 < {_WCAG_NON_TEXT:.1f}:1 against --bg ({light_bg_hex})"
            )

    for idx, color_hex in enumerate(run_accents):
        dark_ratio = _contrast_ratio(color_hex, dark_bg_hex)
        if dark_ratio < _WCAG_NON_TEXT:
            contrast_errors.append(
                f"log_export_html.rs (dark): RUN_ACCENTS[{idx}] ({color_hex}) contrast "
                f"{dark_ratio:.2f}:1 < {_WCAG_NON_TEXT:.1f}:1 against --bg ({dark_bg_hex})"
            )
        white_ratio = _contrast_ratio("#FFFFFF", color_hex)
        if white_ratio < _WCAG_TEXT:
            contrast_errors.append(
                f"log_export_html.rs (pill): RUN_ACCENTS[{idx}] ({color_hex}) contrast "
                f"{white_ratio:.2f}:1 < {_WCAG_TEXT:.1f}:1 against white pill text (#FFFFFF)"
            )

    if _SVG_ROLE_IMG_RE.search(html_text) and _SVG_INTERACTIVE_CHILD_RE.search(html_text):
        aria_errors.append(
            'log_export_html.rs: <svg role="img"> hides interactive descendants (<g role="button">); '
            'use role="group" on the interactive SVG container'
        )

    passed = (
        len(clutter_hits) == 0
        and len(rgba_hits) == 0
        and len(focus_errors) == 0
        and len(contrast_errors) == 0
        and len(token_errors) == 0
        and len(aria_errors) == 0
        and len(a11y_errors) == 0
    )
    return {
        "passed": passed,
        "clutter_count": len(clutter_hits),
        "clutter_hits": clutter_hits,
        "rgba_count": len(rgba_hits),
        "rgba_hits": rgba_hits,
        "focus_error_count": len(focus_errors),
        "focus_errors": focus_errors,
        "contrast_error_count": len(contrast_errors),
        "contrast_errors": contrast_errors,
        "token_error_count": len(token_errors),
        "token_errors": token_errors,
        "aria_error_count": len(aria_errors),
        "aria_errors": aria_errors,
        "a11y_error_count": len(a11y_errors),
        "a11y_errors": a11y_errors,
    }
