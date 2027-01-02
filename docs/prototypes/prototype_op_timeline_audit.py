"""CI audit checks for the shipped offline HTML operation timeline viewer (`ord op log --format html`)."""

from __future__ import annotations

from pathlib import Path
import re

if __package__:
    from docs.prototypes.prototype_dag_viewer_audit import (
        REPO_ROOT,
        _DARK_ROOT_RE,
        _LIGHT_ROOT_RE,
        _OFFBRAND_INDIGO_RE,
        _OUTLINE_NONE_RE,
        _RGBA_RE,
        _SVG_ROLE_IMG_RE,
        _TRANSITION_RE,
        _WCAG_NON_TEXT,
        _WCAG_TEXT,
        _build_viewer_report,
        _check_contrast_pairs,
        _extract_rust_const,
        _parse_tokens,
        _resolve_hex,
    )
else:
    from prototype_dag_viewer_audit import (  # type: ignore[import-not-found,no-redef]
        REPO_ROOT,
        _DARK_ROOT_RE,
        _LIGHT_ROOT_RE,
        _OFFBRAND_INDIGO_RE,
        _OUTLINE_NONE_RE,
        _RGBA_RE,
        _SVG_ROLE_IMG_RE,
        _TRANSITION_RE,
        _WCAG_NON_TEXT,
        _WCAG_TEXT,
        _build_viewer_report,
        _check_contrast_pairs,
        _extract_rust_const,
        _parse_tokens,
        _resolve_hex,
    )

OP_TIMELINE_VIEWER_DIR = (
    REPO_ROOT / "crates" / "pqvcs-cli-inspect" / "src" / "commands" / "op_export_html"
)
OP_TIMELINE_VIEWER_STYLES_RS = OP_TIMELINE_VIEWER_DIR / "styles.rs"
OP_TIMELINE_VIEWER_SCRIPT_RS = OP_TIMELINE_VIEWER_DIR / "script.rs"
OP_TIMELINE_VIEWER_RANGE_RS = OP_TIMELINE_VIEWER_DIR / "range_summary.rs"
OP_TIMELINE_VIEWER_HASH_RS = OP_TIMELINE_VIEWER_DIR / "hash_state.rs"
OP_TIMELINE_VIEWER_HTML_RS = (
    REPO_ROOT / "crates" / "pqvcs-cli-inspect" / "src" / "commands" / "op_export_html.rs"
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
    range_rs: Path | None = None,
    hash_rs: Path | None = None,
) -> dict[str, object]:
    """Audit shipped HTML operation timeline viewer sources for tokens, contrast, focus, ARIA, and reflow."""
    clutter_hits, rgba_hits = [], []
    focus_errors, contrast_errors, token_errors, aria_errors, a11y_errors = [], [], [], [], []
    if range_rs is None:
        candidate_range = (
            OP_TIMELINE_VIEWER_RANGE_RS
            if script_rs == OP_TIMELINE_VIEWER_SCRIPT_RS
            else script_rs.parent / "range_summary.rs"
        )
        if script_rs == OP_TIMELINE_VIEWER_SCRIPT_RS or candidate_range.exists():
            range_rs = candidate_range
    if hash_rs is None:
        candidate_hash = (
            OP_TIMELINE_VIEWER_HASH_RS
            if script_rs == OP_TIMELINE_VIEWER_SCRIPT_RS
            else script_rs.parent / "hash_state.rs"
        )
        if script_rs == OP_TIMELINE_VIEWER_SCRIPT_RS or candidate_hash.exists():
            hash_rs = candidate_hash

    required_files: list[tuple[str, Path]] = [
        ("op_export_html/styles.rs", styles_rs),
        ("op_export_html/script.rs", script_rs),
        ("op_export_html.rs", html_rs),
    ]
    if range_rs is not None:
        required_files.append(("op_export_html/range_summary.rs", range_rs))
    if hash_rs is not None:
        required_files.append(("op_export_html/hash_state.rs", hash_rs))
    for label, path in required_files:
        if not path.exists():
            token_errors.append(f"missing HTML op timeline viewer file: {label} ({path})")
    if token_errors:
        return _build_viewer_report(clutter_hits, rgba_hits, focus_errors, contrast_errors, token_errors, aria_errors, a11y_errors)

    styles_text = styles_rs.read_text(encoding="utf-8")
    script_text = script_rs.read_text(encoding="utf-8")
    html_text = html_rs.read_text(encoding="utf-8")
    range_text = range_rs.read_text(encoding="utf-8") if range_rs is not None else ""
    hash_text = hash_rs.read_text(encoding="utf-8") if hash_rs is not None else ""
    scanned_sources: list[tuple[str, str]] = [
        ("op_export_html/styles.rs", styles_text),
        ("op_export_html/script.rs", script_text),
        ("op_export_html.rs", html_text),
    ]
    if range_rs is not None:
        scanned_sources.append(("op_export_html/range_summary.rs", range_text))
    if hash_rs is not None:
        scanned_sources.append(("op_export_html/hash_state.rs", hash_text))
    for label, text in scanned_sources:
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in clutter_patterns:
                if pattern.search(line):
                    clutter_hits.append({"file": label, "line": line_no, "rule": rule})
            if _OFFBRAND_INDIGO_RE.search(line):
                token_errors.append(f"{label}:{line_no}: off-brand indigo #4f46e5 found")

    css_text, js_text = _extract_rust_const(styles_text, "CSS"), _extract_rust_const(script_text, "JS")
    range_js = _extract_rust_const(range_text, "JS_RANGE") if range_rs is not None else ""
    hash_js = _extract_rust_const(hash_text, "JS_HASH") if hash_rs is not None else ""
    if not css_text:
        token_errors.append("op_export_html/styles.rs: missing CSS constant")
    if not js_text:
        token_errors.append("op_export_html/script.rs: missing JS constant")
    if range_rs is not None and not range_js:
        token_errors.append("op_export_html/range_summary.rs: missing JS_RANGE constant")
    if hash_rs is not None and not hash_js:
        token_errors.append("op_export_html/hash_state.rs: missing JS_HASH constant")
    all_js_text = "\n".join((js_text, range_js, hash_js))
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
        if marker not in all_js_text:
            token_errors.append(f"op_export_html: missing CLI recovery command {marker}")
    for marker in _OP_TIMELINE_JS_INTERACTIVE_MARKERS:
        if marker not in all_js_text:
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
