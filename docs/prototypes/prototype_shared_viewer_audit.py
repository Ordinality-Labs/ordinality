"""CI audit checks for the shared offline HTML viewer foundation in `pqvcs-cli-core`."""

from __future__ import annotations

from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parents[2]
SHARED_VIEWER_DIR = REPO_ROOT / "crates" / "pqvcs-cli-core" / "src" / "html_viewer"
SHARED_VIEWER_STYLES_RS = SHARED_VIEWER_DIR / "styles.rs"
SHARED_VIEWER_SCRIPT_RS = SHARED_VIEWER_DIR / "script.rs"
SHARED_VIEWER_HTML_RS = REPO_ROOT / "crates" / "pqvcs-cli-core" / "src" / "html_viewer.rs"

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_LIGHT_ROOT_RE = re.compile(r"(?<![a-zA-Z0-9_\]])(?<!:not\()\:root\s*\{([^}]*)\}", re.DOTALL)
_DARK_ROOT_RE = re.compile(r':root\[data-theme="dark"\]\s*\{([^}]*)\}', re.DOTALL)
_CUSTOM_PROP_RE = re.compile(r"(--[a-zA-Z0-9-]+)\s*:\s*([^;]+);")
_VAR_REF_RE = re.compile(r"^var\(\s*(--[a-zA-Z0-9-]+)\s*\)$")
_HEX_COLOR_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
_RGBA_RE = re.compile(r"\brgba\s*\(", re.IGNORECASE)
_TRANSITION_RE = re.compile(r"\btransition\s*:", re.IGNORECASE)
_OUTLINE_NONE_RE = re.compile(r"\boutline\s*:\s*(?:none|0)\b", re.IGNORECASE)
_OFFBRAND_INDIGO_RE = re.compile(r"#4f46e5\b", re.IGNORECASE)

_WCAG_TEXT = 4.5
_WCAG_NON_TEXT = 3.0

SHARED_VIEWER_CONTRAST_PAIRS: tuple[tuple[str, str, float], ...] = (
    ("--text", "--bg", _WCAG_TEXT),
    ("--text", "--surface", _WCAG_TEXT),
    ("--text", "--surface-subtle", _WCAG_TEXT),
    ("--text", "--card-bg", _WCAG_TEXT),
    ("--text", "--card-selected-bg", _WCAG_TEXT),
    ("--desc-text", "--card-bg", _WCAG_TEXT),
    ("--desc-text", "--card-selected-bg", _WCAG_TEXT),
    ("--muted", "--bg", _WCAG_TEXT),
    ("--muted", "--surface", _WCAG_TEXT),
    ("--muted", "--surface-subtle", _WCAG_TEXT),
    ("--muted", "--card-bg", _WCAG_TEXT),
    ("--accent", "--surface", _WCAG_TEXT),
    ("--accent", "--card-selected-bg", _WCAG_TEXT),
    ("--accent-fg", "--accent", _WCAG_TEXT),
    ("--ok-fg", "--ok-bg", _WCAG_TEXT),
    ("--warn-fg", "--warn-bg", _WCAG_TEXT),
    ("--err-fg", "--err-bg", _WCAG_TEXT),
    ("--neutral-fg", "--neutral-bg", _WCAG_TEXT),
    ("--copied-fg", "--copied-bg", _WCAG_TEXT),
    ("--border", "--surface", _WCAG_NON_TEXT),
    ("--border", "--bg", _WCAG_NON_TEXT),
    ("--control-border", "--surface", _WCAG_NON_TEXT),
    ("--control-border", "--bg", _WCAG_NON_TEXT),
    ("--accent", "--bg", _WCAG_NON_TEXT),
    ("--ok-border", "--surface", _WCAG_NON_TEXT),
    ("--warn-border", "--surface", _WCAG_NON_TEXT),
    ("--err-border", "--surface", _WCAG_NON_TEXT),
)

_SHARED_FOCUS_MARKERS = (
    ".controls button:focus-visible",
    ".cli-copy-btn:focus-visible",
    ".copy-btn:focus-visible",
    ".theme-btn:focus-visible",
    ".filter-tab:focus-visible",
    ".filter-pill:focus-visible",
    ".list-row:focus-visible",
    "#detail-heading:focus-visible",
)


def _extract_rust_const(source: str, name: str) -> str:
    pattern = re.compile(rf'const\s+{name}\s*:\s*&str\s*=\s*r#"(.*?)"#;', re.DOTALL)
    match = pattern.search(source)
    return match.group(1) if match else ""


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


def audit_html_shared_viewer(
    clutter_patterns: tuple[tuple[str, re.Pattern[str]], ...],
    styles_rs: Path = SHARED_VIEWER_STYLES_RS,
    script_rs: Path = SHARED_VIEWER_SCRIPT_RS,
    html_rs: Path = SHARED_VIEWER_HTML_RS,
) -> dict[str, object]:
    """Audit shared `pqvcs-cli-core` offline HTML viewer CSS, JS, and markup."""
    clutter_hits: list[dict[str, object]] = []
    rgba_hits: list[dict[str, object]] = []
    focus_errors: list[str] = []
    contrast_errors: list[str] = []
    token_errors: list[str] = []
    aria_errors: list[str] = []
    a11y_errors: list[str] = []

    sources = (
        ("pqvcs-cli-core/src/html_viewer/styles.rs", styles_rs),
        ("pqvcs-cli-core/src/html_viewer/script.rs", script_rs),
        ("pqvcs-cli-core/src/html_viewer.rs", html_rs),
    )
    for label, path in sources:
        if not path.exists():
            token_errors.append(f"missing shared HTML viewer file: {label} ({path})")
    if token_errors:
        return {
            "passed": False,
            "clutter_count": 0, "clutter_hits": clutter_hits,
            "rgba_count": 0, "rgba_hits": rgba_hits,
            "focus_error_count": 0, "focus_errors": focus_errors,
            "contrast_error_count": 0, "contrast_errors": contrast_errors,
            "token_error_count": len(token_errors), "token_errors": token_errors,
            "aria_error_count": 0, "aria_errors": aria_errors,
            "a11y_error_count": 0, "a11y_errors": a11y_errors,
        }

    styles_text = styles_rs.read_text(encoding="utf-8")
    script_text = script_rs.read_text(encoding="utf-8")
    html_text = html_rs.read_text(encoding="utf-8")

    for label, text in (
        ("pqvcs-cli-core/src/html_viewer/styles.rs", styles_text),
        ("pqvcs-cli-core/src/html_viewer/script.rs", script_text),
        ("pqvcs-cli-core/src/html_viewer.rs", html_text),
    ):
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in clutter_patterns:
                if pattern.search(line):
                    clutter_hits.append({"file": label, "line": line_no, "rule": rule})
            if _OFFBRAND_INDIGO_RE.search(line):
                token_errors.append(f"{label}:{line_no}: off-brand indigo #4f46e5 found")

    css_text = _extract_rust_const(styles_text, "BASE_CSS")
    js_text = _extract_rust_const(script_text, "BASE_JS")
    if not css_text:
        token_errors.append("pqvcs-cli-core/src/html_viewer/styles.rs: missing BASE_CSS constant")
    if not js_text:
        token_errors.append("pqvcs-cli-core/src/html_viewer/script.rs: missing BASE_JS constant")

    for line_no, line in enumerate(css_text.splitlines(), start=1):
        if _RGBA_RE.search(line):
            rgba_hits.append({"file": "pqvcs-cli-core/src/html_viewer/styles.rs", "line": line_no, "rule": "css_rgba"})
        if _TRANSITION_RE.search(line):
            clutter_hits.append({"file": "pqvcs-cli-core/src/html_viewer/styles.rs", "line": line_no, "rule": "css_transition"})
        if _OUTLINE_NONE_RE.search(line):
            focus_errors.append(f"pqvcs-cli-core/src/html_viewer/styles.rs:BASE_CSS:{line_no}: outline suppression found")

    for marker in _SHARED_FOCUS_MARKERS:
        if marker not in css_text:
            focus_errors.append(f"pqvcs-cli-core/src/html_viewer/styles.rs: missing :focus-visible rule '{marker}'")
    if "--target-size-min: 24px" not in css_text:
        token_errors.append("pqvcs-cli-core/src/html_viewer/styles.rs: missing '--target-size-min: 24px'")
    if ".sr-only" not in css_text:
        a11y_errors.append("pqvcs-cli-core/src/html_viewer/styles.rs: missing .sr-only utility class")
    if "@media (max-width: 900px)" not in css_text or "overflow: visible" not in css_text:
        a11y_errors.append("pqvcs-cli-core/src/html_viewer/styles.rs: missing narrow reflow rules")

    light_tokens = _parse_tokens(css_text, _LIGHT_ROOT_RE)
    dark_tokens = {**light_tokens, **_parse_tokens(css_text, _DARK_ROOT_RE)}
    light_accent = _resolve_hex("--accent", light_tokens)
    if light_accent != "#2151DA":
        token_errors.append(f"pqvcs-cli-core/src/html_viewer/styles.rs: light --accent must resolve to #2151DA, got {light_accent}")

    for theme_name, theme_tokens in (("light", light_tokens), ("dark", dark_tokens)):
        for fg_tok, bg_tok, min_ratio in SHARED_VIEWER_CONTRAST_PAIRS:
            fg_hex = _resolve_hex(fg_tok, theme_tokens)
            bg_hex = _resolve_hex(bg_tok, theme_tokens)
            if fg_hex is None or bg_hex is None:
                contrast_errors.append(
                    f"pqvcs-cli-core/src/html_viewer/styles.rs ({theme_name}): unresolved token in ({fg_tok}, {bg_tok})"
                )
                continue
            ratio = _contrast_ratio(fg_hex, bg_hex)
            if ratio < min_ratio:
                contrast_errors.append(
                    f"pqvcs-cli-core/src/html_viewer/styles.rs ({theme_name}): contrast {ratio:.2f}:1 < {min_ratio:.1f}:1 "
                    f"for {fg_tok} ({fg_hex}) on {bg_tok} ({bg_hex})"
                )

    if 'id=\\"theme-toggle\\"' not in html_text or 'id=\\"copy-cli-btn\\"' not in html_text:
        a11y_errors.append("pqvcs-cli-core/src/html_viewer.rs: missing #theme-toggle or #copy-cli-btn controls")
    if 'id=\\"viewer-status\\" class=\\"sr-only\\" role=\\"status\\" aria-live=\\"polite\\" aria-atomic=\\"true\\"' not in html_text:
        a11y_errors.append("pqvcs-cli-core/src/html_viewer.rs: missing #viewer-status polite live region")
    if "data-theme" not in js_text or "ordCopyText" not in js_text:
        a11y_errors.append("pqvcs-cli-core/src/html_viewer/script.rs: missing theme toggle or ordCopyText helper")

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
