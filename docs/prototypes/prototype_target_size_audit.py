"""WCAG 2.2 SC 2.5.8 target-size static CSS/JS audit helpers for docs/prototypes/."""

from __future__ import annotations

import re

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_PX_VALUE_RE = re.compile(r"^(\d+(?:\.\d+)?)px$", re.IGNORECASE)
_TARGET_VAR_RE = re.compile(
    r"^var\(\s*--target-size-min(?:\s*,\s*(\d+(?:\.\d+)?)px)?\s*\)$",
    re.IGNORECASE,
)
_CSS_RULE_BLOCK_RE = re.compile(r"([^{}]+)\{([^{}]*)\}")
_CHECKBOX_INPUT_SELECTOR_RE = re.compile(
    r"""input\s*\[\s*type\s*=\s*["']?checkbox["']?\s*\]""",
    re.IGNORECASE,
)
_CHECKBOX_LABEL_SELECTOR_RE = re.compile(r"(?:checkbox[-_]label|\.checkbox-label\b)", re.IGNORECASE)
_COMBINATOR_SPLIT_RE = re.compile(r"[\s>+~]+")
_PSEUDO_ELEMENT_RE = re.compile(r"::[A-Za-z0-9_-]+")
_TARGET_SIZE_PROPS = ("width", "height", "min-width", "min-height")

_REQUIRED_TARGET_SELECTORS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (".code-line-picker", ("min-width", "min-height")),
    (".json-field-btn", ("min-height",)),
    (".meta-value-btn", ("min-width", "min-height")),
    (".meta-link", ("min-width", "min-height")),
)
_GUARDED_TARGET_CLASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (
        selector,
        re.compile(rf"{re.escape(selector)}(?![A-Za-z0-9_-])"),
    )
    for selector, _ in _REQUIRED_TARGET_SELECTORS
)


def _parse_css_declarations(body: str) -> dict[str, str]:
    declarations: dict[str, str] = {}
    for decl in body.split(";"):
        if ":" not in decl:
            continue
        prop, val = decl.split(":", 1)
        declarations[prop.strip().lower()] = val.strip()
    return declarations


def _extract_css_declarations(css_text: str, selector: str) -> dict[str, str]:
    """Extract property->value map for exact top-level CSS rule blocks matching selector."""
    cleaned = _CSS_COMMENT_RE.sub("", css_text)
    pattern = re.compile(
        rf"(?:^|[}}\n])\s*{re.escape(selector)}\s*\{{([^}}]*)\}}",
        re.MULTILINE,
    )
    declarations: dict[str, str] = {}
    for match in pattern.finditer(cleaned):
        declarations.update(_parse_css_declarations(match.group(1)))
    return declarations


def _resolve_target_px(raw_value: str | None, token_px: float | None) -> float | None:
    """Resolve a px length or var(--target-size-min) declaration into a float pixel value."""
    if not raw_value:
        return None
    val = raw_value.strip()
    px_match = _PX_VALUE_RE.match(val)
    if px_match:
        return float(px_match.group(1))
    var_match = _TARGET_VAR_RE.match(val)
    if var_match:
        if token_px is not None:
            return token_px
        if var_match.group(1) is not None:
            return float(var_match.group(1))
    return None


def _is_interactive_checkbox_selector(selector: str) -> bool:
    sel = " ".join(selector.strip().split())
    if not sel or sel == ".diff-line-checkbox":
        # .diff-line-checkbox is explicitly wrapped in 24px <label class="code-line-picker">.
        return False
    if _CHECKBOX_INPUT_SELECTOR_RE.search(sel):
        return True
    if "checkbox" in sel.lower() and not _CHECKBOX_LABEL_SELECTOR_RE.search(sel):
        return True
    return False


def _selector_targets_guarded_class(selector: str) -> bool:
    """Return True when selector's subject (final compound selector) targets a guarded class."""
    sel = " ".join(selector.strip().split())
    if not sel or sel.startswith("@"):
        return False
    parts = [part for part in _COMBINATOR_SPLIT_RE.split(sel) if part]
    if not parts:
        return False
    subject = parts[-1]
    if _PSEUDO_ELEMENT_RE.search(subject):
        return False
    return any(pattern.search(subject) for _, pattern in _GUARDED_TARGET_CLASS_PATTERNS)


def audit_target_size_rules(
    tokens_css_text: str,
    styles_css_text: str,
    app_js_text: str | None = None,
    min_target_px: float = 24.0,
) -> list[str]:
    """Verify WCAG 2.2 SC 2.5.8 target-size token and minimum dimensions for workbench controls."""
    errors: list[str] = []

    cleaned_tokens = _CSS_COMMENT_RE.sub("", tokens_css_text)
    token_match = re.search(
        r"--target-size-min\s*:\s*(\d+(?:\.\d+)?)px\s*;",
        cleaned_tokens,
        re.IGNORECASE,
    )
    token_px: float | None = None
    if not token_match:
        errors.append(
            f"tokens.css: missing required --target-size-min custom property (>= {int(min_target_px)}px)"
        )
    else:
        token_px = float(token_match.group(1))
        if token_px < min_target_px:
            errors.append(
                f"tokens.css: --target-size-min must be at least {int(min_target_px)}px, found {token_px:g}px"
            )

    reported_undersized: set[tuple[str, str]] = set()
    for selector, props in _REQUIRED_TARGET_SELECTORS:
        decls = _extract_css_declarations(styles_css_text, selector)
        if not decls:
            errors.append(f"styles.css: missing required target-size rule '{selector}'")
            continue
        for prop in props:
            raw_val = decls.get(prop)
            resolved = _resolve_target_px(raw_val, token_px)
            if resolved is None:
                errors.append(
                    f"styles.css: '{selector}' must declare {prop} >= {int(min_target_px)}px "
                    f"(found {raw_val!r})"
                )
            elif resolved < min_target_px:
                errors.append(
                    f"styles.css: '{selector}' {prop} must be at least {int(min_target_px)}px, "
                    f"found {resolved:g}px ({raw_val})"
                )
                reported_undersized.add((selector, prop))

    cleaned_styles = _CSS_COMMENT_RE.sub("", styles_css_text)
    for selector_group, body in _CSS_RULE_BLOCK_RE.findall(cleaned_styles):
        selectors = [" ".join(s.strip().split()) for s in selector_group.split(",") if s.strip()]
        guarded_selectors = [
            s
            for s in selectors
            if _is_interactive_checkbox_selector(s) or _selector_targets_guarded_class(s)
        ]
        if not guarded_selectors:
            continue
        decls = _parse_css_declarations(body)
        for sel in guarded_selectors:
            for prop in _TARGET_SIZE_PROPS:
                raw_val = decls.get(prop)
                resolved = _resolve_target_px(raw_val, token_px)
                if resolved is not None and resolved < min_target_px:
                    if (sel, prop) in reported_undersized:
                        continue
                    errors.append(
                        f"styles.css: '{sel}' {prop} must be at least {int(min_target_px)}px, "
                        f"found {resolved:g}px ({raw_val})"
                    )
                    reported_undersized.add((sel, prop))

    if app_js_text is not None:
        if (
            '<label class="code-line-picker">' not in app_js_text
            and "<label class='code-line-picker'>" not in app_js_text
        ):
            errors.append(
                'app.js: interactive .diff-line-checkbox must be wrapped in <label class="code-line-picker">'
            )
        if re.search(
            r"""<span\s+class=["']code-line-picker["']>\s*['"]?\s*\+?\s*['"]?<input[^>]*diff-line-checkbox""",
            app_js_text,
        ):
            errors.append(
                'app.js: interactive .diff-line-checkbox must not be wrapped in <span class="code-line-picker">'
            )

    return errors
