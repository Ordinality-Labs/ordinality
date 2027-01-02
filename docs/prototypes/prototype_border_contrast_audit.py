"""WCAG 2.2 SC 1.4.11 non-text contrast audit for interactive control borders across prototype stylesheets."""

from __future__ import annotations

import re

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_ROOT_BLOCK_RE = re.compile(r":root\s*\{([^}]*)\}", re.DOTALL)
_CUSTOM_PROP_RE = re.compile(r"(--[a-zA-Z0-9-]+)\s*:\s*([^;]+);")
_CSS_RULE_BLOCK_RE = re.compile(r"([^{}]+)\{([^{}]*)\}")
_VAR_REF_RE = re.compile(r"var\(\s*(--[a-zA-Z0-9-]+)(?:\s*,\s*([^)]+))?\s*\)")
_HEX_COLOR_RE = re.compile(r"#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b")

REQUIRED_CONTROL_BORDER_SELECTORS: tuple[str, ...] = (
    ".pr-comments-input",
    ".wc-ref-input",
    ".wc-history-popover",
)
LIGHT_SURFACE_TOKENS: tuple[str, ...] = ("--surface", "--panel", "--canvas")
_INTERACTIVE_CONTROL_SELECTOR_RE = re.compile(
    r"(?:^|[\s>+,])(?:"
    r"\.(?:"
    r"btn(?:[a-z0-9_-]*)?"
    r"|[a-z0-9_-]*(?:-input|-popover)"
    r"|tab|pill-control|input-control|copy"
    r"|proof-check-row|tree-node-agent|history-item"
    r"|pr-list-item|dag-node|tree-card|tree-node|stage-card|ref-card"
    r"|action-card-select|ord-sig-profile-card|ord-stage-card"
    r"|proof-sync-banner-link|mobile-nav-toggle"
    r")"
    r"|button\.badge(?:[a-z0-9_-]*)?"
    r"|input\[type=[\"']?(?:text|email|number)[\"']?\]"
    r")(?:\.[a-z0-9_-]+)*(?:\[[^\]]*\])*(?::[a-z-]+(?:\([^)]*\))?)*$",
    re.IGNORECASE,
)


def _parse_root_tokens(css_text: str) -> dict[str, str]:
    cleaned = _CSS_COMMENT_RE.sub("", css_text)
    tokens: dict[str, str] = {}
    for block in _ROOT_BLOCK_RE.findall(cleaned):
        for name, value in _CUSTOM_PROP_RE.findall(block):
            tokens[name.strip()] = value.strip()
    return tokens


def _normalize_hex(raw: str) -> str | None:
    match = _HEX_COLOR_RE.fullmatch(raw.strip())
    if not match:
        return None
    digits = match.group(1)
    if len(digits) == 3:
        digits = "".join(ch * 2 for ch in digits)
    return f"#{digits.upper()}"


def _resolve_token_hex(
    token_name: str,
    tokens: dict[str, str],
    _seen: set[str] | None = None,
) -> str | None:
    seen = set() if _seen is None else set(_seen)
    if token_name in seen or token_name not in tokens:
        return None
    seen.add(token_name)
    raw = tokens[token_name].strip()
    var_match = _VAR_REF_RE.fullmatch(raw)
    if var_match:
        resolved = _resolve_token_hex(var_match.group(1), tokens, seen)
        if resolved is not None:
            return resolved
        fallback = var_match.group(2)
        return _normalize_hex(fallback) if fallback else None
    return _normalize_hex(raw)


def _relative_luminance(hex_color: str) -> float:
    digits = hex_color.lstrip("#")
    r, g, b = (int(digits[i : i + 2], 16) / 255.0 for i in (0, 2, 4))

    def linearize(channel: float) -> float:
        return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4

    return 0.2126 * linearize(r) + 0.7152 * linearize(g) + 0.0722 * linearize(b)


def _contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    l1 = _relative_luminance(fg_hex)
    l2 = _relative_luminance(bg_hex)
    lighter, darker = (l1, l2) if l1 >= l2 else (l2, l1)
    return (lighter + 0.05) / (darker + 0.05)


def _extract_border_color_expr(decls: dict[str, str]) -> str | None:
    raw = decls.get("border-color") or decls.get("border")
    if not raw:
        return None
    lower = raw.strip().lower()
    if lower in {"none", "0", "transparent", "currentcolor"}:
        return None
    tokens_in_raw = set(lower.split())
    if "transparent" in tokens_in_raw or "currentcolor" in tokens_in_raw:
        return None
    var_match = _VAR_REF_RE.search(raw)
    if var_match:
        return var_match.group(0)
    hex_match = _HEX_COLOR_RE.search(raw)
    if hex_match:
        return hex_match.group(0)
    return raw.strip()


def _resolve_color_expr(expr: str, tokens: dict[str, str]) -> str | None:
    var_match = _VAR_REF_RE.fullmatch(expr.strip())
    if var_match:
        resolved = _resolve_token_hex(var_match.group(1), tokens)
        if resolved is not None:
            return resolved
        fallback = var_match.group(2)
        return _normalize_hex(fallback) if fallback else None
    return _normalize_hex(expr)


def _strip_forced_colors_media(css_text: str) -> str:
    """Remove @media (forced-colors: active) blocks whose system color keywords are OS-managed."""
    parts: list[str] = []
    pos = 0
    for match in re.finditer(r"@media\s*\(\s*forced-colors\s*:\s*active\s*\)\s*\{", css_text, re.IGNORECASE):
        parts.append(css_text[pos : match.start()])
        depth = 1
        idx = match.end()
        while idx < len(css_text) and depth > 0:
            if css_text[idx] == "{":
                depth += 1
            elif css_text[idx] == "}":
                depth -= 1
            idx += 1
        pos = idx
    parts.append(css_text[pos:])
    return "".join(parts)


def _parse_rules(css_text: str) -> dict[str, dict[str, str]]:
    cleaned = _strip_forced_colors_media(_CSS_COMMENT_RE.sub("", css_text))
    rules: dict[str, dict[str, str]] = {}
    for selector_group, body in _CSS_RULE_BLOCK_RE.findall(cleaned):
        decls: dict[str, str] = {}
        for decl in body.split(";"):
            if ":" not in decl:
                continue
            prop, val = decl.split(":", 1)
            decls[prop.strip().lower()] = val.strip()
        for raw_sel in selector_group.split(","):
            sel = " ".join(raw_sel.strip().split())
            if not sel:
                continue
            rules.setdefault(sel, {}).update(decls)
    return rules


def _audit_single_stylesheet(
    filename: str,
    rules: dict[str, dict[str, str]],
    tokens: dict[str, str],
    surface_hexes: list[tuple[str, str]],
    min_contrast: float,
    required_selectors: tuple[str, ...] = (),
) -> list[str]:
    errors: list[str] = []
    inspected: list[str] = list(required_selectors)
    for sel in rules:
        if sel in inspected:
            continue
        if _INTERACTIVE_CONTROL_SELECTOR_RE.search(sel):
            inspected.append(sel)

    for sel in inspected:
        decls = rules.get(sel)
        if decls is None:
            errors.append(f"{filename}: missing required interactive control rule '{sel}'")
            continue
        border_expr = _extract_border_color_expr(decls)
        if border_expr is None:
            if sel in required_selectors:
                errors.append(
                    f"{filename}: '{sel}' must declare a visible border color "
                    f"(>= {min_contrast:.1f}:1 non-text contrast)"
                )
            continue
        border_hex = _resolve_color_expr(border_expr, tokens)
        if border_hex is None:
            errors.append(
                f"{filename}: '{sel}' border color {border_expr!r} could not be resolved to hex"
            )
            continue
        for surface_token, surface_hex in surface_hexes:
            ratio = _contrast_ratio(border_hex, surface_hex)
            if ratio < min_contrast:
                errors.append(
                    f"{filename}: '{sel}' border {border_expr} ({border_hex}) "
                    f"has contrast {ratio:.2f}:1 < {min_contrast:.1f}:1 against {surface_token} ({surface_hex})"
                )
    return errors


def audit_control_border_contrast(
    tokens_css_text: str,
    css_sources: str | dict[str, str],
    min_contrast: float = 3.0,
    required_selectors: tuple[str, ...] = REQUIRED_CONTROL_BORDER_SELECTORS,
) -> list[str]:
    """Verify interactive control borders across prototype and site stylesheets meet WCAG 2.2 SC 1.4.11."""
    errors: list[str] = []
    tokens = _parse_root_tokens(tokens_css_text)

    surface_hexes: list[tuple[str, str]] = []
    for surface_token in LIGHT_SURFACE_TOKENS:
        hex_val = _resolve_token_hex(surface_token, tokens)
        if hex_val is None:
            errors.append(f"tokens.css: missing or unresolved light surface token {surface_token}")
        else:
            surface_hexes.append((surface_token, hex_val))

    if isinstance(css_sources, str):
        sources: dict[str, str] = {"workbench-extensions.css": css_sources}
    else:
        sources = css_sources

    found_required: set[str] = set()
    for filename, css_text in sorted(sources.items()):
        if filename == "tokens.css":
            continue
        rules = _parse_rules(css_text)
        req_here = tuple(sel for sel in required_selectors if sel in rules)
        found_required.update(req_here)
        errors.extend(
            _audit_single_stylesheet(
                filename,
                rules,
                tokens,
                surface_hexes,
                min_contrast,
                required_selectors=req_here,
            )
        )

    missing_owner = next(iter(sorted(sources.keys())), "workbench-extensions.css") if len(sources) == 1 else "workbench-extensions.css"
    for missing_sel in required_selectors:
        if missing_sel not in found_required:
            errors.append(f"{missing_owner}: missing required interactive control rule '{missing_sel}'")

    return errors


def audit_prototype_css(
    prototype_dir: object,
    style_files: tuple[str, ...],
    tokens_css_text: str,
) -> list[str]:
    """Run border contrast, token hygiene, and @media cascade audits across all prototype stylesheets."""
    try:
        from docs.prototypes.prototype_css_audit import (
            audit_css_media_cascade,
            audit_css_token_hygiene,
            collect_runtime_custom_properties,
        )
    except ModuleNotFoundError:
        from prototype_css_audit import (  # type: ignore[import-not-found,no-redef]
            audit_css_media_cascade,
            audit_css_token_hygiene,
            collect_runtime_custom_properties,
        )

    style_sources = {
        name: (prototype_dir / name).read_text(encoding="utf-8")
        for name in style_files
        if name != "tokens.css" and (prototype_dir / name).exists()
    }
    errors: list[str] = []
    runtime_tokens = collect_runtime_custom_properties(prototype_dir)
    errors.extend(audit_control_border_contrast(tokens_css_text, style_sources))
    errors.extend(audit_css_token_hygiene(tokens_css_text, style_sources, extra_defined_tokens=runtime_tokens))
    errors.extend(audit_css_media_cascade(style_sources))
    return errors


def audit_mobile_grid_collapse_css(layout_css_text: str, required_selectors: tuple[str, ...] = (".al-workbench-grid",)) -> list[str]:
    """Verify required multi-column grids collapse to minmax(0, 1fr) under @media (max-width: 960px)."""
    stripped = re.sub(r"/\*.*?\*/", "", layout_css_text, flags=re.DOTALL)
    collapsed: set[str] = set()
    for media_match in re.finditer(r"@media\s*\(\s*max-width\s*:\s*960px\s*\)\s*\{", stripped):
        depth = 1
        idx = media_match.end()
        while idx < len(stripped) and depth > 0:
            if stripped[idx] == "{":
                depth += 1
            elif stripped[idx] == "}":
                depth -= 1
            idx += 1
        media_body = stripped[media_match.end() : idx - 1]
        for rule_match in re.finditer(r"([^{}]+)\{([^{}]*)\}", media_body):
            declarations = rule_match.group(2)
            if re.search(r"grid-template-columns\s*:\s*minmax\(\s*0\s*,\s*1fr\s*\)", declarations):
                collapsed.update(item.strip() for item in rule_match.group(1).split(","))
    return [
        f"workbench-layout.css: @media (max-width: 960px) must collapse '{sel}' with grid-template-columns: minmax(0, 1fr)"
        for sel in required_selectors
        if sel not in collapsed
    ]
