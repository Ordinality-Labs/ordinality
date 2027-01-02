"""Static design-token coverage and inline-style lint gate for Ordinality stylesheets and workbench HTML."""

from __future__ import annotations

import re
from pathlib import Path

MIN_TOKEN_COVERAGE_PERCENT = 95.0

REQUIRED_ROOT_TOKENS: tuple[str, ...] = (
    "--space-1",
    "--space-2",
    "--space-3",
    "--space-4",
    "--space-5",
    "--space-6",
    "--space-7",
    "--space-8",
    "--space-9",
    "--space-10",
    "--space-11",
    "--space-12",
    "--text-2xs",
    "--text-xs",
    "--text-sm",
    "--text-md",
    "--text-base",
    "--text-lg",
    "--text-xl",
    "--text-2xl",
    "--on-accent",
    "--accent-hover-tint",
    "--ok",
    "--ok-tint",
    "--ok-border",
    "--warn",
    "--warn-tint",
    "--warn-border",
    "--danger",
    "--danger-tint",
    "--danger-border",
    "--radius-sm",
    "--radius-md",
)

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_ROOT_BLOCK_RE = re.compile(r":root\s*\{([^}]*)\}", re.DOTALL)
_CUSTOM_PROP_RE = re.compile(r"(--[a-zA-Z0-9-]+)\s*:\s*([^;]+);")
_CUSTOM_PROP_DECL_RE = re.compile(r"(?:^|[;{\s])(--[a-zA-Z0-9-]+)\s*:", re.MULTILINE)
_VAR_NAME_RE = re.compile(r"var\(\s*(--[a-zA-Z0-9-]+)")
_JS_SET_PROP_RE = re.compile(r"setProperty\(\s*['\"](--[a-zA-Z0-9-]+)['\"]")
_RAW_COLOR_RE = re.compile(
    r"(#[0-9a-fA-F]{3,8}\b|\brgba?\s*\([^)]*\)|\bhsla?\s*\([^)]*\))",
    re.IGNORECASE,
)
_RAW_LENGTH_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])-?(?:\d+(?:\.\d+)?|\.\d+)(?:px|rem|em)\b",
    re.IGNORECASE,
)
_INLINE_STYLE_ATTR_RE = re.compile(r"<[^>]*\sstyle\s*=\s*([\"'])(.*?)\1", re.IGNORECASE | re.DOTALL)
_VAR_CALL_RE = re.compile(r"var\(\s*--[a-zA-Z0-9-]+")

_COLOR_PROPS = frozenset(
    {
        "color",
        "background",
        "background-color",
        "border",
        "border-color",
        "border-top",
        "border-right",
        "border-bottom",
        "border-left",
        "border-top-color",
        "border-right-color",
        "border-bottom-color",
        "border-left-color",
        "outline",
        "outline-color",
        "fill",
        "stroke",
        "accent-color",
        "caret-color",
    }
)
_RADIUS_PROPS = frozenset(
    {
        "border-radius",
        "border-top-left-radius",
        "border-top-right-radius",
        "border-bottom-left-radius",
        "border-bottom-right-radius",
    }
)
_SPACING_PROPS = frozenset(
    {
        "padding",
        "padding-top",
        "padding-right",
        "padding-bottom",
        "padding-left",
        "padding-inline",
        "padding-block",
        "margin",
        "margin-top",
        "margin-right",
        "margin-bottom",
        "margin-left",
        "margin-inline",
        "margin-block",
        "gap",
        "row-gap",
        "column-gap",
    }
)
_ZERO_OR_KEYWORD_VALUES = frozenset({"0", "0px", "0rem", "0em", "none", "auto", "inherit", "initial", "unset"})


def _strip_css_comments_preserve_lines(css_text: str) -> str:
    return _CSS_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), css_text)


def _iter_css_declarations(css_text: str):
    """Yield (line_no, prop, val) for declarations inside CSS rule blocks."""
    cleaned = _strip_css_comments_preserve_lines(css_text)
    depth = 0
    in_decl_block = False
    buf: list[str] = []
    start_line = 1
    line_no = 1
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if ch == "\n":
            line_no += 1
        if ch == "{":
            selector_or_at = "".join(buf).strip()
            buf.clear()
            depth += 1
            in_decl_block = not selector_or_at.startswith("@")
            start_line = line_no
        elif ch == "}":
            if in_decl_block:
                decl = "".join(buf).strip()
                if ":" in decl:
                    prop, val = decl.split(":", 1)
                    yield start_line, prop.strip().lower(), val.strip()
            buf.clear()
            depth = max(0, depth - 1)
            in_decl_block = False
            start_line = line_no
        elif ch == ";" and in_decl_block:
            decl = "".join(buf).strip()
            buf.clear()
            if ":" in decl:
                prop, val = decl.split(":", 1)
                yield start_line, prop.strip().lower(), val.strip()
            start_line = line_no
        else:
            if not buf and ch.isspace():
                start_line = line_no
            else:
                if not buf:
                    start_line = line_no
                buf.append(ch)
        i += 1


def _is_zero_length(token: str) -> bool:
    num_match = re.match(r"^-?(?:\d+(?:\.\d+)?|\.\d+)", token)
    return bool(num_match and float(num_match.group(0)) == 0.0)


def _parse_root_token_names(tokens_css_text: str) -> set[str]:
    cleaned = _CSS_COMMENT_RE.sub("", tokens_css_text)
    names: set[str] = set()
    for block in _ROOT_BLOCK_RE.findall(cleaned):
        for name, _ in _CUSTOM_PROP_RE.findall(block):
            names.add(name.strip())
    return names


def _collect_all_custom_prop_names(css_text: str) -> set[str]:
    cleaned = _CSS_COMMENT_RE.sub("", css_text)
    return set(_CUSTOM_PROP_DECL_RE.findall(cleaned))


def _collect_js_set_prop_names(prototype_dir: Path, site_dir: Path | None) -> set[str]:
    names: set[str] = set()
    if prototype_dir.is_dir():
        for pattern in ("*.js", "*.mjs", "*.html"):
            for path in prototype_dir.rglob(pattern):
                if path.is_file():
                    names.update(_JS_SET_PROP_RE.findall(path.read_text(encoding="utf-8")))
    if site_dir is not None and site_dir.is_dir():
        for pattern in ("*.js", "*.mjs", "*.html"):
            for path in site_dir.glob(pattern):
                if path.is_file():
                    names.update(_JS_SET_PROP_RE.findall(path.read_text(encoding="utf-8")))
    return names


def audit_design_tokens(
    prototype_dir: Path,
    site_css_path: Path | None = None,
    min_coverage_percent: float = MIN_TOKEN_COVERAGE_PERCENT,
) -> dict[str, object]:
    """Audit design-token definitions, CSS token coverage, and zero inline styles in index.html."""
    errors: list[str] = []
    missing_tokens: list[str] = []
    defined_custom_props: set[str] = set()

    tokens_path = prototype_dir / "tokens.css"
    if not tokens_path.is_file():
        errors.append(f"missing required tokens file: {tokens_path.name}")
    else:
        tokens_text = tokens_path.read_text(encoding="utf-8")
        defined = _parse_root_token_names(tokens_text)
        defined_custom_props.update(_collect_all_custom_prop_names(tokens_text))
        for tok in REQUIRED_ROOT_TOKENS:
            if tok not in defined:
                missing_tokens.append(tok)
                errors.append(f"tokens.css: missing required design token {tok}")

    css_targets: list[tuple[str, Path]] = []
    site_dir: Path | None = None
    if site_css_path is not None:
        site_dir = site_css_path if site_css_path.is_dir() else (
            site_css_path.parent if site_css_path.is_file() else None
        )
        if site_dir is not None:
            for path in sorted(site_dir.glob("*.css"), key=lambda p: p.as_posix()):
                css_targets.append((f"{site_dir.name}/{path.name}", path))
    for path in sorted(prototype_dir.rglob("*.css"), key=lambda p: p.as_posix()):
        if path.name == "tokens.css":
            continue
        css_targets.append((path.relative_to(prototype_dir).as_posix(), path))

    target_texts: list[tuple[str, str]] = []
    for rel_name, path in css_targets:
        text = path.read_text(encoding="utf-8")
        target_texts.append((rel_name, text))
        defined_custom_props.update(_collect_all_custom_prop_names(text))
    defined_custom_props.update(_collect_js_set_prop_names(prototype_dir, site_dir))

    counts = {
        "color": [0, 0],
        "radius": [0, 0],
        "spacing": [0, 0],
        "font_size": [0, 0],
    }
    raw_color_count = 0
    raw_radius_count = 0
    raw_spacing_count = 0
    raw_font_size_count = 0
    undefined_var_count = 0

    for rel_name, text in target_texts:
        for line_no, prop, val in _iter_css_declarations(text):
            referenced_vars = _VAR_NAME_RE.findall(val)
            undefined_in_decl = [tok for tok in referenced_vars if tok not in defined_custom_props]
            for tok in undefined_in_decl:
                undefined_var_count += 1
                errors.append(
                    f"{rel_name}:{line_no}: undefined CSS custom property {tok} in '{prop}: {val}'"
                )

            if prop.startswith("--"):
                continue
            val_lower = val.lower()

            # 1. Raw color literals anywhere outside tokens.css
            raw_colors = _RAW_COLOR_RE.findall(val)
            if raw_colors:
                raw_color_count += len(raw_colors)
                counts["color"][1] += 1
                errors.append(
                    f"{rel_name}:{line_no}: raw color literal {', '.join(raw_colors)} in '{prop}: {val}'"
                )
            elif prop in _COLOR_PROPS and _VAR_CALL_RE.search(val):
                counts["color"][1] += 1
                if not undefined_in_decl:
                    counts["color"][0] += 1

            # 2. Border-radius declarations
            if prop in _RADIUS_PROPS:
                if val_lower not in _ZERO_OR_KEYWORD_VALUES:
                    counts["radius"][1] += 1
                    if "var(--radius-" in val:
                        counts["radius"][0] += 1
                    else:
                        raw_radius_count += 1
                        errors.append(
                            f"{rel_name}:{line_no}: raw or off-scale border-radius '{val}'"
                        )

            # 3. Spacing declarations
            elif prop in _SPACING_PROPS:
                raw_lengths = [
                    tok for tok in _RAW_LENGTH_RE.findall(val) if not _is_zero_length(tok)
                ]
                has_var = bool(_VAR_CALL_RE.search(val))
                if raw_lengths:
                    raw_spacing_count += len(raw_lengths)
                    counts["spacing"][1] += 1
                    errors.append(
                        f"{rel_name}:{line_no}: raw spacing literal {', '.join(raw_lengths)} in '{prop}: {val}'"
                    )
                elif has_var:
                    counts["spacing"][0] += 1
                    counts["spacing"][1] += 1

            # 4. Font-size declarations
            elif prop == "font-size":
                if val_lower not in _ZERO_OR_KEYWORD_VALUES:
                    counts["font_size"][1] += 1
                    if "var(--text-" in val:
                        counts["font_size"][0] += 1
                    else:
                        raw_font_size_count += 1
                        errors.append(
                            f"{rel_name}:{line_no}: raw font-size literal '{val}'"
                        )

    # 5. Inline style attributes in index.html
    inline_style_count = 0
    index_html = prototype_dir / "index.html"
    if index_html.is_file():
        html_text = index_html.read_text(encoding="utf-8")
        for match in _INLINE_STYLE_ATTR_RE.finditer(html_text):
            inline_style_count += 1
            line_no = html_text.count("\n", 0, match.start()) + 1
            errors.append(
                f"index.html:{line_no}: inline style attribute '{match.group(2).strip()}'"
            )

    total_tokenized = sum(pair[0] for pair in counts.values())
    total_measured = sum(pair[1] for pair in counts.values())
    coverage_percent = round(
        (100.0 * total_tokenized / total_measured) if total_measured else 100.0,
        2,
    )
    if total_measured > 0 and coverage_percent < min_coverage_percent:
        errors.append(
            f"design token coverage {coverage_percent:.2f}% is below minimum {min_coverage_percent:.1f}%"
        )

    categories = {
        name: {
            "tokenized": pair[0],
            "total": pair[1],
            "percent": round((100.0 * pair[0] / pair[1]) if pair[1] else 100.0, 2),
        }
        for name, pair in counts.items()
    }

    return {
        "passed": len(errors) == 0,
        "files_checked": [name for name, _ in css_targets],
        "coverage_percent": coverage_percent,
        "min_coverage_percent": min_coverage_percent,
        "tokenized_declarations": total_tokenized,
        "total_declarations": total_measured,
        "categories": categories,
        "raw_color_count": raw_color_count,
        "raw_radius_count": raw_radius_count,
        "raw_spacing_count": raw_spacing_count,
        "raw_font_size_count": raw_font_size_count,
        "undefined_var_count": undefined_var_count,
        "inline_style_count": inline_style_count,
        "missing_tokens": missing_tokens,
        "error_count": len(errors),
        "errors": errors,
    }
