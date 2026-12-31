"""Zero-clutter, offline-asset, and shared-token audit gate for the public site/ directory."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SITE_DIR = REPO_ROOT / "site"
TOKENS_CSS = Path(__file__).resolve().parent / "tokens.css"

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_ROOT_BLOCK_RE = re.compile(r":root\s*\{([^}]*)\}", re.DOTALL)
_CUSTOM_PROP_RE = re.compile(r"(--[a-zA-Z0-9-]+)\s*:\s*([^;]+);")

SITE_CSS_CLUTTER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("site_css_gradient", re.compile(r"(?:linear|radial|conic)-gradient\s*\(", re.IGNORECASE)),
    ("site_css_box_shadow", re.compile(r"\bbox-shadow\s*:", re.IGNORECASE)),
    ("site_css_text_shadow", re.compile(r"\btext-shadow\s*:", re.IGNORECASE)),
    ("site_css_drop_shadow", re.compile(r"\bdrop-shadow\s*\(", re.IGNORECASE)),
    ("site_css_backdrop_filter", re.compile(r"\bbackdrop-filter\s*:", re.IGNORECASE)),
    ("site_css_keyframes", re.compile(r"@keyframes\b", re.IGNORECASE)),
    ("site_css_animation", re.compile(r"\banimation(?:-name)?\s*:", re.IGNORECASE)),
    ("site_css_transition", re.compile(r"\btransition\s*:", re.IGNORECASE)),
)

SITE_JS_CLUTTER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("site_js_animate", re.compile(r"\.animate\s*\(")),
    ("site_js_raf_loop", re.compile(r"\brequestAnimationFrame\s*\(")),
    ("site_js_canvas_gradient", re.compile(r"\bcreate(?:Radial|Linear)Gradient\s*\(")),
    ("site_js_limit_ref", re.compile(r"\blimit\.js\b", re.IGNORECASE)),
)

SITE_HTML_CLUTTER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("site_html_canvas", re.compile(r"<canvas\b", re.IGNORECASE)),
    ("site_html_limit_ref", re.compile(r"\blimit\.js\b", re.IGNORECASE)),
)

SITE_EXTERNAL_CDN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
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
        re.compile(r"<link\b[^>]*\bhref\s*=\s*[\"']https?://", re.IGNORECASE),
    ),
)


def _parse_root_token_names(css_text: str) -> set[str]:
    cleaned = _CSS_COMMENT_RE.sub("", css_text)
    names: set[str] = set()
    for block in _ROOT_BLOCK_RE.findall(cleaned):
        for name, _ in _CUSTOM_PROP_RE.findall(block):
            names.add(name.strip())
    return names


def _collect_site_source_files(site_dir: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(site_dir.rglob("*"), key=lambda p: p.relative_to(site_dir).as_posix()):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(site_dir).parts
        if "dist" in rel_parts or "__pycache__" in rel_parts:
            continue
        if path.suffix.lower() in {".html", ".css", ".js", ".mjs"}:
            files.append(path)
    return files


def _run_cli_contract_audit(
    scope: str,
    target_dir: Path,
    repo_root: Path = REPO_ROOT,
) -> dict[str, object]:
    rel_prefix = "site/" if scope == "site" else "docs/prototypes/"
    try:
        from scripts.cli_contract_audit import audit_directory

        return audit_directory(target_dir, repo_root=repo_root, rel_prefix=rel_prefix)
    except ModuleNotFoundError:
        verifier = repo_root / "scripts" / "cli_contract_audit.py"
        if not verifier.is_file():
            return {
                "passed": False,
                "error_count": 1,
                "errors": [{"file": "scripts/cli_contract_audit.py", "line": 1, "error": f"missing shared verifier: {verifier}"}],
            }
        dir_flag = "--site-dir" if scope == "site" else "--prototype-dir"
        proc = subprocess.run(
            [
                sys.executable,
                str(verifier),
                "--scope",
                scope,
                dir_flag,
                str(target_dir),
                "--repo-root",
                str(repo_root),
                "--json",
            ],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            return {
                "passed": False,
                "error_count": 1,
                "errors": [{"file": rel_prefix, "line": 1, "error": f"cli_contract_audit failed (exit {proc.returncode}): {exc}"}],
            }
        return payload.get("targets", {}).get(scope, payload)


def _run_site_cli_contract_audit(site_dir: Path, repo_root: Path = REPO_ROOT) -> dict[str, object]:
    return _run_cli_contract_audit("site", site_dir, repo_root=repo_root)


def audit_prototype_cli_contract(prototype_dir: Path, repo_root: Path = REPO_ROOT) -> dict[str, object]:
    return _run_cli_contract_audit("prototypes", prototype_dir, repo_root=repo_root)


def audit_site_assets(
    site_dir: Path = SITE_DIR,
    tokens_path: Path = TOKENS_CSS,
    external_cdn_patterns: tuple[tuple[str, re.Pattern[str]], ...] = SITE_EXTERNAL_CDN_PATTERNS,
) -> dict[str, object]:
    """Audit public site/ HTML, CSS, and JS for zero clutter, zero CDN loads, and shared tokens.css."""
    errors: list[str] = []
    hits: list[dict[str, object]] = []

    if not site_dir.is_dir():
        return {
            "passed": False,
            "files_checked": 0,
            "error_count": 1,
            "errors": [f"missing site directory: {site_dir}"],
            "hits": [],
        }

    files = _collect_site_source_files(site_dir)
    for asset_path in files:
        rel_name = asset_path.relative_to(site_dir).as_posix()
        suffix = asset_path.suffix.lower()
        text = asset_path.read_text(encoding="utf-8")

        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in external_cdn_patterns:
                if pattern.search(line):
                    hits.append({"file": f"site/{rel_name}", "line": line_no, "rule": rule})
                    errors.append(f"site/{rel_name}:{line_no}: {rule}")
            if suffix in {".css", ".html"}:
                for rule, pattern in SITE_CSS_CLUTTER_PATTERNS:
                    if pattern.search(line):
                        hits.append({"file": f"site/{rel_name}", "line": line_no, "rule": rule})
                        errors.append(f"site/{rel_name}:{line_no}: {rule}")
            if suffix == ".html":
                for rule, pattern in SITE_HTML_CLUTTER_PATTERNS:
                    if pattern.search(line):
                        hits.append({"file": f"site/{rel_name}", "line": line_no, "rule": rule})
                        errors.append(f"site/{rel_name}:{line_no}: {rule}")
            if suffix in {".js", ".mjs"}:
                for rule, pattern in SITE_JS_CLUTTER_PATTERNS:
                    if pattern.search(line):
                        hits.append({"file": f"site/{rel_name}", "line": line_no, "rule": rule})
                        errors.append(f"site/{rel_name}:{line_no}: {rule}")

    # Shared tokens.css bundling and ordering checks
    build_mjs = site_dir / "build.mjs"
    build_text = ""
    if not build_mjs.is_file():
        errors.append("site/build.mjs: missing build script")
    else:
        build_text = build_mjs.read_text(encoding="utf-8")
        if "../docs/prototypes/tokens.css" not in build_text or "/assets/tokens.css" not in build_text:
            errors.append(
                "site/build.mjs: must bundle ../docs/prototypes/tokens.css as /assets/tokens.css"
            )
        if "../docs/prototypes/control-states.css" not in build_text or "/assets/control-states.css" not in build_text:
            errors.append(
                "site/build.mjs: must bundle ../docs/prototypes/control-states.css as /assets/control-states.css"
            )

    layout_html = site_dir / "layout.html"
    if not layout_html.is_file():
        errors.append("site/layout.html: missing layout template")
    else:
        layout_text = layout_html.read_text(encoding="utf-8")
        tokens_pos = layout_text.find('href="/assets/tokens.css"')
        controls_pos = layout_text.find('href="/assets/control-states.css"')
        site_pos = layout_text.find('href="/assets/site.css"')
        if "{{styles}}" in layout_text:
            if build_text:
                inline_match = re.search(
                    r"<style>\$\{[^\n]*tokensCss[^\n]*controlStatesCss[^\n]*siteCss[^\n]*\}</style>",
                    build_text,
                )
                if not inline_match:
                    errors.append(
                        "site/build.mjs: inline {{styles}} must include tokens.css before control-states.css and site.css"
                    )
        elif tokens_pos == -1:
            errors.append(
                'site/layout.html: missing {{styles}} placeholder or <link rel="stylesheet" href="/assets/tokens.css">'
            )
        elif controls_pos == -1:
            errors.append('site/layout.html: missing <link rel="stylesheet" href="/assets/control-states.css">')
        elif site_pos == -1:
            errors.append('site/layout.html: missing <link rel="stylesheet" href="/assets/site.css">')
        elif tokens_pos > controls_pos or controls_pos > site_pos:
            errors.append(
                "site/layout.html: /assets/tokens.css must load before /assets/control-states.css and /assets/site.css"
            )

    site_css = site_dir / "site.css"
    if site_css.is_file() and tokens_path.is_file():
        canonical_tokens = _parse_root_token_names(tokens_path.read_text(encoding="utf-8"))
        site_tokens = _parse_root_token_names(site_css.read_text(encoding="utf-8"))
        duplicated = sorted(canonical_tokens & site_tokens)
        if duplicated:
            errors.append(
                "site/site.css: duplicates canonical docs/prototypes/tokens.css token(s): "
                + ", ".join(duplicated)
            )

    cli_contract_report = _run_site_cli_contract_audit(site_dir)
    for err in cli_contract_report.get("errors", []):  # type: ignore[union-attr]
        errors.append(f"{err['file']}:{err['line']}: {err['error']}")

    return {
        "passed": len(errors) == 0,
        "files_checked": len(files),
        "error_count": len(errors),
        "errors": errors,
        "hits": hits,
        "cli_contract": cli_contract_report,
    }


def run_site_only_audit(
    *,
    emit_json: bool = False,
    external_cdn_patterns: tuple[tuple[str, re.Pattern[str]], ...] = SITE_EXTERNAL_CDN_PATTERNS,
    audit_fn=audit_site_assets,
) -> int:
    """Run the fast site-only asset audit CLI path and return process exit code."""
    import json
    import sys

    report = audit_fn(external_cdn_patterns=external_cdn_patterns)
    if emit_json:
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1
    print(f"SITE AUDIT: files_checked={report['files_checked']}, errors={report['error_count']}")
    for err in report["errors"]:
        print(f"  FAIL: {err}", file=sys.stderr)
    if not report["passed"]:
        print(f"AUDIT FAILED: Prototype site audit failed: {report['error_count']} error(s)", file=sys.stderr)
        return 1
    return 0
