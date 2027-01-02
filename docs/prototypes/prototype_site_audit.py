"""Zero-clutter, offline-asset, and shared-token audit gate for the public site/ directory."""

from __future__ import annotations

import atexit
import html as html_lib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SITE_DIR = REPO_ROOT / "site"
PROTOTYPE_DIR = Path(__file__).resolve().parent
TOKENS_CSS = PROTOTYPE_DIR / "tokens.css"

_STANDALONE_BUILD_CACHE: dict[Path, tuple[tempfile.TemporaryDirectory[str], Path]] = {}


def clear_standalone_build_cache() -> None:
    """Clean up and drop cached standalone site build temporary directories."""
    while _STANDALONE_BUILD_CACHE:
        _, (tmp_obj, _) = _STANDALONE_BUILD_CACHE.popitem()
        tmp_obj.cleanup()


atexit.register(clear_standalone_build_cache)

_FORBIDDEN_HOMEBREW_CODE_RE = re.compile(r"<pre><code>[^<]*\bbrew\s+(?:tap|install)\b", re.IGNORECASE)
_REPO_BLOB_DOCS_INDEX_RE = re.compile(r"/blob/[^/\s\"'<>)]+/docs/index\.md\b")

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
        verifier = REPO_ROOT / "scripts" / "cli_contract_audit.py"
        if verifier.is_file():
            root_str = str(REPO_ROOT.resolve())
            if root_str not in sys.path:
                sys.path[:0] = [root_str]
            try:
                from scripts.cli_contract_audit import audit_directory

                return audit_directory(target_dir, repo_root=repo_root, rel_prefix=rel_prefix)
            except ModuleNotFoundError:
                pass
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
            cwd=str(REPO_ROOT),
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


def _extract_element_text_by_id(html_text: str, element_id: str) -> str | None:
    pattern = re.compile(
        rf'<(?P<tag>[a-z0-9-]+)\b[^>]*\bid=["\']{re.escape(element_id)}["\'][^>]*>(?P<body>[\s\S]*?)</(?P=tag)>',
        re.IGNORECASE,
    )
    match = pattern.search(html_text)
    if not match:
        return None
    return html_lib.unescape(re.sub(r"<[^>]+>", "", match.group("body"))).strip()


def _validate_cli_v1_json_block(raw_text: str | None, label: str) -> list[str]:
    if not raw_text:
        return [f"{label}: missing initial ordinality.cli.v1 JSON payload"]
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return [f"{label}: invalid JSON payload: {exc}"]
    if not isinstance(payload, dict):
        return [f"{label}: JSON payload must be an object"]
    errors: list[str] = []
    if "schema_version" in payload:
        errors.append(f"{label}: forbidden legacy key 'schema_version'")
    if "result" in payload:
        errors.append(f"{label}: forbidden legacy key 'result'")
    if payload.get("schema") != "ordinality.cli.v1":
        errors.append(f"{label}: expected schema='ordinality.cli.v1', got {payload.get('schema')!r}")
    if not isinstance(payload.get("command"), str) or not payload["command"].strip():
        errors.append(f"{label}: 'command' must be a non-empty string")
    ok = payload.get("ok")
    if not isinstance(ok, bool):
        errors.append(f"{label}: 'ok' must be a boolean")
    elif ok:
        if not isinstance(payload.get("data"), dict):
            errors.append(f"{label}: 'data' must be an object when ok is true")
    elif payload.get("status") == "pending":
        if payload.get("verified_offline") is not False:
            errors.append(f"{label}: 'verified_offline' must be false when status is 'pending'")
    else:
        if not isinstance(payload.get("error"), dict):
            errors.append(f"{label}: 'error' must be an object when ok is false")
    return errors


def _build_standalone_prototypes(site_dir: Path, out_dir: Path) -> str | None:
    build_mjs = site_dir / "build.mjs"
    env = dict(os.environ)
    env["ORD_STANDALONE_OUT_DIR"] = str(out_dir)
    env["ORD_SKIP_WORKER_WRITE"] = "1"
    proc = subprocess.run(
        ["node", str(build_mjs)],
        cwd=str(site_dir.parent),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return f"site/build.mjs standalone build failed (exit {proc.returncode}): {detail}"
    return None


def _get_cached_standalone_build_dir(site_dir: Path) -> tuple[Path | None, str | None]:
    resolved = site_dir.resolve()
    cached = _STANDALONE_BUILD_CACHE.get(resolved)
    if cached is not None:
        _, cached_out = cached
        if cached_out.is_dir():
            return cached_out, None
        _STANDALONE_BUILD_CACHE.pop(resolved, None)

    tmp_obj = tempfile.TemporaryDirectory(prefix="ord-standalone-build-")
    tmp_out = Path(tmp_obj.name)
    err = _build_standalone_prototypes(site_dir, tmp_out)
    if err is not None:
        tmp_obj.cleanup()
        return None, err
    _STANDALONE_BUILD_CACHE[resolved] = (tmp_obj, tmp_out)
    return tmp_out, None


def _compare_standalone_prototypes(
    expected_dir: Path,
    proto_dir: Path,
    external_cdn_patterns: tuple[tuple[str, re.Pattern[str]], ...],
) -> list[str]:
    errors: list[str] = []
    for file_name in ("HowItWorks.html", "TryIt.html"):
        expected_path = expected_dir / file_name
        committed_path = proto_dir / file_name
        if not expected_path.is_file():
            errors.append(f"site/build.mjs: did not emit standalone {file_name}")
            continue
        if not committed_path.is_file():
            errors.append(f"docs/prototypes/{file_name}: missing generated standalone prototype")
            continue

        expected_text = expected_path.read_text(encoding="utf-8")
        committed_text = committed_path.read_text(encoding="utf-8")
        if committed_text != expected_text:
            errors.append(
                f"docs/prototypes/{file_name}: drifted from site/build.mjs standalone output (run `node site/build.mjs`)"
            )

        for line_no, line in enumerate(committed_text.splitlines(), start=1):
            for rule, pattern in external_cdn_patterns:
                if pattern.search(line):
                    errors.append(f"docs/prototypes/{file_name}:{line_no}: {rule}")
            for rule, pattern in SITE_HTML_CLUTTER_PATTERNS:
                if pattern.search(line):
                    errors.append(f"docs/prototypes/{file_name}:{line_no}: {rule}")
            if _REPO_BLOB_DOCS_INDEX_RE.search(line):
                errors.append(
                    f"docs/prototypes/{file_name}:{line_no}: raw docs/index.md URL found in repo-blob mode (use docs/README.md)"
                )

        if file_name == "TryIt.html":
            lower = committed_text.lower()
            if _FORBIDDEN_HOMEBREW_CODE_RE.search(committed_text):
                errors.append(
                    "docs/prototypes/TryIt.html: advertises copyable Homebrew commands for 0.1.0 preview"
                )
            if "homebrew" in lower and "numbered stable releases" not in lower:
                errors.append(
                    "docs/prototypes/TryIt.html: Homebrew mention must be scoped to numbered stable releases"
                )
            errors.extend(
                _validate_cli_v1_json_block(
                    _extract_element_text_by_id(committed_text, "cmd-json-output"),
                    "docs/prototypes/TryIt.html#cmd-json-output",
                )
            )
        elif file_name == "HowItWorks.html":
            proof_json_raw = _extract_element_text_by_id(committed_text, "wf-proof-json")
            if not proof_json_raw:
                errors.append(
                    "docs/prototypes/HowItWorks.html#wf-proof-json: missing pending placeholder"
                )
            else:
                if "Pending offline verification" not in proof_json_raw:
                    errors.append(
                        "docs/prototypes/HowItWorks.html#wf-proof-json: must show pending offline verification placeholder"
                    )
                compact = re.sub(r"\s+", "", proof_json_raw)
                if '"ok":true' in compact or '"accepted":true' in compact:
                    errors.append(
                        "docs/prototypes/HowItWorks.html#wf-proof-json: must not pre-render accepted verification JSON"
                    )
    return errors


def audit_standalone_prototypes(
    site_dir: Path = SITE_DIR,
    prototype_dir: Path | None = None,
    external_cdn_patterns: tuple[tuple[str, re.Pattern[str]], ...] = SITE_EXTERNAL_CDN_PATTERNS,
) -> list[str]:
    """Verify docs/prototypes/HowItWorks.html and TryIt.html match site/build.mjs output."""
    proto_dir = prototype_dir if prototype_dir is not None else (site_dir.parent / "docs" / "prototypes")
    if not proto_dir.is_dir():
        if site_dir.resolve() == SITE_DIR.resolve():
            return ["missing docs/prototypes directory for standalone prototype check"]
        return []

    build_mjs = site_dir / "build.mjs"
    if not build_mjs.is_file():
        return ["site/build.mjs: missing build script"]

    if site_dir.resolve() == SITE_DIR.resolve():
        cached_out, err = _get_cached_standalone_build_dir(site_dir)
        if err is not None or cached_out is None:
            return [err or "site/build.mjs standalone build failed"]
        return _compare_standalone_prototypes(cached_out, proto_dir, external_cdn_patterns)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_out = Path(tmpdir)
        err = _build_standalone_prototypes(site_dir, tmp_out)
        if err is not None:
            return [err]
        return _compare_standalone_prototypes(tmp_out, proto_dir, external_cdn_patterns)


def audit_site_assets(
    site_dir: Path = SITE_DIR,
    tokens_path: Path = TOKENS_CSS,
    external_cdn_patterns: tuple[tuple[str, re.Pattern[str]], ...] = SITE_EXTERNAL_CDN_PATTERNS,
    prototype_dir: Path | None = None,
    repo_root: Path | None = None,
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

    resolved_repo_root = (
        repo_root
        if repo_root is not None
        else (site_dir.parent if (site_dir.parent / "crates").is_dir() else REPO_ROOT)
    )
    cli_contract_report = _run_site_cli_contract_audit(site_dir, repo_root=resolved_repo_root)
    for err in cli_contract_report.get("errors", []):  # type: ignore[union-attr]
        errors.append(f"{err['file']}:{err['line']}: {err['error']}")

    errors.extend(
        audit_standalone_prototypes(
            site_dir=site_dir,
            prototype_dir=prototype_dir,
            external_cdn_patterns=external_cdn_patterns,
        )
    )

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
    site_dir: Path = SITE_DIR,
    tokens_path: Path = TOKENS_CSS,
    prototype_dir: Path | None = None,
    repo_root: Path | None = None,
    emit_json: bool = False,
    external_cdn_patterns: tuple[tuple[str, re.Pattern[str]], ...] = SITE_EXTERNAL_CDN_PATTERNS,
    audit_fn=audit_site_assets,
) -> int:
    """Run the fast site-only asset audit CLI path and return process exit code."""
    import json
    import sys

    if audit_fn is audit_site_assets:
        report = audit_fn(
            site_dir=site_dir,
            tokens_path=tokens_path,
            external_cdn_patterns=external_cdn_patterns,
            prototype_dir=prototype_dir,
            repo_root=repo_root,
        )
    else:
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


def main() -> int:
    import sys

    report = audit_site_assets()
    if report["passed"]:
        print(f"PROTOTYPE SITE AUDIT: PASS ({report['files_checked']} site source files + standalone prototypes)")
        return 0
    for err in report["errors"]:
        print(f"  FAIL: {err}", file=sys.stderr)
    print(f"PROTOTYPE SITE AUDIT FAILED: {report['error_count']} error(s)", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
