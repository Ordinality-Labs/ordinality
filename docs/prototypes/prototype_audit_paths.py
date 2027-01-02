#!/usr/bin/env python3
"""Root-path resolution and fast-path dispatch for `docs/prototypes/prototype_audit.py`."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import sys

TOOL_ROOT = Path(__file__).resolve().parents[2]


def _ensure_tool_root_importable() -> None:
    tool_str = str(TOOL_ROOT)
    if tool_str not in sys.path:
        sys.path[:0] = [tool_str]


try:
    from scripts.audit_root import add_root_arguments, extract_root_arg, resolve_audit_root
except ModuleNotFoundError:
    _ensure_tool_root_importable()
    from scripts.audit_root import add_root_arguments, extract_root_arg, resolve_audit_root

_CLI_COMMAND_DIR_RELS: tuple[tuple[str, ...], ...] = (
    ("crates", "pqvcs-cli", "src", "commands"),
    ("crates", "pqvcs-cli-agent", "src", "commands"),
    ("crates", "pqvcs-cli-engine", "src", "commands"),
    ("crates", "pqvcs-cli-hosted", "src"),
    ("crates", "pqvcs-cli-inspect", "src", "commands"),
    ("crates", "pqvcs-cli-mutate", "src", "commands"),
    ("crates", "pqvcs-cli-proof", "src", "commands"),
    ("crates", "pqvcs-cli-rehearse", "src", "commands"),
    ("crates", "pqvcs-cli-runtime", "src", "commands"),
)


@dataclass(frozen=True)
class PrototypeRepoPaths:
    repo_root: Path
    prototype_dir: Path
    cli_rs: Path
    cli_command_dirs: tuple[Path, ...]
    firewall_rs: Path
    readme_md: Path
    site_dir: Path
    tokens_css: Path
    site_css: Path
    dag_assets_rs: Path
    dag_html_rs: Path
    rehearse_styles_rs: Path
    rehearse_views_rs: Path
    rehearse_core_rs: Path
    rehearse_html_rs: Path
    op_styles_rs: Path
    op_script_rs: Path
    op_html_rs: Path
    shared_styles_rs: Path
    shared_script_rs: Path
    shared_html_rs: Path


def build_prototype_repo_paths(repo_root: Path) -> PrototypeRepoPaths:
    """Derive all audited prototype, CLI, site, and HTML viewer paths from `repo_root`."""
    root = repo_root.resolve()
    proto_dir = root / "docs" / "prototypes"
    site_dir = root / "site"
    inspect_cmds = root / "crates" / "pqvcs-cli-inspect" / "src" / "commands"
    rehearse_dir = root / "crates" / "pqvcs-cli-rehearse" / "src" / "rehearse"
    shared_dir = root / "crates" / "pqvcs-cli-core" / "src"
    return PrototypeRepoPaths(
        repo_root=root,
        prototype_dir=proto_dir,
        cli_rs=root / "crates" / "pqvcs-cli" / "src" / "cli.rs",
        cli_command_dirs=tuple(root.joinpath(*parts) for parts in _CLI_COMMAND_DIR_RELS),
        firewall_rs=root / "crates" / "pqvcs-build-firewall" / "src" / "firewall.rs",
        readme_md=root / "README.md",
        site_dir=site_dir,
        tokens_css=proto_dir / "tokens.css",
        site_css=site_dir / "site.css",
        dag_assets_rs=inspect_cmds / "log_export_html" / "assets.rs",
        dag_html_rs=inspect_cmds / "log_export_html.rs",
        rehearse_styles_rs=rehearse_dir / "html_export" / "styles.rs",
        rehearse_views_rs=rehearse_dir / "html_export" / "script_views.rs",
        rehearse_core_rs=rehearse_dir / "html_export" / "script_core.rs",
        rehearse_html_rs=rehearse_dir / "html_export.rs",
        op_styles_rs=inspect_cmds / "op_export_html" / "styles.rs",
        op_script_rs=inspect_cmds / "op_export_html" / "script.rs",
        op_html_rs=inspect_cmds / "op_export_html.rs",
        shared_styles_rs=shared_dir / "html_viewer" / "styles.rs",
        shared_script_rs=shared_dir / "html_viewer" / "script.rs",
        shared_html_rs=shared_dir / "html_viewer.rs",
    )


def run_fast_path_if_requested(argv: Sequence[str], default_root: Path = TOOL_ROOT) -> int | None:
    """Handle `--cli-only`, `--readme-anchors-only`, and `--site-only` before heavy imports."""
    is_cli_only = "--cli-only" in argv and "--exec-ord-bin" not in argv
    is_readme_only = "--readme-anchors-only" in argv
    is_site_only = "--site-only" in argv
    if not (is_cli_only or is_readme_only or is_site_only):
        return None
    try:
        repo_root = extract_root_arg(argv, default_root)
    except ValueError as exc:
        print(f"AUDIT FAILED: {exc}", file=sys.stderr)
        return 2
    paths = build_prototype_repo_paths(repo_root)
    emit_json = "--json" in argv
    if is_cli_only:
        try:
            from prototype_cli_coverage import run_cli_only_audit  # type: ignore[import-not-found]
        except ModuleNotFoundError:
            from docs.prototypes.prototype_cli_coverage import run_cli_only_audit
        return run_cli_only_audit(
            paths.prototype_dir, paths.cli_rs, paths.cli_command_dirs, emit_json=emit_json
        )
    if is_readme_only:
        try:
            from prototype_docs_audit import audit_readme_anchors  # type: ignore[import-not-found]
        except ModuleNotFoundError:
            from docs.prototypes.prototype_docs_audit import audit_readme_anchors
        report = audit_readme_anchors(paths.prototype_dir, paths.readme_md)
        if emit_json:
            print(json.dumps(report, indent=2))
            return 0 if report["passed"] else 1
        print(f"README ANCHORS: checked={report['checked_anchor_count']}, errors={report['error_count']}")
        for err in report["errors"]:
            print(f"  FAIL: {err['file']}:{err['line']}: {err['error']}", file=sys.stderr)
        if not report["passed"]:
            print(f"AUDIT FAILED: Prototype README anchor audit failed: {report['error_count']} error(s)", file=sys.stderr)
            return 1
        return 0
    try:
        from prototype_site_audit import run_site_only_audit  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        from docs.prototypes.prototype_site_audit import run_site_only_audit
    return run_site_only_audit(
        site_dir=paths.site_dir,
        tokens_path=paths.tokens_css,
        prototype_dir=paths.prototype_dir,
        repo_root=paths.repo_root,
        emit_json=emit_json,
    )


__all__ = [
    "PrototypeRepoPaths",
    "TOOL_ROOT",
    "add_root_arguments",
    "build_prototype_repo_paths",
    "extract_root_arg",
    "resolve_audit_root",
    "run_fast_path_if_requested",
]
