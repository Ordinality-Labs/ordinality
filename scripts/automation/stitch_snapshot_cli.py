"""CLI argument parsing for `scripts/automation/stitch_snapshot.py`."""

from __future__ import annotations

TYPE_CHECKING = False
if TYPE_CHECKING:
    import os
    from collections.abc import Callable
    from typing import Any


class _ParsedArgs:
    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


def fast_parse_args(
    argv: list[str], *, default_repo_root: Callable[[], str | os.PathLike[str]]
) -> _ParsedArgs | None:
    if not argv or any(tok in ("-h", "--help", "--") for tok in argv):
        return None
    cmd, rest = argv[0], argv[1:]
    specs: dict[str, tuple[dict[str, Any], dict[str, tuple[str, Any]], dict[str, str], str | None]] = {
        "check": (
            {"command": "check", "repo_root": default_repo_root()},
            {"--repo-root": ("repo_root", str)},
            {},
            None,
        ),
        "workspace-map": (
            {"command": "workspace-map", "repo_root": default_repo_root(), "compact": False},
            {"--repo-root": ("repo_root", str)},
            {"--compact": "compact"},
            None,
        ),
        "build": (
            {
                "command": "build",
                "repo_root": default_repo_root(),
                "spannercg_json": None,
                "ord_bin": None,
                "allow_dirty": False,
                "allow_missing_spannercg": False,
                "compact": False,
                "skip_doc_drift_check": False,
                "recent_commits": None,
                "output": None,
            },
            {
                "--repo-root": ("repo_root", str),
                "--spannercg-json": ("spannercg_json", str),
                "--ord-bin": ("ord_bin", str),
                "--recent-commits": ("recent_commits", int),
                "--output": ("output", str),
            },
            {
                "--allow-dirty": "allow_dirty",
                "--allow-missing-spannercg": "allow_missing_spannercg",
                "--compact": "compact",
                "--skip-doc-drift-check": "skip_doc_drift_check",
            },
            None,
        ),
        "validate": (
            {
                "command": "validate",
                "snapshot": None,
                "repo_root": None,
                "allow_dirty": False,
                "allow_missing_spannercg": False,
            },
            {"--repo-root": ("repo_root", str)},
            {
                "--allow-dirty": "allow_dirty",
                "--allow-missing-spannercg": "allow_missing_spannercg",
            },
            "snapshot",
        ),
    }
    if cmd not in specs:
        return None
    ns, val_flags, bool_flags, pos_key = specs[cmd]
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if tok in bool_flags:
            ns[bool_flags[tok]], idx = True, idx + 1
        elif ("=" in tok and tok.startswith("--")) or tok in val_flags:
            if "=" in tok and tok.startswith("--"):
                flag, raw_val, step = *tok.split("=", 1), 1
            else:
                if idx + 1 >= len(rest):
                    return None
                flag, raw_val, step = tok, rest[idx + 1], 2
            if flag not in val_flags:
                return None
            dest, conv = val_flags[flag]
            try:
                ns[dest] = conv(raw_val)
            except ValueError:
                return None
            idx += step
        elif not tok.startswith("-") and pos_key is not None and ns[pos_key] is None:
            ns[pos_key], idx = tok, idx + 1
        else:
            return None
    return None if pos_key is not None and ns[pos_key] is None else _ParsedArgs(**ns)


def parse_args_argparse(
    argv: list[str] | None, *, default_repo_root: Callable[[], str | os.PathLike[str]]
) -> Any:
    import argparse
    from pathlib import Path

    default_root = Path(default_repo_root())
    parser = argparse.ArgumentParser(
        description="Build and validate Ordinality Stitch context snapshots and check doc drift."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    check_cmd = subparsers.add_parser(
        "check", help="Run offline context-doc drift and snapshot contract checks."
    )
    check_cmd.add_argument("--repo-root", type=Path, default=default_root)
    ws_map_cmd = subparsers.add_parser(
        "workspace-map",
        help="Emit workspace member names, crate paths, and local path dependencies as JSON offline.",
    )
    ws_map_cmd.add_argument("--repo-root", type=Path, default=default_root)
    ws_map_cmd.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON with no extra whitespace.",
    )
    build_cmd = subparsers.add_parser(
        "build", help="Build and validate an ordinality.stitch.snapshot.v1 JSON payload."
    )
    build_cmd.add_argument("--repo-root", type=Path, default=default_root)
    build_cmd.add_argument(
        "--spannercg-json",
        type=Path,
        default=None,
        help="Path to a JSON file containing the spannercg status block.",
    )
    build_cmd.add_argument(
        "--ord-bin",
        type=str,
        default=None,
        help="Path to the ord binary to invoke for version/status JSON.",
    )
    build_cmd.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Allow building a snapshot from a dirty working tree.",
    )
    build_cmd.add_argument(
        "--allow-missing-spannercg",
        action="store_true",
        help="Allow omitting the spannercg status block (for local debugging only).",
    )
    build_cmd.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON with no extra whitespace, summarize crates by count/sha256, prune empty optional status/git fields, cap git.recent_commits to 5 entries, and omit directory index sample lists.",
    )
    build_cmd.add_argument(
        "--skip-doc-drift-check",
        action="store_true",
        help="Skip context doc-drift checks during snapshot build (when preflight already ran).",
    )
    build_cmd.add_argument(
        "--recent-commits",
        type=int,
        default=None,
        help="Maximum number of recent commits to include in git.recent_commits (default: 5 with --compact, 20 otherwise).",
    )
    build_cmd.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write JSON output to this path instead of stdout.",
    )
    validate_cmd = subparsers.add_parser(
        "validate", help="Validate an existing ordinality.stitch.snapshot.v1 JSON file."
    )
    validate_cmd.add_argument("snapshot", type=Path)
    validate_cmd.add_argument("--repo-root", type=Path, default=None)
    validate_cmd.add_argument("--allow-dirty", action="store_true")
    validate_cmd.add_argument("--allow-missing-spannercg", action="store_true")
    return parser.parse_args(argv)


def report_errors(errors: list[str], ok_message: str) -> int:
    import sys

    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return 1
    print(ok_message)
    return 0


def run_cli(
    argv: list[str] | None,
    *,
    default_repo_root: Callable[[], str | os.PathLike[str]],
    run_offline_check: Callable[..., list[str]],
    import_workspace_map: Callable[[], Any],
    parse_workspace_crates: Callable[[Any], list[str]],
    build_snapshot: Callable[..., dict[str, Any]],
    validate_snapshot: Callable[..., list[str]],
) -> int:
    import os
    import sys

    raw_argv = sys.argv[1:] if argv is None else list(argv)
    args = fast_parse_args(raw_argv, default_repo_root=default_repo_root) or parse_args_argparse(
        raw_argv, default_repo_root=default_repo_root
    )
    if args.command == "check":
        warnings: list[str] = []
        errors = run_offline_check(os.path.realpath(os.fspath(args.repo_root)), warnings=warnings)
        prefix = "::warning::" if os.environ.get("GITHUB_ACTIONS") == "true" else "warning: "
        for warn in warnings:
            print(f"{prefix}{warn}", file=sys.stderr)
        return report_errors(errors, "OK: workspace crates, context docs, and snapshot schema checks passed.")
    if args.command == "workspace-map":
        from pathlib import Path

        return import_workspace_map().run_workspace_map_cli(
            Path(args.repo_root).resolve(), compact=args.compact, parse_crates_fn=parse_workspace_crates
        )
    if args.command == "build":
        try:
            payload = build_snapshot(
                os.path.realpath(os.fspath(args.repo_root)),
                spannercg_json=args.spannercg_json,
                ord_bin=args.ord_bin,
                require_clean=not args.allow_dirty,
                require_spannercg=not args.allow_missing_spannercg,
                compact=args.compact,
                recent_commits=args.recent_commits,
                check_doc_drift=not args.skip_doc_drift_check,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        import json

        rendered = (
            json.dumps(payload, separators=(",", ":")) if args.compact else json.dumps(payload, indent=2)
        ) + "\n"
        if args.output is not None:
            with open(os.fspath(args.output), "w", encoding="utf-8") as fh:
                fh.write(rendered)
        else:
            sys.stdout.write(rendered)
        return 0
    if args.command == "validate":
        import json

        with open(os.fspath(args.snapshot), encoding="utf-8") as fh:
            payload = json.load(fh)
        repo_root = os.path.realpath(os.fspath(args.repo_root)) if args.repo_root is not None else None
        errors = validate_snapshot(
            payload,
            repo_root=repo_root,
            require_clean=not args.allow_dirty,
            require_spannercg=not args.allow_missing_spannercg,
        )
        return report_errors(errors, "OK: snapshot payload is valid.")
    return 2
