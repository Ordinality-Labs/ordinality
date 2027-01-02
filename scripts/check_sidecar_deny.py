#!/usr/bin/env python3
"""Cross-platform cargo-deny runner for standalone Rust sidecars.

Evaluates one or all standalone sidecar workspaces (`sidecars/sentry-telemetry`,
`sidecars/ord-tui`, `sidecars/ord-mcp`) with `cargo deny --locked --all-features check`,
using each sidecar's narrowly scoped `deny.toml` when present or the repository root
`deny.toml` otherwise. Includes 3-attempt retry logic matching `scripts/check_sh/helpers.sh`.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import io
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TextIO

CARGO_DENY_PINNED_VERSION = "0.22.3"
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_RETRY_DELAY_BASE = 5.0

SIDECAR_NAMES: tuple[str, ...] = (
    "sentry-telemetry",
    "ord-tui",
    "ord-mcp",
)


def repo_root_from_script() -> Path:
    return Path(__file__).resolve().parent.parent


def normalize_sidecar_name(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/").strip("/")
    if cleaned.startswith("sidecars/"):
        cleaned = cleaned[len("sidecars/") :]
    if cleaned not in SIDECAR_NAMES:
        valid = ", ".join(SIDECAR_NAMES)
        raise ValueError(f"Unknown sidecar {raw!r}; expected one of: {valid}")
    return cleaned


def resolve_sidecar_manifest(repo_root: Path, sidecar: str) -> Path:
    return repo_root / "sidecars" / sidecar / "Cargo.toml"


def resolve_sidecar_config(repo_root: Path, sidecar: str) -> Path:
    sidecar_policy = repo_root / "sidecars" / sidecar / "deny.toml"
    if sidecar_policy.is_file():
        return sidecar_policy
    return repo_root / "deny.toml"


def build_cargo_deny_command(
    repo_root: Path,
    sidecar: str,
    *,
    offline: bool = False,
) -> list[str]:
    manifest = resolve_sidecar_manifest(repo_root, sidecar)
    config = resolve_sidecar_config(repo_root, sidecar)
    cmd = [
        "cargo",
        "deny",
        "--manifest-path",
        str(manifest),
        "--config",
        str(config),
        "--locked",
        "--all-features",
    ]
    if offline:
        cmd.append("--offline")
    cmd.append("check")
    return cmd


def missing_cargo_deny_message() -> str:
    return (
        "FAILED: cargo-deny is required for sidecar dependency policy checks "
        "but was not found on PATH.\n"
        "Install the pinned version with:\n"
        f"  cargo install --locked cargo-deny --version {CARGO_DENY_PINNED_VERSION}\n"
    )


def run_sidecar_deny(
    repo_root: Path,
    sidecar: str,
    *,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    retry_delay_base: float = DEFAULT_RETRY_DELAY_BASE,
    offline: bool = False,
    runner: Callable[[list[str]], int] | None = None,
    sleeper: Callable[[float], None] = time.sleep,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    capture_output = stdout is not None or stderr is not None
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr

    manifest = resolve_sidecar_manifest(repo_root, sidecar)
    if not manifest.is_file():
        print(f"FAILED: sidecar manifest not found: {manifest}", file=err_stream)
        return 1

    config = resolve_sidecar_config(repo_root, sidecar)
    if not config.is_file():
        print(f"FAILED: cargo-deny policy file not found: {config}", file=err_stream)
        return 1

    cmd = build_cargo_deny_command(repo_root, sidecar, offline=offline)
    if runner is not None:
        exec_fn = runner
    elif capture_output:
        def _buffered_runner(command: list[str]) -> int:
            completed = subprocess.run(
                command,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if completed.stdout:
                out_stream.write(completed.stdout)
            if completed.stderr:
                err_stream.write(completed.stderr)
            return completed.returncode

        exec_fn = _buffered_runner
    else:
        exec_fn = _default_runner

    print(
        f"==> sidecar cargo deny ({sidecar}) [policy: {config.relative_to(repo_root).as_posix()}]",
        file=out_stream,
    )
    out_stream.flush()

    rc = 1
    for attempt in range(1, max_attempts + 1):
        rc = exec_fn(cmd)
        if rc == 0:
            return 0
        if attempt < max_attempts:
            delay = attempt * retry_delay_base
            delay_display = int(delay) if delay.is_integer() else delay
            print(
                f"sidecar cargo deny check ({sidecar}) failed "
                f"(attempt {attempt}/{max_attempts}, exit {rc}); "
                f"retrying in {delay_display} seconds...",
                file=err_stream,
            )
            sleeper(delay)

    print(f"FAILED: sidecar cargo deny ({sidecar}) exited {rc}", file=err_stream)
    return rc


def _default_runner(cmd: list[str]) -> int:
    completed = subprocess.run(cmd, check=False)
    return completed.returncode


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run cargo-deny dependency policy checks for standalone Rust sidecars."
    )
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "--all",
        action="store_true",
        help="Audit all standalone sidecars (sentry-telemetry, ord-tui, ord-mcp).",
    )
    target_group.add_argument(
        "--sidecar",
        action="append",
        dest="sidecars",
        metavar="NAME",
        help="Audit one or more named sidecars (sentry-telemetry, ord-tui, ord-mcp).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--max-attempts",
        type=int,
        default=DEFAULT_MAX_ATTEMPTS,
        help=f"Maximum retry attempts per sidecar (default: {DEFAULT_MAX_ATTEMPTS}).",
    )
    parser.add_argument(
        "--retry-delay-base",
        type=float,
        default=DEFAULT_RETRY_DELAY_BASE,
        help=(
            "Base retry delay in seconds multiplied by attempt number "
            f"(default: {int(DEFAULT_RETRY_DELAY_BASE)})."
        ),
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Pass --offline to cargo deny.",
    )
    return parser.parse_args(argv)


def main(
    argv: Sequence[str] | None = None,
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
    runner: Callable[[list[str]], int] | None = None,
    sleeper: Callable[[float], None] = time.sleep,
) -> int:
    args = parse_args(argv)
    if args.max_attempts < 1:
        print("FAILED: --max-attempts must be >= 1", file=sys.stderr)
        return 2
    if args.retry_delay_base < 0:
        print("FAILED: --retry-delay-base must be >= 0", file=sys.stderr)
        return 2

    repo_root = (args.repo_root or repo_root_from_script()).resolve()
    try:
        targets = (
            list(SIDECAR_NAMES)
            if args.all
            else [normalize_sidecar_name(name) for name in args.sidecars]
        )
    except ValueError as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        return 2

    if which_fn("cargo-deny") is None:
        sys.stderr.write(missing_cargo_deny_message())
        return 1

    if len(targets) <= 1:
        if not targets:
            return 0
        return run_sidecar_deny(
            repo_root,
            targets[0],
            max_attempts=args.max_attempts,
            retry_delay_base=args.retry_delay_base,
            offline=args.offline,
            runner=runner,
            sleeper=sleeper,
        )

    def _run_buffered(sidecar: str) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        rc = run_sidecar_deny(
            repo_root,
            sidecar,
            max_attempts=args.max_attempts,
            retry_delay_base=args.retry_delay_base,
            offline=args.offline,
            runner=runner,
            sleeper=sleeper,
            stdout=out_buf,
            stderr=err_buf,
        )
        return rc, out_buf.getvalue(), err_buf.getvalue()

    first_nonzero_rc = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as executor:
        futures = [(sidecar, executor.submit(_run_buffered, sidecar)) for sidecar in targets]
        for _sidecar, future in futures:
            rc, out_text, err_text = future.result()
            if out_text:
                sys.stdout.write(out_text)
                sys.stdout.flush()
            if err_text:
                sys.stderr.write(err_text)
                sys.stderr.flush()
            if rc != 0 and first_nonzero_rc == 0:
                first_nonzero_rc = rc
    return first_nonzero_rc


if __name__ == "__main__":
    raise SystemExit(main())
