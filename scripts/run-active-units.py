#!/usr/bin/env python3
"""Run a Cargo command while optionally recording active units to CARGO_ACTIVE_UNITS_FILE.

When CARGO_ACTIVE_UNITS_FILE is set:
- `cargo clippy ...` is invoked with `--message-format=json-render-diagnostics`
  and its JSON stdout is appended to CARGO_ACTIVE_UNITS_FILE.
- `cargo nextest run ...` is invoked via `cargo-nextest nextest run ...` with
  `CARGO` set to `scripts/cargo-tee-active-units.{sh,cmd}` so nextest's
  build-artifact messages are teed to CARGO_ACTIVE_UNITS_FILE.
When CARGO_ACTIVE_UNITS_FILE is unset/empty, the command runs unchanged.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _resolve_real_cargo(tee_wrapper: Path) -> str:
    for env_key in ("ORD_REAL_CARGO", "CARGO"):
        candidate = os.environ.get(env_key, "").strip()
        if candidate and Path(candidate).resolve() != tee_wrapper.resolve():
            return candidate
    found = shutil.which("cargo")
    if not found:
        raise SystemExit("run-active-units.py: unable to locate `cargo` on PATH")
    return found


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        print("usage: run-active-units.py -- <cargo command...>", file=sys.stderr)
        return 2

    active_units = os.environ.get("CARGO_ACTIVE_UNITS_FILE", "").strip()
    if not active_units or args[0] != "cargo" or len(args) < 2:
        return subprocess.run(args, check=False).returncode

    subcmd = args[1]
    if subcmd == "clippy":
        cmd = list(args)
        if not any(a.startswith("--message-format") for a in cmd):
            insert_at = cmd.index("--") if "--" in cmd else len(cmd)
            cmd.insert(insert_at, "--message-format=json-render-diagnostics")
        with Path(active_units).open("ab") as out:
            return subprocess.run(cmd, stdout=out, check=False).returncode

    if subcmd == "nextest":
        wrapper_name = "cargo-tee-active-units.cmd" if os.name == "nt" else "cargo-tee-active-units.sh"
        tee_wrapper = ROOT / "scripts" / wrapper_name
        env = os.environ.copy()
        env["CARGO"] = str(tee_wrapper)
        env["ORD_REAL_CARGO"] = _resolve_real_cargo(tee_wrapper)
        env["ORD_ACTIVE_UNITS_FILE"] = active_units
        cmd = ["cargo-nextest", *args[1:]]
        return subprocess.run(cmd, env=env, check=False).returncode

    return subprocess.run(args, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
