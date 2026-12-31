#!/usr/bin/env python3
"""Cargo wrapper helper that tees `cargo test` JSON stdout to ORD_ACTIVE_UNITS_FILE.

Used on Windows via `scripts/cargo-tee-active-units.cmd` (and directly testable
on any platform) when `cargo-nextest nextest archive` runs with active-unit
recording enabled.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def _extract_cargo_subcommand(args: list[str]) -> str | None:
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg == "--":
            return None
        if arg in ("--color", "-C", "--config", "-Z"):
            skip_next = True
            continue
        if arg.startswith(("+", "-")):
            continue
        return arg
    return None


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    real_cargo = os.environ.get("ORD_REAL_CARGO", "").strip()
    if not real_cargo:
        sys.stderr.write("cargo_tee_active_units.py: ORD_REAL_CARGO is not set\n")
        return 2

    active_units_file = os.environ.get("ORD_ACTIVE_UNITS_FILE", "").strip()
    if _extract_cargo_subcommand(args) != "test" or not active_units_file:
        return subprocess.call([real_cargo, *args])

    out_path = Path(active_units_file)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    proc = subprocess.Popen([real_cargo, *args], stdout=subprocess.PIPE)
    assert proc.stdout is not None
    stdout_closed = False
    try:
        with out_path.open("ab") as sink:
            for line in proc.stdout:
                sink.write(line)
                if not stdout_closed:
                    try:
                        sys.stdout.buffer.write(line)
                        sys.stdout.buffer.flush()
                    except BrokenPipeError:
                        stdout_closed = True
    finally:
        proc.stdout.close()

    return proc.wait()


if __name__ == "__main__":
    raise SystemExit(main())
