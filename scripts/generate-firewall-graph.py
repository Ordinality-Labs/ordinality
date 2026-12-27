#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.generate_firewall_graph."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

try:
    from scripts.generate_firewall_graph import main
except ModuleNotFoundError:

    def main(argv: list[str] | None = None) -> int:
        args = sys.argv[1:] if argv is None else argv
        repo_root = Path(__file__).resolve().parents[1]
        env = os.environ.copy()
        existing = env.get("PYTHONPATH")
        env["PYTHONPATH"] = (
            f"{repo_root}{os.pathsep}{existing}" if existing else str(repo_root)
        )
        proc = subprocess.run(
            [sys.executable, "-m", "scripts.generate_firewall_graph", *args],
            env=env,
            check=False,
        )
        return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
