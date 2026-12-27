#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_unused_cargo_deps."""

from __future__ import annotations

import sys

try:
    from scripts.check_unused_cargo_deps import main
except ModuleNotFoundError:
    from check_unused_cargo_deps import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
