#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_windows_pe_imports."""

from __future__ import annotations

import sys

try:
    from scripts.check_windows_pe_imports import main
except ModuleNotFoundError:
    from check_windows_pe_imports import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
