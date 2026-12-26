#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_ord_binary_budget."""

from __future__ import annotations

import sys

try:
    from scripts.check_ord_binary_budget import main
except ModuleNotFoundError:
    from check_ord_binary_budget import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
