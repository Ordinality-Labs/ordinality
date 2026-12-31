#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.partition_nextest_archive."""

from __future__ import annotations

import sys

try:
    from scripts.partition_nextest_archive import main
except ModuleNotFoundError:
    from partition_nextest_archive import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
