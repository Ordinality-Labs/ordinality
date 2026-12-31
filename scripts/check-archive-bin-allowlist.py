#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_archive_bin_allowlist."""

from __future__ import annotations

import sys

try:
    from scripts.check_archive_bin_allowlist import main
except ModuleNotFoundError:
    from check_archive_bin_allowlist import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
