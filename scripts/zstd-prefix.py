#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.zstd_prefix."""

from __future__ import annotations

try:
    from scripts.zstd_prefix import main
except ModuleNotFoundError:
    from zstd_prefix import main


if __name__ == "__main__":
    raise SystemExit(main())
