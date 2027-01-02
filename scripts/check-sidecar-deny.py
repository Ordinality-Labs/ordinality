#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_sidecar_deny."""

from __future__ import annotations

try:
    from scripts.check_sidecar_deny import main
except ModuleNotFoundError:
    from check_sidecar_deny import main


if __name__ == "__main__":
    raise SystemExit(main())
