#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_workspace_manifests."""

from __future__ import annotations

import sys

try:
    from scripts.check_workspace_manifests import main
except ModuleNotFoundError:
    from check_workspace_manifests import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
