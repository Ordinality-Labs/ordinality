#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_feature_parity."""

from __future__ import annotations

import sys

try:
    from scripts.check_feature_parity import main
except ModuleNotFoundError:
    from check_feature_parity import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
