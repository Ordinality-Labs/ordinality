#!/usr/bin/env python3
"""Compatibility shim for scripts/check_manifest_guards.py."""

from __future__ import annotations

try:
    from scripts.check_manifest_guards import main
except ImportError:
    from check_manifest_guards import main

if __name__ == "__main__":
    raise SystemExit(main())
