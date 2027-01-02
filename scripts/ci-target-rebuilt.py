#!/usr/bin/env python3
"""Exit 0 if any Cargo target artifact under --target has mtime >= marker build_start, else 1."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="Cargo target directory")
    parser.add_argument("--marker", required=True, help="Path to prune-target-cache marker JSON")
    args = parser.parse_args(argv)

    marker = json.loads(Path(args.marker).read_text(encoding="utf-8"))
    build_start = float(marker["build_start"])
    target = Path(args.target)
    profile_dirs: list[Path] = []
    if target.is_dir():
        for child in target.iterdir():
            if not child.is_dir():
                continue
            if any((child / sub).is_dir() for sub in ("deps", "build", ".fingerprint")):
                profile_dirs.append(child)
            else:
                for grandchild in child.iterdir():
                    if grandchild.is_dir() and any(
                        (grandchild / sub).is_dir() for sub in ("deps", "build", ".fingerprint")
                    ):
                        profile_dirs.append(grandchild)

    for profile_dir in profile_dirs:
        for sub in ("deps", "build", ".fingerprint"):
            sub_path = profile_dir / sub
            if not sub_path.is_dir():
                continue
            for root, _, files in os.walk(sub_path):
                for fname in files:
                    try:
                        if os.stat(os.path.join(root, fname)).st_mtime >= build_start:
                            return 0
                    except OSError:
                        continue
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
