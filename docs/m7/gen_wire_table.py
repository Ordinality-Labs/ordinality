#!/usr/bin/env python3
"""Generate or check the M7 candidate wire table."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

try:
    from docs.m7 import wire_table_data as data
except ModuleNotFoundError:
    import wire_table_data as data

ROOT = Path(__file__).resolve().parent
MD = ROOT / "candidate-wire-table.md"
JSON_OUT = ROOT / "candidate-wire-table.json"


def render_json() -> str:
    doc = {
        "schema": data.SCHEMA,
        "status": data.STATUS,
        "primitives": [{"symbol": x, "definition": y} for x, y in data.PRIMITIVES],
        "bounds": data.BOUNDS,
        "formats": data.FORMATS,
        "legacyPins": data.LEGACY_PINS,
        "requiredRefusalCases": data.REFUSAL_CASES,
    }
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def render_md() -> str:
    out = []
    out.append("# M7 candidate wire table\n")
    out.append(f"**Schema:** `{data.SCHEMA}`\n\n**Status:** {data.STATUS}.\n")
    out.append("This table is separate from the M4 approved wire table. It fixes candidate bytes for M7 specification vectors only; it does not mutate any M4/M5/M6 wire contract.\n")
    out.append("## 1. Primitive encodings\n")
    out.append("| Primitive | Definition |\n| --- | --- |")
    for symbol, definition in data.PRIMITIVES:
        out.append(f"| `{symbol}` | {definition} |")
    out.append("\n## 2. Bounds\n")
    out.append("| Bound | Value |\n| --- | ---: |")
    for key, value in sorted(data.BOUNDS.items()):
        out.append(f"| `{key}` | {value} |")
    out.append("\n## 3. Candidate formats\n")
    for fmt in data.FORMATS:
        out.append(f"### `{fmt['id']}`\n")
        out.append(fmt["purpose"] + ".\n")
        out.append("| Field | Encoding | Rule |\n| --- | --- | --- |")
        for field, encoding, rule in fmt["layout"]:
            out.append(f"| `{field}` | `{encoding}` | {rule} |")
        if "package" in fmt:
            out.append(f"\n**Package:** {fmt['package']}.\n")
        if "kinds" in fmt:
            out.append("\n| Evidence kind | Meaning |\n| ---: | --- |")
            for key, value in sorted((int(k), v) for k, v in fmt["kinds"].items()):
                out.append(f"| {key} | `{value}` |")
        for title in ("rules", "digestRules"):
            if title in fmt:
                out.append("\nRules:\n")
                for rule in fmt[title]:
                    out.append(f"- {rule}")
        out.append("")
    out.append("## 4. Legacy pins\n")
    for pin in data.LEGACY_PINS:
        out.append(f"- `{pin}`")
    out.append("\n## 5. Required refusal coverage\n")
    for case in data.REFUSAL_CASES:
        out.append(f"- {case}")
    out.append("")
    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="fail if generated outputs are stale")
    args = parser.parse_args()
    outputs = {MD: render_md(), JSON_OUT: render_json()}
    stale = []
    for path, wanted in outputs.items():
        if args.check:
            if not path.exists() or path.read_text() != wanted:
                stale.append(path.name)
        else:
            path.write_text(wanted)
    if stale:
        print("stale generated M7 wire table: " + ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
