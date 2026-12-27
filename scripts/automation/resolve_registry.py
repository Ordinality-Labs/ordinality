#!/usr/bin/env python3
"""Resolve only independent additions to the server-core registry in jj's @."""

import json
import re
import subprocess
import sys
from pathlib import Path

from installed_tool import installed_tool


REGISTRY = "crates/pqvcs-server-proofs/src/lib.rs"
HEADER_END = "#![warn(missing_docs, missing_debug_implementations, unreachable_pub)]\n\n"
MODULE = re.compile(
    r"(?:#\[(?:cfg\(test\)|cfg_attr\(not\(test\), allow\(dead_code\)\)|rustfmt::skip)\]\n)?(?:(?:pub(?:\(crate\))? )?mod |pub use [a-z][a-z0-9_]*::)([a-z][a-z0-9_]*);\n"
)
IDENT = r"[a-zA-Z_][a-zA-Z0-9_]*"
NAME = rf"{IDENT}(?: as {IDENT})?"
EXPORT = re.compile(
    rf"\n?pub use ([a-z][a-z0-9_]*)::({NAME}|\{{\s*{NAME}(?:,\s*{NAME})*,?\s*\}});\n"
)


def require(condition):
    if not condition:
        raise ValueError("not a disjoint module addition; resolve manually")


def parse(source):
    header, marker, body = source.partition(HEADER_END)
    require(marker and source.count(marker) == 1)
    modules, exports = {}, {}
    names = set()
    while match := MODULE.match(body):
        name = match[1]
        require(name not in names)
        names.add(name)
        modules[name] = match[0]
        body = body[match.end():]
    uses = [v for v in modules.values() if v.startswith("pub use ")]
    mods = [k for k, v in modules.items() if not v.startswith("pub use ")]
    require(
        modules
        and (
            list(modules) == sorted(modules)
            or (
                uses == sorted(uses)
                and mods == sorted(mods)
                and list(modules.values())[: len(uses)] == uses
            )
        )
    )
    while body:
        match = EXPORT.match(body)
        require(match and match[1] in modules and match[1] not in exports)
        for symbol in match[2].strip("{}").split(","):
            if symbol.strip():
                name = symbol.split()[-1]
                require(name not in names)
                names.add(name)
        exports[match[1]] = match[0]
        body = body[match.end():]
    return header + marker, modules, exports


def merge(base, left, right):
    header, modules, exports = parse(base)
    combined = modules.copy()
    # Keep the existing (not fully alphabetical) re-export order. Each
    # insertion belongs immediately before its next unchanged base block.
    before = {key: [] for key in [*exports, None]}
    for side in (left, right):
        prefix, mods, uses = parse(side)
        require(prefix == header)
        for original, candidate in ((modules, mods), (exports, uses)):
            require([(k, v) for k, v in candidate.items() if k in original] == list(original.items()))
        added = mods.keys() - modules.keys()
        require(added and added.isdisjoint(combined))
        require(uses.keys() - exports.keys() <= added)
        for name in added:
            require(mods[name].startswith("pub mod "))
            combined[name] = mods[name]
        pending = []
        for key, block in uses.items():
            if key in exports:
                before[key].extend(pending)
                pending = []
            else:
                pending.append(block)
        before[None].extend(pending)
    result = header + "".join(combined[k] for k in sorted(combined))
    result += "".join("".join(before[k]) + exports.get(k, "") for k in before)
    parse(result)  # Reject cross-side module, export and alias collisions.
    return result


def main():
    if len(sys.argv) == 1:
        args = [Path(__file__).resolve().as_posix(), "$base", "$left", "$right", "$output"]
        tool = {"program": Path(sys.executable).as_posix(), "merge-args": args}
        config = ", ".join(f"{key} = {json.dumps(value)}" for key, value in tool.items())
        return subprocess.run([
            installed_tool("jj"), "resolve", "--config", "merge-tools.registry={" + config + "}",
            "--tool", "registry", REGISTRY,
        ],
                              check=False).returncode
    if len(sys.argv) != 5:
        sys.exit("Run without arguments from the workspace root")
    # Only write jj's temporary output after all three complete inputs validate.
    inputs = [Path(p).read_bytes().decode("utf-8") for p in sys.argv[1:4]]
    Path(sys.argv[4]).write_bytes(merge(*inputs).encode("utf-8"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError) as error:
        sys.exit(str(error))
