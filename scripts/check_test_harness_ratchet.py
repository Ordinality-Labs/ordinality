"""Check the CLI Git export test pilot for nondeterministic test APIs."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

try:
    from scripts.rust_lexer import tokenize_rust
except ModuleNotFoundError:
    from rust_lexer import tokenize_rust

ROOT = Path(__file__).resolve().parents[1]
INTEGRATION = Path("crates/pqvcs-cli/tests/integration")
PILOT_FILES = (INTEGRATION / "cli_git_export.rs", INTEGRATION / "prop_git_export.rs")
PILOT_MODULES = INTEGRATION / "prop_git_export"
RULES = (
    (
        ("thread::sleep", "tokio::time::sleep"),
        "real-sleep",
        "Use a GitProbe handshake or advance a test clock.",
    ),
    (
        ("SystemTime::now", "Instant::now"),
        "wall-clock",
        "Use FixedClock or an explicit fixture timestamp; wait on a GitProbe event.",
    ),
    (
        ("env::set_var", "env::remove_var"),
        "global-env",
        "Use Command::env or Command::env_remove to configure the child.",
    ),
    (
        ("Command::new",),
        "raw-command",
        "Use a tracked helper such as GitProbe or the test-support command builders.",
    ),
)
FUNCTION_IMPORTS = {
    ("std", "thread", "sleep"): "thread::sleep",
    ("tokio", "time", "sleep"): "tokio::time::sleep",
    ("std", "env", "set_var"): "env::set_var",
    ("std", "env", "remove_var"): "env::remove_var",
}
ALLOW_COMMENT = re.compile(
    r"//[ \t]*test-harness-allow:[ \t]*(real-sleep|wall-clock)[ \t]+"
    r"(?:—|--)[ \t]+(\S.*)$"
)
ALLOW_MARKER = "test_harness_ratchet_comment_marker"


def _allowances(source: str) -> dict[tuple[int, str], int]:
    candidates = {}
    marked_lines = source.split("\n")
    for index, line in enumerate(marked_lines):
        match = ALLOW_COMMENT.search(line)
        if match:
            standalone = not line[: match.start()].strip()
            candidates[index + 1] = (index + 1 + standalone, match[1])
            marked_lines[index] = (
                line[: match.start()] + f"#[{ALLOW_MARKER}]" + line[match.start() :]
            )
    if not candidates:
        return {}
    # Only markers lexed as attributes came from actual comments, not strings or block comments.
    return {
        candidates[line]: 1
        for kind, text, line in tokenize_rust("\n".join(marked_lines))
        if kind == "ATTR" and text == ALLOW_MARKER and line in candidates
    }


def _function_imports(tokens: list[tuple[str, str, int]]) -> dict[str, list[int]]:
    values = [value for _, value, _ in tokens]
    imports: dict[str, list[int]] = {}

    def parse_tree(index: int, prefix: tuple[str, ...]) -> int:
        if index < len(values) and values[index] == "::":
            index += 1
        while index < len(values):
            kind, value, line = tokens[index]
            index += 1
            if value == "{":
                while index < len(values) and values[index] != "}":
                    index = parse_tree(index, prefix)
                    if index >= len(values) or values[index] != ",":
                        break
                    index += 1
                return index + 1 if index < len(values) and values[index] == "}" else index
            if kind != "IDENT":
                return index
            prefix += (value,)
            if index < len(values) and values[index] == "::":
                index += 1
                continue
            pattern = FUNCTION_IMPORTS.get(prefix)
            if pattern is not None:
                imports.setdefault(pattern, []).append(line)
            if index + 1 < len(values) and values[index] == "as":
                index += 2
            return index
        return index

    for index, value in enumerate(values):
        if value == "use":
            parse_tree(index + 1, ())
    return imports


def check_source(path: Path, source: str) -> list[str]:
    tokens = tokenize_rust(source)
    values = [value for _, value, _ in tokens]
    allowances = _allowances(source)
    imports = _function_imports(tokens)
    violations = []
    for patterns, rule, hint in RULES:
        for pattern in patterns:
            parts = [part for part in re.split(r"(::)", pattern) if part] + ["("]
            call_lines = [
                tokens[index][2]
                for index, value in enumerate(values)
                if value == parts[0] and values[index : index + len(parts)] == parts
            ]
            for line in sorted(call_lines + imports.get(pattern, [])):
                key = (line, rule)
                if allowances.pop(key, 0):
                    continue
                violations.append((line, f"{path.as_posix()}:{line}: {rule}: {pattern} is disallowed. {hint}"))
    return [message for _, message in sorted(violations)]


def iter_target_files(root: Path, paths: list[Path]) -> list[Path]:
    files = {root / path for path in PILOT_FILES}
    files.update((root / PILOT_MODULES).rglob("*.rs"))
    selected = [(root / path).resolve() for path in paths]
    return sorted(
        path
        for path in files
        if path.is_file()
        and (not selected or any(path == arg or arg in path.parents for arg in selected))
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root to scan.")
    parser.add_argument("paths", type=Path, nargs="*", help="Optional changed paths to scan.")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"repository root does not exist: {root}")
    files = iter_target_files(root, args.paths)
    violations = []
    for path in files:
        violations.extend(check_source(path.relative_to(root), path.read_text(encoding="utf-8")))
    if violations:
        for violation in violations:
            print(violation, file=sys.stderr)
        print(f"FAILED: {len(violations)} test harness violation(s) in {len(files)} Rust file(s).", file=sys.stderr)
        return 1
    print(f"ok: scanned {len(files)} Rust file(s) for test harness violations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
