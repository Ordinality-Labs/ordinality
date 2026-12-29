"""Contract tests ensuring testless Cargo [lib] and [[bin]] targets disable bench harnesses.

Cargo defaults `bench = true` on `[lib]` and `[[bin]]` targets even when
`test = false` is configured. Leaving `bench = true` causes `--all-targets`
invocations (`cargo check`, `cargo clippy`, `cargo test`, rust-analyzer) to
compile unused `(check-test)` benchmark harness units.
"""

from __future__ import annotations

import re
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CRATES_DIR = REPO_ROOT / "crates"

try:
    from scripts.automation import run_tests
except ModuleNotFoundError:
    import run_tests

_MOD_DECL_RE = re.compile(
    r"(?:^|[;{}])\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*;",
    flags=re.MULTILINE,
)
_TEST_ATTR_RE = re.compile(
    r"#\s*\[\s*(?:(?:core|std)::prelude::v\d+::)?test\s*\]"
)


def _strip_rust_comments_and_strings(source: str) -> str:
    """Replace Rust comments and string/char literals with spaces for attribute/mod scanning."""
    out: list[str] = []
    n = len(source)
    i = 0
    while i < n:
        ch = source[i]
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        raw_prefix = 0
        if ch == "r":
            raw_prefix = 1
        elif ch in ("b", "c") and i + 1 < n and source[i + 1] == "r":
            raw_prefix = 2
        if raw_prefix:
            j = i + raw_prefix
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                i = j + 1
                end_seq = '"' + ("#" * hashes)
                while i < n:
                    if source.startswith(end_seq, i):
                        i += len(end_seq)
                        break
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
                out.append(" ")
                continue
        if ch == '"' or (ch in ("b", "c") and i + 1 < n and source[i + 1] == '"'):
            i += 1 if ch == '"' else 2
            while i < n:
                c = source[i]
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    break
                if c == "\n":
                    out.append("\n")
                i += 1
            out.append(" ")
            continue
        if ch == "'" or (ch == "b" and i + 1 < n and source[i + 1] == "'"):
            start = i + (1 if ch == "'" else 2)
            if start < n:
                if source[start] == "\\":
                    j = start + 2
                    while j < n and source[j] not in ("'", "\n"):
                        j += 1
                    if j < n and source[j] == "'":
                        i = j + 1
                        out.append(" ")
                        continue
                elif start + 1 < n and source[start] != "\n" and source[start + 1] == "'":
                    i = start + 2
                    out.append(" ")
                    continue
        out.append(ch)
        i += 1
    return "".join(out)


def _collect_target_module_files(root_file: Path) -> list[Path]:
    """Trace Rust module files reachable from a crate target root file."""
    if not root_file.is_file():
        return []
    visited: set[Path] = set()
    ordered: list[Path] = []
    stack: list[tuple[Path, bool]] = [(root_file, True)]
    while stack:
        current, is_crate_root = stack.pop()
        resolved = current.resolve()
        if resolved in visited:
            continue
        visited.add(resolved)
        ordered.append(current)
        cleaned = _strip_rust_comments_and_strings(
            current.read_text(encoding="utf-8", errors="replace")
        )
        if is_crate_root or current.name == "mod.rs":
            search_dir = current.parent
        else:
            search_dir = current.parent / current.stem
        for match in _MOD_DECL_RE.finditer(cleaned):
            mod_name = match.group(1)
            for candidate in (search_dir / f"{mod_name}.rs", search_dir / mod_name / "mod.rs"):
                if candidate.is_file():
                    stack.append((candidate, False))
                    break
    return ordered


def _resolve_bin_root(crate_dir: Path, pkg_name: str, entry: dict[str, object]) -> Path | None:
    explicit_path = entry.get("path")
    if isinstance(explicit_path, str) and explicit_path:
        return crate_dir / explicit_path
    bin_name = entry.get("name")
    if isinstance(bin_name, str) and bin_name:
        if bin_name == pkg_name and (crate_dir / "src" / "main.rs").is_file():
            return crate_dir / "src" / "main.rs"
        for candidate in (
            crate_dir / "src" / "bin" / f"{bin_name}.rs",
            crate_dir / "src" / "bin" / bin_name / "main.rs",
        ):
            if candidate.is_file():
                return candidate
    return None


def check_manifest_test_false_targets(manifest_path: Path) -> list[str]:
    """Return violation messages for any test = false [lib] or [[bin]] containing #[test]."""
    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    crate_dir = manifest_path.parent
    pkg_name = str(data.get("package", {}).get("name", crate_dir.name))
    violations: list[str] = []

    targets: list[tuple[str, Path]] = []
    lib = data.get("lib")
    if isinstance(lib, dict) and lib.get("test") is False:
        lib_path = lib.get("path")
        root_file = crate_dir / (lib_path if isinstance(lib_path, str) and lib_path else "src/lib.rs")
        targets.append(("[lib]", root_file))

    bins = data.get("bin", [])
    if isinstance(bins, list):
        for idx, entry in enumerate(bins):
            if isinstance(entry, dict) and entry.get("test") is False:
                bin_name = entry.get("name", f"#{idx}")
                root_file = _resolve_bin_root(crate_dir, pkg_name, entry)
                if root_file is not None:
                    targets.append((f"[[bin]] {bin_name!r}", root_file))

    for label, root_file in targets:
        for rs_file in _collect_target_module_files(root_file):
            cleaned = _strip_rust_comments_and_strings(
                rs_file.read_text(encoding="utf-8", errors="replace")
            )
            if _TEST_ATTR_RE.search(cleaned):
                rel_src = rs_file.relative_to(crate_dir).as_posix()
                violations.append(
                    f"{manifest_path}: {label} sets test = false but {rel_src} contains #[test]"
                )

    return violations


def check_manifest_bench_harnesses(manifest_path: Path) -> list[str]:
    """Return violation messages for any testless [lib] or [[bin]] missing bench = false."""
    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    violations: list[str] = []

    lib = data.get("lib")
    if isinstance(lib, dict) and lib.get("test") is False and lib.get("bench") is not False:
        violations.append(
            f"{manifest_path}: [lib] sets test = false without bench = false"
        )

    bins = data.get("bin", [])
    if isinstance(bins, list):
        for idx, entry in enumerate(bins):
            if (
                isinstance(entry, dict)
                and entry.get("test") is False
                and entry.get("bench") is not False
            ):
                bin_name = entry.get("name", f"#{idx}")
                violations.append(
                    f"{manifest_path}: [[bin]] {bin_name!r} sets test = false without bench = false"
                )

    return violations


class ManifestBenchHarnessContractTest(unittest.TestCase):
    def test_all_workspace_crate_manifests_disable_bench_when_test_is_false(self) -> None:
        manifests = sorted(CRATES_DIR.glob("*/Cargo.toml"))
        self.assertTrue(manifests, f"expected Cargo.toml manifests under {CRATES_DIR}")

        violations: list[str] = []
        for manifest in manifests:
            rel = manifest.relative_to(REPO_ROOT).as_posix()
            for msg in check_manifest_bench_harnesses(manifest):
                violations.append(msg.replace(str(manifest), rel))

        self.assertEqual(
            violations,
            [],
            "Found testless Cargo targets missing `bench = false`:\n"
            + "\n".join(violations),
        )

    def test_detects_missing_bench_false_on_lib_and_bin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "Cargo.toml"
            manifest.write_text(
                """
[package]
name = "example"
version = "0.1.0"
edition = "2024"

[lib]
test = false
doctest = false

[[bin]]
name = "cli-a"
path = "src/main.rs"
test = false

[[bin]]
name = "cli-b"
path = "src/b.rs"
test = false
bench = true

[[bin]]
name = "cli-ok"
path = "src/ok.rs"
test = false
bench = false
""".lstrip(),
                encoding="utf-8",
            )
            violations = check_manifest_bench_harnesses(manifest)
            self.assertEqual(len(violations), 3)
            self.assertIn("[lib] sets test = false without bench = false", violations[0])
            self.assertIn("[[bin]] 'cli-a' sets test = false without bench = false", violations[1])
            self.assertIn("[[bin]] 'cli-b' sets test = false without bench = false", violations[2])

    def test_allows_tested_targets_without_bench_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "Cargo.toml"
            manifest.write_text(
                """
[package]
name = "tested"
version = "0.1.0"
edition = "2024"

[lib]
doctest = false

[[bin]]
name = "tested-bin"
path = "src/main.rs"
""".lstrip(),
                encoding="utf-8",
            )
            self.assertEqual(check_manifest_bench_harnesses(manifest), [])

    def test_automation_runner_selects_contract_test_for_crate_manifests(self) -> None:
        discovered = run_tests.discover_test_modules()
        selected = run_tests.select_modules_for_paths(
            ["crates/pqvcs-kernel/Cargo.toml"],
            discovered,
        )
        self.assertIn("test_manifest_bench_harness", selected)

    def test_no_test_false_target_contains_test_attribute(self) -> None:
        manifests = sorted(CRATES_DIR.glob("*/Cargo.toml"))
        self.assertTrue(manifests, f"expected Cargo.toml manifests under {CRATES_DIR}")

        violations: list[str] = []
        for manifest in manifests:
            rel = manifest.relative_to(REPO_ROOT).as_posix()
            for msg in check_manifest_test_false_targets(manifest):
                violations.append(msg.replace(str(manifest), rel))

        self.assertEqual(
            violations,
            [],
            "Found #[test] functions inside Cargo targets with `test = false`:\n"
            + "\n".join(violations),
        )

    def test_detects_test_attr_in_test_false_lib_and_bin_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crate_dir = Path(tmp) / "demo"
            (crate_dir / "src" / "sub").mkdir(parents=True)
            manifest = crate_dir / "Cargo.toml"
            manifest.write_text(
                """
[package]
name = "demo"
version = "0.1.0"
edition = "2024"

[lib]
test = false
bench = false
doctest = false

[[bin]]
name = "demo-cli"
path = "src/main.rs"
test = false
bench = false
""".lstrip(),
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                "#[cfg(test)]\nmod sub;\n", encoding="utf-8"
            )
            (crate_dir / "src" / "sub" / "mod.rs").write_text(
                "#[test]\nfn hidden_lib_test() {}\n", encoding="utf-8"
            )
            (crate_dir / "src" / "main.rs").write_text(
                "fn main() {}\n#[test]\nfn hidden_bin_test() {}\n", encoding="utf-8"
            )
            violations = check_manifest_test_false_targets(manifest)
            self.assertEqual(len(violations), 2, violations)
            self.assertIn("[lib] sets test = false but src/sub/mod.rs contains #[test]", violations[0])
            self.assertIn("[[bin]] 'demo-cli' sets test = false but src/main.rs contains #[test]", violations[1])

    def test_allows_tested_lib_alongside_test_false_bin_and_ignores_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crate_dir = Path(tmp) / "demo"
            (crate_dir / "src").mkdir(parents=True)
            manifest = crate_dir / "Cargo.toml"
            manifest.write_text(
                """
[package]
name = "demo"
version = "0.1.0"
edition = "2024"

[lib]
bench = false
doctest = false

[[bin]]
name = "demo-cli"
path = "src/main.rs"
test = false
bench = false
""".lstrip(),
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                "#[test]\nfn active_lib_test() {}\n", encoding="utf-8"
            )
            (crate_dir / "src" / "main.rs").write_text(
                '// #[test] in a comment\nconst DOC: &str = "#[test] in a string";\nfn main() {}\n',
                encoding="utf-8",
            )
            self.assertEqual(check_manifest_test_false_targets(manifest), [])


if __name__ == "__main__":
    unittest.main()
