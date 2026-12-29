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
from unittest import mock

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


# Byte/C literal prefixes (`b`/`c`) are skipped as non-matching characters before `"`, `r`, or `'`,
# avoiding per-character regex backtracking on `b`/`c` in plain Rust code while still stripping
# the literal body cleanly for `_MOD_DECL_RE` and `_TEST_ATTR_RE`.
_RUST_NO_BLOCK_COMMENT_RE = re.compile(
    "|".join(
        (
            r"//[^\n]*",
            r'r(?P<hashes>#*)"[\s\S]*?"(?P=hashes)',
            r'"[^"\\]*(?:\\[\s\S][^"\\]*)*"',
            r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n])|[^\\\n'])'",
        )
    )
)
_RUST_TOKEN_RE = re.compile(
    "|".join(
        (
            r"(?P<lcomment>//[^\n]*)",
            r"(?P<bcomment>/\*)",
            r'(?P<rawstr>r(?P<hashes>#*)"[\s\S]*?"(?P=hashes))',
            r'(?P<str>"[^"\\]*(?:\\[\s\S][^"\\]*)*")',
            r"(?P<char>'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n])|[^\\\n'])')",
        )
    )
)
_BLOCK_COMMENT_DELIM_RE = re.compile(r"/\*|\*/")


def _replace_non_block_token(match: re.Match[str]) -> str:
    text = match.group(0)
    if text[0] == "/":
        return ""
    newlines = text.count("\n")
    return ("\n" * newlines + " ") if newlines else " "


def _strip_rust_comments_and_strings(source: str) -> str:
    """Replace Rust comments and string/char literals with spaces for attribute/mod scanning."""
    if "/*" not in source:
        return _RUST_NO_BLOCK_COMMENT_RE.sub(_replace_non_block_token, source)

    match = _RUST_TOKEN_RE.search(source)
    if match is None:
        return source

    out: list[str] = []
    pos = 0
    n = len(source)
    while match is not None:
        start, end = match.span()
        if start > pos:
            out.append(source[pos:start])
        kind = match.lastgroup
        if kind == "lcomment":
            pos = end
        elif kind == "bcomment":
            depth = 1
            scan_pos = end
            while depth > 0:
                delim = _BLOCK_COMMENT_DELIM_RE.search(source, scan_pos)
                if delim is None:
                    scan_pos = n
                    break
                if delim.group(0) == "/*":
                    depth += 1
                else:
                    depth -= 1
                scan_pos = delim.end()
            newlines = source.count("\n", end, scan_pos)
            out.append(("\n" * newlines + " ") if newlines else " ")
            pos = scan_pos
        else:
            newlines = source.count("\n", start, end)
            out.append(("\n" * newlines + " ") if newlines else " ")
            pos = end
        match = _RUST_TOKEN_RE.search(source, pos)
    if pos < n:
        out.append(source[pos:])
    return "".join(out)


def _collect_target_module_files(root_file: Path) -> list[tuple[Path, str]]:
    """Trace Rust module files reachable from a crate target root file.

    Returns ``(path, cleaned_source)`` pairs so callers can scan the already
    stripped source without re-reading or re-stripping each file.
    """
    if not root_file.is_file():
        return []
    visited: set[Path] = set()
    ordered: list[tuple[Path, str]] = []
    stack: list[tuple[Path, bool]] = [(root_file, True)]
    while stack:
        current, is_crate_root = stack.pop()
        resolved = current.resolve()
        if resolved in visited:
            continue
        visited.add(resolved)
        cleaned = _strip_rust_comments_and_strings(
            current.read_text(encoding="utf-8", errors="replace")
        )
        ordered.append((current, cleaned))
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
        for rs_file, cleaned in _collect_target_module_files(root_file):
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

    def test_strip_rust_comments_and_strings_handles_nested_block_comments(self) -> None:
        source = (
            "/* outer /* inner #[test] */ still outer #[test] */\n"
            "fn ok() {}\n"
            "/*/ #[test] /* still inside */\n"
            "*/\n"
            "/*/* #[test] */*/\n"
            "#[test]\n"
            "fn real_test() {}\n"
        )
        cleaned = _strip_rust_comments_and_strings(source)
        matches = _TEST_ATTR_RE.findall(cleaned)
        self.assertEqual(len(matches), 1)
        self.assertIn("fn ok() {}", cleaned)
        self.assertIn("fn real_test() {}", cleaned)

    def test_strip_rust_comments_and_strings_handles_raw_strings_and_escapes(self) -> None:
        source = (
            'const R0: &str = r"#[test]";\n'
            'const R1: &str = r#"line1\n"#[test]"\nline3"#;\n'
            'const BR2: &[u8] = br##"quote "# #[test] still raw"##;\n'
            'const CR1: &core::ffi::CStr = cr#"#[test]"#;\n'
            'const ESC1: &str = "escaped \\"#[test]\\" quote";\n'
            'const ESC2: &str = "trailing backslash \\\\";\n'
            'const BS: &[u8] = b"byte \\"#[test]\\"";\n'
            'const CS: &core::ffi::CStr = c"c \\"#[test]\\"";\n'
            "#[test]\n"
            "fn after_strings() {}\n"
        )
        cleaned = _strip_rust_comments_and_strings(source)
        matches = _TEST_ATTR_RE.findall(cleaned)
        self.assertEqual(len(matches), 1)
        self.assertIn("fn after_strings() {}", cleaned)

    def test_strip_rust_comments_and_strings_preserves_lifetimes_and_strips_chars(self) -> None:
        source = (
            "pub fn borrow<'a, 'b>(x: &'a str, y: &'static str) -> (char, u8) {\n"
            "    let q = '\"';\n"
            "    let esc = '\\'';\n"
            "    let bs = '\\\\';\n"
            "    let uni = '\\u{1F600}';\n"
            "    let b = b'\\x41';\n"
            "    (q, b)\n"
            "}\n"
            "#[test]\n"
            "fn after_lifetimes() {}\n"
        )
        cleaned = _strip_rust_comments_and_strings(source)
        self.assertIn("<'a, 'b>", cleaned)
        self.assertIn("&'a str", cleaned)
        self.assertIn("&'static str", cleaned)
        self.assertEqual(len(_TEST_ATTR_RE.findall(cleaned)), 1)
        self.assertIn("fn after_lifetimes() {}", cleaned)

    def test_check_manifest_test_false_targets_strips_each_file_once(self) -> None:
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
test = false
bench = false
""".lstrip(),
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text("mod child;\n", encoding="utf-8")
            (crate_dir / "src" / "child.rs").write_text("pub fn helper() {}\n", encoding="utf-8")

            calls = 0
            orig = _strip_rust_comments_and_strings

            def counting_strip(src: str) -> str:
                nonlocal calls
                calls += 1
                return orig(src)

            with mock.patch(f"{__name__}._strip_rust_comments_and_strings", side_effect=counting_strip):
                violations = check_manifest_test_false_targets(manifest)

            self.assertEqual(violations, [])
            self.assertEqual(calls, 2)


if __name__ == "__main__":
    unittest.main()
