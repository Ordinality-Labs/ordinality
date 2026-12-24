import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
LEGACY_NAMES_SCRIPT = ROOT / "scripts" / "check-legacy-names.py"
NO_PATH_SCRIPT = ROOT / "scripts" / "check-no-path-attrs.py"
WILDCARD_SCRIPT = ROOT / "scripts" / "check-wildcard-reexports.py"


def _load_module(name: str, script_path: Path):
    spec = importlib.util.spec_from_file_location(name, script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LEGACY_NAMES = _load_module("check_legacy_names", LEGACY_NAMES_SCRIPT)
NO_PATH = _load_module("check_no_path_attrs", NO_PATH_SCRIPT)
WILDCARD = _load_module("check_wildcard_reexports", WILDCARD_SCRIPT)


def _write_rs(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class CheckNoPathAttrsPrefilterTest(unittest.TestCase):
    def test_skips_stripper_when_no_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            rs = _write_rs(
                Path(temp),
                "crates/demo/src/lib.rs",
                '#[derive(Debug)]\npub fn load(path: &str) -> bool { path == "ok" }\n',
            )
            with mock.patch.object(
                NO_PATH,
                "strip_comments_and_strings",
                side_effect=AssertionError("stripper should not run when pre-filter rejects"),
            ):
                self.assertEqual(NO_PATH.check_file(rs), [])

    def test_detects_standard_inner_multiline_and_embedded_comment_path_attrs(self) -> None:
        cases = [
            ('standard', '#[path = "other.rs"]\nmod other;\n'),
            ('inner', '#![path = "inner.rs"]\n'),
            ('multiline_line_comment', '# // c1\n[ // c2\n path // c3\n = "x.rs"]\nmod x;\n'),
            ('embedded_block_comment', '#[/*c*/ path = "x.rs"]\nmod x;\n'),
            ('nested_block_comment', '#[/* outer /* inner */ outer */ path = "x.rs"]\nmod x;\n'),
            ('comment_before_bracket', '#/*c*/[path = "x.rs"]\nmod x;\n'),
            ('comment_before_equals', '#[path /*c*/ = "x.rs"]\nmod x;\n'),
        ]
        with tempfile.TemporaryDirectory() as temp:
            for name, source in cases:
                with self.subTest(case=name):
                    rs = _write_rs(Path(temp), f"{name}.rs", source)
                    violations = NO_PATH.check_file(rs)
                    self.assertEqual(len(violations), 1, f"{name}: {violations}")
                    self.assertIn("disallowed #[path = ...] attribute", violations[0])

    def test_ignores_path_attrs_in_comments_strings_and_raw_strings(self) -> None:
        source = (
            '// #[path = "comment.rs"]\n'
            '/* #[path = "block.rs"] */\n'
            'const A: &str = "#[path = \\"str.rs\\"]";\n'
            'const B: &str = r#"#[path = "raw.rs"]"#;\n'
            'const C: &[u8] = br##"#[path = "braw.rs"]"##;\n'
        )
        with tempfile.TemporaryDirectory() as temp:
            rs = _write_rs(Path(temp), "clean.rs", source)
            self.assertEqual(NO_PATH.check_file(rs), [])

    def test_prefilter_parity_with_unfiltered_scan(self) -> None:
        samples = [
            ("clean_code", '#[derive(Debug)]\npub fn load(path: &str) -> bool { path == "ok" }\n'),
            ("standard", '#[path = "other.rs"]\nmod other;\n'),
            ("inner", '#![path = "inner.rs"]\n'),
            ("line_comment_interleaved", '# // c1\n[ // c2\n path // c3\n = "x.rs"]\nmod x;\n'),
            ("nested_block_comment", '#[/* outer /* inner */ outer */ path = "x.rs"]\nmod x;\n'),
            ("comment_before_equals", '#[path /*c*/ = "x.rs"]\nmod x;\n'),
            (
                "comments_and_raw_strings_only",
                '// #[path = "a.rs"]\n/* #[path = "b.rs"] */\nconst S: &str = r#"#[path = "c.rs"]"#;\n',
            ),
        ]
        with tempfile.TemporaryDirectory() as temp:
            for name, source in samples:
                with self.subTest(case=name):
                    rs = _write_rs(Path(temp), f"parity_{name}.rs", source)
                    with_prefilter = NO_PATH.check_file(rs)
                    with mock.patch.object(NO_PATH, "has_path_attr_candidate", return_value=True):
                        without_prefilter = NO_PATH.check_file(rs)
                    self.assertEqual(with_prefilter, without_prefilter)


class CheckLegacyNamesPrefilterTest(unittest.TestCase):
    def test_skips_text_prefilter_when_bytes_prefilter_rejects(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            target = _write_rs(Path(temp), "docs/clean.md", "Ordinality uses .ord and refs/ord/.\n")
            with mock.patch.object(
                LEGACY_NAMES,
                "has_legacy_name_candidate_text",
                side_effect=AssertionError("text pre-filter should not run when bytes pre-filter rejects"),
            ):
                self.assertEqual(LEGACY_NAMES.check_file(target), [])

    def test_skips_per_line_scan_when_combined_regex_rejects(self) -> None:
        token = "s" + "or"
        content = f"alpha .{token}ted and refs/{token}ting and {token}t_change\n"
        with tempfile.TemporaryDirectory() as temp:
            target = _write_rs(Path(temp), "docs/lookalike.txt", content)
            self.assertTrue(LEGACY_NAMES.has_legacy_name_candidate_bytes(content.encode("utf-8")))
            self.assertFalse(LEGACY_NAMES.has_legacy_name_candidate_text(content))
            with mock.patch.object(LEGACY_NAMES, "PATTERNS", ()):
                self.assertEqual(LEGACY_NAMES.check_file(target), [])

    def test_prefilter_parity_with_unfiltered_scan(self) -> None:
        low = "s" + "or"
        up = "S" + "OR"
        mixed = "S" + "oR"
        long_s = "\u017f" + "or"
        samples: list[tuple[str, bytes]] = [
            ("clean_ascii", b"Ordinality .ord refs/ord/ ord-change ORD~\n"),
            ("lookalikes", f".{low}t refs/{low}t {low}t-change {up}T~\n".encode("utf-8")),
            ("repo_dir_dot", f"line1\npath/.{low}/config\n".encode("utf-8")),
            ("repo_dir_init", f"tmp .{low}-init-123\n".encode("utf-8")),
            ("repo_dir_tmp", f"tmp .{low}-tmp-abc\n".encode("utf-8")),
            ("git_ref_slash", f"refs/{low}/heads/main\n".encode("utf-8")),
            ("git_ref_mixed_case", f"REFS/{mixed}\n".encode("utf-8")),
            ("commit_header_hyphen", f"header: {low}-change\n".encode("utf-8")),
            ("commit_header_underscore", f"header: {up}_CHANGE\n".encode("utf-8")),
            ("short_alias", f"alias {up}~1 and {low}~2\n".encode("utf-8")),
            ("unicode_long_s_casefold", f"refs/{long_s}/main\n.{long_s}\n".encode("utf-8")),
            ("binary_nul", f"\x00.{low}\n".encode("utf-8")),
            ("invalid_utf8", b"\xff\xfe." + low.encode("ascii") + b"\n"),
        ]
        with tempfile.TemporaryDirectory() as temp:
            for name, raw in samples:
                with self.subTest(case=name):
                    target = Path(temp) / f"{name}.dat"
                    target.write_bytes(raw)
                    with_prefilter = LEGACY_NAMES.check_file(target)
                    with (
                        mock.patch.object(
                            LEGACY_NAMES, "has_legacy_name_candidate_bytes", return_value=True
                        ),
                        mock.patch.object(
                            LEGACY_NAMES, "has_legacy_name_candidate_text", return_value=True
                        ),
                    ):
                        without_prefilter = LEGACY_NAMES.check_file(target)
                    self.assertEqual(with_prefilter, without_prefilter)


class CheckWildcardReexportsPrefilterTest(unittest.TestCase):
    def test_skips_tokenizer_for_named_pub_use_and_test_wildcard(self) -> None:
        source = (
            "pub use crate::foo::Bar;\n"
            "pub(crate) use crate::baz::{Alpha, Beta};\n"
            "\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as temp:
            rs = _write_rs(Path(temp), "crates/demo/src/lib.rs", source)
            with mock.patch.object(
                WILDCARD,
                "tokenize_rust",
                side_effect=AssertionError("tokenizer should not run when pre-filter rejects"),
            ):
                self.assertEqual(WILDCARD.check_file(rs), [])

    def test_detects_wildcard_reexports_across_multiline_and_comments(self) -> None:
        cases = [
            ("simple", "pub use foo::*;\n"),
            ("pub_crate", "pub(crate) use foo::bar::*;\n"),
            ("multiline_group", "pub(crate) use foo::{\n    bar::*\n};\n"),
            ("block_comment_between_pub_and_use", "pub /* c */ use foo::*;\n"),
            ("nested_comment_between_pub_and_use", "pub /* a /* b */ c */ use foo::*;\n"),
            ("comment_in_visibility", "pub(/* ) */ crate) // line\n use foo::*;\n"),
            ("semicolon_in_comment", "pub use foo::/* ; */ *;\n"),
            ("semicolon_in_line_comment", "pub use foo:: // ;\n    *;\n"),
        ]
        with tempfile.TemporaryDirectory() as temp:
            for name, source in cases:
                with self.subTest(case=name):
                    rs = _write_rs(Path(temp), f"{name}.rs", source)
                    errors = WILDCARD.check_file(rs)
                    self.assertEqual(len(errors), 1, f"{name}: {errors}")
                    self.assertIn("wildcard re-export", errors[0])

    def test_prefilter_conservatively_matches_multiline_brace_star(self) -> None:
        source = "pub(crate) use foo::{\n * \n};\n"
        self.assertTrue(WILDCARD.has_wildcard_reexport_candidate(source))

    def test_ignores_wildcard_reexports_in_cfg_test_comments_and_raw_strings(self) -> None:
        source = (
            "// pub use foo::*;\n"
            "/* pub(crate) use bar::*; */\n"
            'const S: &str = r#"pub use baz::*;"#;\n'
            "#[cfg(test)]\n"
            "pub use test_only::*;\n"
        )
        with tempfile.TemporaryDirectory() as temp:
            rs = _write_rs(Path(temp), "clean.rs", source)
            self.assertEqual(WILDCARD.check_file(rs), [])


if __name__ == "__main__":
    unittest.main()
