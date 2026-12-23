#!/usr/bin/env python3
"""Parity and unit tests for scripts/check-wildcard-reexports.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
SCRIPT_PATH = SCRIPTS_DIR / "check-wildcard-reexports.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("check_wildcard_reexports", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {SCRIPT_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cwr = _load_module()


class CheckWildcardReexportsTests(unittest.TestCase):
    def _check_source_with_parity(self, source: str, filename: str = "sample.rs") -> list[str]:
        """Run filtered and unfiltered `check_file` and assert exact parity."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / filename
            path.write_text(source, encoding="utf-8")
            filtered = cwr.check_file(path)
            with mock.patch.object(cwr, "may_contain_wildcard_reexport", return_value=True):
                unfiltered = cwr.check_file(path)
        self.assertEqual(
            filtered,
            unfiltered,
            msg=f"Pre-filter parity mismatch for source:\n{source}",
        )
        return filtered

    def test_parity_on_disallowed_wildcard_reexports(self) -> None:
        cases = [
            ("simple", "pub use foo::*;\n", 1),
            ("pub_crate_grouped", "pub(crate) use a::{b::*, c};\n", 1),
            ("pub_in_path", "pub(in crate::foo) use bar::*;\n", 1),
            ("pub_crate_no_space", "pub(crate)use bar::*;\n", 1),
            ("pub_block_comment_use", "pub /* comment */ use foo::*;\n", 1),
            ("pub_line_comment_use", "pub // note\n use foo::*;\n", 1),
            ("pub_crate_comment_use_comment_star", "pub(crate) /* c */ use foo::/* c */*;\n", 1),
            ("pub_crate_line_comment_use", "pub(crate) // note\n use foo::*;\n", 1),
            ("pub_nested_block_comment_use", "pub /* outer /* inner */ */ use foo::*;\n", 1),
            ("pub_comment_closing_paren_in_vis", "pub(/* ) */ crate) use foo::*;\n", 1),
            ("pub_comment_open_paren_in_vis", "pub(/* ( */ crate) use foo::*;\n", 1),
            ("pub_nested_paren_vis", "pub(in (crate)) use foo::*;\n", 1),
            ("pub_multiline", "pub\nuse\nfoo::*;\n", 1),
            ("pub_comment_before_vis", "pub /* vis */ (crate) use foo::*;\n", 1),
            ("multiple_violations", "pub use a::*;\npub(super) use b::*;\n", 2),
        ]
        for name, source, expected_count in cases:
            with self.subTest(case=name):
                self.assertTrue(
                    cwr.may_contain_wildcard_reexport(source),
                    msg=f"Expected pre-filter to pass for {name}",
                )
                errors = self._check_source_with_parity(source)
                self.assertEqual(len(errors), expected_count, msg=f"{name}: {errors}")

    def test_parity_on_allowed_and_non_code_forms(self) -> None:
        cases = [
            ("empty", ""),
            ("private_wildcard", "use foo::*;\n"),
            ("named_reexport", "pub use foo::{Bar, Baz};\n"),
            ("pub_fn_with_deref_and_path", "pub fn f(x: &u32) -> u32 { let user = std::cmp::min(*x, 1); user }\n"),
            ("pubuse_ident", "pubuse foo::*;\n"),
            ("public_ident", "public use foo::*;\n"),
            ("line_comment", "// pub use foo::*;\n"),
            ("block_comment", "/* pub use foo::*; */\n"),
            ("nested_block_comment", "/* outer /* pub use foo::*; */ still comment */\n"),
            ("regular_string", 'pub const S: &str = "pub use foo::*;";\n'),
            ("escaped_quote_string", 'pub const S: &str = "a \\" pub use foo::*;";\n'),
            ("byte_string", 'pub const B: &[u8] = b"pub use foo::*;";\n'),
            ("c_string", 'pub const C: &core::ffi::CStr = c"pub use foo::*;";\n'),
            ("raw_string", 'pub const R: &str = r#"pub use foo::*;"#;\n'),
            ("raw_byte_string", 'pub const RB: &[u8] = br#"pub use foo::*;"#;\n'),
            ("raw_c_string", 'pub const RC: &core::ffi::CStr = cr#"pub use foo::*;"#;\n'),
            ("char_literal_star", "pub use foo::Bar;\npub const C: char = '*';\n"),
            ("byte_char_literal_star", "pub use foo::Bar;\npub const B: u8 = b'*';\n"),
            ("escaped_char_literal", "pub use foo::Bar;\npub const Q: char = '\\'';\n"),
            (
                "cfg_test_mod",
                "#[cfg(test)]\nmod tests {\n    pub use super::*;\n}\n",
            ),
            (
                "cfg_all_test_item",
                '#[cfg(all(test, feature = "extra"))]\npub use crate::internal::*;\n',
            ),
            (
                "cfg_test_followed_by_clean_pub_use",
                "#[cfg(test)]\nmod tests {\n    pub use super::*;\n}\npub use crate::Api;\n",
            ),
            (
                "comment_after_pub_fn",
                "use std::fmt;\npub /* doc */ fn mul(a: u32, b: u32) -> u32 { a * b }\n",
            ),
        ]
        for name, source in cases:
            with self.subTest(case=name):
                errors = self._check_source_with_parity(source)
                self.assertEqual(errors, [], msg=f"{name}: unexpected errors {errors}")

    def test_cfg_test_does_not_mask_following_production_violation(self) -> None:
        source = (
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    pub use super::*;\n"
            "}\n"
            "pub use crate::leaked::*;\n"
        )
        errors = self._check_source_with_parity(source)
        self.assertEqual(len(errors), 1)
        self.assertIn(":5:", errors[0])
        self.assertIn("crate::leaked::*", errors[0])

    def test_prefilter_bypasses_tokenize_rust_for_non_candidate_files(self) -> None:
        non_candidates = [
            ("no_star", "pub use crate::foo::Bar;\n"),
            ("no_double_colon", "pub fn mul(a: i32, b: i32) -> i32 { let use_val = a * b; use_val }\n"),
            ("no_pub", "use crate::foo::*;\n"),
            ("no_use", "pub fn deref(x: &core::num::Wrapping<u32>) -> u32 { (*x).0 }\n"),
            (
                "all_substrings_no_pub_use",
                "use std::cmp;\npub fn area(w: u32, h: u32) -> u32 { cmp::max(w * h, 1) }\n",
            ),
            (
                "pub_crate_fn_not_use",
                "use std::cmp;\npub(crate) fn area(w: u32, h: u32) -> u32 { cmp::max(w * h, 1) }\n",
            ),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            for name, source in non_candidates:
                with self.subTest(case=name):
                    path = Path(tmpdir) / f"{name}.rs"
                    path.write_text(source, encoding="utf-8")
                    self.assertFalse(cwr.may_contain_wildcard_reexport(source))
                    with mock.patch.object(
                        cwr, "tokenize_rust", wraps=cwr.tokenize_rust
                    ) as mock_tok:
                        errors = cwr.check_file(path)
                    self.assertEqual(errors, [])
                    mock_tok.assert_not_called()

    def test_prefilter_invokes_tokenize_rust_for_candidate_files(self) -> None:
        candidates = [
            ("direct_pub_use", "pub use foo::*;\n", 1),
            ("comment_separated_pub_use", "pub /* c */ use foo::*;\n", 1),
            ("raw_string_candidate", 'pub const S: &str = r#"pub use foo::*;"#;\n', 0),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            for name, source, expected_errors in candidates:
                with self.subTest(case=name):
                    path = Path(tmpdir) / f"{name}.rs"
                    path.write_text(source, encoding="utf-8")
                    self.assertTrue(cwr.may_contain_wildcard_reexport(source))
                    with mock.patch.object(
                        cwr, "tokenize_rust", wraps=cwr.tokenize_rust
                    ) as mock_tok:
                        errors = cwr.check_file(path)
                    self.assertEqual(len(errors), expected_errors)
                    mock_tok.assert_called_once()

    def test_cli_main_clean_and_violation_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            clean_file = root / "clean.rs"
            clean_file.write_text("pub use crate::foo::Bar;\n", encoding="utf-8")

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc_clean = cwr.main([str(clean_file)])
            self.assertEqual(rc_clean, 0)
            self.assertIn("Wildcard re-export check passed", stdout_buf.getvalue())
            self.assertEqual(stderr_buf.getvalue(), "")

            bad_file = root / "bad.rs"
            bad_file.write_text("pub(crate) use a::{b::*, c};\n", encoding="utf-8")

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc_bad = cwr.main([str(bad_file)])
            self.assertEqual(rc_bad, 1)
            self.assertEqual(stdout_buf.getvalue(), "")
            self.assertIn("ERROR:", stderr_buf.getvalue())
            self.assertIn("wildcard re-export", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
