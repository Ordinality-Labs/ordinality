"""Unit tests for scripts/rust_lexer.py fast-path and fallback parity."""

from __future__ import annotations

import unittest
from unittest import mock

from scripts import rust_lexer as LEXER


_MODES: tuple[tuple[str, dict[str, bool]], ...] = (
    (
        "visibility_ratchet",
        {
            "skip_inner_attrs": True,
            "emit_attrs": True,
            "emit_strings": False,
            "coalesce_double_colon": True,
        },
    ),
    (
        "wildcard_reexports",
        {
            "skip_inner_attrs": False,
            "emit_attrs": True,
            "emit_strings": False,
            "coalesce_double_colon": True,
        },
    ),
    (
        "cli_mldsa_cfg",
        {
            "skip_inner_attrs": False,
            "emit_attrs": False,
            "emit_strings": True,
            "coalesce_double_colon": False,
        },
    ),
)

_PARITY_SAMPLES: tuple[tuple[str, str], ...] = (
    (
        "nested_block_comments",
        "/* outer /* inner /* deep */ still */ outer */\n"
        "pub fn after_comment() -> usize { 1 }\n"
        "/* multiline\n/* nested\n*/ end */\n"
        "const X: &str = \"ok\";\n",
    ),
    (
        "multiline_and_bracketed_attrs",
        "#![cfg(\n    test\n)]\n"
        "#![cfg_attr(all(), doc = \"inner[bracket]\")]\n"
        "#[cfg(\n    feature = \"mldsa-context\"\n)]\n"
        "#[cfg_attr(all(), doc = \"a[b[c]]\")]\n"
        "pub use crate::foo::*;\n",
    ),
    (
        "raw_strings",
        'const R0: &str = r"hello";\n'
        'const R1: &str = r#"line1\n"quoted"\nline3"#;\n'
        'const BR2: &[u8] = br##"bytes "# still raw"##;\n'
        'const CR1: &core::ffi::CStr = cr#"cstr\nnext"#;\n'
        "pub fn after_raw() {}\n",
    ),
    (
        "escaped_and_byte_c_strings",
        'const S1: &str = "a\\"b\\\\c\\nd";\n'
        'const S2: &str = "escaped\\\nnewline";\n'
        'const BS: &[u8] = b"byte\\"str";\n'
        'const CS: &core::ffi::CStr = c"c\\"str";\n'
        'const FEATURE: &str = "mldsa-context";\n',
    ),
    (
        "char_literals_and_lifetimes",
        "pub fn borrow<'a, 'static_like>(x: &'a str, y: &'static str) -> (char, u8) {\n"
        "    let c1 = 'a';\n"
        "    let c2 = '\\n';\n"
        "    let c3 = '\\'';\n"
        "    let c4 = '\\x41';\n"
        "    let c5 = '\\u{1F600}';\n"
        "    let b1 = b'z';\n"
        "    let b2 = b'\\'';\n"
        "    (c1, b1)\n"
        "}\n",
    ),
    (
        "double_colon_and_comments",
        "// line comment with :: and \"str\"\n"
        "pub(crate) use super::foo::Bar;\n"
        "/* block comment */ use crate::a::b::*;\n",
    ),
)


class RustLexerParityTest(unittest.TestCase):
    def test_fast_path_matches_fallback_across_all_three_modes(self) -> None:
        for mode_name, kwargs in _MODES:
            for sample_name, source in _PARITY_SAMPLES:
                with self.subTest(mode=mode_name, sample=sample_name):
                    actual = LEXER.tokenize_rust(source, **kwargs)
                    expected = LEXER._tokenize_rust_fallback(source, **kwargs)
                    self.assertEqual(actual, expected)

    def test_fast_path_handles_normal_source_without_invoking_fallback(self) -> None:
        simple_source = (
            "#![allow(dead_code)]\n"
            "#[cfg(feature = \"mldsa-context\")]\n"
            "pub fn demo<'a>(x: &'a str) -> &'static str {\n"
            "    let _ = 'x';\n"
            "    let _ = b'y';\n"
            "    let _ = r#\"raw\nline\"#;\n"
            "    \"escaped\\\"text\"\n"
            "}\n"
        )
        for mode_name, kwargs in _MODES:
            with self.subTest(mode=mode_name):
                expected = LEXER._tokenize_rust_fallback(simple_source, **kwargs)
                with mock.patch.object(
                    LEXER,
                    "_tokenize_rust_fallback",
                    side_effect=AssertionError("fast path should not fall back on simple source"),
                ):
                    actual = LEXER.tokenize_rust(simple_source, **kwargs)
                self.assertEqual(actual, expected)

    def test_mode_specific_token_contracts(self) -> None:
        src = (
            "#![cfg(test)]\n"
            "#[cfg(feature = \"mldsa-context\")]\n"
            "pub use crate::foo::*;\n"
        )

        # Mode 1: visibility ratchet skips inner attrs, emits outer ATTR, coalesces ::, skips strings
        vis = LEXER.tokenize_rust(
            src,
            skip_inner_attrs=True,
            emit_attrs=True,
            emit_strings=False,
            coalesce_double_colon=True,
        )
        self.assertEqual(
            vis,
            [
                ("ATTR", 'cfg(feature = "mldsa-context")', 2),
                ("IDENT", "pub", 3),
                ("IDENT", "use", 3),
                ("IDENT", "crate", 3),
                ("PUNCT", "::", 3),
                ("IDENT", "foo", 3),
                ("PUNCT", "::", 3),
                ("PUNCT", "*", 3),
                ("PUNCT", ";", 3),
            ],
        )

        # Mode 2: wildcard reexports emits INNER_ATTR and ATTR, coalesces ::, skips strings
        wc = LEXER.tokenize_rust(
            src,
            skip_inner_attrs=False,
            emit_attrs=True,
            emit_strings=False,
            coalesce_double_colon=True,
        )
        self.assertEqual(wc[0], ("INNER_ATTR", "cfg(test)", 1))
        self.assertEqual(wc[1:], vis)

        # Mode 3: cli mldsa cfg does not collapse attrs or ::, and emits unquoted STRING tokens
        cli = LEXER.tokenize_rust(
            src,
            skip_inner_attrs=False,
            emit_attrs=False,
            emit_strings=True,
            coalesce_double_colon=False,
        )
        self.assertIn(("STRING", "mldsa-context", 2), cli)
        self.assertNotIn("ATTR", [k for k, _, _ in cli])
        self.assertNotIn("INNER_ATTR", [k for k, _, _ in cli])
        self.assertNotIn("::", [v for _, v, _ in cli])

    def test_string_unquoting_exact_contract(self) -> None:
        src = (
            'const A: &str = "a\\"b\\\\c\\nd";\n'
            'const B: &str = r#"a\\"b\\\\c\\nd"#;\n'
            'const C: &str = "line1\\\nline2";\n'
        )
        tokens = LEXER.tokenize_rust(
            src,
            skip_inner_attrs=False,
            emit_attrs=False,
            emit_strings=True,
            coalesce_double_colon=False,
        )
        strings = [(val, line) for kind, val, line in tokens if kind == "STRING"]
        self.assertEqual(
            strings,
            [
                ('a"b\\cnd', 1),
                (r'a\"b\\c\nd', 2),
                ("line1\nline2", 3),
            ],
        )
        self.assertEqual(
            tokens,
            LEXER._tokenize_rust_fallback(
                src,
                skip_inner_attrs=False,
                emit_attrs=False,
                emit_strings=True,
                coalesce_double_colon=False,
            ),
        )

    def test_tokenize_rust_structural_and_fallbacks(self) -> None:
        simple = "#![allow(all)]\n#[cfg(test)]\npub fn f() {}\n"
        self.assertEqual(
            LEXER.tokenize_rust_structural(simple),
            [
                ("ATTR", "cfg(test)", 0),
                ("IDENT", "pub", 3),
                ("IDENT", "fn", 0),
                ("IDENT", "f", 0),
                ("PUNCT", "(", 0),
                ("PUNCT", ")", 0),
                ("PUNCT", "{", 0),
                ("PUNCT", "}", 0),
            ],
        )
        nested = "/* a /* b */ c */\npub struct S;\n"
        self.assertEqual(
            LEXER.tokenize_rust_structural(nested),
            LEXER._tokenize_rust_fallback(
                nested,
                skip_inner_attrs=True,
                emit_attrs=True,
                emit_strings=False,
                coalesce_double_colon=True,
            ),
        )

    def test_skip_balanced_and_skip_item(self) -> None:
        tokens = LEXER.tokenize_rust(
            "#[attr1]\n#[attr2]\nfn f(a: [u8; 2]) { let x = { 1 }; }\npub const NEXT: u8 = 1;\n",
            skip_inner_attrs=True,
            emit_attrs=True,
            emit_strings=False,
            coalesce_double_colon=True,
        )
        after_fn = LEXER.skip_item(tokens, 0)
        self.assertEqual(tokens[after_fn], ("IDENT", "pub", 4))

        after_const = LEXER.skip_item(tokens, after_fn)
        self.assertEqual(after_const, len(tokens))

        # skip_balanced on nested parens
        paren_tokens = [("PUNCT", "(", 1), ("PUNCT", "(", 1), ("PUNCT", ")", 1), ("PUNCT", ")", 1), ("IDENT", "end", 1)]
        self.assertEqual(LEXER.skip_balanced(paren_tokens, 0, "(", ")"), 4)


if __name__ == "__main__":
    unittest.main()
