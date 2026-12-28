"""Regression tests for tightened naming guard brand, wire, and camelCase regexes."""

from __future__ import annotations

from scripts import naming_guard as NG

# Construct synthetic legacy tokens via concatenation so this test module itself
# never contains literal forbidden naming tokens.
LEGACY_WORD = "s" + "or"
LEGACY_UPPER = "S" + "OR"
LEGACY_CAMEL = "S" + "or"
LEGACY_REFS = "refs/" + LEGACY_WORD + "/"
LEGACY_CAMEL_CHANGE = LEGACY_WORD + "Change"
LEGACY_PASCAL_CHANGE = LEGACY_CAMEL + "Change"
LEGACY_BRAND_A = "successor-" + "ordinal"
LEGACY_BRAND_SNAKE = "successor_" + "ordinal"
LEGACY_BRAND_DOTTED = "successor." + "ordinal"
LEGACY_BRAND_PASCAL = "Successor" + "Ordinal"
LEGACY_BRAND_CAMEL = "successor" + "Ordinal"


class NamingGuardRegexMixin:
    def test_known_text_extensions_with_nul_are_scanned_and_binary_fixtures_skipped(self) -> None:
        payload = (
            b"let x = b\"prefix\x00suffix\";\xff\n"
            + f"{LEGACY_BRAND_A}\n{LEGACY_REFS}heads/main\n{LEGACY_WORD}\n".encode("utf-8")
        )
        self.assertTrue(NG.is_binary_content(payload))
        for text_path in ("crates/example/src/lib.rs", "scripts/Example.PY"):
            with self.subTest(text_path=text_path):
                self.assertTrue(NG.is_known_text_path(text_path))
                scan = NG.scan_content(text_path, payload)
                self.assertEqual((len(scan.brand_hits), len(scan.wire_hits), len(scan.legacy_hits)), (1, 1, 1))
        for bin_path in ("a/f.bin", "a/f.bundle", "a/f.txt.pqsig", "a/f.ocp"):
            with self.subTest(bin_path=bin_path):
                self.assertFalse(NG.is_known_text_path(bin_path))
                scan = NG.scan_content(bin_path, payload)
                self.assertEqual((scan.brand_hits, scan.wire_hits, scan.legacy_hits), ((), (), ()))

    def test_tightened_brand_wire_and_lower_camel_tokens_in_content_and_paths(self) -> None:
        brand_variants = (
            LEGACY_BRAND_SNAKE,
            LEGACY_BRAND_DOTTED,
            LEGACY_BRAND_PASCAL,
            LEGACY_BRAND_CAMEL,
        )
        for token in brand_variants:
            with self.subTest(brand_token=token):
                scan = NG.scan_content("docs/brand.md", f"legacy: {token}\n".encode("utf-8"))
                self.assertEqual(len(scan.brand_hits), 1)
                self.assertEqual(scan.brand_hits[0].token, token)
                self.assertEqual(scan.brand_hits[0].replacement, "ordinality / Ordinality")
                self.assertEqual(scan.wire_hits, ())
                self.assertEqual(scan.legacy_hits, ())

                path_errors = NG.check_path(f"docs/{token}/spec.md")
                self.assertEqual(len(path_errors), 1)
                self.assertIn("forbidden legacy brand token", path_errors[0])
                self.assertIn("ordinality / Ordinality", path_errors[0])

        # CamelCase and PascalCase legacy change tokens must be classified as
        # zero-tolerance wire hits and deduplicated against lowerCamelCase/CamelCase
        # legacy identifier hits via occupied_spans.
        for token in (LEGACY_CAMEL_CHANGE, LEGACY_PASCAL_CHANGE):
            with self.subTest(wire_change_token=token):
                scan = NG.scan_content("docs/wire.md", f"field: {token}\n".encode("utf-8"))
                self.assertEqual(scan.brand_hits, ())
                self.assertEqual(len(scan.wire_hits), 1)
                self.assertEqual(scan.wire_hits[0].token, token)
                self.assertEqual(scan.wire_hits[0].replacement, "ord-change")
                self.assertEqual(scan.legacy_hits, ())

                path_errors = NG.check_path(f"docs/{token}.md")
                self.assertEqual(len(path_errors), 1)
                self.assertIn("forbidden legacy wire token", path_errors[0])
                self.assertIn("ord-change", path_errors[0])

        # LowerCamelCase legacy identifier prefixes must be caught in both content and paths.
        lower_camel_tokens = (
            LEGACY_WORD + "Repo",
            LEGACY_WORD + "Config",
            LEGACY_WORD + "Dir",
        )
        for token in lower_camel_tokens:
            with self.subTest(lower_camel_token=token):
                scan = NG.scan_content("src/lib.ts", f"const {token} = 1;\n".encode("utf-8"))
                self.assertEqual(scan.brand_hits, ())
                self.assertEqual(scan.wire_hits, ())
                self.assertEqual(len(scan.legacy_hits), 1)
                self.assertEqual(scan.legacy_hits[0].token, LEGACY_WORD)
                self.assertEqual(scan.legacy_hits[0].replacement, "Ord")

                path_errors = NG.check_path(f"src/{token}.ts")
                self.assertEqual(len(path_errors), 1)
                self.assertIn("forbidden legacy token", path_errors[0])
                self.assertIn("Ord", path_errors[0])

        # Benign camelCase English paths must produce zero errors.
        for good_path in (
            "src/cursorChange.ts",
            "src/sensorChange.ts",
            "src/cursorDir.ts",
            "src/sensorConfig.ts",
            "src/processorRepo.ts",
            "src/sponsorLink.ts",
            "src/sortOrder.ts",
        ):
            with self.subTest(good_path=good_path):
                self.assertEqual(NG.check_path(good_path), [])

    def test_binary_payload_with_nul_after_8192_bytes_is_exempt(self) -> None:
        header = (
            f"# v2 git bundle\n"
            f"-{'a' * 40} merge {LEGACY_WORD} {LEGACY_BRAND_A}\n"
            + ("0" * 40 + " refs/heads/main\n") * 200
        ).encode("utf-8")
        self.assertGreater(len(header), 8192)
        bundle_payload = header + b"\nPACK\x00\x00\x00\x02" + LEGACY_WORD.encode("utf-8")
        self.assertTrue(NG.is_binary_content(bundle_payload))
        scan = NG.scan_content("docs/m9/corpus/thin.bundle", bundle_payload)
        self.assertEqual(scan.brand_hits, ())
        self.assertEqual(scan.wire_hits, ())
        self.assertEqual(scan.legacy_hits, ())

    def test_acronym_prefixed_digit_suffixed_and_english_wire_boundaries(self) -> None:
        # Acronym-prefixed mixed-case legacy identifiers must be caught in content and paths.
        acronym_camel_tokens = (
            "PQ" + LEGACY_CAMEL + "Client",
            "HTTP" + LEGACY_CAMEL + "Repo",
            "CLI" + LEGACY_CAMEL + "Args",
        )
        for token in acronym_camel_tokens:
            with self.subTest(acronym_camel_token=token):
                scan = NG.scan_content("src/client.rs", f"struct {token};\n".encode("utf-8"))
                self.assertEqual(scan.brand_hits, ())
                self.assertEqual(scan.wire_hits, ())
                self.assertEqual(len(scan.legacy_hits), 1)
                self.assertEqual(scan.legacy_hits[0].token, LEGACY_CAMEL)
                self.assertEqual(scan.legacy_hits[0].replacement, "Ord")

                path_errors = NG.check_path(f"src/{token}.rs")
                self.assertEqual(len(path_errors), 1)
                self.assertIn("forbidden legacy token", path_errors[0])
                self.assertIn("Ord", path_errors[0])

        # Digit-suffixed legacy tokens (including mixed-case deduplicated via occupied_spans)
        # must be caught in content and paths with a single hit count.
        digit_suffixed_cases = (
            (LEGACY_WORD + "1", LEGACY_WORD),
            (LEGACY_UPPER + "2", LEGACY_UPPER),
            (LEGACY_CAMEL + "1", LEGACY_CAMEL),
        )
        for token, expected_match in digit_suffixed_cases:
            with self.subTest(digit_suffixed_token=token):
                scan = NG.scan_content("src/tokens.rs", f"let {token} = 1;\n".encode("utf-8"))
                self.assertEqual(scan.brand_hits, ())
                self.assertEqual(scan.wire_hits, ())
                self.assertEqual(len(scan.legacy_hits), 1)
                self.assertEqual(scan.legacy_hits[0].token, expected_match)
                self.assertEqual(scan.legacy_hits[0].replacement, "ord")

                path_errors = NG.check_path(f"src/{token}.rs")
                self.assertEqual(len(path_errors), 1)
                self.assertIn("forbidden legacy token", path_errors[0])
                self.assertIn("ord", path_errors[0])

        # Valid English identifiers ending with the legacy suffix before _change, -change, or ~,
        # as well as ALL-CAPS English words, must pass both content and path checks.
        benign_english_tokens = (
            "cursor_change",
            "cursor-change",
            "sensor_change",
            "sensor-change",
            "processor_change",
            "cursor~1",
            "CURSOR",
            "SORT",
        )
        for token in benign_english_tokens:
            with self.subTest(benign_english_token=token):
                scan = NG.scan_content("docs/english.md", f"value: {token}\n".encode("utf-8"))
                self.assertEqual(scan.brand_hits, ())
                self.assertEqual(scan.wire_hits, ())
                self.assertEqual(scan.legacy_hits, ())
                self.assertEqual(NG.check_path(f"docs/{token}.md"), [])
