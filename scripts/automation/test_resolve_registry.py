import unittest
from pathlib import Path

from scripts.automation.resolve_registry import HEADER_END, REGISTRY, merge, parse


BASE = HEADER_END + "pub mod a;\npub use ext_crate::m;\npub mod z;\n\npub use a::A;\npub use m::M;\n"
LEFT = BASE.replace("pub use ext_crate::m;", "pub mod b;\npub use ext_crate::m;") + "pub use b::{B, D};\n"
RIGHT = BASE.replace("pub use ext_crate::m;", "pub mod c;\npub use ext_crate::m;") + "pub use c::C;\n"


class RegistryTest(unittest.TestCase):
    def test_adjacent_modules_and_appended_exports(self):
        expected = LEFT.replace("pub use ext_crate::m;", "pub mod c;\npub use ext_crate::m;") + "pub use c::C;\n"
        self.assertEqual(merge(BASE, LEFT, RIGHT), expected)

    def test_real_server_core_registry_parses(self):
        repo_root = Path(__file__).resolve().parents[2]
        source = (repo_root / REGISTRY).read_text(encoding="utf-8")
        _, modules, _ = parse(source)
        self.assertEqual(modules["change_proof"], "pub mod change_proof;\n")
        self.assertEqual(modules["offline_bundle"], "pub mod offline_bundle;\n")
        self.assertNotIn("m8_wire", modules)

    def test_parses_existing_cfg_test_module(self):
        source = HEADER_END + "pub mod a;\n#[cfg(test)]\nmod m8_wire;\npub mod z;\n"
        _, modules, _ = parse(source)
        self.assertEqual(modules["m8_wire"], "#[cfg(test)]\nmod m8_wire;\n")

    def test_declines_non_additive_or_ambiguous_changes(self):
        for side in [
            LEFT,
            RIGHT.replace("pub mod z;\n", ""),
            RIGHT.replace("pub mod a;", "mod a;"),
            RIGHT.replace("a::A", "a::{A, X}"),
            RIGHT.replace("c::C", "c::{C as D}"),
            RIGHT.replace("c::C", "c::b"),
            RIGHT.replace("c::C", "c::*"),
            RIGHT.replace("pub mod c;", "#[cfg(test)]\npub mod c;"),
            RIGHT + "fn main() {}\n",
        ]:
            with self.subTest(side=side), self.assertRaises(ValueError):
                merge(BASE, LEFT, side)
