import unittest

from resolve_registry import HEADER_END, merge


BASE = HEADER_END + "pub mod a;\npub mod z;\n\npub use a::A;\n"
LEFT = BASE.replace("pub mod z;", "pub mod b;\npub mod z;") + "pub use b::{B, D};\n"
RIGHT = BASE.replace("pub mod z;", "pub mod c;\npub mod z;") + "pub use c::C;\n"


class RegistryTest(unittest.TestCase):
    def test_adjacent_modules_and_appended_exports(self):
        expected = LEFT.replace("pub mod z;", "pub mod c;\npub mod z;") + "pub use c::C;\n"
        self.assertEqual(merge(BASE, LEFT, RIGHT), expected)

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
