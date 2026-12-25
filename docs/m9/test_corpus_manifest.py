"""Tests for the M9 corpus manifest and generator (SCRUM-329, R9, AC-08).

Run: python3 -m unittest discover -s docs/m9 -p 'test_corpus_manifest.py'
"""
import copy
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

try:
    from docs.m9 import corpus_tool as ct
except ModuleNotFoundError:
    import corpus_tool as ct

SCHEMA = Path(__file__).resolve().parent / "schemas" / "m9-corpus-manifest-v1.schema.json"
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int}


def resolve(ref, root):
    node = root
    for part in ref.lstrip("#/").split("/"):
        node = node[part]
    return node


def check(value, schema, root, path="$"):
    errs = []
    if "$ref" in schema:
        schema = resolve(schema["$ref"], root)
    if "const" in schema and value != schema["const"]:
        errs.append(f"{path}: expected {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: {value!r} not in enum")
    t = schema.get("type")
    if t and (not isinstance(value, TYPES[t]) or (t == "integer" and isinstance(value, bool))):
        return errs + [f"{path}: expected {t}"]
    if "pattern" in schema and not re.search(schema["pattern"], value):
        errs.append(f"{path}: does not match {schema['pattern']}")
    if isinstance(value, dict):
        for k in schema.get("required", []):
            if k not in value:
                errs.append(f"{path}: missing {k}")
        for k, sub in schema.get("properties", {}).items():
            if k in value:
                errs += check(value[k], sub, root, f"{path}.{k}")
    if isinstance(value, list) and "items" in schema:
        for i, v in enumerate(value):
            errs += check(v, schema["items"], root, f"{path}[{i}]")
    return errs


class ManifestPins(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.man = ct.load_manifest()

    def test_schema_valid(self):
        schema = json.loads(SCHEMA.read_text())
        self.assertEqual(check(self.man, schema, schema), [])

    def test_trail_has_forty_prs_each_recovered_or_explained(self):
        prs = self.man["trail"]["prs"]
        self.assertEqual(len(prs), 40)
        self.assertEqual([p["pr"] for p in prs], ct.TRAIL_PRS)
        for p in prs:
            self.assertTrue(p["recovered"] or p["reason"], p["pr"])

    def test_published_totals_reproduced_or_recorded(self):
        t = self.man["trail"]
        for k, v in ct.TRAIL_TOTALS.items():
            self.assertTrue(t["reproduced_totals"][k] == v or k in t["differences"], k)

    def test_totals_match_published_numbers(self):
        r = self.man["trail"]["reproduced_totals"]
        self.assertEqual(
            (r["prs"], r["pairs"], r["pairs_sharing_path"], r["pairs_conflicting"],
             r["pairs_clean_overlap"]), (40, 780, 72, 29, 43))
        self.assertEqual(
            (r["greedy_groups_real_conflict"], r["greedy_groups_file_overlap"]), (4, 8))

    def test_synthetic_covers_every_feature(self):
        feats = " ".join(c["feature"] for c in self.man["synthetic"]["cases"])
        for f in ("renames", "deletions", "modes", "binary", "symlinks", "submodules",
                  "criss-cross", "order effects", "divergent", "missing objects"):
            self.assertIn(f, feats)

    def test_bundle_within_limit_and_digest_pinned(self):
        b = self.man["bundle"]
        self.assertLessEqual(b["size"], ct.BUNDLE_LIMIT)
        self.assertTrue(b["committed"])
        self.assertEqual(ct.check_manifest(), [])


class Refusals(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, man, name="m.json"):
        p = self.tmp / name
        p.write_text(json.dumps(man))
        return p

    def test_missing_manifest_refused(self):
        self.assertTrue(ct.check_manifest(self.tmp / "none.json", deep=False))

    def test_changed_synthetic_case_refused(self):
        man = copy.deepcopy(ct.load_manifest())
        man["synthetic"]["cases"][0]["base"] = "0" * 40
        self.assertTrue(any("synthetic" in p for p in ct.check_manifest(self.write(man), deep=False)))

    def test_changed_bundle_digest_refused(self):
        man = copy.deepcopy(ct.load_manifest())
        man["bundle"]["sha384"] = "0" * 96
        self.assertTrue(any("bundle digest" in p for p in ct.check_manifest(self.write(man), deep=False)))

    def test_missing_bundle_refused(self):
        man = copy.deepcopy(ct.load_manifest())
        man["bundle"]["path"] = "docs/m9/corpus/absent.bundle"
        self.assertTrue(any("bundle missing" in p for p in ct.check_manifest(self.write(man), deep=False)))

    def test_unrecoverable_without_reason_refused(self):
        man = copy.deepcopy(ct.load_manifest())
        man["trail"]["prs"][0] = {"pr": 472, "recovered": False}
        self.assertTrue(any("without a reason" in p for p in ct.check_manifest(self.write(man), deep=False)))

    def test_unrecorded_total_difference_refused(self):
        man = copy.deepcopy(ct.load_manifest())
        man["trail"]["reproduced_totals"]["pairs_conflicting"] = 30
        self.assertTrue(any("not recorded" in p for p in ct.check_manifest(self.write(man), deep=False)))

    def test_wrong_schema_refused(self):
        man = copy.deepcopy(ct.load_manifest())
        man["schema"] = "other/v1"
        self.assertTrue(ct.check_manifest(self.write(man), deep=False))


class SyntheticGenerator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, tmp, True)
        cls.repo = tmp / "r.git"
        ct.run(["git", "init", "--bare", "-q", str(cls.repo)])
        ct.populate_synthetic(cls.repo)

    def test_two_runs_are_byte_identical(self):
        a = ct.canonical(ct.synthetic_manifest())
        b = ct.canonical(ct.synthetic_manifest())
        self.assertEqual(a, b)
        self.assertEqual(a, ct.canonical(ct.load_manifest()["synthetic"]["cases"]))

    def test_intended_classes_hold(self):
        for c in ct.load_manifest()["synthetic"]["cases"]:
            if c["intended"] in ("clean", "conflict"):
                self.assertEqual(c["observed"]["pair"], c["intended"], c["name"])

    def test_oracle_adapter_replays_all_cases(self):
        rows = ct.replay_synthetic(ct.load_manifest(), self.repo, ct.OracleAdapter())
        self.assertTrue(rows)
        self.assertTrue(all(r["expected"] == r["got"] for r in rows))

    def test_rehearsal_adapter_without_ord_reports_unavailable(self):
        adapter = ct.RehearsalAdapter()
        adapter.ord = None
        rows = ct.replay_synthetic(ct.load_manifest(), None, adapter)
        self.assertTrue(all(r["got"] == "unavailable" for r in rows))

    @unittest.skipUnless(ct.find_ord(), "needs a built ord (ORD_BIN or CARGO_TARGET_DIR)")
    def test_rehearsal_adapter_matches_the_oracle_except_known_cases(self):
        rows = ct.replay_synthetic(ct.load_manifest(), self.repo, ct.RehearsalAdapter())
        self.assertTrue(rows)
        self.assertEqual(ct.unexpected(rows), [])
        disagreed = {r["case"] for r in rows if r["expected"] != r["got"]}
        self.assertEqual(disagreed, set(ct.KNOWN_DISAGREEMENTS))
        for r in rows:
            if r["case"] in ("delete-vs-edit", "binary-both-change", "mode-vs-mode"):
                self.assertEqual(r["expected"], r["got"], r["case"])

    @unittest.skipUnless(ct.find_ord(), "needs a built ord (ORD_BIN or CARGO_TARGET_DIR)")
    def test_rehearsal_reproduces_the_trail_with_pinned_differences(self):
        man = ct.load_manifest()
        if ct.git(ct.HERE.parent.parent, "cat-file", "-e", man["trail"]["base"]["oid"] + "^{commit}",
                  check=False).returncode:
            self.skipTest("the Trail base commit is not in this checkout")
        result = ct.replay_trail(man, ct.HERE.parent.parent, ct.find_ord())
        self.assertTrue(result["complete"])
        self.assertEqual(result["candidate_states"], ["rehearsed"])
        self.assertEqual(result["found"]["pairs"], 780)
        self.assertTrue(result["match"], result["found"])


if __name__ == "__main__":
    unittest.main()
