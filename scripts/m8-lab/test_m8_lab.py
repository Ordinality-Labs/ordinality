#!/usr/bin/env python3
"""Unit tests for scripts/m8-lab/m8_lab.py."""

from __future__ import annotations

import copy
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlparse

LAB_DIR = Path(__file__).resolve().parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import m8_lab  # noqa: E402

HOME_PATH_PATTERNS = (
    re.compile(r"/home/[A-Za-z0-9._-]+"),
    re.compile(r"/Users/[A-Za-z0-9._-]+"),
    re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+"),
)


class M8LabTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_init_and_validate_loopback_distinct_ports_and_sha384_pins(self) -> None:
        lab_dir = self.root / "lab"
        summary = m8_lab.init_lab(lab_dir, host="127.0.0.1", base_port=28100)
        profile_path = Path(summary["profilePath"])
        self.assertTrue(profile_path.is_file())
        self.assertEqual(summary["certCount"], len(m8_lab.ALL_LOGICAL_IDS))

        raw_profile = profile_path.read_text(encoding="utf-8")
        profile = json.loads(raw_profile)

        validation = m8_lab.validate_profile(profile)
        self.assertTrue(validation["valid"])
        self.assertEqual(validation["serviceCount"], len(m8_lab.ALL_LOGICAL_IDS))
        self.assertEqual(len(validation["ports"]), len(set(validation["ports"])))
        self.assertEqual(len(validation["ports"]), len(m8_lab.ALL_LOGICAL_IDS))

        # Check every endpoint is loopback and has a valid sha384 identityDigest.
        endpoints = [
            profile["services"]["hostedService"],
            profile["services"]["postgres"],
            profile["services"]["backupCustody"],
            profile["services"]["telemetry"],
            *profile["services"]["witnessOperators"],
        ]
        digests: set[str] = set()
        for entry in endpoints:
            parsed = urlparse(entry["endpoint"])
            self.assertEqual(parsed.hostname, "127.0.0.1")
            self.assertRegex(entry["identityDigest"], r"^sha384:[0-9a-f]{96}$")
            digests.add(entry["identityDigest"])
        self.assertEqual(len(digests), len(m8_lab.ALL_LOGICAL_IDS))

        # Profile JSON must never contain private keys or raw generated passwords.
        self.assertNotIn("PRIVATE KEY", raw_profile)
        pg_password = (lab_dir / "secrets" / "pg-password.secret").read_text(encoding="utf-8").strip()
        self.assertTrue(len(pg_password) >= 24)
        self.assertNotIn(pg_password, raw_profile)
        self.assertNotIn(pg_password, json.dumps(summary))

        # CLI validate subcommand exits 0 on the generated profile.
        exit_code = m8_lab.main(["validate", str(profile_path)])
        self.assertEqual(exit_code, 0)

    def test_validate_rejects_non_loopback_and_duplicate_ports(self) -> None:
        lab_dir = self.root / "lab-neg"
        summary = m8_lab.init_lab(lab_dir, host="127.0.0.1", base_port=28200)
        profile = json.loads(Path(summary["profilePath"]).read_text(encoding="utf-8"))

        bad_host = copy.deepcopy(profile)
        bad_host["services"]["hostedService"]["endpoint"] = "https://203.0.113.10:28200"
        with self.assertRaises(m8_lab.LabError) as ctx:
            m8_lab.validate_profile(bad_host)
        self.assertEqual(ctx.exception.code, "ERR_M8_LAB_ENDPOINT")

        bad_port = copy.deepcopy(profile)
        bad_port["services"]["backupCustody"]["endpoint"] = "https://127.0.0.1:28200"
        with self.assertRaises(m8_lab.LabError) as ctx:
            m8_lab.validate_profile(bad_port)
        self.assertEqual(ctx.exception.code, "ERR_M8_LAB_PORT_COLLISION")

        bad_pin = copy.deepcopy(profile)
        bad_pin["services"]["telemetry"]["identityDigest"] = "sha256:" + "0" * 64
        with self.assertRaises(m8_lab.LabError) as ctx:
            m8_lab.validate_profile(bad_pin)
        self.assertEqual(ctx.exception.code, "ERR_M8_LAB_TLS_PIN")

    def test_validate_rejects_secrets_and_shared_independence(self) -> None:
        lab_dir = self.root / "lab-sec"
        summary = m8_lab.init_lab(lab_dir, host="127.0.0.1", base_port=28300)
        profile = json.loads(Path(summary["profilePath"]).read_text(encoding="utf-8"))

        bad_secret = copy.deepcopy(profile)
        bad_secret["services"]["hostedService"]["endpoint"] = "https://user:pass@127.0.0.1:28300"
        with self.assertRaises(m8_lab.LabError) as ctx:
            m8_lab.validate_profile(bad_secret)
        self.assertEqual(ctx.exception.code, "ERR_M8_LAB_SECRET_IN_PROFILE")

        bad_indep = copy.deepcopy(profile)
        bad_indep["m8"]["independence"]["TELEMETRY-01"]["keyCustody"] = (
            bad_indep["m8"]["independence"]["BACKUP-CUSTODY-01"]["keyCustody"]
        )
        with self.assertRaises(m8_lab.LabError) as ctx:
            m8_lab.validate_profile(bad_indep)
        self.assertEqual(ctx.exception.code, "ERR_M8_LAB_INDEPENDENCE")

    def test_up_fails_closed_when_binaries_missing(self) -> None:
        lab_dir = self.root / "lab-up"
        m8_lab.init_lab(lab_dir, host="127.0.0.1", base_port=28400)
        empty_bins = self.root / "empty-bins"
        empty_bins.mkdir()
        with self.assertRaises(m8_lab.LabError) as ctx:
            m8_lab.start_lab(lab_dir, empty_bins)
        self.assertEqual(ctx.exception.code, "ERR_M8_LAB_BINARY_MISSING")

    def test_privacy_guard_no_hardcoded_home_paths(self) -> None:
        for name in ("m8_lab.py", "README.md", "test_m8_lab.py"):
            content = (LAB_DIR / name).read_text(encoding="utf-8")
            for pattern in HOME_PATH_PATTERNS:
                self.assertIsNone(
                    pattern.search(content),
                    f"hardcoded home path matched {pattern.pattern!r} in {name}",
                )


if __name__ == "__main__":
    unittest.main()
