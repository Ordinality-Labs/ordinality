"""Unit tests for hosted CLI documentation drift checks."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts import cli_docs_drift as drift
from scripts import cli_docs_parity as parity


def _make_cmd_spec(name: str) -> parity.CommandFlagsSpec:
    return parity.CommandFlagsSpec(name, False, {}, {})


class CliDocsHostedChecksTests(unittest.TestCase):
    def test_reverse_primary_flag_parity_for_hosted_unenroll_and_logout(self) -> None:
        self.assertIn("hosted unenroll", drift.REVERSE_FLAG_PARITY_COMMANDS)
        self.assertIn("hosted logout", drift.REVERSE_FLAG_PARITY_COMMANDS)
        unenroll_spec = parity.CommandFlagsSpec(
            "unenroll",
            False,
            {"--yes": False, "-y": False, "--confirm-digest": True, "--keep-credentials": False},
            {},
            primary_longs=("--yes", "--confirm-digest", "--keep-credentials"),
            primary_shorts=("-y",),
        )
        logout_spec = parity.CommandFlagsSpec("logout", False, {}, {})
        hosted_spec = parity.CommandFlagsSpec(
            "hosted", True, {}, {"unenroll": unenroll_spec, "logout": logout_spec}
        )
        commands = {"hosted": hosted_spec}
        sections = {
            "hosted": [
                "### `ord hosted <unenroll | logout>`",
                "- `ord hosted unenroll (--yes | --confirm-digest <hex48>) [--keep-credentials] [--json]`: removes pin.",
                "- `ord hosted logout [--json]`: removes local hosted credentials.",
            ]
        }
        self.assertEqual(
            drift.check_reverse_primary_flags(
                sections, commands, checked_commands=("hosted unenroll", "hosted logout")
            ),
            [],
        )
        mutated = {
            "hosted": [line.replace("--keep-credentials", "") for line in sections["hosted"]]
        }
        errs = drift.check_reverse_primary_flags(
            mutated, commands, checked_commands=("hosted unenroll",)
        )
        self.assertTrue(
            any("Primary flag `--keep-credentials` for `ord hosted unenroll`" in e for e in errs),
            errs,
        )

    def test_hosted_guide_subcommands_and_lock_parity_catches_omissions(self) -> None:
        hosted_spec = parity.CommandFlagsSpec(
            "hosted",
            True,
            {},
            {
                "preview": _make_cmd_spec("preview"),
                "enroll": _make_cmd_spec("enroll"),
                "unenroll": _make_cmd_spec("unenroll"),
                "logout": _make_cmd_spec("logout"),
                "login": _make_cmd_spec("login"),
            },
        )
        hosted_rs_body = (
            "pub fn hosted(command: &HostedCommand, ctx: &RunContext) {\n"
            "    let mode = match command {\n"
            "        HostedCommand::Preview(_) => LockMode::Read,\n"
            "        HostedCommand::Enroll(_)\n"
            "        | HostedCommand::Unenroll(_)\n"
            "        | HostedCommand::Logout(_) => LockMode::Write,\n"
            '        #[cfg(feature = "hosted-client")]\n'
            "        HostedCommand::Login(_) => LockMode::Write,\n"
            "    };\n"
            "}\n"
        )
        good_hosted_md = (
            "### `ord hosted <preview | enroll | unenroll | logout | login>`\n\n"
            "#### Lock modes\n\n"
            "- Shared read lock: `preview`.\n"
            "- Exclusive write lock (no working-copy snapshot): `enroll`, `unenroll`, `logout`, "
            "and (with `--features hosted-client`) `login`.\n\n"
            "- `ord hosted preview`: preview.\n"
            "- `ord hosted enroll`: enroll.\n"
            "- `ord hosted unenroll`: unenroll.\n"
            "- `ord hosted logout [--json]`: logout.\n"
            "- `ord hosted login`: login.\n"
        )
        good_m2 = (
            "Note that mutating `ord hosted` subcommands (`enroll`, `unenroll`, `logout`) "
            "also take an exclusive write lock.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hosted_md = root / "proofs-and-hosted.md"
            m2 = root / "m2.md"
            hosted_rs = root / "hosted.rs"
            hosted_md.write_text(good_hosted_md, encoding="utf-8")
            m2.write_text(good_m2, encoding="utf-8")
            hosted_rs.write_text(hosted_rs_body, encoding="utf-8")

            self.assertEqual(
                drift.check_hosted_guide_subcommands_parity(
                    hosted_md, m2, hosted_rs, {"hosted": hosted_spec}
                ),
                [],
            )

            hosted_md.write_text(
                good_hosted_md.replace(" | logout", "")
                .replace(", `logout`", "")
                .replace("- `ord hosted logout [--json]`: logout.\n", ""),
                encoding="utf-8",
            )
            m2.write_text(good_m2.replace(", `logout`", ""), encoding="utf-8")
            errs = drift.check_hosted_guide_subcommands_parity(
                hosted_md, m2, hosted_rs, {"hosted": hosted_spec}
            )
            self.assertTrue(any("heading omits subcommand `logout`" in e for e in errs), errs)
            self.assertTrue(any("omits subcommand entry `ord hosted logout`" in e for e in errs), errs)
            self.assertTrue(any("Exclusive write lock" in e and "`logout`" in e for e in errs), errs)
            self.assertTrue(any("docs/m2/README.md" in e and "`logout`" in e for e in errs), errs)

    def test_hosted_diagnostics_docs_parity_catches_omissions(self) -> None:
        doctor_rs_body = (
            'checks.push(DoctorCheck { name: "hosted_enrollment", status: CheckStatus::Ok, message: String::new() });\n'
            'checks.push(DoctorCheck { name: "hosted_transport", status: CheckStatus::Ok, message: String::new() });\n'
            'checks.push(DoctorCheck { name: "hosted_credentials", status: CheckStatus::Ok, message: String::new() });\n'
        )
        bugreport_rs_body = (
            'obj.field_bool("pin_present", self.pin_present);\n'
            'obj.field_bool("credentials_valid", self.credentials_valid);\n'
            'obj.field_opt_str("identity", self.identity.as_deref());\n'
            'let _ = writeln!(out, "## Hosted State (Redacted, Local-Only)");\n'
        )
        good_m2 = (
            "### `ord doctor [--json]`\n\n"
            "- Hosted state checks: `hosted_enrollment`, `hosted_transport`, and `hosted_credentials`.\n"
        )
        good_m3 = (
            "### `ord bugreport [--output <PATH>] [--json]`\n\n"
            "Emits `## Hosted State (Redacted, Local-Only)` and JSON fields "
            "`pin_present`, `credentials_valid`, and `identity`.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doctor_rs = root / "doctor_hosted.rs"
            bugreport_rs = root / "bugreport_hosted.rs"
            m2 = root / "m2.md"
            m3 = root / "m3.md"
            doctor_rs.write_text(doctor_rs_body, encoding="utf-8")
            bugreport_rs.write_text(bugreport_rs_body, encoding="utf-8")
            m2.write_text(good_m2, encoding="utf-8")
            m3.write_text(good_m3, encoding="utf-8")

            self.assertEqual(
                drift.check_hosted_diagnostics_docs_parity(doctor_rs, bugreport_rs, m2, m3),
                [],
            )

            m2.write_text(good_m2.replace("`hosted_credentials`", ""), encoding="utf-8")
            m3.write_text(
                good_m3.replace("## Hosted State (Redacted, Local-Only)", "").replace(
                    "`credentials_valid`", ""
                ),
                encoding="utf-8",
            )
            errs = drift.check_hosted_diagnostics_docs_parity(doctor_rs, bugreport_rs, m2, m3)
            self.assertTrue(any("`hosted_credentials`" in e for e in errs), errs)
            self.assertTrue(any("## Hosted State (Redacted, Local-Only)" in e for e in errs), errs)
            self.assertTrue(any("`credentials_valid`" in e for e in errs), errs)

    def test_agent_checkpoint_and_mcp_parity_catches_omissions(self) -> None:
        cp_subs = {name: _make_cmd_spec(name) for name in ("list", "show", "diff")}
        commands = {
            "agent": parity.CommandFlagsSpec(
                "agent",
                False,
                {},
                {"checkpoint": parity.CommandFlagsSpec("checkpoint", False, {}, cp_subs)},
            )
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            m2 = tmp_root / "docs" / "m2" / "README.md"
            aw = tmp_root / "docs" / "guides" / "agent-workflows.md"
            ts = tmp_root / "sidecars" / "ord-mcp" / "src" / "toolsets.rs"
            for p in (m2, aw, ts):
                p.parent.mkdir(parents=True, exist_ok=True)

            good_m2 = (
                "`ord agent checkpoint list`, `ord agent checkpoint show`, "
                "`ord agent checkpoint diff`\n"
            )
            good_aw = (
                "`ord agent checkpoint list`, `ord agent checkpoint show`, "
                "`ord agent checkpoint diff`\n"
                "`ord_agent_checkpoint_list`, `ord_agent_checkpoint_show`, "
                "`ord_agent_checkpoint_diff`\n"
            )
            ts.write_text(
                'pub const AGENT_TOOLS: &[&str] = &[\n'
                '    "ord_agent_checkpoint_list",\n'
                '    "ord_agent_checkpoint_show",\n'
                '    "ord_agent_checkpoint_diff",\n'
                '];\n',
                encoding="utf-8",
            )
            m2.write_text(good_m2, encoding="utf-8")
            aw.write_text(good_aw, encoding="utf-8")

            self.assertEqual(
                drift.check_agent_checkpoint_and_mcp_parity(tmp_root, commands=commands),
                [],
            )

            m2.write_text(good_m2.replace("`ord agent checkpoint show`", ""), encoding="utf-8")
            aw.write_text(
                good_aw.replace("`ord agent checkpoint diff`", "")
                .replace("`ord_agent_checkpoint_show`", "")
                .replace("`ord_agent_checkpoint_diff`", ""),
                encoding="utf-8",
            )
            errors = drift.check_agent_checkpoint_and_mcp_parity(tmp_root, commands=commands)
            self.assertTrue(any("ord agent checkpoint show" in e and "docs/m2/README.md" in e for e in errors), errors)
            self.assertTrue(any("ord agent checkpoint diff" in e and "docs/guides/agent-workflows.md" in e for e in errors), errors)
            self.assertTrue(any("ord_agent_checkpoint_show" in e for e in errors), errors)
            self.assertTrue(any("ord_agent_checkpoint_diff" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
