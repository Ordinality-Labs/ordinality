import os
import re
import shutil
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = ROOT / "deploy" / "helm" / "ordinality-appliance"
README_FILE = CHART_DIR / "README.md"
VALUES_FILE = CHART_DIR / "values.yaml"
SECRETS_TEMPLATE = CHART_DIR / "templates" / "secrets.yaml"
BOOTSTRAP_TEMPLATE = CHART_DIR / "templates" / "bootstrap-job.yaml"
POSTGRES_TEMPLATE = CHART_DIR / "templates" / "postgres.yaml"


def _require_helm(test_case: unittest.TestCase) -> str:
    helm = shutil.which("helm")
    if helm is None:
        if (
            os.environ.get("GITHUB_ACTIONS") == "true"
            or os.environ.get("ORD_REQUIRE_HELM") == "1"
        ):
            test_case.fail(
                "helm CLI is required in CI (or with ORD_REQUIRE_HELM=1) to verify "
                "deploy/helm/ordinality-appliance"
            )
        test_case.skipTest("helm CLI not installed on PATH")
    return helm


def _split_yaml_docs(rendered: str) -> list[str]:
    return [doc.strip() for doc in re.split(r"(?m)^---\s*$", rendered) if doc.strip()]


_YAML_KEY_LINE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:\s*(.*))?$")
_HELM_SET_KEY_RE = re.compile(
    r"""--set(?:-(?:string|file|json))?\s+["']?([A-Za-z_][A-Za-z0-9_.-]*?)(?:\[\d+\])?="""
)
_INLINE_BACKTICK_RE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
_BACKTICK_HELM_KEY_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)+)(?:=.*)?$"
)
_NON_HELM_DOTTED_SUFFIXES = frozenset(
    {
        "com",
        "conf",
        "der",
        "dev",
        "html",
        "io",
        "json",
        "jsonl",
        "local",
        "md",
        "net",
        "ocp",
        "org",
        "pem",
        "py",
        "rs",
        "sh",
        "toml",
        "txt",
        "yaml",
        "yml",
    }
)


def _extract_yaml_value_paths(values_text: str) -> set[str]:
    """Extract all dotted YAML key paths from values.yaml without third-party packages."""
    paths: set[str] = set()
    stack: list[tuple[int, str]] = []
    block_scalar_indent: int | None = None
    for raw_line in values_text.splitlines():
        if not raw_line.strip():
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if block_scalar_indent is not None:
            if indent > block_scalar_indent:
                continue
            block_scalar_indent = None
        stripped = raw_line.lstrip(" ")
        if stripped.startswith("#") or stripped.startswith("-"):
            continue
        match = _YAML_KEY_LINE_RE.match(stripped)
        if not match:
            continue
        key = match.group(1)
        rest = (match.group(2) or "").strip()
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, key))
        paths.add(".".join(name for _, name in stack))
        if rest.startswith(("|", ">")):
            block_scalar_indent = indent
    return paths


def _extract_readme_helm_value_keys(readme_text: str, top_level_keys: set[str]) -> set[str]:
    """Extract Helm value keys from --set* flags and backticked dotted paths in README.md."""
    keys: set[str] = set()
    for match in _HELM_SET_KEY_RE.finditer(readme_text):
        keys.add(match.group(1))
    for match in _INLINE_BACKTICK_RE.finditer(readme_text):
        span = match.group(1).strip()
        key_match = _BACKTICK_HELM_KEY_RE.match(span)
        if not key_match:
            continue
        candidate = key_match.group(1)
        parts = candidate.split(".")
        if parts[0] not in top_level_keys:
            continue
        if parts[-1].lower() in _NON_HELM_DOTTED_SUFFIXES:
            continue
        keys.add(candidate)
    return keys


def _extract_block(text: str, header_line: str) -> str:
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if line == header_line:
            base_indent = len(line) - len(line.lstrip(" "))
            block = [line]
            for follow in lines[idx + 1 :]:
                if follow.strip() and (len(follow) - len(follow.lstrip(" "))) <= base_indent:
                    break
                block.append(follow)
            return "\n".join(block)
    raise AssertionError(f"missing YAML block starting with {header_line!r}")


class ApplianceHelmChartTest(unittest.TestCase):
    def _helm_template(self, *extra_args: str) -> subprocess.CompletedProcess[str]:
        helm = _require_helm(self)
        return subprocess.run(
            [helm, "template", "ordinality", str(CHART_DIR), *extra_args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_static_chart_defaults_reject_placeholder_and_enforce_hardening(self) -> None:
        values_text = VALUES_FILE.read_text(encoding="utf-8")
        self.assertNotIn("change-me-in-production", values_text)
        self.assertRegex(values_text, r'(?m)^\s+password:\s*""\s*$')

        secrets_text = SECRETS_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("fail ", secrets_text)
        self.assertIn("change-me-in-production", secrets_text)

        bootstrap_text = BOOTSTRAP_TEMPLATE.read_text(encoding="utf-8")
        self.assertNotIn("--group-binding {{ . | quote }}", bootstrap_text)
        self.assertIn("args:", bootstrap_text)

        postgres_text = POSTGRES_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn(".Values.postgres.podSecurityContext", postgres_text)
        self.assertIn(".Values.postgres.containerSecurityContext", postgres_text)

    def test_static_readme_value_keys_exist_in_values_yaml(self) -> None:
        values_paths = _extract_yaml_value_paths(VALUES_FILE.read_text(encoding="utf-8"))
        top_level_keys = {path for path in values_paths if "." not in path}
        readme_text = README_FILE.read_text(encoding="utf-8")
        referenced_keys = _extract_readme_helm_value_keys(readme_text, top_level_keys)

        # Ensure key families documented in README.md are actually extracted and checked.
        for expected in (
            "admin.existingTokenSecret",
            "audit.siemPush.existingAuthSecret",
            "audit.siemPush.webhookUrl",
            "license.existingSecret",
            "license.inlineText",
            "license.localEvaluationPilot",
            "oidc.audience",
            "oidc.issuer",
            "oidc.jwksJson",
            "postgres.password",
            "service.endpoint",
            "service.identity",
        ):
            self.assertIn(expected, referenced_keys)

        unknown = sorted(referenced_keys - values_paths)
        self.assertEqual(
            unknown,
            [],
            f"deploy/helm/ordinality-appliance/README.md references unknown values.yaml keys: {unknown}",
        )

        # Verify the extractor flags nonexistent dotted keys and ignores filenames/hostnames.
        sample_keys = _extract_readme_helm_value_keys(
            "Configure `audit.siemPush.authHeaderSecret`, `license.txt`, `jwks.json`, "
            "`appliance.internal.example.com`, and `--set license.bogusKey=1`.",
            top_level_keys,
        )
        self.assertEqual(
            sample_keys,
            {"audit.siemPush.authHeaderSecret", "license.bogusKey"},
        )

    def test_default_values_and_placeholder_password_fail_rendering(self) -> None:
        default_res = self._helm_template()
        self.assertNotEqual(
            default_res.returncode,
            0,
            "default values must fail helm template rendering when postgres.password is empty",
        )
        self.assertIn("postgres.password", default_res.stderr)

        placeholder_res = self._helm_template(
            "--set",
            "postgres.password=change-me-in-production",
        )
        self.assertNotEqual(
            placeholder_res.returncode,
            0,
            "placeholder postgres.password must fail helm template rendering",
        )
        self.assertIn("postgres.password", placeholder_res.stderr)

        whitespace_res = self._helm_template("--set-string", "postgres.password=   ")
        self.assertNotEqual(
            whitespace_res.returncode,
            0,
            "whitespace-only postgres.password must fail helm template rendering",
        )

        existing_secret_res = self._helm_template(
            "--set",
            "postgres.existingSecret=external-pg-secret",
            "--set",
            "license.existingSecret=external-license-secret",
            "-s",
            "templates/secrets.yaml",
        )
        self.assertEqual(
            existing_secret_res.returncode,
            0,
            existing_secret_res.stdout + existing_secret_res.stderr,
        )
        self.assertNotIn("POSTGRES_PASSWORD:", existing_secret_res.stdout)

        disabled_pg_res = self._helm_template(
            "--set",
            "postgres.enabled=false",
            "--set",
            "license.existingSecret=external-license-secret",
            "-s",
            "templates/secrets.yaml",
        )
        self.assertEqual(
            disabled_pg_res.returncode,
            0,
            disabled_pg_res.stdout + disabled_pg_res.stderr,
        )
        self.assertNotIn("POSTGRES_PASSWORD:", disabled_pg_res.stdout)

    def test_bootstrap_job_passes_oidc_group_bindings_via_args_without_shell_interpolation(
        self,
    ) -> None:
        payload = "grp$(id)=audit-reader"
        res = self._helm_template(
            "--set",
            "postgres.password=test-secret-value",
            "--set",
            "license.localEvaluationPilot=true",
            "--set-string",
            f"oidc.groupBindings[0]={payload}",
            "-s",
            "templates/bootstrap-job.yaml",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        command_block = _extract_block(res.stdout, "          command:")
        args_block = _extract_block(res.stdout, "          args:")

        self.assertIn("- /bin/sh", command_block)
        self.assertIn("- -eu", command_block)
        self.assertIn("- -c", command_block)
        self.assertNotIn(payload, command_block)
        self.assertNotIn(f'--group-binding "{payload}"', command_block)

        self.assertIn('            - "--"', args_block)
        self.assertIn(f'            - "{payload}"', args_block)

        # Verify empty groupBindings also renders cleanly and executes under /bin/sh -eu.
        empty_res = self._helm_template(
            "--set",
            "postgres.password=test-secret-value",
            "--set",
            "license.localEvaluationPilot=true",
            "--set-json",
            "oidc.groupBindings=[]",
            "-s",
            "templates/bootstrap-job.yaml",
        )
        self.assertEqual(empty_res.returncode, 0, empty_res.stdout + empty_res.stderr)
        empty_args_block = _extract_block(empty_res.stdout, "          args:")
        self.assertEqual(empty_args_block.splitlines(), ["          args:", '            - "--"'])

        sh_bin = shutil.which("sh")
        if sh_bin is None:
            return

        script_marker = "            - |\n"
        self.assertIn(script_marker, command_block)
        raw_script = command_block.split(script_marker, 1)[1]
        script = "\n".join(
            line[14:] if line.startswith(" " * 14) else line
            for line in raw_script.splitlines()
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            appliance_dir = tmp_path / "appliance"
            appliance_dir.mkdir()
            (appliance_dir / "service-config.json").write_text("{}", encoding="utf-8")
            jwks_file = tmp_path / "jwks.json"
            jwks_file.write_text('{"keys":[]}', encoding="utf-8")
            argv_log = tmp_path / "argv.log"
            stub_bin = tmp_path / "pqvcs-appliance"
            stub_bin.write_text(
                f"#!/bin/sh\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\"; done > \"{argv_log}\"\n",
                encoding="utf-8",
            )
            stub_bin.chmod(0o755)

            test_script = (
                script.replace("/var/lib/ordinality", str(appliance_dir))
                .replace("/etc/ordinality/oidc/jwks.json", str(jwks_file))
                .replace("/usr/local/bin/pqvcs-appliance", str(stub_bin))
            )
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "OIDC_ISSUER": "https://idp.example.com",
                "OIDC_AUDIENCE": "ordinality-appliance",
                "OIDC_GROUPS_CLAIM": "groups",
                "OIDC_CERT_TTL_SECS": "3600",
            }

            run_with_payload = subprocess.run(
                [sh_bin, "-eu", "-c", test_script, "--", payload, "team space=enrolled-reader"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                run_with_payload.returncode,
                0,
                run_with_payload.stdout + run_with_payload.stderr,
            )
            recorded: Sequence[str] = argv_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                recorded[-4:],
                [
                    "--group-binding",
                    payload,
                    "--group-binding",
                    "team space=enrolled-reader",
                ],
            )

            argv_log.unlink()
            run_empty = subprocess.run(
                [sh_bin, "-eu", "-c", test_script, "--"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                run_empty.returncode,
                0,
                run_empty.stdout + run_empty.stderr,
            )
            self.assertNotIn("--group-binding", argv_log.read_text(encoding="utf-8").splitlines())

    def test_postgres_statefulset_enforces_least_privilege_security_context(self) -> None:
        res = self._helm_template(
            "--set",
            "postgres.password=test-secret-value",
            "--set",
            "license.existingSecret=test-license",
            "-s",
            "templates/postgres.yaml",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        statefulsets = [
            doc for doc in _split_yaml_docs(res.stdout) if "kind: StatefulSet" in doc
        ]
        self.assertEqual(len(statefulsets), 1, res.stdout)
        sts = statefulsets[0]

        pod_sec_ctx = _extract_block(sts, "      securityContext:")
        for expected in (
            "        runAsNonRoot: true",
            "        runAsUser: 70",
            "        runAsGroup: 70",
            "        fsGroup: 70",
            "        seccompProfile:",
            "          type: RuntimeDefault",
        ):
            self.assertIn(expected, pod_sec_ctx)

        container_sec_ctx = _extract_block(sts, "          securityContext:")
        for expected in (
            "            allowPrivilegeEscalation: false",
            "            capabilities:",
            "              drop:",
            "              - ALL",
        ):
            self.assertIn(expected, container_sec_ctx)

    def test_helm_lint_succeeds_with_explicit_password(self) -> None:
        helm = _require_helm(self)
        res = subprocess.run(
            [
                helm,
                "lint",
                str(CHART_DIR),
                "--set",
                "postgres.password=test-secret-value",
                "--set",
                "license.existingSecret=test-license-secret",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_static_license_defaults_are_fail_closed(self) -> None:
        values_text = VALUES_FILE.read_text(encoding="utf-8")
        license_block = _extract_block(values_text, "license:")
        self.assertRegex(license_block, r'(?m)^\s+existingSecret:\s*""\s*$')
        self.assertRegex(license_block, r'(?m)^\s+inlineText:\s*""\s*$')
        self.assertRegex(license_block, r"(?m)^\s+localEvaluationPilot:\s*false\s*$")

        bootstrap_text = BOOTSTRAP_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn('include "ordinality-appliance.validateLicense"', bootstrap_text)
        self.assertIn("--license-file", bootstrap_text)
        self.assertIn("--local-evaluation-pilot", bootstrap_text)

    def test_license_configuration_validation_and_bootstrap_wiring(self) -> None:
        # Missing license fails fast with a clear message.
        missing_res = self._helm_template("--set", "postgres.password=test-secret-value")
        self.assertNotEqual(missing_res.returncode, 0)
        self.assertIn("license configuration required", missing_res.stderr)

        # Combining localEvaluationPilot=true with existingSecret fails fast.
        conflict_res = self._helm_template(
            "--set",
            "postgres.password=test-secret-value",
            "--set",
            "license.existingSecret=vendor-license",
            "--set",
            "license.localEvaluationPilot=true",
        )
        self.assertNotEqual(
            conflict_res.returncode,
            0,
            "conflicting license.existingSecret and license.localEvaluationPilot must fail rendering",
        )
        self.assertIn("license configuration conflict", conflict_res.stderr)
        self.assertIn("license.existingSecret", conflict_res.stderr)

        # existingSecret mounts the Secret read-only and passes --license-file.
        existing_res = self._helm_template(
            "--set",
            "postgres.password=test-secret-value",
            "--set",
            "license.existingSecret=vendor-license",
            "--set",
            "license.secretKey=custom.lic",
            "-s",
            "templates/bootstrap-job.yaml",
        )
        self.assertEqual(existing_res.returncode, 0, existing_res.stdout + existing_res.stderr)
        self.assertIn('--license-file "/etc/ordinality/license/custom.lic"', existing_res.stdout)
        self.assertIn("secretName: vendor-license", existing_res.stdout)
        self.assertNotIn("--local-evaluation-pilot", existing_res.stdout)
        mounts_block = _extract_block(existing_res.stdout, "          volumeMounts:")
        self.assertIn("mountPath: /etc/ordinality/license", mounts_block)
        self.assertIn("readOnly: true", mounts_block)

        # inlineText renders a license Secret and passes --license-file.
        inline_res = self._helm_template(
            "--set",
            "postgres.password=test-secret-value",
            "--set-string",
            "license.inlineText=schema = pqvcs/appliance-license/v1",
        )
        self.assertEqual(inline_res.returncode, 0, inline_res.stdout + inline_res.stderr)
        self.assertIn("name: ordinality-ordinality-appliance-license", inline_res.stdout)
        self.assertIn('--license-file "/etc/ordinality/license/license.txt"', inline_res.stdout)
        self.assertNotIn("--local-evaluation-pilot", inline_res.stdout)

        # localEvaluationPilot=true omits license Secret mount and passes --local-evaluation-pilot.
        pilot_res = self._helm_template(
            "--set",
            "postgres.password=test-secret-value",
            "--set",
            "license.localEvaluationPilot=true",
            "-s",
            "templates/bootstrap-job.yaml",
        )
        self.assertEqual(pilot_res.returncode, 0, pilot_res.stdout + pilot_res.stderr)
        self.assertIn("--local-evaluation-pilot", pilot_res.stdout)
        self.assertNotIn("--license-file", pilot_res.stdout)
        self.assertNotIn("name: appliance-license", pilot_res.stdout)


if __name__ == "__main__":
    unittest.main()
