import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONTAINERFILE = ROOT / "scripts" / "ci-runner" / "Containerfile"
DOCKERFILE = ROOT / "Dockerfile"
APPLIANCE_DOCKERFILE = ROOT / "deploy" / "appliance" / "Dockerfile"
APPLIANCE_DOCKERIGNORE = ROOT / "deploy" / "appliance" / "Dockerfile.dockerignore"
APPLIANCE_COMPOSE = ROOT / "deploy" / "appliance" / "docker-compose.yml"
RUST_TOOLCHAIN = ROOT / "rust-toolchain.toml"

FROM_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
ARG_VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
RUST_IMAGE_TAG_RE = re.compile(r"(?:^|/)rust:([^@]+)@sha256:[0-9a-f]{64}$")


class ContainerImagePinContractMixin:
    def _resolve_dockerfile_external_from_images(self, path: Path) -> list[tuple[str, str]]:
        global_args: dict[str, str] = {}
        from_lines: list[str] = []
        seen_from = False
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            upper = stripped.upper()
            if not seen_from and upper.startswith("ARG "):
                arg_spec = stripped[4:].strip()
                if "=" in arg_spec:
                    arg_name, arg_val = arg_spec.split("=", 1)
                    arg_name = arg_name.strip()
                    arg_val = arg_val.strip()
                    if len(arg_val) >= 2 and arg_val[0] == arg_val[-1] and arg_val[0] in ("'", '"'):
                        arg_val = arg_val[1:-1]
                    global_args[arg_name] = arg_val
                continue
            if upper.startswith("FROM "):
                seen_from = True
                from_lines.append(stripped)

        self.assertTrue(from_lines, f"{path.name} must declare at least one FROM instruction")
        stage_aliases: set[str] = set()
        external_images: list[tuple[str, str]] = []
        for line in from_lines:
            tokens = [tok for tok in shlex.split(line)[1:] if not tok.startswith("--")]
            self.assertTrue(tokens, f"malformed FROM line: {line}")
            raw_ref = tokens[0]

            def _replace_arg(match: re.Match[str]) -> str:
                var_name = match.group(1) or match.group(2)
                self.assertIn(
                    var_name,
                    global_args,
                    f"FROM instruction references undefined global ARG {var_name!r} in {path}: {line}",
                )
                self.assertTrue(
                    global_args[var_name],
                    f"global ARG {var_name!r} must have a non-empty default in {path}: {line}",
                )
                return global_args[var_name]

            image_ref = ARG_VAR_RE.sub(_replace_arg, raw_ref)
            if image_ref.lower() != "scratch" and image_ref.lower() not in stage_aliases:
                external_images.append((image_ref, line))
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stage_aliases.add(tokens[2].lower())
        self.assertGreater(
            len(external_images),
            0,
            f"{path.name} must declare at least one external FROM image",
        )
        return external_images

    def _assert_base_images_pinned_by_sha256_digest(self, path: Path) -> None:
        for image_ref, line in self._resolve_dockerfile_external_from_images(path):
            self.assertRegex(
                image_ref,
                FROM_DIGEST_RE,
                f"FROM image must be pinned by @sha256 digest in {path}: {line} (resolved: {image_ref})",
            )

    def _assert_compose_images_pinned_by_sha256_digest(self, path: Path) -> None:
        image_refs: list[tuple[int, str]] = []
        for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = re.match(r"^image:\s*(.+?)\s*$", stripped)
            if not match:
                continue
            value = match.group(1)
            if " #" in value:
                value = value.split(" #", 1)[0].rstrip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            image_refs.append((lineno, value))

        self.assertTrue(image_refs, f"{path.name} must declare at least one image: entry")
        for lineno, image_ref in image_refs:
            self.assertRegex(
                image_ref,
                FROM_DIGEST_RE,
                f"Compose image must be pinned by @sha256 digest in {path}:{lineno}: {image_ref}",
            )

    def _assert_rust_builder_matches_toolchain(self, dockerfile_path: Path, toolchain_path: Path) -> None:
        with toolchain_path.open("rb") as handle:
            toolchain = tomllib.load(handle)
        expected_channel = toolchain["toolchain"]["channel"]
        self.assertIsInstance(expected_channel, str)
        self.assertTrue(expected_channel, f"missing toolchain.channel in {toolchain_path}")

        rust_tags: list[tuple[str, str]] = []
        for image_ref, line in self._resolve_dockerfile_external_from_images(dockerfile_path):
            match = RUST_IMAGE_TAG_RE.search(image_ref)
            if match:
                rust_tags.append((match.group(1), line))

        self.assertTrue(
            rust_tags,
            f"{dockerfile_path} must declare at least one digest-pinned rust builder image",
        )
        for tag, line in rust_tags:
            self.assertTrue(
                tag == expected_channel or tag.startswith(f"{expected_channel}-"),
                f"Rust builder tag {tag!r} in {dockerfile_path} ({line}) does not match "
                f"rust-toolchain.toml channel {expected_channel!r}",
            )

    def test_containerfile_base_image_pinned_by_sha256_digest(self) -> None:
        self._assert_base_images_pinned_by_sha256_digest(CONTAINERFILE)

    def test_dockerfile_base_images_pinned_by_sha256_digest(self) -> None:
        self._assert_base_images_pinned_by_sha256_digest(DOCKERFILE)

    def test_appliance_dockerfile_base_images_pinned_by_sha256_digest(self) -> None:
        self._assert_base_images_pinned_by_sha256_digest(APPLIANCE_DOCKERFILE)

    def test_appliance_compose_images_pinned_by_sha256_digest(self) -> None:
        self._assert_compose_images_pinned_by_sha256_digest(APPLIANCE_COMPOSE)

    def test_dockerfiles_rust_builder_matches_rust_toolchain_toml(self) -> None:
        for dockerfile in (DOCKERFILE, APPLIANCE_DOCKERFILE):
            with self.subTest(dockerfile=dockerfile.relative_to(ROOT).as_posix()):
                self._assert_rust_builder_matches_toolchain(dockerfile, RUST_TOOLCHAIN)

    def test_digest_and_toolchain_contracts_reject_unpinned_or_drifted_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            toolchain = tmp_root / "rust-toolchain.toml"
            toolchain.write_text('[toolchain]\nchannel = "1.100.1"\n', encoding="utf-8")

            unpinned_arg_df = tmp_root / "Dockerfile.unpinned_arg"
            unpinned_arg_df.write_text(
                "ARG RUST_IMAGE=rust:1.100.1-bookworm\nFROM ${RUST_IMAGE} AS builder\n",
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                self._assert_base_images_pinned_by_sha256_digest(unpinned_arg_df)

            undefined_arg_df = tmp_root / "Dockerfile.undefined_arg"
            undefined_arg_df.write_text("FROM ${MISSING_IMAGE} AS builder\n", encoding="utf-8")
            with self.assertRaises(AssertionError):
                self._assert_base_images_pinned_by_sha256_digest(undefined_arg_df)

            unpinned_compose = tmp_root / "docker-compose.yml"
            unpinned_compose.write_text(
                "services:\n  postgres:\n    image: postgres:16.8-alpine\n",
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                self._assert_compose_images_pinned_by_sha256_digest(unpinned_compose)

            drifted_df = tmp_root / "Dockerfile.drifted"
            drifted_df.write_text(
                "ARG RUST_IMAGE=docker.io/library/rust:1.86-bookworm@sha256:" + ("a" * 64) + "\n"
                "FROM ${RUST_IMAGE} AS builder\n",
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                self._assert_rust_builder_matches_toolchain(drifted_df, toolchain)

    def test_appliance_dockerfile_prune_scripts_package_contract(self) -> None:
        dockerfile_text = APPLIANCE_DOCKERFILE.read_text(encoding="utf-8")
        dockerignore_lines = {
            line.strip()
            for line in APPLIANCE_DOCKERIGNORE.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        required_scripts = (
            "scripts/__init__.py",
            "scripts/prune_target_cache.py",
            "scripts/prune_target_cache_units.py",
        )
        for rel in required_scripts:
            self.assertIn(
                f"!{rel}",
                dockerignore_lines,
                f"deploy/appliance/Dockerfile.dockerignore must include !{rel}",
            )
            self.assertIn(
                f"--mount=type=bind,source={rel},target=/tmp/prune-scripts/{rel},readonly",
                dockerfile_text,
                f"deploy/appliance/Dockerfile must bind-mount {rel} under /tmp/prune-scripts/{rel}",
            )
        self.assertIn(
            "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/tmp/prune-scripts python3 -m scripts.prune_target_cache",
            dockerfile_text,
        )

        # Mirror the isolated Dockerfile bind-mount layout and verify execution succeeds.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            prune_root = tmp_root / "prune-scripts"
            scripts_dir = prune_root / "scripts"
            scripts_dir.mkdir(parents=True)
            for rel in required_scripts:
                shutil.copy2(ROOT / rel, prune_root / rel)

            target_dir = tmp_root / "target"
            (target_dir / "release").mkdir(parents=True)
            active_units = tmp_root / "active-units.jsonl"
            active_units.write_text("0123456789abcdef\n", encoding="utf-8")

            env = {
                key: value
                for key, value in os.environ.items()
                if key not in ("PYTHONPATH", "PYTHONHOME")
            }
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["PYTHONPATH"] = str(prune_root)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "scripts.prune_target_cache",
                    "--target",
                    str(target_dir),
                    "--active-units",
                    str(active_units),
                    "--dry-run",
                ],
                cwd=tmp_root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"isolated appliance prune_target_cache invocation failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
            )
