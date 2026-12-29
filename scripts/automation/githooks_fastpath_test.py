import shutil

try:
    from scripts.automation.githooks_test_support import git, write_executable, write_text
except ModuleNotFoundError:
    from githooks_test_support import git, write_executable, write_text


class FastPathHooksMixin:
    def test_pre_commit_empty_staged_diff_skips_python_guards_and_validates_email(self):
        self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        # Replace Python guards with canaries that fail loudly if launched.
        for guard in ("privacy-guard.py", "naming-guard.py"):
            write_text(
                self.repo / "scripts" / guard,
                "import sys\nprint('CANARY_SHOULD_NOT_RUN', file=sys.stderr)\nsys.exit(99)\n",
            )

        # 1. Empty staged diff with allowed noreply email skips Python guards and exits 0.
        env_ok = self.hook_env(bin_dir)
        env_ok["GIT_AUTHOR_EMAIL"] = "dev@users.noreply.github.com"
        res_ok = self.run_hook(".githooks/pre-commit", env_ok)
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
        self.assertNotIn("CANARY_SHOULD_NOT_RUN", res_ok.stderr)
        self.assertIn("skipping remaining checks", res_ok.stdout)

        # 2. Allowed [bot] and mergify emails pass.
        for allowed_email in ("123+dependabot[bot]@example.com", "mergify@example.com"):
            env_allowed = self.hook_env(bin_dir)
            env_allowed["GIT_AUTHOR_EMAIL"] = allowed_email
            res_allowed = self.run_hook(".githooks/pre-commit", env_allowed)
            self.assertEqual(res_allowed.returncode, 0, res_allowed.stdout + res_allowed.stderr)

        # 3. Disallowed personal emails (including letters b/o/t without literal [bot]) fail in shell.
        for bad_email in ("person@example.com", "bob@example.com"):
            env_bad = self.hook_env(bin_dir)
            env_bad["GIT_AUTHOR_EMAIL"] = bad_email
            res_bad = self.run_hook(".githooks/pre-commit", env_bad)
            self.assertEqual(res_bad.returncode, 1, res_bad.stdout + res_bad.stderr)
            self.assertNotIn("CANARY_SHOULD_NOT_RUN", res_bad.stderr)
            self.assertIn(f"non-noreply git author email: {bad_email}", res_bad.stderr)
            self.assertIn("FAILED [pre-commit]: privacy and hygiene guard", res_bad.stderr)

        # 4. Initial commit without HEAD keeps staged_empty=false and runs Python guards.
        git(self.repo, "checkout", "--orphan", "unborn-branch")
        git(self.repo, "rm", "-rf", "--cached", ".")
        res_unborn = self.run_hook(".githooks/pre-commit", env_ok)
        self.assertEqual(res_unborn.returncode, 99, res_unborn.stdout + res_unborn.stderr)
        self.assertIn("CANARY_SHOULD_NOT_RUN", res_unborn.stderr)

    def test_pre_push_deps_only_parallelizes_metadata_build_firewall_and_deny(self):
        self.init_hook_repo()
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "prepush_deps_cargo.log"
        custom_tmp = self.tmp_root / "prepush_deps_tmp"
        custom_tmp.mkdir()
        target_dir = self.tmp_root / "prepush_deps_target"

        write_executable(
            bin_dir / "cargo",
            "#!/bin/sh\n"
            "printf '%s\\n' \"$*\" >> \"$HOOK_TEST_CARGO_LOG\"\n"
            "if [ \"${1:-}\" = \"build\" ]; then\n"
            "  case \" $* \" in\n"
            "    *' pqvcs-build-firewall '*)\n"
            "      _tdir=\"${CARGO_TARGET_DIR:-target}/debug\"\n"
            "      mkdir -p \"$_tdir\"\n"
            "      cat > \"$_tdir/pqvcs-build-firewall\" <<'FWEOF'\n"
            "#!/bin/sh\n"
            "printf 'firewall %s\\n' \"$*\" >> \"$HOOK_TEST_CARGO_LOG\"\n"
            "if [ \"${HOOK_TEST_FAIL_STEP:-}\" = \"firewall\" ]; then\n"
            "  printf 'simulated pre-push firewall violation\\n' >&2\n"
            "  exit 23\n"
            "fi\n"
            "exit 0\n"
            "FWEOF\n"
            "      chmod 755 \"$_tdir/pqvcs-build-firewall\"\n"
            "      cp \"$_tdir/pqvcs-build-firewall\" \"$_tdir/pqvcs-build-firewall.exe\" 2>/dev/null || true\n"
            "      ;;\n"
            "  esac\n"
            "fi\n"
            "if [ \"${1:-}\" = \"deny\" ] && [ \"${HOOK_TEST_FAIL_STEP:-}\" = \"deny\" ]; then\n"
            "  printf 'simulated pre-push cargo deny violation\\n' >&2\n"
            "  exit 29\n"
            "fi\n"
            "exit 0\n",
        )

        # Create a commit that changes only deny.toml (deps=true, rust=false).
        base_sha = git(self.repo, "rev-parse", "HEAD")
        write_text(self.repo / "deny.toml", "# updated\n")
        git(self.repo, "add", "deny.toml")
        git(self.repo, "commit", "-m", "deps policy only")
        head_sha = git(self.repo, "rev-parse", "HEAD")
        stdin_text = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        def run_case(fail_step="", with_cargo_deny=True):
            if cargo_log.exists():
                cargo_log.unlink()
            active_bin = bin_dir
            if not with_cargo_deny:
                active_bin = self.tmp_root / "no_deny_bin"
                if active_bin.exists():
                    shutil.rmtree(active_bin)
                shutil.copytree(bin_dir, active_bin)
                (active_bin / "cargo-deny").unlink(missing_ok=True)
            env = self.hook_env(
                active_bin,
                HOOK_TEST_CARGO_LOG=cargo_log,
                CARGO_TARGET_DIR=target_dir,
                TMPDIR=custom_tmp,
                RUNNER_TEMP=custom_tmp,
            )
            env["HOOK_TEST_FAIL_STEP"] = fail_step
            return self.run_hook(".githooks/pre-push", env, stdin_text, "origin")

        # 1. Passing run: build + metadata overlapped, firewall + deny parallel, deterministic flush, temp cleaned.
        ok = run_case()
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        idx_build = ok.stdout.index("==> [pre-push] cargo build (pqvcs-build-firewall)")
        idx_meta = ok.stdout.index("==> [pre-push] cargo metadata (shared dependency graph)")
        idx_fw = ok.stdout.index("==> [pre-push] locked dependency qualification and build firewall")
        idx_deny = ok.stdout.index("==> [pre-push] cargo deny check")
        self.assertLess(idx_build, idx_meta)
        self.assertLess(idx_meta, idx_fw)
        self.assertLess(idx_fw, idx_deny)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])
        log_text = cargo_log.read_text(encoding="utf-8")
        self.assertNotIn("run -q --locked -p pqvcs-build-firewall", log_text)
        self.assertIn("firewall --metadata-path", log_text)

        # 2. Firewall failure propagates exact exit code and still flushes cargo deny.
        fw_fail = run_case("firewall")
        self.assertEqual(fw_fail.returncode, 23, fw_fail.stdout + fw_fail.stderr)
        self.assertIn("simulated pre-push firewall violation", fw_fail.stderr)
        self.assertIn("==> [pre-push] cargo deny check", fw_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])

        # 3. cargo deny failure propagates exact exit code.
        deny_fail = run_case("deny")
        self.assertEqual(deny_fail.returncode, 29, deny_fail.stdout + deny_fail.stderr)
        self.assertIn("simulated pre-push cargo deny violation", deny_fail.stderr)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])

        # 4. Missing cargo-deny fails immediately before cargo metadata or cargo build.
        no_deny = run_case(with_cargo_deny=False)
        self.assertEqual(no_deny.returncode, 1, no_deny.stdout + no_deny.stderr)
        self.assertIn("cargo-deny is required", no_deny.stderr)
        self.assertFalse(cargo_log.exists())
