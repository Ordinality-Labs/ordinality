import subprocess
import sys
import unittest

try:
    from scripts.automation.ci_scope_test_support import (
        GRAPH_HELPER,
        ROOT,
        CiScopeTestBase,
        git,
        parse_kv,
    )
except ModuleNotFoundError:
    from ci_scope_test_support import (
        GRAPH_HELPER,
        ROOT,
        CiScopeTestBase,
        git,
        parse_kv,
    )


class CiScopeApplianceContainerTest(CiScopeTestBase):
    def test_graph_appliance_container_closure_and_non_lib_exclusions(self) -> None:
        graph = self._ci_scope_graph
        self.assertEqual(
            graph.APPLIANCE_CONTAINER_ROOTS,
            frozenset({"pqvcs-m8-production-service", "pqvcs-hosted-service"}),
        )

        roots, non_root_deps = self._workspace_graph.closures["appliance_container"]
        self.assertEqual(roots, graph.APPLIANCE_CONTAINER_ROOTS)
        for expected_dep in (
            "pqvcs-hosted-store",
            "pqvcs-hosted-net",
            "pqvcs-kernel",
            "pqvcs-wire",
            "pqvcs-server-hosted",
        ):
            self.assertIn(expected_dep, non_root_deps)
        for excluded_crate in (
            "pqvcs-cli",
            "pqvcs-bench",
            "pqvcs-m8-production-adapter",
            "pqvcs-hosted-store-test-support",
        ):
            self.assertNotIn(excluded_crate, roots | non_root_deps)

        for path in (
            "crates/pqvcs-hosted-store/src/lib.rs",
            "crates/pqvcs-hosted-store/Cargo.toml",
            "crates/pqvcs-hosted-net/src/lib.rs",
            "crates/pqvcs-kernel/src/lib.rs",
            "crates/pqvcs-m8-production-service/src/lib.rs",
            "crates/pqvcs-hosted-service/src/main.rs",
            "crates/pqvcs-hosted-service/tests/integration.rs",
        ):
            with self.subTest(expected_true=path):
                self.assertTrue(
                    graph.classify_appliance_container_for_graph(
                        self._workspace_graph, [path]
                    )
                )

        for path in (
            "crates/pqvcs-hosted-store/tests/postgres.rs",
            "crates/pqvcs-hosted-store/benches/store.rs",
            "crates/pqvcs-hosted-store/examples/demo.rs",
            "crates/pqvcs-kernel/tests/integration/main.rs",
            "crates/pqvcs-cli/src/main.rs",
            "crates/pqvcs-bench/src/lib.rs",
            "crates/pqvcs-m8-production-adapter/src/lib.rs",
            "crates/pqvcs-hosted-store-test-support/src/lib.rs",
            "README.md",
            "docs/onramp/README.md",
            "docs/m7/roster-transition-vectors/sample.json",
        ):
            with self.subTest(expected_false=path):
                self.assertFalse(
                    graph.classify_appliance_container_for_graph(
                        self._workspace_graph, [path]
                    )
                )

        for cli_path, expected in (
            ("crates/pqvcs-hosted-store/src/lib.rs", "true"),
            ("crates/pqvcs-kernel/src/lib.rs", "true"),
            ("crates/pqvcs-hosted-store/tests/postgres.rs", "false"),
            ("crates/pqvcs-cli/src/main.rs", "false"),
            ("README.md", "false"),
        ):
            with self.subTest(graph_in_process_path=cli_path):
                self.assertEqual(
                    self.classify_appliance_container_in_process([cli_path])["appliance_container"],
                    expected,
                )

        # Direct CLI smoke check for scripts/ci-scope-graph.py argument parsing and stdout formatting.
        proc = subprocess.run(
            [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT)],
            input="crates/pqvcs-hosted-store/src/lib.rs\n",
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(parse_kv(proc.stdout)["appliance_container"], "true")

    def test_classify_stdin_dockerfile_inputs_enable_appliance_container(self) -> None:
        for path in (
            "Cargo.toml",
            ".cargo/config.toml",
            "scripts/prune_target_cache.py",
            "scripts/prune_target_cache_units.py",
        ):
            with self.subTest(dockerfile_input=path):
                out = self.run_classify_stdin(
                    f"{path}\n", mode="check", include_metadata=True
                )
                self.assertEqual(out["appliance_container"], "true")

        for unrelated_path in (
            "README.md",
            "docs/onramp/README.md",
            "deploy/appliance/README.md",
            "deploy/helm/ordinality-appliance/README.md",
            "crates/pqvcs-cli/src/main.rs",
            "crates/pqvcs-bench/src/lib.rs",
        ):
            with self.subTest(unrelated_path=unrelated_path):
                out = self.run_classify_stdin(
                    f"{unrelated_path}\n", mode="check", include_metadata=True
                )
                self.assertEqual(out["appliance_container"], "false")
                if unrelated_path.endswith(".md"):
                    self.assertEqual(out["docs_static"], "true")
                if unrelated_path.startswith(("deploy/appliance/", "deploy/helm/")):
                    self.assertEqual(out["automation"], "true")

    def test_gha_pull_request_expands_appliance_container_via_graph_and_inputs(
        self,
    ) -> None:
        cases = (
            ("hosted_store_lib", "crates/pqvcs-hosted-store/src/lib.rs", "true"),
            ("hosted_store_tests", "crates/pqvcs-hosted-store/tests/pg_only.rs", "false"),
            ("transitive_dep_kernel", "crates/pqvcs-kernel/src/lib.rs", "true"),
            ("unrelated_crate_bench", "crates/pqvcs-bench/src/lib.rs", "false"),
            ("prune_script", "scripts/prune_target_cache.py", "true"),
            ("prune_units_script", "scripts/prune_target_cache_units.py", "true"),
            ("cargo_config", ".cargo/config.toml", "true"),
            ("docs_only", "docs/notes.md", "false"),
        )
        repo, base = self.init_workspace_repo()
        for label, rel_path, expected in cases:
            with self.subTest(case=label, path=rel_path):
                git(repo, "checkout", "--quiet", base)
                target = repo / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(f"// change {label}\n", encoding="utf-8")
                git(repo, "add", rel_path)
                git(repo, "commit", "-m", f"edit {label}")
                head = git(repo, "rev-parse", "HEAD")
                out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": "pull_request",
                        "BASE_SHA": base,
                        "HEAD_SHA": head,
                    },
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(out["appliance_container"], expected)

    def test_gha_pull_request_fails_closed_appliance_container_on_graph_error(
        self,
    ) -> None:
        repo, base = self.init_workspace_repo()
        target = repo / "crates" / "pqvcs-bench" / "src" / "lib.rs"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("// unrelated crate change\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-bench/src/lib.rs")
        git(repo, "commit", "-m", "edit unrelated crate")
        head = git(repo, "rev-parse", "HEAD")

        # Break Cargo.toml in the working tree so ci-scope-graph.py fails.
        (repo / "Cargo.toml").write_text("[workspace\nbroken toml\n", encoding="utf-8")

        out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(out["appliance_container"], "true")


if __name__ == "__main__":
    unittest.main()
