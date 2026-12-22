import importlib.util
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "restore-git-mtime.py"
_RGM_MODULE = None


def _load_rgm_module():
    global _RGM_MODULE
    if _RGM_MODULE is not None:
        return _RGM_MODULE
    spec = importlib.util.spec_from_file_location("restore_git_mtime_mod", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    _RGM_MODULE = module
    return module


def git(
    repo: Path,
    *args: str,
    commit_ts: int | None = None,
) -> str:
    env = os.environ.copy()
    if commit_ts is not None:
        ts_str = f"{commit_ts} +0000"
        env["GIT_AUTHOR_DATE"] = ts_str
        env["GIT_COMMITTER_DATE"] = ts_str
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    return result.stdout.strip()


@unittest.skipUnless(shutil.which("git"), "restore-git-mtime tests require git")
class RestoreGitMtimeTest(unittest.TestCase):
    _template_tmp: tempfile.TemporaryDirectory[str]
    _template_repo: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._template_tmp = tempfile.TemporaryDirectory()
        cls._template_repo = Path(cls._template_tmp.name) / "repo"
        cls._template_repo.mkdir()
        git(cls._template_repo, "init")
        git(cls._template_repo, "symbolic-ref", "HEAD", "refs/heads/main")
        git(cls._template_repo, "config", "user.name", "Mtime Test")
        git(cls._template_repo, "config", "user.email", "mtime-test@example.invalid")
        git(cls._template_repo, "config", "commit.gpgsign", "false")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._template_tmp.cleanup()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def init_repo(self, name: str = "repo") -> Path:
        repo = self.tmp_root / name
        shutil.copytree(self._template_repo, repo)
        return repo

    def run_script(self, repo: Path) -> subprocess.CompletedProcess[str]:
        mod = _load_rgm_module()
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        argv = ["--repo", str(repo)]
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            try:
                rc = int(mod.main(argv))
            except SystemExit as exc:
                rc = exc.code if isinstance(exc.code, int) else (1 if exc.code else 0)
        return subprocess.CompletedProcess(
            args=[str(SCRIPT), *argv],
            returncode=rc,
            stdout=stdout_buf.getvalue(),
            stderr=stderr_buf.getvalue(),
        )

    def test_cli_subprocess_smoke(self) -> None:
        repo = self.init_repo("smoke")
        (repo / "alpha.txt").write_text("alpha\n", encoding="utf-8")
        git(repo, "add", "alpha.txt")
        git(repo, "commit", "-m", "add alpha", commit_ts=1700001000)
        os.utime(repo / "alpha.txt", (1700009000, 1700009000))

        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--repo", str(repo)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(int((repo / "alpha.txt").stat().st_mtime), 1700001000)

    def test_restores_distinct_commit_timestamps(self) -> None:
        repo = self.init_repo()
        (repo / "alpha.txt").write_text("alpha\n", encoding="utf-8")
        git(repo, "add", "alpha.txt")
        git(repo, "commit", "-m", "add alpha", commit_ts=1700001000)

        (repo / "dir with space").mkdir()
        (repo / "dir with space" / "café.rs").write_text("fn main() {}\n", encoding="utf-8")
        git(repo, "add", "dir with space/café.rs")
        git(repo, "commit", "-m", "add unicode file", commit_ts=1700002000)

        git(repo, "commit", "--allow-empty", "-m", "empty commit", commit_ts=1700003000)

        # Simulate fresh checkout where all files share the current timestamp.
        os.utime(repo / "alpha.txt", (1700009000, 1700009000))
        os.utime(repo / "dir with space" / "café.rs", (1700009000, 1700009000))

        proc = self.run_script(repo)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(int((repo / "alpha.txt").stat().st_mtime), 1700001000)
        self.assertEqual(int((repo / "dir with space" / "café.rs").stat().st_mtime), 1700002000)

    def test_merge_commit_uses_merge_timestamp_for_pr_files(self) -> None:
        repo = self.init_repo()
        (repo / "unchanged.rs").write_text("pub fn a() {}\n", encoding="utf-8")
        (repo / "changed.rs").write_text("pub fn b() {}\n", encoding="utf-8")
        git(repo, "add", ".")
        git(repo, "commit", "-m", "base", commit_ts=1700001000)

        # Branch off base and commit with an older timestamp than main's later commit.
        git(repo, "checkout", "-b", "pr-branch")
        (repo / "changed.rs").write_text("pub fn b() -> u32 { 1 }\n", encoding="utf-8")
        git(repo, "add", "changed.rs")
        git(repo, "commit", "-m", "pr edit", commit_ts=1700001500)

        # Advance main after the PR commit (simulating main CI building cache at 1700002000).
        git(repo, "checkout", "main")
        (repo / "other.rs").write_text("pub fn c() {}\n", encoding="utf-8")
        git(repo, "add", "other.rs")
        git(repo, "commit", "-m", "main advance", commit_ts=1700002000)

        # Create synthetic PR merge commit at 1700005000.
        git(repo, "merge", "--no-ff", "pr-branch", "-m", "Merge PR", commit_ts=1700005000)

        proc = self.run_script(repo)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        # Unchanged files keep their main timestamps; PR-modified file gets merge timestamp.
        self.assertEqual(int((repo / "unchanged.rs").stat().st_mtime), 1700001000)
        self.assertEqual(int((repo / "other.rs").stat().st_mtime), 1700002000)
        self.assertEqual(int((repo / "changed.rs").stat().st_mtime), 1700005000)

    def test_blobless_partial_clone_requires_no_blob_fetch(self) -> None:
        origin = self.init_repo("origin")
        (origin / "a.txt").write_text("v1\n", encoding="utf-8")
        git(origin, "add", "a.txt")
        git(origin, "commit", "-m", "c1", commit_ts=1700001000)
        (origin / "b.txt").write_text("v2\n", encoding="utf-8")
        git(origin, "add", "b.txt")
        git(origin, "commit", "-m", "c2", commit_ts=1700002000)
        (origin / "a.txt").write_text("v3\n", encoding="utf-8")
        git(origin, "add", "a.txt")
        git(origin, "commit", "-m", "c3", commit_ts=1700003000)

        # Enable uploadpack.allowFilter on origin for local partial clone.
        git(origin, "config", "uploadpack.allowFilter", "true")
        partial = self.tmp_root / "partial"
        subprocess.run(
            ["git", "clone", "--filter=blob:none", f"file://{origin}", str(partial)],
            check=True,
            capture_output=True,
            text=True,
        )

        # Remove origin completely so any lazy blob fetch would fail.
        def _clear_readonly(func, path, _exc_info) -> None:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
            func(path)

        shutil.rmtree(origin, onerror=_clear_readonly)

        proc = self.run_script(partial)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(int((partial / "a.txt").stat().st_mtime), 1700003000)
        self.assertEqual(int((partial / "b.txt").stat().st_mtime), 1700002000)

    def test_shallow_clone_warns_and_succeeds(self) -> None:
        origin = self.init_repo("origin-shallow")
        (origin / "a.txt").write_text("v1\n", encoding="utf-8")
        git(origin, "add", "a.txt")
        git(origin, "commit", "-m", "c1", commit_ts=1700001000)
        (origin / "b.txt").write_text("v2\n", encoding="utf-8")
        git(origin, "add", "b.txt")
        git(origin, "commit", "-m", "c2", commit_ts=1700002000)

        shallow = self.tmp_root / "shallow"
        subprocess.run(
            ["git", "clone", "--depth=1", f"file://{origin}", str(shallow)],
            check=True,
            capture_output=True,
            text=True,
        )

        proc = self.run_script(shallow)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("shallow repository detected", proc.stderr)
        self.assertEqual(int((shallow / "a.txt").stat().st_mtime), 1700002000)
        self.assertEqual(int((shallow / "b.txt").stat().st_mtime), 1700002000)

    def test_skips_dirty_files_and_handles_non_repo(self) -> None:
        non_repo = self.tmp_root / "not-a-repo"
        non_repo.mkdir()
        proc_non = self.run_script(non_repo)
        self.assertEqual(proc_non.returncode, 0)
        self.assertIn("not a git repository", proc_non.stderr)

        repo = self.init_repo("dirty-repo")
        (repo / "clean.txt").write_text("clean\n", encoding="utf-8")
        (repo / "dirty.txt").write_text("orig\n", encoding="utf-8")
        git(repo, "add", ".")
        git(repo, "commit", "-m", "init", commit_ts=1700001000)

        (repo / "dirty.txt").write_text("modified\n", encoding="utf-8")
        os.utime(repo / "dirty.txt", (1700009999, 1700009999))
        os.utime(repo / "clean.txt", (1700009999, 1700009999))

        proc = self.run_script(repo)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(int((repo / "clean.txt").stat().st_mtime), 1700001000)
        self.assertEqual(int((repo / "dirty.txt").stat().st_mtime), 1700009999)

    @unittest.skipUnless(shutil.which("cargo"), "cargo incremental test requires cargo")
    def test_cargo_skips_unchanged_workspace_crate_after_mtime_restore(self) -> None:
        repo = self.init_repo("cargo-ws")
        (repo / "Cargo.toml").write_text(
            '[workspace]\nresolver = "2"\nmembers = ["crates/crate-a", "crates/crate-b"]\n',
            encoding="utf-8",
        )
        for crate_name in ("crate-a", "crate-b"):
            cdir = repo / "crates" / crate_name
            (cdir / "src").mkdir(parents=True)
            (cdir / "Cargo.toml").write_text(
                f'[package]\nname = "{crate_name}"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (cdir / "src" / "lib.rs").write_text(
                f"pub fn value() -> u32 {{ 1 }}\n",
                encoding="utf-8",
            )

        git(repo, "add", ".")
        git(repo, "commit", "-m", "initial workspace", commit_ts=1700001000)
        self.assertEqual(self.run_script(repo).returncode, 0)

        # Initial build populates target/ (simulating main CI saving cache).
        cargo_env = dict(os.environ, CARGO_TARGET_DIR=str(repo / "target"))
        build1 = subprocess.run(
            ["cargo", "check", "--workspace"],
            cwd=repo,
            env=cargo_env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Checking crate-a", build1.stderr)
        self.assertIn("Checking crate-b", build1.stderr)

        # Save target/ snapshot (simulating Swatinem/rust-cache).
        cached_target = self.tmp_root / "cached-target"
        shutil.copytree(repo / "target", cached_target)

        # Commit a code-only change to crate-b with a newer timestamp than target/.
        import time

        future_ts = int(time.time()) + 60
        (repo / "crates" / "crate-b" / "src" / "lib.rs").write_text(
            "pub fn value() -> u32 { 2 }\n",
            encoding="utf-8",
        )
        git(repo, "add", "crates/crate-b/src/lib.rs")
        git(repo, "commit", "-m", "edit crate-b", commit_ts=future_ts)

        # Simulate fresh checkout: touch every tracked file to future_ts + 10,
        # remove target/, restore git mtimes, then restore cached target/.
        for p in repo.rglob("*"):
            if p.is_file() and ".git" not in p.parts and "target" not in p.parts:
                os.utime(p, (future_ts + 10, future_ts + 10))
        shutil.rmtree(repo / "target")
        self.assertEqual(self.run_script(repo).returncode, 0)
        shutil.copytree(cached_target, repo / "target")

        # Cargo should recompile ONLY crate-b and skip crate-a.
        build2 = subprocess.run(
            ["cargo", "check", "--workspace"],
            cwd=repo,
            env=cargo_env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertNotIn("Checking crate-a", build2.stderr)
        self.assertIn("Checking crate-b", build2.stderr)


if __name__ == "__main__":
    unittest.main()
