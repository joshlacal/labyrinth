#!/usr/bin/env python3
"""Unit and workflow regression tests for check-changed-paths.py and the CI rust gate."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parent
GITHUB_DIR = SCRIPTS_DIR.parent
WORKFLOWS_DIR = GITHUB_DIR / "workflows"


def _load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_paths = _load_module("check_changed_paths", "check-changed-paths.py")


class PathFilterTests(unittest.TestCase):
    def test_ignore_mode_skips_docs_and_markdown_only_prs(self):
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "docs/ARCHITECTURE.md", "docs/diagrams/flow.svg"],
            ignore=["docs/**", "**/*.md"],
        )
        self.assertFalse(changed)
        self.assertEqual(triggers, [])

    def test_ignore_mode_triggers_on_mixed_code_and_docs_pr(self):
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "src/lib.rs", "docs/guide.md"],
            ignore=["docs/**", "**/*.md"],
        )
        self.assertTrue(changed)
        self.assertEqual(triggers, ["src/lib.rs"])

    def test_include_mode_skips_non_matching_files(self):
        patterns = [
            "src/**",
            "labyrinth-protocol/**",
            "Cargo.*",
            "rust-toolchain.toml",
            ".github/workflows/ci.yml",
        ]
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "docs/notes.md", "LICENSE"],
            include=patterns,
        )
        self.assertFalse(changed)
        self.assertEqual(triggers, [])

    def test_include_mode_matches_cargo_glob_and_nested_paths(self):
        patterns = [
            "src/**",
            "labyrinth-protocol/**",
            "Cargo.*",
            ".github/workflows/ci.yml",
        ]
        for path in [
            "Cargo.toml",
            "Cargo.lock",
            "src/client/owner_state.rs",
            "labyrinth-protocol/src/lib.rs",
            ".github/workflows/ci.yml",
        ]:
            with self.subTest(path=path):
                changed, triggers = check_paths.evaluate_changed_files([path], include=patterns)
                self.assertTrue(changed)
                self.assertEqual(triggers, [path])

        changed, _ = check_paths.evaluate_changed_files(["sub/Cargo.toml"], include=patterns)
        self.assertFalse(changed)

    def test_git_changed_files_reports_removed_source_when_moved_into_docs(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)

            def git(*args: str) -> None:
                subprocess.run(
                    ["git", "-C", str(repo), *args],
                    check=True,
                    capture_output=True,
                    text=True,
                )

            git("init", "-b", "main")
            git("config", "user.name", "Test User")
            git("config", "user.email", "test@example.com")
            git("config", "commit.gpgsign", "false")
            git("config", "diff.renames", "true")

            src_file = repo / "src" / "lib.rs"
            src_file.parent.mkdir(parents=True, exist_ok=True)
            src_file.write_text("pub fn answer() -> u32 {\n    42\n}\n", encoding="utf-8")
            git("add", "src/lib.rs")
            git("commit", "-m", "initial source")

            git("checkout", "-b", "move-src-to-docs")
            docs_dir = repo / "docs"
            docs_dir.mkdir(parents=True, exist_ok=True)
            git("mv", "src/lib.rs", "docs/lib.md")
            git("commit", "-m", "move source into docs")

            files = check_paths.git_changed_files("main", "HEAD", repo=repo)
            self.assertIn("src/lib.rs", files)
            self.assertIn("docs/lib.md", files)

            changed, triggers = check_paths.evaluate_changed_files(
                files,
                ignore=["docs/**", "**/*.md"],
            )
            self.assertTrue(changed)
            self.assertEqual(triggers, ["src/lib.rs"])


def _extract_rust_aggregate_script(workflow_text: str) -> str:
    match = re.search(
        r"(?m)^  rust:\n(?:(?!^  \S).*\n)*?^        run: \|\n((?:          [^\n]*\n| *\n)+)",
        workflow_text,
    )
    assert match is not None, "Could not locate rust aggregate job run script in ci.yml"
    return textwrap.dedent(match.group(1))


class RustGateWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        workflow_text = (WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8")
        cls.script = _extract_rust_aggregate_script(workflow_text)

    def _run_gate(
        self,
        *,
        changes_result: str = "success",
        code_changed: str | None = "true",
        rust_tests: str = "success",
        msrv: str = "success",
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "CHANGES_RESULT": changes_result,
            "RUST_TESTS_RESULT": rust_tests,
            "MSRV_RESULT": msrv,
        }
        if code_changed is not None:
            env["CODE_CHANGED"] = code_changed
        return subprocess.run(
            ["bash", "-c", self.script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_code_true_passes_only_when_both_rust_jobs_succeed(self):
        proc = self._run_gate(
            changes_result="success",
            code_changed="true",
            rust_tests="success",
            msrv="success",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_code_true_fails_when_any_rust_job_is_not_success(self):
        for field in ("rust_tests", "msrv"):
            for bad_result in ("skipped", "failure", "cancelled", ""):
                kwargs = {
                    "changes_result": "success",
                    "code_changed": "true",
                    "rust_tests": "success",
                    "msrv": "success",
                    field: bad_result,
                }
                with self.subTest(field=field, bad_result=bad_result):
                    proc = self._run_gate(**kwargs)
                    self.assertNotEqual(
                        proc.returncode,
                        0,
                        f"Expected failure for code=true with {field}={bad_result!r}",
                    )

    def test_code_false_passes_when_rust_jobs_are_skipped_or_success(self):
        for rust_tests, msrv in [
            ("skipped", "skipped"),
            ("success", "skipped"),
            ("skipped", "success"),
            ("success", "success"),
        ]:
            with self.subTest(rust_tests=rust_tests, msrv=msrv):
                proc = self._run_gate(
                    changes_result="success",
                    code_changed="false",
                    rust_tests=rust_tests,
                    msrv=msrv,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_code_false_fails_when_any_rust_job_fails_cancels_or_is_empty(self):
        for field in ("rust_tests", "msrv"):
            for bad_result in ("failure", "cancelled", ""):
                kwargs = {
                    "changes_result": "success",
                    "code_changed": "false",
                    "rust_tests": "skipped",
                    "msrv": "skipped",
                    field: bad_result,
                }
                with self.subTest(field=field, bad_result=bad_result):
                    proc = self._run_gate(**kwargs)
                    self.assertNotEqual(
                        proc.returncode,
                        0,
                        f"Expected failure for code=false with {field}={bad_result!r}",
                    )

    def test_non_success_changes_job_always_fails(self):
        for bad_changes in ("failure", "cancelled", "skipped", ""):
            with self.subTest(changes_result=bad_changes):
                proc = self._run_gate(
                    changes_result=bad_changes,
                    code_changed="false",
                    rust_tests="skipped",
                    msrv="skipped",
                )
                self.assertNotEqual(proc.returncode, 0)

    def test_missing_empty_or_unknown_code_output_fails(self):
        bad_codes: list[str | None] = [
            None,
            "",
            " ",
            "TRUE",
            "FALSE",
            "yes",
            "no",
            "1",
            "0",
            "false ",
            "true\n",
            "unknown",
        ]
        for bad_code in bad_codes:
            for job_state in ("skipped", "success"):
                with self.subTest(code_changed=bad_code, job_state=job_state):
                    proc = self._run_gate(
                        changes_result="success",
                        code_changed=bad_code,
                        rust_tests=job_state,
                        msrv=job_state,
                    )
                    self.assertNotEqual(
                        proc.returncode,
                        0,
                        f"Expected failure for code={bad_code!r} with jobs={job_state}",
                    )
                    if bad_code is not None:
                        self.assertIn("Invalid or empty code output", proc.stderr)


if __name__ == "__main__":
    unittest.main()
