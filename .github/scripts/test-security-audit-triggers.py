#!/usr/bin/env python3
"""Tests for pull_request path filters on security-audit.yml and PR workflows.

Verifies that:
  1. security-audit.yml preserves push (main), schedule, and workflow_dispatch
     triggers without path-filtering push events.
  2. security-audit.yml pull_request.paths covers all audit inputs: Cargo
     manifests/lockfiles, deny.toml, osv-scanner.toml, Rust toolchain files,
     Cargo configuration files, sibling pins, checkout helpers, and the
     workflow itself (including every .github/scripts/* helper it invokes).
  3. Non-audit changes (Rust source-only edits, unrelated .cargo files such as
     .cargo/mutants.toml, and docs-only edits) do not trigger security-audit.
  4. Docs-only PRs skip security-audit.yml and workflow-lint.yml at the trigger
     level, trigger ci.yml unconditionally so its job-level `changes` filter skips
     heavy Rust jobs without stalling required checks, still run docs-pages.yml for
     docs/** changes, and mixed docs + audit-input PRs still trigger
     security-audit.yml and ci.yml code checks.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
SECURITY_AUDIT_WORKFLOW = WORKFLOWS_DIR / "security-audit.yml"


def strip_yaml_scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def parse_inline_list(raw: str) -> list[str]:
    inner = raw.strip()
    if not (inner.startswith("[") and inner.endswith("]")):
        raise ValueError(f"Expected inline YAML list, got: {raw!r}")
    inner = inner[1:-1].strip()
    if not inner:
        return []
    return [strip_yaml_scalar(item) for item in inner.split(",")]


def parse_workflow_on(workflow_path: Path) -> dict[str, dict[str, object]]:
    """Parse top-level `on:` trigger events and their `paths`/`paths-ignore`/`branches`."""
    lines = workflow_path.read_text(encoding="utf-8").splitlines()
    triggers: dict[str, dict[str, object]] = {}

    in_on = False
    on_indent = 0
    current_event: str | None = None
    event_indent: int | None = None
    current_key: str | None = None
    key_indent: int | None = None

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_on:
            if indent == 0 and stripped in ("on:", "'on':", '"on":'):
                in_on = True
                on_indent = indent
            continue

        if indent <= on_indent:
            break

        if event_indent is None or indent == event_indent:
            if stripped.startswith("-"):
                raise ValueError(f"Unexpected list item directly under on: in {workflow_path}")
            key, _, rest = stripped.partition(":")
            event_name = strip_yaml_scalar(key)
            event_indent = indent
            current_event = event_name
            current_key = None
            key_indent = None
            triggers[event_name] = {}
            rest = rest.strip()
            if rest and not rest.startswith("#"):
                triggers[event_name]["_value"] = rest
            continue

        assert current_event is not None

        if indent > event_indent:
            if stripped.startswith("- "):
                item = stripped[2:].strip()
                # Strip trailing inline comments outside quotes.
                if item and item[0] not in ("'", '"') and " #" in item:
                    item = item.split(" #", 1)[0].strip()
                if current_key is not None and key_indent is not None and indent >= key_indent:
                    target = triggers[current_event].setdefault(current_key, [])
                    assert isinstance(target, list)
                    target.append(strip_yaml_scalar(item))
                else:
                    target = triggers[current_event].setdefault("_items", [])
                    assert isinstance(target, list)
                    target.append(strip_yaml_scalar(item))
                continue

            if ":" in stripped:
                key, _, rest = stripped.partition(":")
                key_name = strip_yaml_scalar(key)
                current_key = key_name
                key_indent = indent
                rest = rest.strip()
                if rest and not rest.startswith("#"):
                    if rest.startswith("[") and rest.endswith("]"):
                        triggers[current_event][key_name] = parse_inline_list(rest)
                    else:
                        triggers[current_event][key_name] = strip_yaml_scalar(rest)
                else:
                    triggers[current_event][key_name] = []

    return triggers


def compile_gha_glob(pattern: str) -> re.Pattern[str]:
    """Compile a GitHub Actions `paths` / `paths-ignore` glob pattern to a regex."""
    regex_parts: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i : i + 3] == "**/":
            regex_parts.append("(?:.*/)?")
            i += 3
        elif pattern[i : i + 3] == "/**":
            regex_parts.append("/.*")
            i += 3
        elif pattern[i : i + 2] == "**":
            regex_parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            regex_parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            regex_parts.append("[^/]")
            i += 1
        else:
            regex_parts.append(re.escape(pattern[i]))
            i += 1
    regex_parts.append("$")
    return re.compile("".join(regex_parts))


def matches_any(path: str, patterns: list[str]) -> bool:
    return any(compile_gha_glob(pat).match(path) is not None for pat in patterns)


def workflow_runs_on_pr(workflow_path: Path, changed_files: list[str]) -> bool:
    """Return True if a pull_request changing `changed_files` triggers `workflow_path`."""
    triggers = parse_workflow_on(workflow_path)
    if "pull_request" not in triggers:
        return False

    pr = triggers["pull_request"]
    paths = pr.get("paths")
    paths_ignore = pr.get("paths-ignore")

    if paths is not None:
        assert isinstance(paths, list)
        return any(matches_any(f, paths) for f in changed_files)

    if paths_ignore is not None:
        assert isinstance(paths_ignore, list)
        return any(not matches_any(f, paths_ignore) for f in changed_files)

    return True


def ci_code_jobs_run_on_pr(workflow_path: Path, changed_files: list[str]) -> bool:
    """Return True if ci.yml's job-level `changes` filter marks `changed_files` as code."""
    workflow_text = workflow_path.read_text(encoding="utf-8")
    changes_match = re.search(
        r"(?m)^  changes:\n((?:    .*\n| *\n)+)",
        workflow_text,
    )
    assert changes_match is not None, f"Could not locate `changes` job in {workflow_path}"
    changes_block = changes_match.group(1)
    ignore_patterns = [
        strip_yaml_scalar(pat)
        for pat in re.findall(r"--ignore\s+('[^']+'|\"[^\"]+\"|\S+)", changes_block)
    ]
    assert ignore_patterns, f"Expected `--ignore` patterns in `changes` job of {workflow_path}"
    return any(not matches_any(f, ignore_patterns) for f in changed_files)


class SecurityAuditTriggerTests(unittest.TestCase):
    def test_glob_matcher_semantics(self) -> None:
        self.assertTrue(matches_any("Cargo.toml", ["**/Cargo.toml"]))
        self.assertTrue(matches_any("labyrinth-protocol/Cargo.toml", ["**/Cargo.toml"]))
        self.assertTrue(matches_any("a/b/Cargo.toml", ["**/Cargo.toml"]))
        self.assertFalse(matches_any("Cargo.toml.bak", ["**/Cargo.toml"]))

        self.assertTrue(matches_any("docs/book/src/intro.md", ["docs/**"]))
        self.assertFalse(matches_any("docs-other/intro.md", ["docs/**"]))
        self.assertTrue(matches_any("README.md", ["**/*.md"]))
        self.assertTrue(matches_any("docs/design.md", ["**/*.md"]))

        self.assertTrue(
            matches_any(".github/scripts/checkout-siblings.sh", [".github/scripts/**"])
        )
        self.assertFalse(matches_any(".cargo/mutants.toml", [".cargo/config.toml"]))

    def test_security_audit_preserves_push_schedule_and_dispatch(self) -> None:
        triggers = parse_workflow_on(SECURITY_AUDIT_WORKFLOW)
        self.assertIn("push", triggers)
        self.assertEqual(triggers["push"].get("branches"), ["main"])
        self.assertNotIn(
            "paths",
            triggers["push"],
            "push to main must remain unfiltered so every merge runs full audit",
        )
        self.assertIn("schedule", triggers)
        self.assertTrue(triggers["schedule"].get("_items"))
        self.assertIn("workflow_dispatch", triggers)
        self.assertIn("pull_request", triggers)

    def test_security_audit_pr_covers_all_audit_inputs(self) -> None:
        audit_inputs = [
            # Cargo manifests & lockfiles
            "Cargo.toml",
            "labyrinth-protocol/Cargo.toml",
            "labyrinth-witness/Cargo.toml",
            "Cargo.lock",
            "nested/Cargo.lock",
            # Audit policy configs
            "deny.toml",
            "osv-scanner.toml",
            # Rust toolchain selection
            "rust-toolchain.toml",
            "subcrate/rust-toolchain.toml",
            "rust-toolchain",
            "subcrate/rust-toolchain",
            # Cargo configuration
            ".cargo/config.toml",
            "subcrate/.cargo/config.toml",
            ".cargo/config",
            "subcrate/.cargo/config",
            # Sibling pins & checkout helpers
            ".github/sibling-pins.json",
            ".github/scripts/checkout-siblings.sh",
            ".github/scripts/clone-sibling-heads.sh",
            ".github/scripts/check-sibling-pins.py",
            # Workflow itself
            ".github/workflows/security-audit.yml",
        ]
        for path in audit_inputs:
            with self.subTest(audit_input=path):
                self.assertTrue(
                    workflow_runs_on_pr(SECURITY_AUDIT_WORKFLOW, [path]),
                    f"security-audit.yml pull_request filter must match {path}",
                )

    def test_security_audit_pr_covers_all_referenced_scripts_and_files(self) -> None:
        workflow_text = SECURITY_AUDIT_WORKFLOW.read_text(encoding="utf-8")
        referenced_scripts = sorted(
            set(re.findall(r"\.github/scripts/[A-Za-z0-9._/-]+", workflow_text))
        )
        self.assertIn(".github/scripts/checkout-siblings.sh", referenced_scripts)
        for script in referenced_scripts:
            with self.subTest(referenced_script=script):
                self.assertTrue(
                    workflow_runs_on_pr(SECURITY_AUDIT_WORKFLOW, [script]),
                    f"security-audit.yml invokes {script} but pull_request.paths does not match it",
                )

        if "rustup install" in workflow_text:
            self.assertTrue(
                workflow_runs_on_pr(SECURITY_AUDIT_WORKFLOW, ["rust-toolchain.toml"]),
                "security-audit.yml runs rustup install and must cover rust-toolchain.toml",
            )
        if "cargo-deny" in workflow_text:
            self.assertTrue(
                workflow_runs_on_pr(SECURITY_AUDIT_WORKFLOW, ["deny.toml"]),
                "security-audit.yml runs cargo-deny and must cover deny.toml",
            )
        if "osv-scanner.toml" in workflow_text:
            self.assertTrue(
                workflow_runs_on_pr(SECURITY_AUDIT_WORKFLOW, ["osv-scanner.toml"]),
                "security-audit.yml uses osv-scanner.toml and must cover it",
            )

    def test_security_audit_pr_skips_unrelated_changes(self) -> None:
        non_audit_paths = [
            "README.md",
            "SECURITY.md",
            "docs/book/src/intro.md",
            "docs/architecture.md",
            "src/lib.rs",
            "labyrinth-protocol/src/lib.rs",
            "tests/e2e_memory.rs",
            ".cargo/mutants.toml",
            ".github/workflows/ci.yml",
        ]
        for path in non_audit_paths:
            with self.subTest(non_audit_path=path):
                self.assertFalse(
                    workflow_runs_on_pr(SECURITY_AUDIT_WORKFLOW, [path]),
                    f"security-audit.yml pull_request filter should skip {path}",
                )

    def test_docs_only_prs_skip_only_intended_workflows(self) -> None:
        ci = WORKFLOWS_DIR / "ci.yml"
        docs_pages = WORKFLOWS_DIR / "docs-pages.yml"
        workflow_lint = WORKFLOWS_DIR / "workflow-lint.yml"

        # ci.yml keeps pull_request unfiltered so the required `rust` gate never stalls,
        # while push retains paths-ignore and the `changes` job filters docs/markdown.
        ci_triggers = parse_workflow_on(ci)
        self.assertIn("pull_request", ci_triggers)
        self.assertNotIn("paths", ci_triggers["pull_request"])
        self.assertNotIn("paths-ignore", ci_triggers["pull_request"])
        self.assertEqual(
            ci_triggers["push"].get("paths-ignore"),
            ["docs/**", "**/*.md"],
        )

        # Book/docs edits under docs/** still validate the docs build, trigger ci.yml's
        # lightweight gate with code=false, and skip security-audit and workflow-lint.
        docs_tree_changes = ["docs/book/src/intro.md", "docs/design.md"]
        self.assertTrue(workflow_runs_on_pr(docs_pages, docs_tree_changes))
        self.assertTrue(workflow_runs_on_pr(ci, docs_tree_changes))
        self.assertFalse(ci_code_jobs_run_on_pr(ci, docs_tree_changes))
        self.assertFalse(workflow_runs_on_pr(SECURITY_AUDIT_WORKFLOW, docs_tree_changes))
        self.assertFalse(workflow_runs_on_pr(workflow_lint, docs_tree_changes))

        # Top-level Markdown-only edits skip docs-pages, security-audit, and workflow-lint,
        # while ci.yml triggers unconditionally and skips heavy Rust jobs at job level.
        markdown_only = ["README.md", "SECURITY.md"]
        self.assertFalse(workflow_runs_on_pr(docs_pages, markdown_only))
        self.assertTrue(workflow_runs_on_pr(ci, markdown_only))
        self.assertFalse(ci_code_jobs_run_on_pr(ci, markdown_only))
        self.assertFalse(workflow_runs_on_pr(SECURITY_AUDIT_WORKFLOW, markdown_only))
        self.assertFalse(workflow_runs_on_pr(workflow_lint, markdown_only))

        # Mixing docs with an audit input still triggers security-audit and CI code jobs.
        for audit_input in (
            "rust-toolchain.toml",
            ".cargo/config.toml",
            ".github/scripts/checkout-siblings.sh",
            ".github/sibling-pins.json",
            "Cargo.lock",
        ):
            mixed = ["docs/book/src/intro.md", audit_input]
            with self.subTest(mixed_with=audit_input):
                self.assertTrue(workflow_runs_on_pr(SECURITY_AUDIT_WORKFLOW, mixed))
                self.assertTrue(workflow_runs_on_pr(ci, mixed))
                self.assertTrue(ci_code_jobs_run_on_pr(ci, mixed))
                self.assertTrue(workflow_runs_on_pr(docs_pages, mixed))


if __name__ == "__main__":
    unittest.main(verbosity=2)
