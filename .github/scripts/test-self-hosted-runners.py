#!/usr/bin/env python3
"""Regression tests for self-hosted runner opt-in guards across GitHub workflows.

Verifies that:
  1. Every workflow other than ci.yml and verification-deep.yml stays strictly on
     GitHub-hosted runners and never references `self-hosted`.
  2. Non-opt-in jobs in ci.yml (`changes`, `rust`, `mutants-pr-diff`) remain
     strictly on `ubuntu-24.04`.
  3. All `workflow_dispatch` opt-in inputs (`use_self_hosted_linux`,
     `use_self_hosted_macos`) are boolean inputs defaulted to `false`, and
     `verification-deep.yml` retains its daily `schedule` trigger.
  4. Evaluating the actual `runs-on` expressions from ci.yml and
     verification-deep.yml keeps every job on its hosted platform unless ALL
     guards hold simultaneously:
       - `github.event_name == 'workflow_dispatch'`
       - `github.repository == 'joshlacal/labyrinth'` (forks stay hosted)
       - `github.ref == 'refs/heads/main'` (non-main refs stay hosted)
       - `vars.ENABLE_SELF_HOSTED_RUNNERS == 'true'` (missing/false stays hosted)
       - the matching platform-qualified input is `true`
  5. When all guards hold, each job resolves to platform-qualified labels
     (`["self-hosted", "linux"]` or `["self-hosted", "macOS"]`) and Linux/macOS
     inputs do not cross-affect each other.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"

EXPECTED_HOSTED_ONLY_WORKFLOWS = {
    "cache-cleanup.yml",
    "cargo-dependency-updates.yml",
    "docs-pages.yml",
    "release.yml",
    "rustdoc-pages.yml",
    "security-audit.yml",
    "sibling-repin.yml",
    "workflow-lint.yml",
}

OPT_IN_JOBS: dict[str, dict[str, dict[str, object]]] = {
    "ci.yml": {
        "rust-tests": {
            "hosted": "ubuntu-latest",
            "input": "use_self_hosted_linux",
            "self_hosted": ["self-hosted", "linux"],
        },
        "msrv": {
            "hosted": "ubuntu-latest",
            "input": "use_self_hosted_linux",
            "self_hosted": ["self-hosted", "linux"],
        },
    },
    "verification-deep.yml": {
        "kani": {
            "hosted": "ubuntu-24.04",
            "input": "use_self_hosted_linux",
            "self_hosted": ["self-hosted", "linux"],
        },
        "miri": {
            "hosted": "ubuntu-24.04",
            "input": "use_self_hosted_linux",
            "self_hosted": ["self-hosted", "linux"],
        },
        "mutants": {
            "hosted": "ubuntu-24.04",
            "input": "use_self_hosted_linux",
            "self_hosted": ["self-hosted", "linux"],
        },
        "proptest-deep": {
            "hosted": "ubuntu-24.04",
            "input": "use_self_hosted_linux",
            "self_hosted": ["self-hosted", "linux"],
        },
        "dudect-macos": {
            "hosted": "macos-15",
            "input": "use_self_hosted_macos",
            "self_hosted": ["self-hosted", "macOS"],
        },
    },
}

STATIC_HOSTED_JOBS: dict[str, dict[str, str]] = {
    "ci.yml": {
        "changes": "ubuntu-24.04",
        "rust": "ubuntu-24.04",
        "mutants-pr-diff": "ubuntu-24.04",
    },
}


def strip_yaml_scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def extract_job_runs_on(workflow_text: str) -> dict[str, str]:
    """Return a mapping of job_id -> raw `runs-on` value for all jobs in a workflow."""
    lines = workflow_text.splitlines()
    in_jobs = False
    current_job: str | None = None
    result: dict[str, str] = {}
    i = 0

    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        indent = len(raw) - len(raw.lstrip(" "))
        if not in_jobs:
            if indent == 0 and stripped == "jobs:":
                in_jobs = True
            i += 1
            continue

        if indent == 0:
            break

        if indent == 2 and stripped.endswith(":"):
            current_job = stripped[:-1].strip()
            i += 1
            continue

        if current_job is not None and indent == 4 and stripped.startswith("runs-on:"):
            rest = stripped[len("runs-on:") :].strip()
            if rest in (">-", ">", "|-", "|"):
                block_lines: list[str] = []
                i += 1
                while i < len(lines):
                    nxt = lines[i]
                    nxt_stripped = nxt.strip()
                    if not nxt_stripped:
                        block_lines.append("")
                        i += 1
                        continue
                    nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                    if nxt_indent <= 4:
                        break
                    block_lines.append(nxt_stripped)
                    i += 1
                result[current_job] = " ".join(line for line in block_lines if line)
                continue
            else:
                result[current_job] = strip_yaml_scalar(rest)
        i += 1

    return result


def extract_dispatch_inputs(workflow_text: str) -> dict[str, dict[str, str]]:
    """Parse `on.workflow_dispatch.inputs` fields (`type`, `default`, `description`)."""
    lines = workflow_text.splitlines()
    in_on = False
    in_dispatch = False
    in_inputs = False
    current_input: str | None = None
    inputs: dict[str, dict[str, str]] = {}

    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))

        if not in_on:
            if indent == 0 and stripped == "on:":
                in_on = True
            continue
        if indent == 0:
            break

        if indent == 2:
            in_dispatch = stripped == "workflow_dispatch:"
            in_inputs = False
            current_input = None
            continue

        if not in_dispatch:
            continue

        if indent == 4:
            in_inputs = stripped == "inputs:"
            current_input = None
            continue

        if not in_inputs:
            continue

        if indent == 6 and stripped.endswith(":"):
            current_input = stripped[:-1].strip()
            inputs[current_input] = {}
            continue

        if current_input is not None and indent == 8 and ":" in stripped:
            key, _, val = stripped.partition(":")
            inputs[current_input][key.strip()] = strip_yaml_scalar(val)

    return inputs


_TOKEN_RE = re.compile(
    r"""
    \s*(?:
        (?P<AND>&&)
        |(?P<OR>\|\|)
        |(?P<EQ>==)
        |(?P<NEQ>!=)
        |(?P<NOT>!)
        |(?P<LPAREN>\()
        |(?P<RPAREN>\))
        |(?P<STRING>'(?:''|[^'])*')
        |(?P<IDENT>[A-Za-z_][A-Za-z0-9_.-]*)
    )
    """,
    re.VERBOSE,
)


class _GhaExprEvaluator:
    """Minimal recursive-descent evaluator for GitHub Actions `runs-on` expressions."""

    def __init__(self, expr: str, context: dict[str, dict[str, object]]) -> None:
        self.tokens: list[tuple[str, str]] = []
        pos = 0
        while pos < len(expr):
            if expr[pos].isspace():
                pos += 1
                continue
            m = _TOKEN_RE.match(expr, pos)
            if m is None:
                raise ValueError(f"Unexpected token in GHA expression at {pos}: {expr[pos:]!r}")
            kind = m.lastgroup
            assert kind is not None
            self.tokens.append((kind, m.group(kind)))
            pos = m.end()
        self.pos = 0
        self.context = context

    def _peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self, expected: str | None = None) -> tuple[str, str]:
        tok = self._peek()
        if tok is None:
            raise ValueError("Unexpected end of GHA expression")
        if expected is not None and tok[0] != expected:
            raise ValueError(f"Expected {expected}, got {tok}")
        self.pos += 1
        return tok

    @staticmethod
    def _is_truthy(val: object) -> bool:
        if val is None or val is False or val == 0 or val == "":
            return False
        return True

    @staticmethod
    def _gha_equal(left: object, right: object) -> bool:
        # GitHub Actions string comparisons are case-insensitive.
        if isinstance(left, str) and isinstance(right, str):
            return left.lower() == right.lower()
        return left == right

    def parse(self) -> object:
        val = self._parse_or()
        if self._peek() is not None:
            raise ValueError(f"Trailing tokens in GHA expression: {self.tokens[self.pos:]}")
        return val

    def _parse_or(self) -> object:
        val = self._parse_and()
        while (tok := self._peek()) is not None and tok[0] == "OR":
            self._consume("OR")
            rhs = self._parse_and()
            val = val if self._is_truthy(val) else rhs
        return val

    def _parse_and(self) -> object:
        val = self._parse_eq()
        while (tok := self._peek()) is not None and tok[0] == "AND":
            self._consume("AND")
            rhs = self._parse_eq()
            val = rhs if self._is_truthy(val) else val
        return val

    def _parse_eq(self) -> object:
        val = self._parse_unary()
        while (tok := self._peek()) is not None and tok[0] in ("EQ", "NEQ"):
            op, _ = self._consume()
            rhs = self._parse_unary()
            eq = self._gha_equal(val, rhs)
            val = eq if op == "EQ" else not eq
        return val

    def _parse_unary(self) -> object:
        tok = self._peek()
        if tok is not None and tok[0] == "NOT":
            self._consume("NOT")
            return not self._is_truthy(self._parse_unary())
        return self._parse_primary()

    def _parse_primary(self) -> object:
        tok = self._peek()
        if tok is None:
            raise ValueError("Unexpected end of GHA expression")
        kind, text = tok
        if kind == "LPAREN":
            self._consume("LPAREN")
            val = self._parse_or()
            self._consume("RPAREN")
            return val
        if kind == "STRING":
            self._consume("STRING")
            return text[1:-1].replace("''", "'")
        if kind == "IDENT":
            self._consume("IDENT")
            if text == "true":
                return True
            if text == "false":
                return False
            if text == "null":
                return None
            if text == "fromJSON":
                self._consume("LPAREN")
                arg = self._parse_or()
                self._consume("RPAREN")
                assert isinstance(arg, str)
                return json.loads(arg)
            parts = text.split(".")
            cur: object = self.context
            for part in parts:
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    # Missing context keys evaluate to empty string in GHA expressions.
                    return ""
            return cur
        raise ValueError(f"Unexpected token {tok}")


def evaluate_runs_on(raw_runs_on: str, context: dict[str, dict[str, object]]) -> object:
    match = re.fullmatch(r"\$\{\{\s*(.*?)\s*\}\}", raw_runs_on)
    if match is None:
        return raw_runs_on
    return _GhaExprEvaluator(match.group(1), context).parse()


def make_context(
    *,
    event_name: str = "workflow_dispatch",
    repository: str = "joshlacal/labyrinth",
    ref: str = "refs/heads/main",
    vars_map: dict[str, object] | None = None,
    inputs_map: dict[str, object] | None = None,
) -> dict[str, dict[str, object]]:
    return {
        "github": {
            "event_name": event_name,
            "repository": repository,
            "ref": ref,
        },
        "vars": {} if vars_map is None else dict(vars_map),
        "inputs": {} if inputs_map is None else dict(inputs_map),
    }


class SelfHostedRunnerGuardTests(unittest.TestCase):
    def test_other_workflows_never_schedule_self_hosted(self) -> None:
        workflow_files = {p.name for p in WORKFLOWS_DIR.glob("*.yml")}
        self.assertEqual(
            workflow_files,
            EXPECTED_HOSTED_ONLY_WORKFLOWS | set(OPT_IN_JOBS.keys()),
            "Update test-self-hosted-runners.py when adding or removing workflows",
        )
        for name in sorted(EXPECTED_HOSTED_ONLY_WORKFLOWS):
            runs_on_map = extract_job_runs_on((WORKFLOWS_DIR / name).read_text(encoding="utf-8"))
            self.assertTrue(runs_on_map, f"Expected at least one job in {name}")
            for job_id, runner in runs_on_map.items():
                with self.subTest(workflow=name, job=job_id):
                    self.assertNotIn("self-hosted", runner)
                    self.assertNotIn("${{", runner)
                    self.assertTrue(
                        runner.startswith(("ubuntu-", "macos-", "windows-")),
                        f"Expected static GitHub-hosted runner for {name}:{job_id}, got {runner!r}",
                    )

    def test_static_hosted_jobs_remain_hosted(self) -> None:
        for wf_name, expected_jobs in STATIC_HOSTED_JOBS.items():
            runs_on_map = extract_job_runs_on((WORKFLOWS_DIR / wf_name).read_text(encoding="utf-8"))
            for job_id, expected_runner in expected_jobs.items():
                with self.subTest(workflow=wf_name, job=job_id):
                    self.assertEqual(runs_on_map.get(job_id), expected_runner)

    def test_dispatch_inputs_default_off_and_schedule_retained(self) -> None:
        ci_inputs = extract_dispatch_inputs((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
        self.assertIn("use_self_hosted_linux", ci_inputs)
        self.assertEqual(ci_inputs["use_self_hosted_linux"].get("type"), "boolean")
        self.assertEqual(ci_inputs["use_self_hosted_linux"].get("default"), "false")

        deep_text = (WORKFLOWS_DIR / "verification-deep.yml").read_text(encoding="utf-8")
        self.assertRegex(deep_text, r"(?m)^  schedule:\n    - cron: '17 7 \* \* \*'$")
        deep_inputs = extract_dispatch_inputs(deep_text)
        for input_name in ("use_self_hosted_linux", "use_self_hosted_macos"):
            with self.subTest(input_name=input_name):
                self.assertIn(input_name, deep_inputs)
                self.assertEqual(deep_inputs[input_name].get("type"), "boolean")
                self.assertEqual(deep_inputs[input_name].get("default"), "false")

    def _iter_opt_in_jobs(self):
        for wf_name, jobs in OPT_IN_JOBS.items():
            runs_on_map = extract_job_runs_on((WORKFLOWS_DIR / wf_name).read_text(encoding="utf-8"))
            for job_id, spec in jobs.items():
                self.assertIn(job_id, runs_on_map, f"Missing job {job_id} in {wf_name}")
                yield wf_name, job_id, runs_on_map[job_id], spec

    def test_missing_or_false_repo_variable_stays_hosted(self) -> None:
        bad_var_maps: list[tuple[str, dict[str, object]]] = [
            ("missing", {}),
            ("empty", {"ENABLE_SELF_HOSTED_RUNNERS": ""}),
            ("false", {"ENABLE_SELF_HOSTED_RUNNERS": "false"}),
            ("zero", {"ENABLE_SELF_HOSTED_RUNNERS": "0"}),
            ("no", {"ENABLE_SELF_HOSTED_RUNNERS": "no"}),
            ("yes", {"ENABLE_SELF_HOSTED_RUNNERS": "yes"}),
            ("one", {"ENABLE_SELF_HOSTED_RUNNERS": "1"}),
            ("trailing_space", {"ENABLE_SELF_HOSTED_RUNNERS": "true "}),
        ]
        for wf_name, job_id, expr, spec in self._iter_opt_in_jobs():
            input_name = str(spec["input"])
            for case_name, vars_map in bad_var_maps:
                ctx = make_context(
                    event_name="workflow_dispatch",
                    repository="joshlacal/labyrinth",
                    ref="refs/heads/main",
                    vars_map=vars_map,
                    inputs_map={input_name: True},
                )
                with self.subTest(workflow=wf_name, job=job_id, var_case=case_name):
                    self.assertEqual(evaluate_runs_on(expr, ctx), spec["hosted"])

    def test_missing_or_false_manual_input_stays_hosted(self) -> None:
        for wf_name, job_id, expr, spec in self._iter_opt_in_jobs():
            input_name = str(spec["input"])
            for case_name, inputs_map in (
                ("missing_input", {}),
                ("false_input", {input_name: False}),
            ):
                ctx = make_context(
                    event_name="workflow_dispatch",
                    repository="joshlacal/labyrinth",
                    ref="refs/heads/main",
                    vars_map={"ENABLE_SELF_HOSTED_RUNNERS": "true"},
                    inputs_map=inputs_map,
                )
                with self.subTest(workflow=wf_name, job=job_id, input_case=case_name):
                    self.assertEqual(evaluate_runs_on(expr, ctx), spec["hosted"])

    def test_non_main_refs_stay_hosted(self) -> None:
        non_main_refs = [
            "refs/heads/feature/self-hosted",
            "refs/heads/main-fork",
            "refs/heads/release/v1",
            "refs/tags/v1.0.0",
            "refs/pull/102/merge",
            "",
        ]
        for wf_name, job_id, expr, spec in self._iter_opt_in_jobs():
            input_name = str(spec["input"])
            for ref in non_main_refs:
                ctx = make_context(
                    event_name="workflow_dispatch",
                    repository="joshlacal/labyrinth",
                    ref=ref,
                    vars_map={"ENABLE_SELF_HOSTED_RUNNERS": "true"},
                    inputs_map={input_name: True},
                )
                with self.subTest(workflow=wf_name, job=job_id, ref=ref):
                    self.assertEqual(evaluate_runs_on(expr, ctx), spec["hosted"])

    def test_non_dispatch_events_stay_hosted(self) -> None:
        other_events = [
            "push",
            "pull_request",
            "pull_request_target",
            "schedule",
            "merge_group",
        ]
        for wf_name, job_id, expr, spec in self._iter_opt_in_jobs():
            input_name = str(spec["input"])
            for event_name in other_events:
                ctx = make_context(
                    event_name=event_name,
                    repository="joshlacal/labyrinth",
                    ref="refs/heads/main",
                    vars_map={"ENABLE_SELF_HOSTED_RUNNERS": "true"},
                    inputs_map={input_name: True},
                )
                with self.subTest(workflow=wf_name, job=job_id, event=event_name):
                    self.assertEqual(evaluate_runs_on(expr, ctx), spec["hosted"])

    def test_forks_stay_hosted(self) -> None:
        fork_repos = [
            "attacker/labyrinth",
            "contributor/labyrinth",
            "joshlacal/labyrinth-fork",
        ]
        for wf_name, job_id, expr, spec in self._iter_opt_in_jobs():
            input_name = str(spec["input"])
            for repo in fork_repos:
                ctx = make_context(
                    event_name="workflow_dispatch",
                    repository=repo,
                    ref="refs/heads/main",
                    vars_map={"ENABLE_SELF_HOSTED_RUNNERS": "true"},
                    inputs_map={input_name: True},
                )
                with self.subTest(workflow=wf_name, job=job_id, repo=repo):
                    self.assertEqual(evaluate_runs_on(expr, ctx), spec["hosted"])

    def test_full_opt_in_selects_platform_qualified_self_hosted_labels(self) -> None:
        for wf_name, job_id, expr, spec in self._iter_opt_in_jobs():
            input_name = str(spec["input"])
            ctx = make_context(
                event_name="workflow_dispatch",
                repository="joshlacal/labyrinth",
                ref="refs/heads/main",
                vars_map={"ENABLE_SELF_HOSTED_RUNNERS": "true"},
                inputs_map={input_name: True},
            )
            with self.subTest(workflow=wf_name, job=job_id):
                resolved = evaluate_runs_on(expr, ctx)
                self.assertEqual(resolved, spec["self_hosted"])
                assert isinstance(resolved, list)
                self.assertGreaterEqual(len(resolved), 2)
                self.assertEqual(resolved[0], "self-hosted")

    def test_platform_inputs_are_isolated_in_verification_deep(self) -> None:
        runs_on_map = extract_job_runs_on(
            (WORKFLOWS_DIR / "verification-deep.yml").read_text(encoding="utf-8")
        )
        linux_only_ctx = make_context(
            vars_map={"ENABLE_SELF_HOSTED_RUNNERS": "true"},
            inputs_map={"use_self_hosted_linux": True, "use_self_hosted_macos": False},
        )
        self.assertEqual(evaluate_runs_on(runs_on_map["kani"], linux_only_ctx), ["self-hosted", "linux"])
        self.assertEqual(evaluate_runs_on(runs_on_map["dudect-macos"], linux_only_ctx), "macos-15")

        macos_only_ctx = make_context(
            vars_map={"ENABLE_SELF_HOSTED_RUNNERS": "true"},
            inputs_map={"use_self_hosted_linux": False, "use_self_hosted_macos": True},
        )
        self.assertEqual(evaluate_runs_on(runs_on_map["kani"], macos_only_ctx), "ubuntu-24.04")
        self.assertEqual(evaluate_runs_on(runs_on_map["dudect-macos"], macos_only_ctx), ["self-hosted", "macOS"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
