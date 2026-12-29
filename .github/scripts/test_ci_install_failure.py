"""Regression checks for MCP-031; use synthetic commands, not real installs."""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

WORKFLOW = Path(os.environ.get("WORKFLOW_FILE", ".github/workflows/ci.yml"))


def run_install(job, has_core, fail_arg):
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    script = next(
        s["run"] for s in workflow["jobs"][job]["steps"] if s.get("name") == "Install dependencies"
    )
    script = re.sub(r"\$\{\{\s*env\.[A-Z_]+\s*\}\}", "0.0.0", script)
    stub = r"""
attack-v19-download() { echo "download"; }
pip() {
  printf 'pip %s\n' "$*"
  for arg in "$@"; do
    if [ -n "$FAIL_ARG" ] && [ "$arg" = "$FAIL_ARG" ]; then return 23; fi
  done
  return 0
}
python() {
  if [ "$1" = '-m' ] && [ "$2" = 'pip' ]; then shift 2; pip "$@"; else return 99; fi
}
"""
    with tempfile.TemporaryDirectory() as workdir:
        if has_core:
            Path(workdir, "attack-v19-core").mkdir()
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-c", stub + "\n" + script],
            cwd=workdir,
            env={**os.environ, "FAIL_ARG": fail_arg},
            text=True,
            capture_output=True,
            timeout=10,
        )


class InstallFailureTests(unittest.TestCase):
    def test_failure_propagates(self):
        cases = [("lint-and-typecheck", False, ".[dev]")]
        for job in ("test", "typecheck"):
            cases += [
                (job, False, "requirements-attack.txt"),
                (job, False, ".[dev,attack]"),
                (job, True, ".[dev,attack]"),
            ]
        for job, has_core, fail_arg in cases:
            with self.subTest(job=job, has_core=has_core, fail_arg=fail_arg):
                result = run_install(job, has_core, fail_arg)
                self.assertEqual(result.returncode, 23, result.stdout + result.stderr)
                if job != "lint-and-typecheck":
                    self.assertNotIn("download", result.stdout)

    def test_success_preserved(self):
        cases = [("lint-and-typecheck", False)] + [
            (job, has_core) for job in ("test", "typecheck") for has_core in (False, True)
        ]
        for job, has_core in cases:
            with self.subTest(job=job, has_core=has_core):
                result = run_install(job, has_core, "")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                expected = ".[dev,attack]" if job != "lint-and-typecheck" else ".[dev]"
                self.assertIn("pip install -e " + expected, result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
