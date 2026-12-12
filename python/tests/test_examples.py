"""The examples run against the native kernel and do what they say.

Skipped unless the native module is built, except where
``VAK_REQUIRE_NATIVE`` is set.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def run_example(name: str) -> str:
    result = subprocess.run(
        [sys.executable, str(EXAMPLES / name)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


@pytest.mark.usefixtures("native")
def test_the_code_auditor_runs_through_the_kernel():
    out = run_example("code_auditor_python.py")

    # The checks found the planted problems, and only in app.py.
    assert "Audit report: 4 finding(s)" in out
    for rule in ("sql-injection", "dangerous-call", "hardcoded-secret", "broad-except"):
        assert rule in out
    assert "safe.py: 0 finding(s)" in out

    # The kernel refused the two calls outside policy, and nothing was written.
    assert "read .env: refused by the kernel" in out
    assert "patch app.py: refused by the kernel" in out
    assert "app.py unchanged: True" in out

    # Every call is on record and the record verifies.
    assert "Tool calls decided: 9 (2 refused)" in out
    assert "Chain verifies:     True" in out
