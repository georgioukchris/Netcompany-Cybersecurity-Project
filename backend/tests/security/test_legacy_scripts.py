"""The original functional test scripts, run unchanged as subprocesses (regression guard)."""
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = ["test_categories.py", "test_intelligence.py", "test_pdf.py", "test_policy.py", "test_scanner.py"]


@pytest.mark.parametrize("case", [{"name": s, "desc": f"legacy script {s}"} for s in SCRIPTS])
def test_legacy_script_passes(case):
    """Existing detection / policy / PDF / intelligence behaviour is preserved.
    Expected: exit code 0"""
    r = subprocess.run([sys.executable, os.path.join(HERE, case["name"])], capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
