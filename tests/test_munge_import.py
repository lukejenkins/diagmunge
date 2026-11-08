# SPDX-License-Identifier: Apache-2.0
"""Smoke tests for the diagmunge.munge subpackage."""
import importlib
import sys


def test_munge_modules_import_and_expose_main():
    for mod_name in (
        "diagmunge.munge.hdlc_to_dlf",
        "diagmunge.munge.capture_dlf_from_diag",
    ):
        mod = importlib.import_module(mod_name)
        assert callable(mod.main), f"{mod_name}.main must be callable"


def test_core_import_stays_diaggrok_free():
    # Importing the top-level package must NOT pull in the munge subpackage
    # (which would drag diaggrok into the stdlib-only core transport).
    #
    # This used to purge diagmunge.munge.* in-process and never restore
    # it. Every later test then held class objects the code under test no
    # longer used. The in-process form was also vacuous: `diagmunge` itself
    # stayed cached, so `import diagmunge` re-ran nothing. A fresh interpreter
    # measures the real thing, as test_framefilter_5529 does.
    import subprocess
    code = ("import sys, diagmunge; "
            "sys.exit(1 if 'diagmunge.munge.hdlc_to_dlf' in sys.modules else 0)")
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0
