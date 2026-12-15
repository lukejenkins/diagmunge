"""diag_source on a public install, where diaggrok ships only the decoders.

Neither ``diaggrok.f3correlate`` nor ``diaggrok.paths`` is in the public
diaggrok package. The F3 functions and the source-checkout diaggulp fallback
import them on first use. Without them each must raise a ModuleNotFoundError
that names what is missing, not a bare one naming an internal module. The
LOG-record path must keep working.
"""
from __future__ import annotations

import sys

import pytest

import diaggrok
from diagmunge import diag_source as ds


def _hide(monkeypatch, sub: str) -> None:
    """Make ``diaggrok.<sub>`` unimportable, as on a public install.

    ``from diaggrok import <sub>`` looks at the package attribute before
    sys.modules, so both have to go.
    """
    monkeypatch.setitem(sys.modules, f"diaggrok.{sub}", None)
    monkeypatch.delattr(diaggrok, sub, raising=False)


def test_the_f3_helper_names_the_missing_module_and_what_still_works(monkeypatch):
    _hide(monkeypatch, "f3correlate")
    with pytest.raises(ModuleNotFoundError) as ei:
        ds._f3correlate()
    msg = str(ei.value)
    assert ei.value.name == "diaggrok.f3correlate"
    assert "open_f3_source" in msg and "iter_packets_from_source" in msg
    assert "open_diag_source" in msg          # the part that still works


def test_iter_packets_from_source_raises_the_named_error(monkeypatch, tmp_path):
    _hide(monkeypatch, "f3correlate")
    with pytest.raises(ModuleNotFoundError, match="need diaggrok.f3correlate"):
        next(ds.iter_packets_from_source(tmp_path / "cap.pcapng", [0xB0C0]))


def test_open_f3_source_raises_the_named_error(monkeypatch, tmp_path):
    _hide(monkeypatch, "f3correlate")
    with pytest.raises(ModuleNotFoundError, match="need diaggrok.f3correlate"):
        next(ds.open_f3_source(tmp_path / "cap.pcapng", None))


def test_the_diaggulp_fallback_says_to_install_diaggulp(monkeypatch):
    _hide(monkeypatch, "paths")
    with pytest.raises(ModuleNotFoundError, match="pip install diaggulp") as ei:
        ds._repo_tools_diaggulp()
    assert ei.value.name == "diaggulp"


def test_the_scratch_dir_falls_back_to_the_system_temp_dir(monkeypatch):
    import tempfile

    _hide(monkeypatch, "paths")
    assert ds._default_scratch_dir() == tempfile.gettempdir()


def test_with_the_module_present_the_helper_returns_it():
    f3 = pytest.importorskip("diaggrok.f3correlate")
    assert ds._f3correlate() is f3
