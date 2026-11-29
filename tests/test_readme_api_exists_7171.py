"""The README's Python examples may only call API that exists.

The PyPI page is the README. Its headline example once called
``DiagClient.iter_frames()`` and its extras table named
``DiagClient.observe_codes()``; neither method has ever existed, so the first
thing a reader copied raised ``AttributeError``. This test reads every
```python block in the README, plus every inline-code ``DiagClient.<name>``
reference in the prose and tables, and checks each name against the real
package.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

import diagmunge

README = Path(__file__).resolve().parents[1] / "README.md"

_PY_BLOCK = re.compile(r"```python\n(.*?)```", re.DOTALL)
_INLINE_CLIENT_REF = re.compile(r"`DiagClient\.([A-Za-z_]\w*)\(\)`")

# Names a README example binds to a DiagClient instance.
_CLIENT_VARS = {"client"}


def _python_blocks() -> list[str]:
    return _PY_BLOCK.findall(README.read_text(encoding="utf-8"))


def _attribute_uses(src: str) -> set[tuple[str, str]]:
    """(base, attr) for every ``diagmunge.X``, ``diagmunge.DiagClient.X`` and
    ``client.X`` in *src*."""
    uses: set[tuple[str, str]] = set()
    for node in ast.walk(ast.parse(src)):
        if not isinstance(node, ast.Attribute):
            continue
        base = node.value
        if isinstance(base, ast.Name) and base.id == "diagmunge":
            uses.add(("diagmunge", node.attr))
        elif isinstance(base, ast.Name) and base.id in _CLIENT_VARS:
            uses.add(("DiagClient", node.attr))
        elif (isinstance(base, ast.Attribute) and base.attr == "DiagClient"
              and isinstance(base.value, ast.Name) and base.value.id == "diagmunge"):
            uses.add(("DiagClient", node.attr))
    return uses


def test_readme_has_a_python_example_to_check():
    # Positive control: an empty match would make every test below vacuous.
    blocks = _python_blocks()
    assert blocks, "no ```python block found in the README"
    assert ("DiagClient", "recv") in _attribute_uses("\n".join(blocks))


def test_every_name_a_readme_example_uses_exists():
    missing = []
    for block in _python_blocks():
        for base, attr in sorted(_attribute_uses(block)):
            owner = diagmunge if base == "diagmunge" else diagmunge.DiagClient
            if not hasattr(owner, attr):
                missing.append(f"{base}.{attr}")
    assert not missing, f"README examples use names that do not exist: {missing}"


def test_every_inline_diagclient_method_reference_exists():
    refs = _INLINE_CLIENT_REF.findall(README.read_text(encoding="utf-8"))
    assert refs, "positive control: the extras table names DiagClient methods"
    missing = sorted({r for r in refs if not hasattr(diagmunge.DiagClient, r)})
    assert not missing, f"README names DiagClient methods that do not exist: {missing}"


def test_the_checker_flags_a_name_that_does_not_exist():
    # Negative control: the original broken headline example must be caught.
    uses = _attribute_uses("for frame in client.iter_frames():\n    pass\n")
    assert ("DiagClient", "iter_frames") in uses
    assert not hasattr(diagmunge.DiagClient, "iter_frames")


def test_every_declared_extra_is_documented():
    import tomllib

    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    extras = tomllib.loads(pyproject.read_text())["project"]["optional-dependencies"]
    text = README.read_text(encoding="utf-8")
    undocumented = sorted(e for e in extras if f"diagmunge[{e}]" not in text)
    assert not undocumented, f"extras missing from the README table: {undocumented}"
