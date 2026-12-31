# SPDX-License-Identifier: AGPL-3.0-or-later
"""Variadic functions (plan G3): a function that walks its variable arguments has its fixed parameters for a signature,
and each call of it passes what its site sets after them."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")
pytest.importorskip("z3", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

sys.path.insert(0, str(Path(__file__).parent))
from test_end_to_end import _build, engine  # noqa: E402

SOURCE = "variadic.cpp"


@pytest.fixture(scope="module")
def target(toolchain, upstream_worktree, tmp_path_factory):
    return _build(toolchain, upstream_worktree, tmp_path_factory.mktemp("variadic"), (SOURCE,), SOURCE)


@pytest.fixture(scope="module")
def done(target, toolchain, upstream_worktree, tmp_path_factory):
    out = tmp_path_factory.mktemp("engine")
    _p, res = engine(target, toolchain, upstream_worktree, out)
    assert res is not None, _p.stderr[-2000:]
    return {r["rva"]: r for r in res["functions"]}, out


def test_a_variadic_function_has_its_fixed_parameters_marked_variadic(target, upstream_worktree):
    from recon.adapters.skyrim.pack import Pack
    from recon.adapters.x64_msvc import validate as v
    from recon.core.inference.signature import FLOAT, INT, Slot
    from recon.core.inference.sites import is_variadic

    pack = Pack.load(target.s.pack, upstream_worktree, v.load_validated())
    p = pack.program()
    for name, result in (("Sum", Slot(INT, 32)), ("Avg", Slot(FLOAT, 64))):
        s = p.signature(pack.image.image_base + target.s.names[name][0])
        assert s is not None and is_variadic(s) and s.params == (Slot(INT, 32),) and s.result == result


@pytest.mark.parametrize("name", ["Pair", "Twice", "Count"])
def test_a_call_of_a_variadic_function_passes_what_its_site_sets(name, target, done):
    rows, out = done
    row = rows[hex(target.s.names[name][0])]
    assert row["state"] in ("BYTE_MATCHED", "COMPILED"), (row["state"], row["reason"], row.get("detail"))
    assert row["execution"]["complete"] > 0
    assert "..." in (out / "out" / row["source"]).read_text()


def test_a_call_with_arguments_on_the_stack_passes_every_one(target, done):
    rows, out = done
    row = rows[hex(target.s.names["Four"][0])]                      # Sum(4, a, b, c, d): d goes on the stack
    assert row["state"] in ("BYTE_MATCHED", "COMPILED"), (row["state"], row["reason"], row.get("detail"))
    text = (out / "out" / row["source"]).read_text()
    call = next(x for x in text.splitlines() if "Function" in x and "(4, " in x)
    assert call.count(",") == 4 and all(f"arg{k}" in call for k in (1, 2, 3, 4)), text
