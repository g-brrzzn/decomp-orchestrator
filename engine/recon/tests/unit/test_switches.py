# SPDX-License-Identifier: AGPL-3.0-or-later
"""Switches read from the function's whole graph (plan G5): the image base and a case offset held in registers set
before a loop, a dispatch reached again from inside its loop through a guard of its own, and a leaf that dispatches."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")
pytest.importorskip("z3", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

sys.path.insert(0, str(Path(__file__).parent))
from test_end_to_end import _build, engine  # noqa: E402

SOURCE = "switches.cpp"


@pytest.fixture(scope="module")
def target(toolchain, upstream_worktree, tmp_path_factory):
    return _build(toolchain, upstream_worktree, tmp_path_factory.mktemp("switches"), (SOURCE,), SOURCE)


@pytest.fixture(scope="module")
def pack(target, upstream_worktree):
    from recon.adapters.skyrim.pack import Pack
    from recon.adapters.x64_msvc import validate as v

    return Pack.load(target.s.pack, upstream_worktree, v.load_validated())


@pytest.mark.parametrize("name, cases", [("Drain", 7), ("Run", 7)])
def test_a_dispatch_only_the_whole_graph_shows_is_resolved(name, cases, target, pack):
    from recon.adapters.x64_msvc import program as pg
    from recon.adapters.x64_msvc import validate as v

    rva = target.s.names[name][0]
    n = target.s.sizes[rva]
    a = pg.analyse(pack.image.read(rva, n), rva, pack.image.image_base, v.load_validated())
    assert isinstance(a, pg.Analysis) and [len(d.targets) for d in a.switches.values()] == [cases]
    data = (a.data_start, pack.image.read(a.data_start, rva + n - a.data_start))
    assert pg.sw.resolve(a.insns, pack.image.image_base, data, pg._leaders(a.insns, pack.image.image_base)) == {}   # not by the block before alone


@pytest.mark.parametrize("name", ["Drain", "Run"])
def test_a_function_with_such_a_switch_is_reconstructed(name, target, toolchain, upstream_worktree, tmp_path_factory):
    out = tmp_path_factory.mktemp("engine")
    _p, res = engine(target, toolchain, upstream_worktree, out)
    assert res is not None, _p.stderr[-2000:]
    row = {r["rva"]: r for r in res["functions"]}[hex(target.s.names[name][0])]
    assert row["reason"] != "UNRESOLVED_JUMP", row["reason"]
