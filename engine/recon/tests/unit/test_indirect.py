# SPDX-License-Identifier: AGPL-3.0-or-later
"""Calls through values written as calls through function pointers of the type their site shows (plan G2)."""
from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")
pytest.importorskip("z3", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))
from asm import BASE, Asm, C, I, R, mem  # noqa: E402
from test_end_to_end import _build, engine  # noqa: E402

SOURCE = "indirect.cpp"


@pytest.fixture(scope="module")
def target(toolchain, upstream_worktree, tmp_path_factory):
    return _build(toolchain, upstream_worktree, tmp_path_factory.mktemp("indirect"), (SOURCE,), SOURCE)


@pytest.fixture(scope="module")
def done(target, toolchain, upstream_worktree, tmp_path_factory):
    out = tmp_path_factory.mktemp("engine")
    _p, res = engine(target, toolchain, upstream_worktree, out)
    assert res is not None, _p.stderr[-2000:]
    return {r["rva"]: r for r in res["functions"]}, out


@pytest.mark.parametrize("name", ["Fire", "Twice", "Release"])
def test_a_call_through_a_value_gets_source_checked_by_execution(name, target, done):
    rows, _t = done
    row = rows[hex(target.s.names[name][0])]
    assert row["state"] in ("BYTE_MATCHED", "COMPILED"), row
    assert row["execution"]["complete"] > 0
    assert "reinterpret_cast<" in _source(done, row)


def _source(done, row) -> str:
    _rows, out = done
    return (out / "out" / row["source"]).read_text()


def test_the_execution_check_tells_a_wrong_pointer_from_the_right_one(target, upstream_worktree):
    from recon.adapters.skyrim.pack import Pack
    from recon.adapters.x64_msvc import validate as v
    from recon.core.structuring import ast as A
    from recon.core.structuring import evaluate as ev
    from recon.core.synthesis.candidates import Choice, Generator, size_of

    pack = Pack.load(target.s.pack, upstream_worktree, v.load_validated())
    program = pack.program()
    g = Generator(program, pack.image.image_base + target.s.names["Fire"][0])
    c = g.make(Choice(), set())
    assert c is not None and c.verdict.agree
    call = next(x for s in c.body.stmts for x in A.walk(s) if isinstance(x, A.CallThrough))
    wrong = A.Num(0x1234, call.pointer.type)                 # a pointer the function never reads

    def swap(x):
        return replace(x, pointer=wrong) if isinstance(x, A.CallThrough) else A.rebuild(x, swap)
    body = replace(c.body, stmts=tuple(swap(s) for s in c.body.stmts))
    f, sig, callees = g.lowered(Choice())
    verdict = ev.compare(body, g.fn, program.conv, sig, g._called(callees), size_of(c.types), program.image)
    assert not verdict.agree and verdict.why == "calls differ"


HOOK, HEAP = 0xB000, 0x9000


@pytest.mark.parametrize("declared,writable,says", [(True, True, "known"), (False, True, None), (True, False, "known")])
def test_a_pointer_that_starts_as_a_declared_function_has_its_type(declared, writable, says):
    """`void *f(size_t n) { return hook(n); }`, with `hook` set to `malloc` from the start: the jump alone shows nothing."""
    from recon.core.inference.signature import INT, NotReconstructed, Signature, Slot
    from recon.core.synthesis import candidates as cd
    from test_kept import CALLING, SOURCE as CONVENTION, program

    f = Asm(0x3000)(I.create_mem(C.JMP_RM64, mem(R.RIP, BASE + HOOK)))
    malloc = Signature((Slot(INT, 64),), Slot(INT, 64), (("declared", "import"),))
    held = BASE + HEAP
    p = cd.Program(program(f, kept=False).normal, CONVENTION, CALLING, BASE,
                   lambda at, n: held.to_bytes(8, "little") if at == BASE + HOOK else None,
                   lambda at, w: held if at == BASE + HOOK and not writable else None,
                   lambda at: ("malloc", malloc) if at == held and declared else None,
                   key=lambda at: hex(at) if at in (held, BASE + 0x3000) else None)
    got = p.signature(BASE + 0x3000)
    assert (got and (got.params, got.result)) == ((malloc.params, malloc.result) if says else None)
    if says is None:
        assert p.why_unknown(BASE + 0x3000) == "INDIRECT_CALL"
        with pytest.raises(NotReconstructed):
            cd.Generator(p, BASE + 0x3000).make(cd.Choice(), set())
    else:
        assert cd.Generator(p, BASE + 0x3000).make(cd.Choice(), set()).verdict.agree
