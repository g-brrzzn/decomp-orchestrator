# SPDX-License-Identifier: AGPL-3.0-or-later
"""What an exception cleans up, written as C++ that has it done (`structuring/cleaning.py`): objects with destructors, the
destructors the compiler wrote in line, and calls that may not throw."""
from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")
pytest.importorskip("z3", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

sys.path.insert(0, str(Path(__file__).parent))
from test_end_to_end import _build, engine  # noqa: E402

from recon.core.inference import shapes as ty  # noqa: E402
from recon.core.structuring import ast as A  # noqa: E402
from recon.core.structuring.cleaning import ENDS, Cleanup, cleaned  # noqa: E402

RUNTIME = ("__CxxFrameHandler3", "__std_terminate")


@pytest.fixture(scope="module")
def target(toolchain, upstream_worktree, tmp_path_factory):
    return _build(toolchain, upstream_worktree, tmp_path_factory.mktemp("cleanups"), ("cleanups.cpp", "cleanups_callees.cpp"), "cleanups.cpp",
                  runtime=RUNTIME)


@pytest.fixture(scope="module")
def done(target, toolchain, upstream_worktree, tmp_path_factory):
    out = tmp_path_factory.mktemp("engine")
    _p, res = engine(target, toolchain, upstream_worktree, out)
    assert res is not None, _p.stderr[-2000:]
    return {r["rva"]: r for r in res["functions"]}, out


@pytest.mark.parametrize("name,written", [
    ("Locked", ";\n    ~Cleanup"),                  # a destructor the image calls: declared only
    ("Handled", "()\n    {"),                        # one written in line: defined, and compared with the image's own
    ("Streamed", "()\n    {"),                       # one that leaves nothing on the way out
    ("Returned", "()\n    {"),
    ("Closed", "static __forceinline void Quiet1("),
    ("Ended", ") noexcept\n{"),
])
def test_what_an_exception_cleans_up_is_written(name, written, target, done):
    rows, out = done
    row = rows[hex(target.s.names[name][0])]
    text = (out / "out" / row["source"]).read_text()
    assert row["state"] == "BYTE_MATCHED", f"{row['reason']} {row['nearest']}\n{text}"
    assert written in text


# ------------------------------------------------------------------------------------- what is left as the tree has it

AT, DTOR = -48, 0x900
STATES = ((-1, Cleanup(AT, DTOR)), (0, None), (-1, ENDS))


def obj() -> A.Object:
    return A.Object(AT, 16, ty.Ptr(ty.VOID))


def call(target: int, *args, state: int = -1) -> A.Do:
    return A.Do(A.Call(target, args, ty.VOID, state))


def body(*stmts) -> A.Body:
    return A.Body((), ty.VOID, stmts)


MAKE, USE, DESTROY = call(1, obj()), call(2, obj(), state=0), call(DTOR, obj())


def test_an_object_lives_from_its_constructor_to_its_destructor():
    got = cleaned(body(call(7), MAKE, USE, DESTROY, call(8)), STATES).stmts
    assert got == (call(7), A.Scope(AT, DTOR, (MAKE,), (USE,), True), call(8))


def test_every_way_out_destroys_the_object():
    early = A.If(A.Num(1, ty.BOOL), (DESTROY, A.Return(None)))
    got = cleaned(body(MAKE, USE, early, DESTROY, A.Return(None)), STATES).stmts
    assert got == (A.Scope(AT, DTOR, (MAKE,), (USE, replace(early, then=(A.Return(None),))), False),)


@pytest.mark.parametrize("stmts", [
    (MAKE, USE, A.If(A.Num(1, ty.BOOL), (A.Return(None),)), DESTROY),          # a way out that leaves it
    (MAKE, USE, DESTROY, call(3, obj())),                                      # used after it is destroyed
    (MAKE, USE, A.If(A.Num(1, ty.BOOL), (A.Goto(4),)), DESTROY, A.Label(4)),   # a jump out of its life
    (MAKE, USE, A.If(A.Num(1, ty.BOOL), (DESTROY,)), call(8)),                 # destroyed on one way only
    (MAKE, USE),                                                               # never destroyed
])
def test_an_object_not_destroyed_last_on_every_way_out_stays_as_it_is(stmts):
    assert cleaned(body(*stmts), STATES).stmts == stmts


def test_a_call_in_a_state_that_ends_the_program_may_not_throw():
    got = cleaned(body(call(5, state=2), call(6, state=2), call(7)), STATES, frozenset({6})).stmts
    assert got == (A.Do(A.Quiet(A.Call(5, (), ty.VOID, 2), ty.VOID)), call(6, state=2), call(7))


def test_what_a_destructor_returns_is_still_done():
    from recon.core.synthesis.candidates import _returning_nothing

    last = A.Call(5, (), ty.Int(64, True))
    assert _returning_nothing((A.If(A.Num(1, ty.BOOL), (A.Return(A.Num(0, ty.BOOL)),)), A.Return(last))) == (
        A.If(A.Num(1, ty.BOOL), (A.Return(None),)), A.Do(last), A.Return(None))
