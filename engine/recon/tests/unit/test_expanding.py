# SPDX-License-Identifier: AGPL-3.0-or-later
"""The square root the compiler takes in line but for a negative argument, written as the one call it came from."""
from __future__ import annotations

import pytest

from recon.core.inference import shapes as ty
from recon.core.structuring import ast as A
from recon.core.structuring.expanding import together

F = ty.Float(32)
X, V = A.Local(0, F), A.Local(1, F)
ZERO, ONE = A.Num(0, F), A.Num(0x3F800000, F)
CALL, ROOT = A.Call(0x900, (X,), F), A.Unary("sqrt", X, F)
NAMES = {0x900: "sqrtf", 0x901: "sinf"}.get


def less(a=X, b=ZERO) -> A.Expr:
    return A.Binary("<", a, b, ty.BOOL)


def body(*stmts) -> A.Body:
    return A.Body((X,), F, stmts)


@pytest.mark.parametrize("stmts,want", [
    ((A.Return(A.Choose(less(), CALL, ROOT, F)),), (A.Return(ROOT),)),
    ((A.Return(A.Choose(A.Binary(">", ZERO, X, ty.BOOL), CALL, ROOT, F)),), (A.Return(ROOT),)),
    ((A.Return(A.Choose(A.Unary("!", less(), ty.BOOL), ROOT, CALL, F)),), (A.Return(ROOT),)),
    ((A.If(less(), (A.Return(CALL),)), A.Return(ROOT)), (A.Return(ROOT),)),
    ((A.If(less(), (A.Assign(V, CALL),), (A.Assign(V, ROOT),)), A.Return(V)), (A.Assign(V, ROOT), A.Return(V))),
])
def test_both_arms_of_one_root_are_the_call(stmts, want):
    got, found = together(body(*stmts), NAMES)
    assert got.stmts == want and found == {0x900: "sqrtf"}


@pytest.mark.parametrize("value", [
    A.Choose(less(b=ONE), CALL, ROOT, F),                                     # not below zero
    A.Choose(less(), ROOT, CALL, F),                                          # the other way round
    A.Choose(less(), A.Call(0x901, (X,), F), ROOT, F),                        # another function
    A.Choose(less(), A.Call(0x900, (V,), F), ROOT, F),                        # of another value
    A.Choose(A.Unary("!", A.Binary(">=", X, ZERO, ty.BOOL), ty.BOOL), CALL, ROOT, F),    # true of what is no number too
])
def test_anything_else_stays(value):
    b = body(A.Return(value))
    assert together(b, NAMES) == (b, {})
