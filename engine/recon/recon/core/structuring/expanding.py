# SPDX-License-Identifier: AGPL-3.0-or-later
"""Calls of the runtime the compiler writes partly in line, put back together in a tree that was checked.

A square root in C++ is a call of `sqrt`, which sets an error for a negative argument. The compiler has the processor take
the root and calls the function only where the argument is below zero: `0 > x ? sqrt(x) : root(x)`. Written as the call, which
means both, it does so again.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Callable

from recon.core.inference import types as ty
from recon.core.structuring import ast as A
from recon.core.structuring.catching import inside

#: by width: the runtime's square root
ROOT = {32: "sqrtf", 64: "sqrt"}


def _stripped(x: A.Expr) -> A.Expr:
    while isinstance(x, A.Cast) and x.implicit:
        x = x.arg
    return x


def _rooted(x: A.Expr) -> A.Unary | None:
    x = _stripped(x)
    return x if isinstance(x, A.Unary) and x.op == "sqrt" else None


class _Together:
    def __init__(self, named: Callable[[int], str | None]) -> None:
        self.named = named
        self.found: dict[int, str] = {}          # the functions no longer called by address -> their names

    def one(self, cond: A.Expr, x: A.Expr, y: A.Expr) -> A.Expr | None:
        """The root both arms take of one value, when `cond` tells a negative one from the rest."""
        for call, other, want in ((x, y, True), (y, x, False)):
            c, r = _stripped(call), _rooted(other)
            if (r is not None and isinstance(r.type, ty.Float) and isinstance(c, A.Call) and c.args == (r.arg,)
                    and self.named(c.target) == ROOT[r.type.width] and _below_zero(cond, r.arg) is want
                    and not any(isinstance(z, (A.Call, A.CallThrough)) for z in A.walk(r.arg))):
                self.found[c.target] = ROOT[r.type.width]
                return other
        return None

    def expr(self, x):
        x = A.rebuild(x, self.expr)
        if isinstance(x, A.Choose):
            return self.one(x.cond, x.yes, x.no) or x
        return x

    def statement(self, cond: A.Expr, a: A.Stmt, b: A.Stmt) -> A.Stmt | None:
        """The one statement that two, each done on one side of `cond`, are when they differ only in how the root is taken."""
        if isinstance(a, A.Return) and isinstance(b, A.Return) and a.value is not None and b.value is not None:
            r = self.one(cond, a.value, b.value)
            return A.Return(r) if r is not None else None
        if isinstance(a, A.Assign) and isinstance(b, A.Assign) and a.to == b.to:
            r = self.one(cond, a.value, b.value)
            return A.Assign(a.to, r) if r is not None else None
        return None

    def body(self, stmts: tuple[A.Stmt, ...]) -> tuple[A.Stmt, ...]:
        out: list[A.Stmt] = []
        k = 0
        while k < len(stmts):
            s = stmts[k]
            k += 1
            new = None
            if isinstance(s, A.If) and len(s.then) == 1:
                if len(s.other) == 1:
                    new = self.statement(s.cond, s.then[0], s.other[0])
                elif not s.other and isinstance(s.then[0], A.Return) and k < len(stmts):
                    new = self.statement(s.cond, s.then[0], stmts[k])    # `if (x < 0) return sqrt(x); return root(x);`
                    k += new is not None
            out.append(new if new is not None else inside(s, self.body))
        return tuple(out)


def _below_zero(cond: A.Expr, x: A.Expr) -> bool | None:
    """Whether the condition says that `x` is below zero (True), or that it is not (False); None for any other."""
    if isinstance(cond, A.Unary) and cond.op == "!":
        inner = _below_zero(cond.arg, x)
        return None if inner is None else not inner
    if not isinstance(cond, A.Binary):
        return None
    left, right, op = cond.left, cond.right, cond.op
    if op in (">", "<") and isinstance(left if op == ">" else right, A.Num):
        zero, value = (left, right) if op == ">" else (right, left)
        return True if value == x and zero.value & (1 << zero.type.width - 1) - 1 == 0 else None  # type: ignore[union-attr]
    return None


def together(body: A.Body, named: Callable[[int], str | None]) -> tuple[A.Body, dict[int, str]]:
    """The body with each such pair written as one root, and the functions it stands for a call of: address -> name.
    `named(address)`: the runtime's name of a function that is one of its own."""
    if not any(isinstance(x, A.Unary) and x.op == "sqrt" for s in body.stmts for x in A.walk(s)):
        return body, {}
    t = _Together(named)
    stmts = t.body(body.stmts)
    return replace(body, stmts=tuple(t.expr(s) for s in stmts)), t.found


__all__ = ["ROOT", "together"]
