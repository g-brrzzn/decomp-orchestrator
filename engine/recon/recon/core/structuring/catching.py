# SPDX-License-Identifier: AGPL-3.0-or-later
"""The questions whether an exception arrives (`ir/catching.py`), written as the `try` and `catch` they stand for.

The tree that was checked asks, right before each call the try block covers, and runs the handler where the answer is
yes. C++ asks nothing: the calls stand in a try block, and an exception out of any of them finds the handler. The two
say the same when every call in the block is one that was asked about, right after the question, and every question has
the same handler, word for word, which then reads its variables as they are at the throw. Anything else is refused.
"""
from __future__ import annotations

from dataclasses import fields, replace

from recon.core.inference.shapes import NotReconstructed
from recon.core.ir.model import CAUGHT, QUESTIONS
from recon.core.structuring import ast as A

LISTS = ("then", "other", "body")
REFUSED = "CATCH_BLOCKS_NOT_REPRESENTED"


def _asked(x) -> int | None:
    """Which question an expression or a statement holds, if any."""
    return next((c.target for c in A.walk(x) if isinstance(c, A.Call) and c.target in QUESTIONS), None)


def _answer(x, asked: int) -> int:
    """What a condition made of a question alone is when the question is answered `asked`."""
    if isinstance(x, A.Call):
        return asked
    if isinstance(x, A.Num):
        return x.value
    if isinstance(x, (A.Cast, A.Bits)):
        return _answer(x.arg, asked)
    if isinstance(x, A.Unary) and x.op == "!":
        return int(not _answer(x.arg, asked))
    if isinstance(x, A.Binary) and x.op in ("&", "==", "!="):
        a, b = _answer(x.left, asked), _answer(x.right, asked)
        return a & b if x.op == "&" else int((a == b) == (x.op == "=="))
    raise NotReconstructed(REFUSED)


def _handler(s: A.Stmt) -> tuple[A.Stmt, ...] | None:
    """The handler of a question as `_flat` leaves it, None for another statement."""
    return s.then[:-1] if isinstance(s, A.If) and _asked(s.cond) is not None else None


def _flat(body: tuple[A.Stmt, ...]) -> tuple[A.Stmt, ...]:
    """With every question as `if (asked) { handler; halt }`: the way without an exception follows it, which its end allows."""
    out: list[A.Stmt] = []
    for s in body:
        s = inside(s, _flat)
        if isinstance(s, A.If) and _asked(s.cond) is not None:
            yes, no = bool(_answer(s.cond, 1)), bool(_answer(s.cond, 0))
            handler, rest = (s.then, s.other) if yes else (s.other, s.then)
            if yes == no or not handler or not isinstance(handler[-1], A.Halt):
                raise NotReconstructed(REFUSED)
            out += [replace(s, then=handler, other=()), *rest]
        else:
            out.append(s)
    return tuple(out)


def inside(s: A.Stmt, f) -> A.Stmt:
    """The statement with `f` applied to each list of statements directly inside it."""
    if isinstance(s, A.Switch):
        return replace(s, arms=tuple(replace(a, body=f(a.body)) for a in s.arms))
    new = {n.name: f(getattr(s, n.name)) for n in fields(s) if n.name in LISTS}
    return replace(s, **new) if new else s


def lists(s: A.Stmt) -> list[tuple[A.Stmt, ...]]:
    return [a.body for a in s.arms] if isinstance(s, A.Switch) else [getattr(s, n.name) for n in fields(s) if n.name in LISTS]


def _calls(x) -> int:
    return sum(isinstance(c, (A.Call, A.CallThrough)) for c in A.walk(x))


def _covered(body: tuple[A.Stmt, ...], asked: bool) -> tuple[tuple[A.Stmt, ...], bool]:
    """The statements without the questions, and whether one waits for its call at their end. Each call must be the first
    after a question."""
    out: list[A.Stmt] = []

    def own(n: int) -> None:
        nonlocal asked
        if n > 1 or n and not asked:
            raise NotReconstructed(REFUSED)              # a call outside the try block, among those inside
        asked = asked and not n
    for s in body:
        if _handler(s) is not None:
            asked = True
            continue
        inner = lists(s)
        if not inner:
            own(_calls(s))
            out.append(s)
            continue
        if isinstance(s, A.Loop):
            # its condition is met again after the body: whatever is asked inside is for a call inside
            if s.cond is not None and _calls(s.cond):
                raise NotReconstructed(REFUSED)
            s = inside(s, lambda b: _covered(b, False)[0])
            asked = False
        else:
            own(_calls(s.cond))  # type: ignore[union-attr]
            ends = []

            def one(b: tuple[A.Stmt, ...], first: bool = asked) -> tuple[A.Stmt, ...]:
                new, left = _covered(b, first)
                ends.append(left)
                return new
            s = inside(s, one)
            asked = all(ends)
        out.append(s)
    return tuple(out), asked


def _locals(x) -> set[int]:
    return {v.id for v in A.walk(x) if isinstance(v, A.Local)}


def _tried(body: tuple[A.Stmt, ...], handler: tuple[A.Stmt, ...]) -> tuple[A.Stmt, ...]:
    """The innermost list that holds every question, with the statements from the first to the last call asked about in a block."""
    at = [k for k, s in enumerate(body) if _asked(s) is not None]
    if len(at) == 1 and _handler(body[at[0]]) is None:
        s = body[at[0]]
        if sum(any(_asked(x) is not None for x in b) for b in lists(s)) == 1:
            new = inside(s, lambda b: _tried(b, handler) if any(_asked(x) is not None for x in b) else b)
            return (*body[:at[0]], new, *body[at[0] + 1:])
    first, end = at[0], at[-1] + 1
    if _asked(body[first]) == CAUGHT:
        while _covered(body[first:end], False)[1]:       # up to the call the last question is about
            if end == len(body):
                raise NotReconstructed(REFUSED)
            end += 1
    else:                                                # no call in the block throws: what it held is not known to be more
        while end < len(body) and isinstance(body[end], A.Assign) and not _calls(body[end]):
            end += 1
    block = _covered(body[first:end], False)[0]
    labels = {x.label for s in block for x in A.walk(s) if isinstance(x, A.Label)}
    if any(isinstance(x, A.Goto) and x.label in labels for s in (*body[:first], *body[end:]) for x in A.walk(s)):
        raise NotReconstructed(REFUSED)                  # no way into a try block but its start
    # a variable made in the block and used in the handler or after it is made before it
    wanted = set().union(*map(_locals, (*handler, *body[end:])))
    before, held = [], []
    for s in block:
        if isinstance(s, A.Declare) and s.var.id in wanted:
            before.append(A.Declare(s.var, None))
            if s.value is not None:
                held.append(A.Assign(s.var, s.value))
        else:
            held.append(s)
    made = {x.var.id for s in held for x in A.walk(s) if isinstance(x, A.Declare)}
    if made & wanted:
        raise NotReconstructed(REFUSED)
    return (*body[:first], *before, A.Try(tuple(held), (*handler, A.Throw())), *body[end:])


def tried(body: A.Body) -> A.Body:
    if all(_asked(s) is None for s in body.stmts):
        return body
    stmts = _flat(body.stmts)
    questions = [x for s in stmts for x in A.walk(s) if isinstance(x, A.If) and _asked(x.cond) is not None]
    handlers = {_handler(q) for q in questions}
    if len(handlers) != 1 or len(questions) != sum(isinstance(c, A.Call) and c.target in QUESTIONS for s in stmts for c in A.walk(s)):
        raise NotReconstructed(REFUSED)
    return replace(body, stmts=_tried(stmts, handlers.pop() or ()))


__all__ = ["inside", "lists", "tried"]
