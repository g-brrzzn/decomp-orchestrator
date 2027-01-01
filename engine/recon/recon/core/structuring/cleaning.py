# SPDX-License-Identifier: AGPL-3.0-or-later
"""What an exception cleans up, written as the C++ that has it done: objects with destructors, calls that may not throw.

The tree that was checked says what happens when nothing is thrown: the destructor is called, or its code stands, before
each way out. What is added here is read off the function's exception data, and changes nothing of that: a call in a state
whose first cleanup ends the program is written inside a function that may not throw; an object an exception hands to a
destructor becomes one of a class with that destructor, its construction and destruction left to the language. An object
is written so only when every way out of where it lives destroys it, last; anything else stays as the tree has it.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Iterator

from recon.core.inference.types import VOID, Ptr
from recon.core.ir.build import settle_memory
from recon.core.ir.memory import resolve
from recon.core.ir.model import FRAME, HELD, Const, Fn, Op
from recon.core.structuring import ast as A
from recon.core.structuring.catching import inside, lists

VOID_AT = Ptr(VOID)
#: the variable a returned value is kept in while an object is destroyed; the tree numbers its own from 0
RETURNED = 1 << 20
#: how many of the last callees may be a destructor's own
MORE = 2


@dataclass(frozen=True)
class Cleanup:
    """What one exception state does: hands the object at `offset` of the frame to `function`; with no offset, ends the
    program (`ENDS`) or does something not understood (`OTHER`)."""

    offset: int | None
    function: int


ENDS, OTHER = Cleanup(None, 0), Cleanup(None, -1)
#: by state: (the state it is inside or -1, its own cleanup)
States = tuple[tuple[int, Cleanup | None], ...]


class _Stays(Exception):
    """This object is left as the tree has it."""


def within(states: States, s: int) -> tuple[int, ...]:
    """The states from `s` outwards that do something."""
    out = []
    while 0 <= s < len(states):
        if states[s][1] is not None:
            out.append(s)
        s = states[s][0]
    return tuple(out)


def _bare(x: A.Expr) -> A.Expr:
    while isinstance(x, A.Cast):
        x = x.arg
    return x


def _is(x: A.Expr, off: int) -> bool:
    x = _bare(x)
    return isinstance(x, A.Object) and x.offset == off


def _touches(x, off: int) -> bool:
    return any(isinstance(y, A.Object) and y.offset == off for y in A.walk(x))


def _calls(x) -> list[A.Call | A.CallThrough]:
    return [c for c in A.walk(x) if isinstance(c, (A.Call, A.CallThrough))]


@dataclass(frozen=True)
class _Object:
    offset: int
    function: int
    states: frozenset[int]                       # those in which it lives
    quiet: frozenset[int] = frozenset()          # callees that cannot throw: the state one is called in says nothing

    def destroyed(self, s: A.Stmt) -> bool:
        return isinstance(s, A.Do) and self._destroys(s.value)

    def _destroys(self, c) -> bool:
        return isinstance(c, A.Call) and c.target == self.function and bool(c.args) and _is(c.args[0], self.offset)

    def lives(self, x) -> bool:
        return any(c.state in self.states and not (self._destroys(c) or isinstance(c, A.Call) and c.target in self.quiet) for c in _calls(x))

    def here(self, x) -> bool:
        return self.lives(x) or any(self.destroyed(y) for y in A.walk(x))

    def written(self, body: tuple[A.Stmt, ...]) -> tuple[A.Stmt, ...]:
        """The list with the object made where it begins to live, in the innermost list that holds all of its life."""
        at = [k for k, s in enumerate(body) if self.here(s)]
        if not at:
            raise _Stays
        s = body[at[0]]
        if len(at) == 1 and sum(any(self.here(x) for x in b) for b in lists(s)) == 1 and not any(self.lives(c) for c in _own(s)):
            return (*body[:at[0]], inside(s, lambda b: self.written(b) if any(self.here(x) for x in b) else b), *body[at[0] + 1:])
        first = next((k for k, s in enumerate(body) if self.lives(s)), None)
        if first is None:
            raise _Stays
        made = [k for k, s in enumerate(body[:first]) if self._makes(s) is not None]
        begin = next((k for k, s in enumerate(body[:first]) if _touches(s, self.offset)), first)
        build = body[begin:made[-1] + 1] if made else ()
        if len(build) > 1 and not _inline(build, body[made[-1] + 1:]):
            raise _Stays
        ends = [k for k, s in enumerate(body) if self.destroyed(s)]
        if len(ends) > 1 or ends and ends[0] <= max(k for k, s in enumerate(body) if self.lives(s)):
            raise _Stays
        end = ends[0] if ends else len(body)
        life = self._left(body[begin + len(build):end], loop=False)
        rest = body[end + 1:]
        if not ends and not (life and isinstance(life[-1], (A.Return, A.Halt))):
            raise _Stays                         # it runs on past the end of the list without having been destroyed
        if any(_touches(s, self.offset) for s in rest):
            raise _Stays
        labels = {x.label for s in life for x in A.walk(s) if isinstance(x, A.Label)}
        jumps = {x.label for s in life for x in A.walk(s) if isinstance(x, A.Goto)}
        outside = {x.label for s in (*body[:begin], *rest) for x in A.walk(s) if isinstance(x, A.Goto)}
        if jumps - labels or outside & labels:
            raise _Stays
        if not rest or len(rest) == 1 and isinstance(rest[0], A.Return) and _simple(rest[0].value):
            held = (*life, *rest)
            return (*body[:begin], A.Scope(self.offset, self.function, build, held[:-1] if held[-1:] == (A.Return(None),) else held, False))
        wanted = {v.id for s in rest for v in A.walk(s) if isinstance(v, A.Local)}
        before, held = [], []
        for s in life:                           # a variable made in the block and used after it is made before it
            if isinstance(s, A.Declare) and s.var.id in wanted:
                before.append(A.Declare(s.var, None))
                if s.value is not None:
                    held.append(A.Assign(s.var, s.value))
            else:
                held.append(s)
        return (*body[:begin], *before, A.Scope(self.offset, self.function, build, tuple(held), True), *rest)

    def _makes(self, s: A.Stmt) -> A.Call | None:
        """The call that makes the object: one of a function of the image handed it first, whose result is not used."""
        c = s.value if isinstance(s, A.Do) else None
        return c if isinstance(c, A.Call) and c.state not in self.states and c.args and _is(c.args[0], self.offset) and c.target not in (self.function, HELD) else None

    def _left(self, body: tuple[A.Stmt, ...], loop: bool) -> tuple[A.Stmt, ...]:
        """The statements without the destruction before each way out of them."""
        out: list[A.Stmt] = []
        for s in body:
            if isinstance(s, A.Return):
                if not out or not self.destroyed(out[-1]) or not _simple(s.value):
                    raise _Stays
                out.pop()
            elif isinstance(s, (A.Break, A.Continue)) and not loop:
                raise _Stays
            if out and self.destroyed(out[-1]):
                raise _Stays                     # destroyed where it goes on
            out.append(inside(s, lambda b, s=s: self._left(b, loop or isinstance(s, (A.Loop, A.Switch)))))  # type: ignore[misc]
        if out and self.destroyed(out[-1]):
            raise _Stays
        return tuple(out)


def _inline(build: tuple[A.Stmt, ...], after: tuple[A.Stmt, ...]) -> bool:
    """Whether statements can be a constructor's: control goes through them, and nothing made in them is used after."""
    inner = [x for s in build for x in A.walk(s)]
    made = {x.var.id for x in inner if isinstance(x, A.Declare)}
    return (not any(isinstance(x, (A.Return, A.Goto, A.Label, A.Break, A.Continue, A.Halt)) for x in inner)
            and not any(isinstance(x, A.Local) and x.id in made for s in after for x in A.walk(s)))


def _own(s: A.Stmt) -> list[A.Expr]:
    """The expressions of a statement itself, without those of the lists inside it."""
    return [x for x in A.parts(s) if isinstance(x, A.EXPRS)]


def _simple(x: A.Expr | None) -> bool:
    """Whether an expression says the same before and after an object is destroyed."""
    return x is None or not any(isinstance(y, (A.Call, A.CallThrough, A.Field, A.Index, A.Global)) for y in A.walk(x))


def _quiet(x, states: States, known: frozenset[int]):
    x = A.rebuild(x, lambda y: _quiet(y, states, known))
    if isinstance(x, (A.Call, A.CallThrough)) and not (isinstance(x, A.Call) and x.target in known):
        chain = within(states, x.state)
        if chain and states[chain[0]][1] == ENDS:
            return A.Quiet(x, x.type)
    return x


# ------------------------------------------------------------------------------------- destructors written in line

def objects(states: States, quiet: frozenset[int] = frozenset()) -> tuple[_Object, ...]:
    """The objects with destructors, each before the one it lives inside of."""
    found = [(len(within(states, s)), _Object(c.offset, c.function, frozenset(k for k in range(len(states)) if s in within(states, k)), quiet))
             for s, (_to, c) in enumerate(states) if c is not None and c.offset is not None]
    return tuple(o for _n, o in sorted(found, key=lambda x: -x[0]))


def held(fn: Fn, states: States, abi, first: str) -> Fn:
    """`fn` with each object it only reads and writes itself handed to `HELD` before every call an exception out of which
    destroys it: nothing else says that what it was given is not written for nothing. `first`: where a first argument goes."""
    d = {v: o for v, (_b, o) in fn.defining().items()}
    params = {v: n for n, v in fn.params}

    def at(a) -> int | None:
        p = resolve(a, d.get, params) if isinstance(a, int) else None
        return p[1] if p is not None and p[0] == "frame" else None
    handed = {at(a) for _b, o in fn.ops() if not o.pure and o.kind != FRAME for a in (o.args[1:] if o.kind in ("store", "load") else o.args)}
    wanted = [o for o in objects(states) if o.offset not in handed]
    frames = {int(o.attr("off")): o.defs[0] for o in fn.blocks[0].ops if o.kind == FRAME}  # type: ignore[call-overload]
    if not wanted:
        return fn
    types, more, blocks = dict(fn.types), [], []
    for b in fn.blocks:
        ops: list[Op] = []
        for x in b.ops:
            for o in (o for o in wanted if x.kind == "call" and x.attr("state") in o.states):
                if o.offset not in frames:
                    frames[o.offset] = max(types, default=-1) + 1
                    types[frames[o.offset]] = 64
                    more.append(Op(FRAME, (frames[o.offset],), (), (("off", o.offset),)))
                ops.append(Op("call", (), (Const(HELD, 64), frames[o.offset]), (("args", (first,)), ("defs", ()), ("sp", x.attr("sp")), ("state", -1)), (), x.at))
            ops.append(x)
        blocks.append(replace(b, ops=tuple(ops)))
    blocks[0] = replace(blocks[0], ops=(*more, *blocks[0].ops))
    return settle_memory(replace(fn, types=types, blocks=tuple(blocks)), abi)


def without_held(body: A.Body) -> A.Body:
    """Without the calls that stand for what an exception hands to a destructor."""
    def left(stmts: tuple[A.Stmt, ...]) -> tuple[A.Stmt, ...]:
        return tuple(inside(s, left) for s in stmts if not (isinstance(s, A.Do) and isinstance(s.value, A.Call) and s.value.target == HELD))
    return replace(body, stmts=left(body.stmts))


def readings(body: A.Body, o: _Object) -> Iterator[_Object]:
    """The object with its last callees taken for its destructor's: a call is in the state the address map last named,
    which the compiler leaves as it was when nothing can come out of the call."""
    yield o
    last = [c.target for s in body.stmts for c in A.walk(s) if isinstance(c, A.Call) and c.state in o.states and c.target not in o.quiet]
    for n in range(1, MORE + 1):
        taken = frozenset(list(dict.fromkeys(reversed(last)))[:n])
        if len(taken) == n:
            yield replace(o, quiet=o.quiet | taken)


def called(body: A.Body, o: _Object) -> bool:
    """Whether the tree calls the object's destructor as a function."""
    return any(o.destroyed(x) for s in body.stmts for x in A.walk(s))


def whole(body: A.Body, o: _Object, size: int) -> A.Body:
    """With the places of the frame that lie in the object's `size` bytes written as places of the one object. Inference
    tells them apart where the function reaches them by addresses of their own."""
    there = {x for s in body.stmts for x in A.walk(s) if isinstance(x, A.Object) and o.offset <= x.offset < o.offset + size}
    if not any(x.offset == o.offset for x in there) or len(there) == 1:
        return body
    last = max(there, key=lambda x: x.offset)
    one = A.Object(o.offset, max(size, last.offset + last.size - o.offset), VOID_AT)

    def within_it(x):
        if isinstance(x, A.Object) and x in there:
            return A.Cast(one if x.offset == o.offset else A.Inside(one, x.offset - o.offset, VOID_AT), x.type)
        return A.rebuild(x, within_it)
    return replace(body, stmts=tuple(within_it(s) for s in body.stmts))


def folded(body: A.Body, o: _Object) -> A.Body | None:
    """With what comes after the object's last use that only concerns the object taken for its destructor, written in
    line, and a call of it put there instead, at every way out. A guess: the caller checks that it says the same."""
    call = A.Do(A.Call(o.function, (A.Object(o.offset, 0, VOID_AT),), VOID))
    try:
        return replace(body, stmts=_fold(body.stmts, o, call))
    except _Stays:
        return None


def _fold(body: tuple[A.Stmt, ...], o: _Object, call: A.Stmt) -> tuple[A.Stmt, ...]:
    def mine(x) -> bool:
        return o.lives(x) or _touches(x, o.offset)
    at = [k for k, s in enumerate(body) if mine(s)]
    if not at:
        raise _Stays
    s = body[at[0]]
    if len(at) == 1 and sum(any(mine(x) for x in b) for b in lists(s)) == 1 and not any(mine(c) for c in _own(s)):
        return (*body[:at[0]], inside(s, lambda b: _fold(b, o, call) if any(mine(x) for x in b) else b), *body[at[0] + 1:])
    living = [k for k in at if o.lives(body[k])]
    if not living:
        raise _Stays
    out = list(body[:living[0]])
    out += [inside(s, lambda b: _ways_out(b, o, call)) for s in body[living[0]:living[-1] + 1]]
    if isinstance(out[-1], A.Return):
        return (*out[:-1], *_returned(out[-1], call))
    return (*out, *_end(body[living[-1] + 1:], o, call, True))


def _returned(s: A.Return, call: A.Stmt) -> tuple[A.Stmt, ...]:
    """A return of what a call in the object's life gives: the object is destroyed once that is known."""
    assert s.value is not None
    v = A.Local(RETURNED, s.value.type)
    return (A.Declare(v, s.value), call, A.Return(v))


def _ways_out(body: tuple[A.Stmt, ...], o: _Object, call: A.Stmt) -> tuple[A.Stmt, ...]:
    """A list inside the object's life: each return in it destroys the object first."""
    living = max((k for k, s in enumerate(body) if o.lives(s)), default=-1)
    head = tuple(inside(s, lambda b: _ways_out(b, o, call)) for s in body[:living + 1])
    tail = body[living + 1:]
    if head and isinstance(head[-1], A.Return):
        return (*head[:-1], *_returned(head[-1], call))
    if not any(isinstance(s, A.Return) for s in tail):
        return (*head, *(inside(s, lambda b: _ways_out(b, o, call)) for s in tail))
    return (*head, *_end(tail, o, call, False))


def _end(tail: tuple[A.Stmt, ...], o: _Object, call: A.Stmt, last: bool) -> tuple[A.Stmt, ...]:
    """What follows the object's last use, without the statements that concern only it, and with the call where they were."""
    gone, derived = [], set()
    stop = next((k for k, s in enumerate(tail) if isinstance(s, A.Return)), len(tail))
    if last and stop == len(tail) and tail and isinstance(tail[-1], A.Halt):
        return tail
    for k, s in enumerate(tail[:stop]):
        if _touches(s, o.offset) or any(isinstance(x, A.Local) and x.id in derived for x in A.walk(s)):
            gone.append(k)
            derived |= {x.to.id for x in A.walk(s) if isinstance(x, A.Assign) and isinstance(x.to, A.Local)}
            derived |= {x.var.id for x in A.walk(s) if isinstance(x, A.Declare)}
    at = gone[0] if gone else stop if stop < len(tail) else 0
    return (*tail[:at], call, *(s for k, s in enumerate(tail) if k >= at and k not in gone))


def cleaned(body: A.Body, states: States, known: frozenset[int] = frozenset()) -> A.Body:
    """The body with what its exception states clean up written out, as far as it is understood. `known`: the callees
    declared as not throwing."""
    if not states:
        return body
    stmts = without_held(body).stmts
    for o in objects(states, known):
        try:
            stmts = o.written(stmts)
        except _Stays:
            pass
    return replace(body, stmts=tuple(_quiet(s, states, known) for s in stmts))


__all__ = ["Cleanup", "ENDS", "OTHER", "States", "called", "cleaned", "folded", "held", "objects", "readings", "whole", "within", "without_held"]
