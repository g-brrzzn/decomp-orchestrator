# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a `switch` tests, and what the source says where the machine code has a trap of its own.

A resolved switch jumps to an address read from tables by an index. Here the index is found back: the one value the
address is computed from through read-only memory, and, by computing the address for each index the guard lets through,
the case every index goes to. The terminator then has the index and (index, block) pairs.

A trap the processor raises by itself where the source divides needs nothing said: the division is said. One that a
constant condition never raises is nothing. A breakpoint is where the code after a call that never returns would be.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Callable

from recon.core.evaluate import UNDEF, UndefinedControl, apply
from recon.core.ir.model import Arg, Const, Fn, Op, Term

MAX_CASES = 4096
THROUGH = frozenset({"add", "sub", "shl", "mul", "zext", "sext", "trunc", "and"})
TESTS = frozenset({"eq", "ne", "ult", "ule", "slt", "sle", "or", "xor", "not"})


def _index(d: dict, a: Arg) -> list[int]:
    """The values the last table read's address is computed from, one from the other: past the reads, what is left when the
    constants are taken off, first the one that is left when nothing more can be."""
    read = False
    out: list[int] = []
    for _ in range(64):
        o = d.get(a) if isinstance(a, int) else None
        if not isinstance(o, Op):
            break
        if o.kind == "load":
            if read and not _reads_table(d, o.args[0]):
                break                                  # the index itself is read from memory
            a, read, out = o.args[0], True, []
            continue
        if o.kind not in THROUGH:
            break
        free = [x for x in o.args if isinstance(x, int)]
        if len(free) != 1 or read and o.kind in ("sub", "and") or read and o.kind == "add" and not _is_table(o):
            break
        a = free[0]
        out.append(a)
    return out[::-1] if read else []


def _is_table(o: Op) -> bool:
    return any(isinstance(x, Const) and x.width == 64 and x.value > 1 << 16 for x in o.args)


def _reads_table(d: dict, a: Arg) -> bool:
    for _ in range(8):
        o = d.get(a) if isinstance(a, int) else None
        if not isinstance(o, Op) or o.kind not in THROUGH:
            return False
        if o.kind == "add" and _is_table(o):
            return True
        a = next((x for x in o.args if isinstance(x, int)), a)
    return False


def _sources(d: dict, index: int) -> list[int]:
    """The index and, before it, what it is by a constant (`x` for `x - 1`): the source may test either."""
    out = [index]
    for _ in range(4):
        o = d.get(out[0])
        free = [x for x in o.args if isinstance(x, int)] if isinstance(o, Op) and o.kind in ("add", "sub", "zext", "sext", "trunc") else []
        if len(free) != 1 or o.kind == "sub" and not isinstance(o.args[1], Const):
            break
        out.insert(0, free[0])
    return out


def _guards(fn: Fn, at: int) -> list[tuple[Arg, bool]] | None:
    """For each way into the block, the condition last tested on it and how it came out; None when one tests nothing."""
    preds, out = fn.preds(), []
    for p in preds[at]:
        b = at
        while fn.blocks[p].term.kind == "goto" and len(preds[p]) == 1:
            b, p = p, preds[p][0]
        t = fn.blocks[p].term
        if t.kind != "branch":
            return None
        out.append((t.args[0], t.targets[0] == b))
    return out


def switches(fn: Fn, constant: Callable[[int, int], "int | None"]) -> Fn:
    """Every resolved switch by its index: the cases are the indexes some guard on the ways in lets through (it is computed
    for each), or that a mask leaves. One whose index or guards are not found is left as it is."""
    d = {v: o for v, (_b, o) in fn.defining().items()}
    blocks = list(fn.blocks)
    for k, b in enumerate(blocks):
        if b.term.kind != "switch":
            continue
        index = _index(d, b.term.args[0])
        goes = dict(b.term.attr("cases"))  # type: ignore[call-overload]
        guards = _guards(fn, k)
        tried = [(x, how) for how in (guards, None) for x in (*(_sources(d, index[0])[:-1] if index else ()), *index)]
        for x, how in tried:                             # by the guards; else by a mask of its own
            cases = _cases(fn, d, x, b.term.args[0], goes, how, constant)
            if cases:
                blocks[k] = replace(b, term=Term("switch", (x,), b.term.targets, (("cases", cases), ("guarded", bool(how))), b.term.mem, b.term.at))
                break
    return replace(fn, blocks=tuple(blocks))


def _cases(fn: Fn, d: dict, x: int, to: Arg, goes: dict, guards, constant) -> tuple[tuple[int, int], ...] | None:
    w = fn.width(x)
    o = d.get(x)
    masked = not guards and isinstance(o, Op) and o.kind == "and" and isinstance(o.args[1], Const) and o.args[1].value < MAX_CASES

    def let(i: int) -> bool | None:
        if masked:
            return i <= o.args[1].value  # type: ignore[union-attr]
        got = [_value(fn, d, c, {x: i}, constant, True) for c, _t in guards or ()]
        return None if not got or None in got else any(bool(v) == t for v, (_c, t) in zip(got, guards))

    top = 1 << w
    if any(let(i % top) is not False for i in (MAX_CASES, MAX_CASES * 16, top // 2 - 1, top // 2, top - MAX_CASES) if i % top >= MAX_CASES):
        return None                                        # not what bounds the index, or nothing that can be computed
    out = []
    for i in range(min(top, MAX_CASES)):
        if let(i):
            t = goes.get(_value(fn, d, to, {x: i}, constant))
            if t is None:
                return None
            out.append((i, t))
    return tuple(out)


def _value(fn: Fn, d: dict, a: Arg, known: dict[int, int], constant, tests: bool = False) -> int | None:
    """What a value is when `known` are, from read-only memory and operations on constants; with `tests`, comparisons too."""
    if isinstance(a, Const):
        return a.value
    if a in known:
        return known[a]
    o = d.get(a)
    if not isinstance(o, Op) or o.kind != "load" and o.kind not in THROUGH and not (tests and o.kind in TESTS):
        return None
    args = [_value(fn, d, x, known, constant, tests) for x in o.args]
    if any(x is None for x in args):
        return None
    if o.kind == "load":
        return constant(args[0], fn.width(a))
    try:
        v = apply(o.kind, args, [fn.width(x) for x in o.args], fn.width(a))  # type: ignore[arg-type]
    except UndefinedControl:
        return None
    return None if v is UNDEF else v  # type: ignore[return-value]


def constants(fn: Fn, constant: Callable[[int, int], "int | None"]) -> Fn:
    """Reads of 16 bytes of read-only memory as what is there: the masks and vectors a compiler keeps for itself."""
    def one(o: Op) -> Op:
        if o.kind != "load" or fn.width(o.defs[0]) != 128 or not isinstance(o.args[0], Const):
            return o
        v = constant(o.args[0].value, 128)
        return o if v is None else Op("zext" if v >> 64 == 0 else "cat", o.defs,
                                      (Const(v, 64),) if v >> 64 == 0 else (Const(v >> 64, 64), Const(v & (1 << 64) - 1, 64)), (), (), o.at)
    return replace(fn, blocks=tuple(replace(b, ops=tuple(map(one, b.ops))) for b in fn.blocks))


def traps(fn: Fn) -> Fn:
    """Without the traps the source's own operations raise, and those that are never raised."""
    def said(o: Op) -> bool:
        return o.kind == "trap" and (o.attr("why") == "divide-error" or o.args[0] == Const(0, 1))
    return replace(fn, blocks=tuple(replace(b, ops=tuple(o for o in b.ops if not said(o))) for b in fn.blocks))


def unordered(fn: Fn) -> Fn:
    """Whether either of two floating values is no number, asked of each by itself."""
    types = dict(fn.types)
    top = max(types, default=-1)
    blocks = []
    for b in fn.blocks:
        ops: list[Op] = []
        for o in b.ops:
            asked = [a for a in dict.fromkeys(o.args) if isinstance(a, int)] if o.kind == "funo" else []
            if len(asked) == 1:
                ops.append(replace(o, args=(asked[0], asked[0])))
            elif len(asked) == 2:
                for a in asked:
                    top += 1
                    types[top] = 1
                    ops.append(Op("funo", (top,), (a, a), (), (), o.at))
                ops.append(Op("or", o.defs, (top - 1, top), (), (), o.at))
            else:
                ops.append(o)
        blocks.append(replace(b, ops=tuple(ops)))
    return replace(fn, blocks=tuple(blocks), types=types)


def divisions(fn: Fn) -> Fn:
    """A division of 128 bits by 64 whose dividend is one 64-bit value extended is a division of 64 bits."""
    d = {v: o for v, (_b, o) in fn.defining().items()}

    def of(a: Arg, sign: bool) -> Arg | None:
        if isinstance(a, Const):
            v = a.value - (1 << 128) if sign and a.value >> 127 else a.value
            return Const(v & (1 << 64) - 1, 64) if (-(1 << 63) <= v < 1 << 63 if sign else v < 1 << 64) else None
        o = d.get(a)
        if not isinstance(o, Op):
            return None
        if o.kind == ("sext" if sign else "zext") and fn.width(o.args[0]) == 64:
            return o.args[0]
        if o.kind == "cat" and fn.width(o.args[1]) == 64:
            h = d.get(o.args[0]) if isinstance(o.args[0], int) else None
            if not sign and o.args[0] == Const(0, 64):
                return o.args[1]
            if sign and isinstance(h, Op) and h.kind == "ashr" and h.args[0] == o.args[1] and isinstance(h.args[1], Const) and h.args[1].value == 63:
                return o.args[1]
        return None

    def one(o: Op) -> Op:
        x = d.get(o.args[0]) if o.kind == "trunc" and fn.width(o.defs[0]) == 64 and isinstance(o.args[0], int) else None
        if not isinstance(x, Op) or x.kind not in ("sdiv", "srem", "udiv", "urem") or fn.width(o.args[0]) != 128:
            return o
        a, b = (of(y, x.kind[0] == "s") for y in x.args)
        return o if a is None or b is None else replace(o, kind=x.kind, args=(a, b))
    return replace(fn, blocks=tuple(replace(b, ops=tuple(map(one, b.ops))) for b in fn.blocks))


__all__ = ["constants", "divisions", "switches", "traps", "unordered"]
