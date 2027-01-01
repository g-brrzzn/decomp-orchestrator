# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a `switch` tests, and what the source says where the machine code has a trap of its own.

A resolved switch jumps to an address read from tables by an index. Here the index is found back: the one value the
address is computed from through read-only memory, and, by computing the address for each index the guard lets through,
the case every index goes to. The terminator then has the index and (index, block) pairs.

A compiler that copies a loop's guard into each way back has no one test of the index: the index is then a merge, and each
way tests what it passes in, or what that was computed from by an addition, a subtraction or an extension, which are
undone to find what the test was of. The image base a loop keeps in a register is a web of merges of one constant.

Where no test bounds an index, its own arithmetic may: the cases are then all the values its bits allow.

A trap the processor raises by itself where the source divides needs nothing said: the division is said. One that a
constant condition never raises is nothing. A breakpoint is where the code after a call that never returns would be.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Callable

from recon.core.evaluate import UNDEF, UndefinedControl, apply
from recon.core.ir.build import substitute
from recon.core.ir.model import Arg, Const, Fn, Op, Term

MAX_CASES = 4096
EARLIER = 4                                   # tests looked at, from the last one back, for the one that bounds an index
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


def _guards(fn: Fn, at: int) -> list[tuple[int, list[tuple[Arg, bool]]]] | None:
    """For each way into the block, the block it comes from, and the conditions tested on it with how each came out, the
    last one first, back to where another way comes in; None when one tests nothing."""
    preds, out = fn.preds(), []
    for last in preds[at]:
        p, b = last, at
        tests: list[tuple[Arg, bool]] = []
        while True:
            t = fn.blocks[p].term
            if t.kind == "branch":
                tests.append((t.args[0], t.targets[0] == b))
            if t.kind not in ("branch", "goto", "switch") or len(tests) == EARLIER or len(preds[p]) != 1:
                break
            b, p = p, preds[p][0]
        if not tests:
            return None
        out.append((last, tests))
    return out


def switches(fn: Fn, constant: Callable[[int, int], "int | None"]) -> Fn:
    """Every resolved switch by its index: the cases are the indexes some guard on the ways in lets through (it is computed
    for each), or that a mask leaves. One whose index or guards are not found is left as it is."""
    out, left = _switches(fn, constant)
    web = _one_constant(fn) if left else {}
    if web:                              # a table's base kept in a variable a loop carries: read as what it is
        again, still = _switches(_summed(substitute(fn, web, set(web))), constant)
        if still < left:
            return again
    return out


def _summed(fn: Fn) -> Fn:
    """A sum of a sum with a constant in each as one sum: the base and the table's offset are one address again."""
    d = {v: o for v, (_b, o) in fn.defining().items()}

    def one(o: Op) -> Op:
        c = next((a for a in o.args if isinstance(a, Const)), None)
        inner = next((d.get(a) for a in o.args if isinstance(a, int)), None)
        if o.kind != "add" or c is None or not isinstance(inner, Op) or inner.kind != "add":
            return o
        k = next((a for a in inner.args if isinstance(a, Const)), None)
        rest = next((a for a in inner.args if isinstance(a, int)), None)
        return o if k is None or rest is None else replace(o, args=(rest, Const((c.value + k.value) % (1 << c.width), c.width)))
    return replace(fn, blocks=tuple(replace(b, ops=tuple(map(one, b.ops))) for b in fn.blocks))


def _one_constant(fn: Fn) -> dict[int, Arg]:
    """The merged values that are one constant on every way, through however many merges."""
    phis = {p.id: p for b in fn.blocks for p in b.phis if p.region is None}
    seen: dict[int, set] = {v: set() for v in phis}
    changed = True
    while changed:
        changed = False
        for v, p in phis.items():
            if len(seen[v]) > 1:
                continue                     # two already say it is not one
            got = set(seen[v])
            for _k, a in p.args:
                got |= seen[a] if a in seen else {a if isinstance(a, Const) else None}
            if got != seen[v]:
                seen[v], changed = got, True
    return {v: next(iter(s)) for v, s in seen.items() if len(s) == 1 and None not in s}


def _switches(fn: Fn, constant: Callable[[int, int], "int | None"]) -> tuple[Fn, int]:
    """The switches read by their index, and how many are left."""
    d = {v: o for v, (_b, o) in fn.defining().items()}
    blocks = list(fn.blocks)
    left = 0
    for k, b in enumerate(blocks):
        if b.term.kind != "switch":
            continue
        index = _index(d, b.term.args[0])
        goes = dict(b.term.attr("cases"))  # type: ignore[call-overload]
        guards = _guards(fn, k)
        merged = {p.id: dict(p.args) for p in b.phis if p.region is None}
        tried = [(x, how) for how in (guards, None) for x in (*(_sources(d, index[0])[:-1] if index else ()), *index)]
        for x, how in tried:                             # by the guards; else by a mask of its own
            ways = None if how is None else [(merged[x][p] if x in merged else None, tests) for p, tests in how]
            cases = _cases(fn, d, x, b.term.args[0], goes, ways, constant)
            if cases:
                blocks[k] = replace(b, term=Term("switch", (x,), b.term.targets, (("cases", cases), ("guarded", bool(how))), b.term.mem, b.term.at))
                break
        else:
            left += 1
    return replace(fn, blocks=tuple(blocks)), left


def _undone(fn: Fn, d: dict, a: Arg, i: int) -> dict[int, int] | None:
    """What is known when `a` is `i`: `a`, and what it was computed from where that computation can be undone. None when
    `a` cannot be `i`."""
    known: dict[int, int] = {}
    while True:
        w = fn.width(a)
        if isinstance(a, Const):
            return known if a.value == i else None
        known[a] = i
        o = d.get(a)
        if not isinstance(o, Op):
            return known
        if o.kind in ("add", "sub") and isinstance(o.args[1], Const):
            a, i = o.args[0], (i - o.args[1].value if o.kind == "add" else i + o.args[1].value) % (1 << w)
        elif o.kind == "add" and isinstance(o.args[0], Const):
            a, i = o.args[1], (i - o.args[0].value) % (1 << w)
        elif o.kind in ("zext", "sext"):
            n = fn.width(o.args[0])
            low = i % (1 << n)
            if apply(o.kind, [low], [n], w) != i:
                return None
            a, i = o.args[0], low
        elif o.kind == "and" and isinstance(o.args[1], Const) and isinstance(o.args[0], int):
            if i & ~o.args[1].value:
                return None
            known.update(_masked_low(fn, d, o, i))
            return known
        else:
            return known


def _masked_low(fn: Fn, d: dict, o: Op, i: int) -> dict[int, int]:
    """Under `x & m` being `i`, the low part of `x` the program computes is known too: it is `i` when the mask keeps all of
    it, and under the same mask it is."""
    x, m = o.args

    def low(a: Arg) -> bool:
        p = d.get(a) if isinstance(a, int) else None
        return isinstance(p, Op) and p.kind == "trunc" and p.args[0] == x

    out = {}
    for v, p in d.items():
        if low(v) and m.value == (1 << fn.width(v)) - 1:  # type: ignore[union-attr]
            out[v] = i
        elif isinstance(p, Op) and p.kind == "and" and low(p.args[0]) and p.args[1] == Const(m.value, fn.width(v)):  # type: ignore[union-attr]
            out[v] = i
    return out


def _bits(fn: Fn, d: dict, a: Arg) -> int:
    """The bits a value may have set: so no value it takes is larger."""
    if isinstance(a, Const):
        return a.value
    full = (1 << fn.width(a)) - 1
    o = d.get(a)
    if not isinstance(o, Op):
        return full
    if o.kind in ("and", "or", "xor"):
        x, y = (_bits(fn, d, z) for z in o.args)
        return x & y if o.kind == "and" else x | y
    if o.kind in ("shl", "lshr") and isinstance(o.args[1], Const) and o.args[1].value < fn.width(a):
        x = _bits(fn, d, o.args[0])
        return x << o.args[1].value & full if o.kind == "shl" else x >> o.args[1].value
    return _bits(fn, d, o.args[0]) & full if o.kind in ("zext", "trunc") else full


def _cases(fn: Fn, d: dict, x: int, to: Arg, goes: dict, ways, constant) -> tuple[tuple[int, int], ...] | None:
    """`ways`: (what the index is merged from on this way or None, the conditions tested on it) per way in. The last test
    that says anything of the index is its guard."""
    w = fn.width(x)
    o = d.get(x)
    most = _bits(fn, d, x) if not ways and isinstance(o, Op) and o.kind in ("and", "lshr") else MAX_CASES
    masked = most < MAX_CASES

    def let(i: int) -> bool | None:
        if masked:
            return i <= most
        got = False
        for arg, tests in ways or ():
            # of a merged index, only what is passed in is known: the index itself is, in the test, that of the time before
            known = _undone(fn, d, x if arg is None else arg, i)
            if known is None:
                continue                     # this way never brings that index
            said = next((bool(v) == taken for c, taken in tests if (v := _value(fn, d, c, known, constant, True)) is not None), None)
            if said is None:
                return None
            got = got or said
        return got if ways else None

    top = 1 << w
    if any(let(i % top) is not False for i in (MAX_CASES, MAX_CASES * 16, top // 2 - 1, top // 2, top - MAX_CASES) if i % top >= MAX_CASES):
        return None                                        # not what bounds the index, or nothing that can be computed
    out = []
    for i in range(min(top, MAX_CASES)):
        got = let(i)
        if got is None:
            return None
        if got:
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
