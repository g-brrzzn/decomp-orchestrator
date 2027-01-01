# SPDX-License-Identifier: AGPL-3.0-or-later
"""The frame as the source saw it: arguments past the registers, variables the compiler kept in the frame, and objects.

A place of the frame that is only read and written at a fixed offset is a variable and becomes a value again. A place whose
address the function uses otherwise (hands on, indexes, keeps) starts an object, which runs to the next such place or to
the end of the locals; whatever is read or written in between is a part of it. That two places whose address leaves are
two objects, and that no access through one's address reaches the other, is an assumption (`APART`), stated when used.

What the frame shows and the function never reads is refused: it may be an argument of a callee whose signature says too
little, and a call must never be written short.
"""
from __future__ import annotations

from dataclasses import dataclass, replace

from recon.core.analysis import graph
from recon.core.inference.signature import INT, Convention, NotReconstructed, Slot
from recon.core.ir import memory as mem
from recon.core.ir.build import drop_dead, simplify_phis, substitute
from recon.core.ir.model import FRAME, Arg, Block, Const, Fn, Op, Phi

#: places of the frame whose address leaves are objects of their own
APART = "frame-objects-apart"
STACK = "stack"                      # the name of an entry value that came on the stack: "stack4" for position 4


@dataclass(frozen=True)
class Cell:
    lo: int
    hi: int


class _Values:
    def __init__(self, fn: Fn) -> None:
        self.types = dict(fn.types)
        self.top = max(self.types, default=-1) + 1

    def width(self, a: Arg) -> int:
        return a.width if isinstance(a, Const) else self.types[a]  # type: ignore[return-value]

    def fresh(self, w: int) -> int:
        self.types[self.top] = w
        self.top += 1
        return self.top - 1


def halves(fn: Fn) -> Fn:
    """A 16-byte value that is only moved (read, and written elsewhere, or a constant) is moved as two of 8 bytes."""
    d = {v: o for v, (_b, o) in fn.defining().items()}
    e = _Values(fn)
    split: dict[int, tuple[int, int]] = {}

    def movable(a: Arg) -> bool:
        if isinstance(a, Const):
            return True
        o = d.get(a)
        return isinstance(o, Op) and (o.kind == "load" and not o.attr("atomic") or o.kind == "cat" and all(fn.width(x) == 64 for x in o.args))

    def part(a: Arg, high: int) -> Arg:
        if isinstance(a, Const):
            return Const(a.value >> 64 * high & (1 << 64) - 1, 64)
        o = d[a]
        return o.args[1 - high] if o.kind == "cat" else split[a][high]  # type: ignore[union-attr]

    def after(at: Arg, ops: list[Op], o: Op) -> Arg:
        v = e.fresh(64)
        ops.append(Op("add", (v,), (at, Const(8, 64)), (), (), o.at))
        return v

    loaded: list[Block] = []
    for b in fn.blocks:
        ops: list[Op] = []
        for o in b.ops:
            if o.kind == "load" and fn.width(o.defs[0]) == 128 and not o.attr("atomic"):
                low, high = e.fresh(64), e.fresh(64)
                split[o.defs[0]] = (low, high)
                ops.append(replace(o, defs=(low,)))
                ops.append(replace(o, defs=(high,), args=(after(o.args[0], ops, o),)))
                ops.append(Op("cat", o.defs, (high, low), (), (), o.at))
            else:
                ops.append(o)
        loaded.append(replace(b, ops=tuple(ops)))
    done = []
    for b in loaded:                     # the stores, once every load has its halves
        ops = []
        for o in b.ops:
            if o.kind == "store" and e.width(o.args[1]) == 128 and not o.attr("atomic") and movable(o.args[1]):
                ops.append(replace(o, args=(o.args[0], part(o.args[1], 0))))
                ops.append(replace(o, args=(after(o.args[0], ops, o), part(o.args[1], 1))))
            else:
                ops.append(o)
        done.append(replace(b, ops=tuple(ops)))
    return replace(fn, blocks=tuple(done), types=e.types)


def _users(fn: Fn) -> dict[Arg, list]:
    out: dict[Arg, list] = {}
    for b in fn.blocks:
        for x in (*b.phis, *b.ops, b.term):
            for a in ([a for _k, a in x.args] if isinstance(x, Phi) else x.args):
                out.setdefault(a, []).append(x)
    return out


def _lane(fn: Fn, d: dict, a: Arg, k: int) -> tuple[Arg, int] | None:
    """Where the `k`-th 4 bytes of a value come from: (a value of 4 bytes, 0), or (one of 8, which half); None if not told."""
    zero = Const(0, 32), 0
    w = fn.width(a)
    if isinstance(a, Const):
        return Const(a.value >> 32 * k & (1 << 32) - 1, 32), 0
    if w == 32 and k == 0:
        return a, 0
    o = d.get(a)
    if isinstance(o, Op) and o.kind in ("cat", "zext"):
        low = o.args[-1]
        n = fn.width(low)
        if 32 * (k + 1) <= n:
            return _lane(fn, d, low, k)
        if n % 32 == 0 and 32 * k >= n:
            return _lane(fn, d, o.args[0], k - n // 32) if o.kind == "cat" else zero
    elif isinstance(o, Op) and o.kind == "trunc":
        return _lane(fn, d, o.args[0], k)
    elif isinstance(o, Op) and o.kind == "lshr" and isinstance(o.args[1], Const) and o.args[1].value % 32 == 0:
        k += o.args[1].value // 32
        return _lane(fn, d, o.args[0], k) if 32 * (k + 1) <= w else zero
    return (a, k) if w == 64 else None


def pairs(fn: Fn) -> Fn:
    """Two values of 4 bytes moved as one of 8 in a 16-byte register (two floats: a point) are two: read, put together and
    written each on its own. Eight bytes no such register takes apart or puts together stay as they are."""
    d = {v: o for v, (_b, o) in fn.defining().items()}
    users = _users(fn)
    e = _Values(fn)
    halves_of: dict[int, tuple[Arg, Arg]] = {}         # a value of 8 bytes -> (its low half, its high half)
    changed = False

    def taken_apart(v: int) -> bool:
        """Whether a 16-byte register's upper 4 bytes of the value are used on their own, as nothing uses those of a `double`."""
        wide = [u.defs[0] for u in users.get(v, ()) if isinstance(u, Op) and u.kind == "zext" and fn.width(u.defs[0]) == 128]
        return any(isinstance(x, Op) and x.kind == "lshr" and x.args[1] == Const(32, 8) for u in wide for x in users.get(u, ()))

    def new(kind: str, args: tuple[Arg, ...], w: int, ops: list[Op], o: Op) -> int:
        v = e.fresh(w)
        ops.append(Op(kind, (v,), args, (), (), o.at))
        return v

    def above(o: Op, ops: list[Op]) -> int:
        return new("add", (o.args[0], Const(4, 64)), 64, ops, o)

    def both(o: Op, low: Arg, high: Arg, ops: list[Op]) -> None:
        halves_of[o.defs[0]] = (low, high)
        ops.append(Op("cat", o.defs, (high, low), (), (), o.at))

    parted: list[Block] = []
    for b in fn.blocks:
        ops: list[Op] = []
        for o in b.ops:
            w = fn.width(o.defs[0]) if o.defs else 0
            from_wide = o.kind == "trunc" and fn.width(o.args[0]) > 64
            low = _lane(fn, d, o.args[0], 0) if from_wide else None
            high = _lane(fn, d, o.args[0], 1) if from_wide else None
            if o.kind == "load" and w == 64 and not o.attr("atomic") and taken_apart(o.defs[0]):
                first, second = e.fresh(32), e.fresh(32)
                ops.append(replace(o, defs=(first,)))
                ops.append(replace(o, defs=(second,), args=(above(o, ops),)))
                both(o, first, second, ops)
            elif w == 64 and low and high and fn.width(low[0]) == fn.width(high[0]) == 32:
                both(o, low[0], high[0], ops)
            elif w == 32 and low:
                changed = True
                v, k = low
                if fn.width(v) == 32:
                    ops.append(Op("or", o.defs, (v, Const(0, 32)), (), (), o.at))      # a copy: simplified away
                else:
                    ops.append(replace(o, args=(new("lshr", (v, Const(32, 8)), 64, ops, o) if k else v,)))
            else:
                ops.append(o)
        parted.append(replace(b, ops=tuple(ops)))
    done = []
    for b in parted:                     # the stores, once every value has its halves
        ops = []
        for o in b.ops:
            if o.kind == "store" and o.args[1] in halves_of and not o.attr("atomic"):
                one, two = halves_of[o.args[1]]  # type: ignore[index]
                ops.append(replace(o, args=(o.args[0], one)))
                ops.append(replace(o, args=(above(o, ops), two)))
            else:
                ops.append(o)
        done.append(replace(b, ops=tuple(ops)))
    return replace(fn, blocks=tuple(done), types=e.types) if halves_of or changed else fn


def overflows(fn: Fn) -> Fn:
    """Whether a product by a constant needs more than 64 bits (what `new T[n]` asks), said without a wider value."""
    d = {v: o for v, (_b, o) in fn.defining().items()}

    def narrow(a: Arg) -> Op | None:
        o = d.get(a) if isinstance(a, int) else None
        x = d.get(o.args[0]) if isinstance(o, Op) and o.kind == "zext" and isinstance(o.args[0], int) and fn.width(o.args[0]) == 64 else None
        return x if isinstance(x, Op) else None

    def one(o: Op) -> Op:
        if o.kind not in ("eq", "ne") or fn.width(o.args[0]) != 128:
            return o
        for wide, low in (o.args, o.args[::-1]):
            m, n = d.get(wide) if isinstance(wide, int) else None, narrow(low)
            if not (isinstance(m, Op) and m.kind == "mul" and isinstance(m.args[0], int) and isinstance(m.args[1], Const) and n is not None and n.kind == "mul"):
                continue
            z, c = d.get(m.args[0]), m.args[1].value
            a = d.get(n.args[0]) if isinstance(n.args[0], int) else None
            if (isinstance(z, Op) and isinstance(a, Op) and z.kind == a.kind == "zext" and z.args == a.args and n.args[1] == Const(c, 64)
                    and ((1 << fn.width(z.args[0])) - 1) * c < 1 << 64):
                return replace(o, kind="ne", args=(Const(int(o.kind == "ne"), 8), Const(1, 8)))           # it never does: always false, or true
            if isinstance(z, Op) and z.kind == "zext" and fn.width(z.args[0]) == 64 and 0 < c < 1 << 64 and n.args == (z.args[0], Const(c, 64)):
                most = Const(((1 << 64) - 1) // c, 64)
                return replace(o, kind="ult", args=(most, z.args[0])) if o.kind == "ne" else replace(o, kind="ule", args=(z.args[0], most))
        return o
    return replace(fn, blocks=tuple(replace(b, ops=tuple(map(one, b.ops))) for b in fn.blocks))


class _Frame:
    """What a function does with the addresses of its frame."""

    def __init__(self, fn: Fn) -> None:
        self.fn = fn
        d = {v: o for v, (_b, o) in fn.defining().items()}
        params = {v: n for n, v in fn.params}
        self.off: dict[int, int] = {}                # value -> the place of the frame it is the address of
        for v, o in d.items():
            if isinstance(o, Op) and (o.kind == FRAME or o.kind in ("add", "sub")):
                p = mem.resolve(v, d.get, params)
                if p is not None and p[0] == "frame":
                    self.off[v] = p[1]
        self.direct: list[tuple[int, int]] = []              # the first byte and the one past the last of each access
        self.leaves: set[int] = set()                        # places whose address is used otherwise
        for b in fn.blocks:
            for o in (*b.phis, *b.ops, b.term):
                args = [a for _k, a in o.args] if isinstance(o, Phi) else list(o.args)
                if isinstance(o, Op) and o.defs and o.defs[0] in self.off:
                    continue                                 # another address of the frame
                if isinstance(o, Op) and o.kind in ("load", "store") and args[0] in self.off:
                    n = fn.width(o.defs[0] if o.kind == "load" else args[1]) // 8
                    self.direct.append((self.off[args[0]], self.off[args[0]] + n))
                    args = args[1:]
                self.leaves |= {self.off[a] for a in args if isinstance(a, int) and a in self.off}


def _zone_end(fn: Fn, at: int, abi) -> int:
    """The first byte above `at` that is no local: a saved register, the return address, or the end of
    the home slot or the stack argument there. A saved register's slot is where the passes left it a region, or noted it
    (an observation, once they removed its accesses); one neither tells of bounds nothing."""
    first = abi.word + abi.home
    if at >= first:
        return at - (at - first) % abi.word + abi.word
    end = 0 if at < 0 else at - at % abi.word + abi.word     # a home slot holds one word
    saved = [r.lo for r in fn.regions if r.base == "frame" and r.keeps]
    saved += [int(o.detail) for o in fn.observations if o.kind == "save" and o.detail]
    return min([end, *(x for x in saved if x > at)])


def settle(fn: Fn, conv: Convention, abi, stack: tuple[Slot, ...]) -> Fn:
    """The function without the places of its frame that are variables: they are values. What is left of the frame are
    objects, each one FRAME operation that says how many bytes it has, and every address in it is that one's plus a
    constant. `stack`: the parameters that came on the stack, by position after the registers'."""
    f = _Frame(fn)
    if not f.off:
        return fn
    objects: dict[int, int] = {}                 # start -> end
    starts = sorted(f.leaves)
    for k, lo in enumerate(starts):
        objects[lo] = min([_zone_end(fn, lo, abi), *starts[k + 1:k + 2]])
        if objects[lo] <= lo:
            raise NotReconstructed("LOCAL_IN_MEMORY")
    spans = []
    for lo, hi in f.direct:
        if any(lo < edge < hi for pair in objects.items() for edge in pair):
            raise NotReconstructed("LOCAL_IN_MEMORY")        # an access across the edge of an object
        if not any(start <= lo < end for start, end in objects.items()):
            spans.append((lo, hi))
    first = abi.word + abi.home
    written = _written_for_calls(fn, f, abi.word)          # before any place is a value and its writes are gone
    cells = mem.intervals(spans)
    for lo, hi in cells:
        got = _promoted(fn, f, Cell(lo, hi), conv, abi, stack, written)
        if got is not None:
            fn = got
        elif lo < first:
            objects[lo] = hi
        else:
            # an argument's place the compiler put to another use once it had read the argument, with other widths or in
            # parts: an object of one word that starts as what was given (`_given`), with nothing else in that word
            word = lo - (lo - first) % abi.word
            if hi > word + abi.word or sum(a < word + abi.word and word < z for a, z in cells) > 1:
                raise NotReconstructed("STACK_ARGUMENTS")
            objects[word] = word + abi.word
    return _objects(*_given(fn, objects, conv, abi, stack))


def _given(fn: Fn, objects: dict[int, int], conv: Convention, abi, stack: tuple[Slot, ...]) -> tuple[Fn, dict[int, int]]:
    """A parameter that came on the stack and whose address is taken is an object that starts as what was given."""
    first = abi.word + abi.home
    e = _Values(fn)
    params, start = list(fn.params), []
    for lo in sorted(objects):
        if lo < first:
            continue
        k = (lo - first) // abi.word
        if (lo - first) % abi.word or k >= len(stack) or stack[k].kind != INT:
            raise NotReconstructed("STACK_ARGUMENTS")
        v, at = e.fresh(64), e.fresh(64)
        params.append((f"{STACK}{len(conv.slots) + k}", v))
        start += [Op(FRAME, (at,), (), (("off", lo),)), Op("store", (), (at, v))]
    if not start:
        return fn, objects
    b0 = fn.blocks[0]
    return replace(fn, params=tuple(params), types=e.types, blocks=(replace(b0, ops=(*start, *b0.ops)), *fn.blocks[1:])), objects


def _promoted(fn: Fn, f: _Frame, c: Cell, conv: Convention, abi, stack: tuple[Slot, ...], written: dict) -> Fn | None:
    """The place as a value, or None when it is not one (parts of it are written, or it is read before it is set)."""
    w = 8 * (c.hi - c.lo)
    first = abi.word + abi.home
    if w not in (8, 16, 32, 64):
        return None

    def mine(o: Op) -> bool:
        return o.kind in ("load", "store") and isinstance(o.args[0], int) and c.lo <= f.off.get(o.args[0], c.hi) < c.hi

    if any(mine(o) and o.kind == "store" and fn.width(o.args[1]) != w for _b, o in fn.ops()):
        return None
    order = graph.reverse_postorder(fn.succ, 0)
    _refuse_unread(fn, mine, order, c, abi, written)
    e = _Values(fn)
    params = fn.params
    start: list[Op] = []
    entry = e.fresh(w)
    k = (c.lo - first) // abi.word
    if c.lo >= first and k < len(stack):
        whole = e.fresh(64)
        params = (*params, (f"{STACK}{len(conv.slots) + k}", whole))
        start.append(Op("trunc", (entry,), (whole,)))
    else:
        start.append(Op("undef", (entry,)))
    preds = fn.preds()
    end: dict[int, Arg] = {}
    phi = {b: e.fresh(w) for b in order if len(preds[b]) > 1}
    body: dict[int, list[Op]] = {}
    same: dict[int, Arg] = {}
    for b in order:
        now: Arg = entry if b == 0 else phi[b] if b in phi else end[preds[b][0]]
        ops: list[Op] = list(start) if b == 0 else []
        for o in fn.blocks[b].ops:
            if not mine(o):
                ops.append(o)
            elif o.kind == "store":
                now = o.args[1]
                same.update({m.after: m.before for m in o.mem if m.after is not None})     # memory is as it was before it
            else:
                shift = 8 * (f.off[o.args[0]] - c.lo)  # type: ignore[index]
                v, n = now, fn.width(o.defs[0])
                if shift:
                    v = e.fresh(w)
                    ops.append(Op("lshr", (v,), (now, Const(shift, 8)), (), (), o.at))
                if n == w:
                    same[o.defs[0]] = v
                else:
                    ops.append(Op("trunc", o.defs, (v,), (), (), o.at))
        body[b], end[b] = ops, now
    blocks = tuple(replace(b, phis=(*b.phis, *((Phi(phi[b.id], tuple((p, end.get(p, entry)) for p in sorted(preds[b.id]))),) if b.id in phi else ())),
                           ops=tuple(body.get(b.id, [o for o in b.ops if not mine(o)]))) for b in fn.blocks)
    out = substitute(replace(fn, blocks=blocks, types=e.types, params=params), same, set())
    out = drop_dead(simplify_phis(out), "dead")
    unset = start[0].kind == "undef" and any(entry in ([a for _p, a in x.args] if isinstance(x, Phi) else x.args)
                                             for b in out.blocks for x in (*b.phis, *b.ops, b.term))
    return None if unset else out


def _written_for_calls(fn: Fn, f: _Frame, word: int) -> dict[tuple[int, ...], set[int]]:
    """For each call, by its place in the code: the places of the frame written on some way to it since the call before. A
    write of several words writes each of them."""
    ends: dict[int, set[int]] = {b: set() for b in range(len(fn.blocks))}
    preds, order = fn.preds(), graph.reverse_postorder(fn.succ, 0)
    out: dict[tuple[int, ...], set[int]] = {}
    changed = True
    while changed:
        changed = False
        for b in order:
            now = set().union(*(ends[p] for p in preds[b]))
            for o in fn.blocks[b].ops:
                if o.kind == "call":
                    out.setdefault(o.at, set()).update(now)
                    now = set()
                elif o.kind == "store" and o.args[0] in f.off:
                    lo = f.off[o.args[0]]  # type: ignore[index]
                    now.update(range(lo, lo + fn.width(o.args[1]) // 8, word))
            if now != ends[b]:
                ends[b], changed = now, True
    return out


def _may_pass(o: Op, at: int, abi, written: dict) -> bool:
    """Whether the place may be an argument on the stack of the call, past those it is known to take: one that takes fewer
    than the registers hold has none there. A call writes all it passes, once the call before it is done, so one argument
    word between those and the place that nothing wrote since then says the place is none: a variable that only an
    unwinder reads."""
    sp = o.attr("sp")
    if o.kind != "call" or not isinstance(sp, int):
        return False
    k, rest = divmod(at - sp, abi.word)
    known = len(o.args) - 1
    if rest or not abi.home // abi.word <= known <= k:
        return False
    return all(sp + j * abi.word in written.get(o.at, ()) for j in range(known, k))


def _refuse_unread(fn: Fn, mine, order: list[int], c: Cell, abi, written: dict) -> None:
    """Every write of the place is read on some way from it. One that is not may be an argument on the stack of a call
    whose signature does not say so: a call the write reaches, before the place is written again. (A register argument
    kept in its own home slot is no argument of anything.)"""
    live = {b: False for b in order}             # at the start of a block: the place is read before it is written
    if abi.word <= c.lo < abi.word + abi.home:
        return
    succ = fn.succ
    changed = True
    while changed:
        changed = False
        for b in reversed(order):
            now = any(live[s] for s in succ[b])
            for o in reversed(fn.blocks[b].ops):
                if mine(o):
                    now = o.kind == "load"
            if now != live[b]:
                live[b] = changed = True
    for b in order:
        now = any(live[s] for s in succ[b])
        ops = fn.blocks[b].ops
        for i in range(len(ops) - 1, -1, -1):
            if mine(ops[i]):
                if ops[i].kind == "store" and not now and _reaches_call(fn, mine, b, i + 1, c.lo, abi, written):
                    raise NotReconstructed("STACK_ARGUMENTS")
                now = ops[i].kind == "load"


def _reaches_call(fn: Fn, mine, b: int, i: int, at: int, abi, written: dict) -> bool:
    """Whether from operation `i` of block `b` a call the place may be an argument of comes before the place is written."""
    succ = fn.succ
    work, seen = [(b, i)], set()
    while work:
        b, i = work.pop()
        for o in fn.blocks[b].ops[i:]:
            if mine(o) and o.kind == "store":
                break
            if _may_pass(o, at, abi, written):
                return True
        else:
            work += [(s, 0) for s in succ[b] if s not in seen]
            seen.update(succ[b])
    return False


def _objects(fn: Fn, objects: dict[int, int]) -> Fn:
    f = _Frame(fn)
    e = _Values(fn)
    head = {lo: e.fresh(64) for lo in sorted(objects)}
    starts = [Op(FRAME, (head[lo],), (), (("off", lo), ("size", hi - lo))) for lo, hi in sorted(objects.items())]
    same: dict[int, Arg] = {}
    more: list[Op] = []
    for v, off in f.off.items():
        lo = next((lo for lo, hi in objects.items() if lo <= off < hi), None)
        if lo is None:
            continue                             # nothing uses it any more
        if off == lo:
            same[v] = head[lo]
        else:
            same[v] = e.fresh(64)
            more.append(Op("add", (same[v],), (head[lo], Const(off - lo, 64))))  # type: ignore[arg-type]
    blocks = [replace(b, ops=tuple(o for o in b.ops if not (o.defs and o.defs[0] in f.off))) for b in fn.blocks]
    blocks[0] = replace(blocks[0], ops=(*starts, *more, *blocks[0].ops))
    out = substitute(replace(fn, blocks=tuple(blocks), types=e.types), same, set())
    if len(objects) > 1:
        out = replace(out, assumptions=tuple(sorted({*out.assumptions, APART})))
    return drop_dead(out, "dead")


def objects_of(fn: Fn) -> tuple[tuple[int, int], ...]:
    """(offset in the frame, bytes) of each object `settle` left."""
    return tuple(sorted((int(o.attr("off")), int(o.attr("size"))) for _b, o in fn.ops() if o.kind == FRAME))  # type: ignore[call-overload]


__all__ = ["APART", "STACK", "halves", "objects_of", "overflows", "pairs", "settle"]
