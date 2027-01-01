# SPDX-License-Identifier: AGPL-3.0-or-later
"""The function as its source saw it: arguments by position, calls with the arguments the callee takes, one result.

The outcome is again an `Fn`, but no longer one the machine-level validator knows: parameters are named `a0, a1, ...`,
a call has the target and its arguments, a return has the result or nothing, and a tail exit is a call and a return.
Values nobody needs at their full width are computed at the width that is needed.
"""
from __future__ import annotations

from dataclasses import replace

from recon.core import sem
from recon.core.analysis import graph
from recon.core.inference.signature import FLOAT, INT, CalleeOf, Convention, NotReconstructed, Signature, Slot
from recon.core.inference import dispatch as dp
from recon.core.inference import locals as fr
from recon.core.inference.sites import Written, byte_over_rest, caller_set, is_variadic, outgoing, variadic_site
from recon.core.ir import memory as mem
from recon.core.ir import passes
from recon.core.ir.build import UNCAUGHT, drop_dead, simplify_phis, substitute
from recon.core.ir.model import FRAME, Arg, Block, Const, Fn, Op, Phi, Term

#: operations that compute with floating values (a value one of them uses is floating)
FLOATING_OPS = frozenset(k for k, (_n, rule) in sem.OPS.items() if rule in ("fsame", "fcmp", "fun", "f2f", "f2i"))
#: operations whose low bits depend on the same low bits of their operands only
LOW = frozenset({"add", "sub", "mul", "neg", "not", "and", "or", "xor"})
ROUND = 40


class Variadic(NotReconstructed):
    """The function walks a variable argument list from position `fixed` on (VARIADIC): what it takes is its first `fixed`
    parameters and whatever each call passes after them. `slots`: those fixed parameters, once `lower` knows them."""

    def __init__(self, fixed: int) -> None:
        super().__init__("VARIADIC")
        self.fixed = fixed
        self.slots: tuple[Slot, ...] = ()


class Unset(NotReconstructed):
    """What the function uses of a call is more than the callee's signature says it returns. `at`: the code addresses of
    the calls (each a tuple, as an operation carries them); a caller that knows another reading of those callees may take it."""

    def __init__(self, code: str, at: frozenset[tuple[int, ...]], short: tuple[tuple[tuple[int, ...], int], ...] = ()) -> None:
        super().__init__(code)
        self.at = at
        #: (a call, how many arguments it sets): what follows them is what an earlier call left, which no caller passes, so
        #: the callee takes no more, whatever its own code hands on
        self.short = short


class _Edit:
    """A function being rewritten: fresh values, and blocks as lists."""

    def __init__(self, fn: Fn) -> None:
        self.fn = fn
        self.types = dict(fn.types)
        self.top = max(self.types, default=-1) + 1

    def fresh(self, w: int) -> int:
        self.types[self.top] = w
        self.top += 1
        return self.top - 1

    def width(self, a: Arg) -> int:
        return a.width if isinstance(a, Const) else self.types[a]  # type: ignore[return-value]

    def low(self, a: Arg, w: int, ops: list[Op], at: tuple[int, ...] = ()) -> Arg:
        """The low `w` bits of a value, computed at the end of `ops`."""
        if self.width(a) == w:
            return a
        if isinstance(a, Const):
            return Const(a.value & (1 << w) - 1, w)
        v = self.fresh(w)
        ops.append(Op("trunc", (v,), (a,), (), (), at))
        return v


def lanes(fn: Fn) -> Fn:
    """The low part of a pair is (the low part of) its low half."""
    d = {o.defs[0]: o for _b, o in fn.ops() if o.kind == "cat"}

    def one(o: Op) -> Op:
        if o.kind == "trunc" and isinstance(o.args[0], int) and o.args[0] in d:
            low = d[o.args[0]].args[1]
            if fn.width(low) >= fn.width(o.defs[0]):
                return replace(o, args=(low,))
        return o
    ops = [(b, tuple(map(one, b.ops))) for b in fn.blocks]
    same = {o.defs[0]: o.args[0] for _b, os in ops for o in os if o.kind == "trunc" and fn.width(o.args[0]) == fn.width(o.defs[0])}
    return substitute(replace(fn, blocks=tuple(replace(b, ops=tuple(o for o in os if not (o.defs and o.defs[0] in same))) for b, os in ops)), same, set())


def _tidy(fn: Fn, abi) -> Fn:
    for _ in range(ROUND):
        before = fn.blocks
        fn = passes.merge(passes.simplify(lanes(fn), abi), abi)
        fn = drop_dead(simplify_phis(fn), "dead")
        if fn.blocks == before:
            return fn
    raise NotReconstructed("LOWERING_UNSETTLED")


def _cleaned(fn: Fn) -> Fn:
    """Loads nothing uses go too: what is left is what the source computes."""
    used = {a for b in fn.blocks for o in (*b.ops, b.term) for a in o.args if isinstance(a, int)} | {a for b in fn.blocks for p in b.phis for _k, a in p.args if isinstance(a, int)}
    blocks = tuple(replace(b, ops=tuple(o for o in b.ops if not (o.kind == "load" and o.defs[0] not in used and not o.attr("atomic")))) for b in fn.blocks)
    return drop_dead(replace(fn, blocks=blocks), "dead") if blocks != fn.blocks else fn


# ---------------------------------------------------------------------------------------- exits and calls

def expose(fn: Fn, conv: Convention, callee: CalleeOf, result: Slot | None, stack_left_out: bool = False) -> Fn:
    """Calls and exits with what the signatures say, entry values that are no arguments as undefined. With
    `stack_left_out`, a callee's arguments on the stack are left out of its call (only the caller's signature is wanted)."""
    e = _Edit(fn)
    params = {v: n for n, v in fn.params}
    given = {n for pair in conv.slots for n in pair}
    preserved = {n for b in fn.blocks if b.term.kind in ("return", "tail") for n in b.term.attr("preserved")}  # type: ignore[union-attr]
    blocks: list[Block] = []
    start: list[Op] = [Op("undef", (v,)) for n, v in fn.params if n not in given]

    def signature(target: Arg) -> Signature:
        s = callee(target)
        if s is None:
            raise NotReconstructed("CALLEE_SIGNATURE_UNKNOWN" if isinstance(target, Const) else "INDIRECT_CALL")
        return s

    asked: list = []                             # what the sites of variadic calls are read with, made at the first

    def per_site(o: Op, s: Signature) -> Signature:
        """A call of a variadic function: what this call passes (`sites.variadic_site`)."""
        if not asked:
            asked.extend((defining, caller_set(fn, conv, defining), Written(fn, defining)))
        return variadic_site(fn, conv, o, s, *asked)

    defining = {v: x for v, (_b, x) in fn.defining().items()}
    places: dict[int, int] = {}                  # an offset of the frame -> its address, made for what a call reads there

    def arguments(s: Signature, names, args, ops: list[Op], at, sp: int | None = None) -> list[Arg]:
        have = dict(zip(names, args))
        out = []
        for k, p in enumerate(s.params):
            if k >= len(conv.slots):
                if stack_left_out:
                    break
                if sp is None:
                    raise NotReconstructed("STACK_ARGUMENTS")
                off = outgoing(conv, sp, k)
                if off not in places:
                    places[off] = e.fresh(64)
                v = e.fresh(p.width)
                # the call's own read: with no memory state to tell it by, another call's read of the place is not equal
                ops.append(Op("load", (v,), (places[off],), (("passed", v),), (), at))
                out.append(v)
                continue
            a = have[conv.place(k, p.kind)]
            byte = byte_over_rest(fn, conv, defining, a) if p.kind == INT and p.width > 8 else None
            out.append(e.low(a if byte is None else byte, p.width, ops, at))
        return out

    for b in fn.blocks:
        ops: list[Op] = list(start) if b.id == 0 else []
        for o in b.ops:
            if o.kind == FRAME:
                ops.append(o)
                continue
            if o.kind != "call":
                ops.append(o)
                continue
            s = signature(o.args[0])
            variadic = is_variadic(s)
            if variadic:
                s = per_site(o, s)
            args = arguments(s, o.attr("args"), o.args[1:], ops, o.at, o.attr("sp"))  # type: ignore[arg-type]
            back: dict[str, int] = dict(zip(o.attr("defs") or (), o.defs))  # type: ignore[call-overload]
            defs: tuple[int, ...] = ()
            after: list[Op] = []
            if s.result is not None:
                n = conv.result(s.result.kind)
                r = e.fresh(s.result.width)
                defs = (r,)
                if n in back:
                    w = e.types[back[n]]
                    assert isinstance(w, int)
                    if w == s.result.width:
                        after.append(Op("trunc", (back[n],), (r,), (), (), o.at))
                    else:
                        high = e.fresh(w - s.result.width)  # what the callee leaves above its result
                        after.append(Op("undef", (high,), (), (), (), o.at))
                        after.append(Op("cat", (back[n],), (high, r), (), (), o.at))
                    del back[n]
            after += [Op("undef", (v,), (), (), (), o.at) for _n, v in sorted(back.items())]
            # a call through a value keeps where it is: its signature is the site's (`indirect_signatures`), named by it
            # and so does a call of a variadic function, whose signature is this call's
            site = () if isinstance(o.args[0], Const) and not variadic else (("site", ("site", o.at)),)
            if variadic:
                site += (("variadic", s),)
            ops.append(Op("call", defs, (o.args[0], *args), tuple(x for x in o.attrs if x[0] in ("state", "sp")) + site, o.mem, o.at))
            ops += after
        t = b.term
        if t.kind in ("return", "tail"):
            for n, a in zip((*(t.attr("results") if t.kind == "return" else t.attr("args")), *t.attr("preserved")), t.args[0 if t.kind == "return" else 1:]):  # type: ignore[misc]
                if n in preserved and params.get(a) != n:  # type: ignore[arg-type]
                    raise NotReconstructed("PRESERVED_LOCATION_CHANGED")
            if t.kind == "return":
                value = [] if result is None else [e.low(dict(zip(t.attr("results"), t.args))[conv.result(result.kind)], result.width, ops, t.at)]  # type: ignore[call-overload]
            else:
                s = signature(t.args[0])
                variadic = is_variadic(s)
                if variadic:
                    s = per_site(t, s)          # type: ignore[arg-type]
                args = arguments(s, t.attr("args"), t.args[1:], ops, t.at)
                value = []
                defs = ()
                if result is not None:
                    if s.result is None or s.result.kind != result.kind or s.result.width < result.width:
                        raise Unset("TAIL_RESULT_DIFFERS", frozenset({t.at}))
                if s.result is not None:
                    r = e.fresh(s.result.width)
                    defs = (r,)
                    if result is not None:
                        value = [r]
                more = () if isinstance(t.args[0], Const) and not variadic else (("site", ("site", t.at)),)
                if variadic:
                    more += (("variadic", s),)
                ops.append(Op("call", defs, (t.args[0], *args), (("tail", True), *more), t.mem, t.at))
                if value:
                    value = [e.low(value[0], result.width, ops, t.at)]  # type: ignore[union-attr]
            t = Term("return", tuple(value), (), (), (), t.at)
        blocks.append(Block(b.id, b.start, b.phis, tuple(ops), t))
    if places:
        made = tuple(Op(FRAME, (v,), (), (("off", off),)) for off, v in sorted(places.items()))
        blocks[0] = replace(blocks[0], ops=(*made, *blocks[0].ops))
    return replace(fn, blocks=tuple(blocks), types=e.types, params=tuple((n, v) for n, v in fn.params if n in given))


# ---------------------------------------------------------------------------------------- widths

def _demand(fn: Fn) -> dict[int, int]:
    """How many low bits of each value are needed."""
    need: dict[int, int] = {}
    d = {v: o for v, (_b, o) in fn.defining().items()}
    work: list[tuple[Arg, int]] = []

    def ask(a: Arg, w: int) -> None:
        if isinstance(a, int) and w > need.get(a, 0):
            need[a] = w
            work.append((a, w))

    for b in fn.blocks:
        for o in b.ops:
            if not o.pure:
                for a in o.args:
                    ask(a, fn.width(a))
        for a in b.term.args:
            ask(a, fn.width(a))
    while work:
        v, w = work.pop()
        assert isinstance(v, int)
        if w < need[v]:
            continue
        o = d[v]
        if isinstance(o, Phi):
            for _k, a in o.args:
                ask(a, w)
        elif isinstance(o, Op) and o.pure and o.kind != FRAME:
            if o.kind in LOW:
                for k, a in enumerate(o.args):
                    n = w
                    if o.kind == "and" and isinstance(o.args[1 - k], Const):
                        n = min(w, (o.args[1 - k].value & (1 << w) - 1).bit_length())  # type: ignore[union-attr]
                    ask(a, n)
            elif o.kind == "ite":
                ask(o.args[0], 1)
                ask(o.args[1], w)
                ask(o.args[2], w)
            elif o.kind == "trunc":
                ask(o.args[0], w)
            elif o.kind == "zext" or o.kind == "sext" and w <= fn.width(o.args[0]):
                ask(o.args[0], min(w, fn.width(o.args[0])))
            elif o.kind == "cat":
                low = fn.width(o.args[1])
                ask(o.args[1], min(w, low))
                ask(o.args[0], max(0, w - low))
            elif o.kind == "shl" and isinstance(o.args[1], Const):
                ask(o.args[0], max(0, w - o.args[1].value))
            elif o.kind == "lshr" and isinstance(o.args[1], Const):
                ask(o.args[0], min(fn.width(o.args[0]), w + o.args[1].value))
            else:
                for a in o.args:
                    ask(a, fn.width(a))
    return need


def narrow(fn: Fn) -> Fn:
    """Values of which fewer bits are needed are computed with fewer; operands none of whose bits are needed become zero."""
    need = _demand(fn)
    e = _Edit(fn)
    small: dict[int, int] = {}       # value -> its narrow stand-in
    target: dict[int, int] = {}
    for b in fn.blocks:
        for x in (*b.phis, *b.ops):
            if isinstance(x, Phi):
                if x.region is not None:
                    continue
                v = x.id
            else:
                if not x.pure or x.kind not in LOW and x.kind != "ite" and not (x.kind == "shl" and isinstance(x.args[1], Const)):
                    continue
                v = x.defs[0]
            w, n = fn.width(v), need.get(v, 0)
            to = next((s for s in (8, 16, 32, 64) if n <= s), w)
            if w > 32 and 0 < n and to < w:
                target[v] = to
    if not target and not any(n == 0 for n in (need.get(a, 0) for b in fn.blocks for o in b.ops if o.pure for a in o.args if isinstance(a, int))):
        return fn
    for v, w in target.items():
        small[v] = e.fresh(w)
    ends: dict[int, list[Op]] = {b.id: [] for b in fn.blocks}

    def zero(a: Arg) -> Arg:
        return Const(0, e.width(a)) if isinstance(a, int) and a in fn.types and need.get(a, 0) == 0 else a

    body: dict[int, tuple[list[Phi], list[Op]]] = {}
    for b in fn.blocks:
        phis: list[Phi] = []
        ops: list[Op] = []
        for p in b.phis:
            if p.region is not None:
                phis.append(p)
            elif p.id in target:
                w = target[p.id]
                phis.append(Phi(small[p.id], tuple((k, e.low(zero(a), w, ends[k])) for k, a in p.args)))
                ops.append(Op("zext", (p.id,), (small[p.id],)))
            else:
                phis.append(Phi(p.id, tuple((k, zero(a)) for k, a in p.args)))
        for o in b.ops:
            if o.pure and o.kind != FRAME and o.defs[0] in target:
                w = target[o.defs[0]]
                keep = {"ite": (0,), "shl": (1,)}.get(o.kind, ())
                args = tuple(zero(a) if k in keep else e.low(zero(a), w, ops, o.at) for k, a in enumerate(o.args))
                ops.append(Op(o.kind, (small[o.defs[0]],), args, (), (), o.at))
                ops.append(Op("zext", o.defs, (small[o.defs[0]],), (), (), o.at))
            else:
                ops.append(Op(o.kind, o.defs, tuple(map(zero, o.args)), o.attrs, o.mem, o.at) if o.pure else o)
        body[b.id] = (phis, ops)
    blocks = tuple(Block(b.id, b.start, tuple(body[b.id][0]), tuple(body[b.id][1] + ends[b.id]), b.term) for b in fn.blocks)
    return replace(fn, blocks=blocks, types=e.types)


def parameters(fn: Fn, conv: Convention, stack: tuple[Slot, ...] = ()) -> tuple[Fn, tuple[Slot, ...]]:
    """Parameters by position, as wide as they are needed. A position nothing uses, before one that is used, is an integer."""
    need = _demand(fn)
    place = {n: (k, kind) for k, pair in enumerate(conv.slots) for n, kind in zip(pair, (INT, FLOAT))}
    place |= {f"{fr.STACK}{len(conv.slots) + k}": (len(conv.slots) + k, s.kind) for k, s in enumerate(stack)}
    used: dict[int, tuple[str, int, int]] = {}
    e = _Edit(fn)
    for n, v in fn.params:
        if not need.get(v):
            continue
        k, kind = place[n]
        if k in used:
            raise NotReconstructed("PARAMETER_IN_TWO_LOCATIONS")
        w = next((s for s in ((32, 64) if kind == FLOAT else (8, 16, 32, 64)) if need[v] <= s), 0)
        if kind == INT and need[v] < 8:
            w = 32                               # a few flags of a number, not a byte: a byte is needed whole
        if not w:
            raise NotReconstructed("VECTOR_PARAMETER")
        used[k] = (kind, v, w)
    slots: list[Slot] = []
    new: list[tuple[str, int]] = []
    start: list[Op] = []
    dropped = {v for n, v in fn.params}
    same: dict[int, Arg] = {}
    for k in range(max(used, default=-1) + 1):
        if k not in used:
            slots.append(Slot(INT, 64))
            continue
        kind, v, w = used[k]
        dropped.discard(v)
        slots.append(Slot(kind, w))
        p = e.fresh(w)
        new.append((f"a{k}", p))
        if w < e.width(v):
            start.append(Op("zext", (v,), (p,)))
        else:
            same[v] = p
    start += [Op("undef", (v,)) for v in sorted(dropped)]
    b0 = fn.blocks[0]
    fn = replace(fn, params=tuple(new), types=e.types, blocks=(replace(b0, ops=(*start, *b0.ops)), *fn.blocks[1:]))
    return substitute(fn, same, set()), tuple(slots)


def _environment(fn: Fn, conv: Convention, abi) -> set[int]:
    """Entry values of locations that are no argument, no result, not given back and not changed by calls: the machine's
    environment (the thread block's base, the direction flag), read and never set by any function."""
    given = {n for pair in conv.slots for n in pair}
    other = given | abi.arguments | abi.clobbered | abi.preserved | abi.results | {abi.stack}
    return {v for n, v in fn.params if n not in other}


def _spilled(fn: Fn, conv: Convention, abi, d: dict, params: dict) -> set[int]:
    """The positions whose entry value the function stores to the position's own home slot."""
    out: set[int] = set()
    names = {n: v for n, v in fn.params}
    for _b, o in fn.ops():
        if o.kind != "store" or len(o.args) < 2:
            continue
        at = mem.resolve(o.args[0], d.get, params)
        if at is None or at[0] != "frame" or (at[1] - abi.word) % abi.word:
            continue
        k = (at[1] - abi.word) // abi.word
        v = o.args[1]
        while isinstance(v, int) and isinstance(d.get(v), Op) and d[v].kind in ("zext", "sext", "trunc"):
            v = d[v].args[0]
        if 0 <= k < len(conv.slots) and v == names.get(f"a{k}"):
            out.add(k)
    return out


def _held_for_handlers(fn: Fn, conv: Convention) -> dict[int, Slot]:
    """The register parameters a function that catches exceptions keeps in its frame: position -> as what. A handler is
    handed the frame and no register, so what is kept and not read again on the way without exceptions is kept for it."""
    d = {v: o for v, (_b, o) in fn.defining().items()}
    params = {v: n for n, v in fn.params}
    place = {n: (k, kind) for k, pair in enumerate(conv.slots) for n, kind in zip(pair, (INT, FLOAT))}
    out: dict[int, Slot] = {}
    for _b, o in fn.ops():
        at = mem.resolve(o.args[0], d.get, params) if o.kind == "store" else None
        if at is None or at[0] != "frame":
            continue
        w, v = fn.width(o.args[1]), o.args[1]
        while isinstance(v, int) and isinstance(d.get(v), Op) and d[v].kind == "trunc":
            v = d[v].args[0]
        k, kind = place.get(params.get(v), (None, INT))  # type: ignore[arg-type]
        if k is None or w not in ((32, 64) if kind == FLOAT else (8, 16, 32, 64)):
            continue
        out[k] = Slot(kind, max(w, out[k].width) if k in out else w)
    return out


def _with_held(slots: tuple[Slot, ...], held: dict[int, Slot]) -> tuple[Slot, ...]:
    out = [*slots, *(Slot(INT, 64) for _k in range(len(slots), max(held, default=-1) + 1))]
    for k, s in held.items():
        out[k] = s if k >= len(slots) or s.kind == FLOAT or s.width > out[k].width else out[k]
    return tuple(out)


def _read_as_given(fn: Fn, d: dict, params: dict, o: Op) -> bool:
    """Whether a read of the frame sees what the caller left there: no write to the place, and nothing that may write to
    it, comes before."""
    n = fn.width(o.defs[0]) // 8
    lo = mem.resolve(o.args[0], d.get, params)[1]  # type: ignore[index]
    writes = {m.after: w for _b, w in fn.ops() for m in w.mem if m.after is not None}
    merged = {p.id for b in fn.blocks for p in b.phis}
    for m in o.mem:
        state = m.before
        while state in writes:
            w = writes[state]
            at = mem.resolve(w.args[0], d.get, params) if w.kind == "store" else None
            if at is None or at[0] != "frame":
                return False                     # a call, or a write to who knows where
            overlaps = at[1] < lo + n and lo < at[1] + fn.width(w.args[1]) // 8
            if overlaps:
                return False
            state = next(x.before for x in w.mem if x.after == state)
        if state in merged:
            return False
    return True


def _frame_for_signature(fn: Fn, conv: Convention, abi) -> tuple[Slot, ...]:
    """What a frame left in memory says about the parameters (D-070, D-071, D-073). A read at or above the first stack
    argument, at a fixed place a word apart from it, is the argument there: its position follows the registers' and its
    width is the read's, floating when a floating operation uses it, an integer otherwise; the stack parameters come back,
    positions nothing reads before one that is read as integers. Anything else there (an address of it that leaves, a
    place that is no word of its own, readings of one place as an integer and as a floating value) is refused
    (STACK_ARGUMENTS). The address of a home slot leaving the function's own reads and writes is how a variable argument
    list is walked (VARIADIC) when every position from that slot on has its entry value spilled to its own home slot, as
    `va_start` needs; any other home slot whose address leaves is a local the compiler placed there. Locals in memory
    change no parameter. The compiler may keep something else in an argument's place once it has read it: where the
    readings of a place disagree, the one that sees what the caller left there tells what the argument is."""
    first = abi.word + abi.home
    d = {v: o for v, (_b, o) in fn.defining().items()}
    params = {v: n for n, v in fn.params}
    uses: dict[int, list[Op | Phi | Term]] = {}
    for b in fn.blocks:
        for x in (*b.phis, *b.ops, b.term):
            for a in ([a for _k, a in x.args] if isinstance(x, Phi) else x.args):
                if isinstance(a, int):
                    uses.setdefault(a, []).append(x)
    home: set[int] = set()
    root: dict[int, int] = {}                    # a home-space address -> the offset of the home slot it was taken of
    stack: dict[int, Slot] = {}
    reused: dict[int, Slot] = {}                 # a position whose place holds something else later -> the argument

    def read(o: Op) -> Slot:
        w = fn.width(o.defs[0])
        floating = any(isinstance(u, Op) and u.kind in FLOATING_OPS for u in uses.get(o.defs[0], ()))
        if w not in (8, 16, 32, 64) or floating and w not in (32, 64):
            raise NotReconstructed("STACK_ARGUMENTS")
        return Slot(FLOAT if floating else INT, w)

    def given(k: int) -> Slot:
        place = ("frame", first + (k - len(conv.slots)) * abi.word)
        found = {read(o) for _b, o in fn.ops() if o.kind == "load" and mem.resolve(o.args[0], d.get, params) == place and _read_as_given(fn, d, params, o)}
        if len(found) != 1:
            raise NotReconstructed("STACK_ARGUMENTS")
        return found.pop()

    for _b, o in fn.ops():
        if o.kind == FRAME:
            off = int(o.attr("off"))  # type: ignore[call-overload]
            if abi.word <= off < first:
                home.add(o.defs[0])
                root[o.defs[0]] = off
            elif off >= first:
                try:
                    _fixed_places_only(o.defs[0], uses)
                except NotReconstructed:
                    if (off - first) % abi.word == 0 and _touched(fn, d, params, off, off + abi.word):
                        stack.setdefault(len(conv.slots) + (off - first) // abi.word, Slot(INT, 64))
                        continue                 # a parameter whose address is taken
                    if off != first or len(conv.slots) - 1 not in _spilled(fn, conv, abi, d, params) or any(o.kind in ("load", "store") and (p := mem.resolve(o.args[0], d.get, params)) is not None
                                           and p[0] == "frame" and p[1] >= first for _b, o in fn.ops()):
                        raise
                    # every register is a fixed parameter, the last kept in its home slot, as `va_start` of it needs, and
                    # the list of the others starts at the first stack argument
                    raise Variadic(len(conv.slots)) from None
        elif o.kind in ("load", "store") and o.args:
            at = mem.resolve(o.args[0], d.get, params)
            if at is None or at[0] != "frame" or at[1] < first:
                continue
            k = len(conv.slots) + (at[1] - first) // abi.word
            if k in reused:
                continue
            if (at[1] - first) % abi.word:
                reused[k] = given(k)
                continue
            if o.kind == "store":
                stack.setdefault(k, Slot(INT, 64))
                continue
            slot = read(o)
            if k in stack and stack[k].kind != slot.kind:
                reused[k] = given(k)
                continue
            stack[k] = Slot(slot.kind, max(slot.width, stack[k].width)) if k in stack else slot
    spilled: set[int] | None = None
    work = list(home)
    while work:      # values computed from a home-space address by a fixed offset are home-space addresses too
        v = work.pop()
        for b in fn.blocks:
            for x in (*b.phis, *b.ops, b.term):
                args = [a for _k, a in x.args] if isinstance(x, Phi) else list(x.args)
                if v not in args:
                    continue
                if isinstance(x, Op) and x.kind in ("load", "store") and x.args[0] == v and v not in args[1:]:
                    continue
                if isinstance(x, Op) and (x.kind == "add" and any(isinstance(a, Const) for a in x.args) or x.kind == "sub" and isinstance(x.args[1], Const) and x.args[0] == v):
                    if x.defs[0] not in home:
                        home.add(x.defs[0])
                        root[x.defs[0]] = root[v]
                        work.append(x.defs[0])
                    continue
                at = mem.resolve(v, d.get, params)
                if at is None or at[0] != "frame":
                    raise NotReconstructed("VARIADIC")
                if spilled is None:
                    spilled = _spilled(fn, conv, abi, d, params)
                # the slot the list starts at is the one whose address was taken (`va_start`), not where a walk of it has
                # moved that address to since (a loop of `va_arg` steps it back a word before its first read)
                k = max(0, -(-(root[v] - abi.word) // abi.word))
                if all(j in spilled for j in range(k, len(conv.slots))):
                    raise Variadic(k)
    stack |= reused
    top = max(stack, default=len(conv.slots) - 1)
    return tuple(stack.get(k, Slot(INT, 64)) for k in range(len(conv.slots), top + 1))


def _touched(fn: Fn, d: dict, params: dict, lo: int, hi: int) -> bool:
    """Whether the function reads or writes there itself."""
    for _b, o in fn.ops():
        p = mem.resolve(o.args[0], d.get, params) if o.kind in ("load", "store") else None
        if p is not None and p[0] == "frame" and lo <= p[1] < hi:
            return True
    return False


def _fixed_places_only(v: int, uses: dict) -> None:
    """A stack argument's address is used only to read or write at a fixed place (by a fixed offset from it), never kept,
    handed on or indexed: else the arguments past it cannot be told (STACK_ARGUMENTS)."""
    work, seen = [v], {v}
    while work:
        x = work.pop()
        for u in uses.get(x, ()):
            if isinstance(u, Op) and u.kind in ("load", "store") and u.args[0] == x and x not in u.args[1:]:
                continue
            if isinstance(u, Op) and u.kind in ("add", "sub") and u.args[0] == x and isinstance(u.args[1], Const):
                if u.defs[0] not in seen:
                    seen.add(u.defs[0])
                    work.append(u.defs[0])
                continue
            raise NotReconstructed("STACK_ARGUMENTS")


def _short(fn: Fn, unset: set[int]) -> tuple[tuple[tuple[int, ...], int], ...]:
    out = []
    for _b, o in fn.ops():
        if o.kind == "call" and isinstance(o.args[0], Const) and o.args[-1] in unset:
            n = len(o.args) - 1
            while n and o.args[n] in unset:
                n -= 1
            out.append((o.at, n))
    return tuple(out)


def lower(fn: Fn, conv: Convention, abi, callee: CalleeOf, result: Slot | None,
          signature_only: bool = False) -> tuple[Fn, tuple[Slot, ...]]:
    """(the function at source level, its parameters), or NotReconstructed. With `signature_only`, only the parameters are
    wanted (D-070): what the source would still have to spell (a local in memory, a read of the machine's environment, a
    value wider than a register inside the body) does not stop them, while anything that leaves them unsure does."""
    env = _environment(fn, conv, abi) if signature_only else set()
    held = _held_for_handlers(fn, conv) if UNCAUGHT in fn.assumptions else {}
    if not signature_only:
        fn = dp.unordered(dp.divisions(dp.traps(fn)))
    fn = _tidy(expose(fn, conv, callee, result, signature_only), abi)
    taken: tuple[Slot, ...] = ()
    if not signature_only:
        try:
            taken = _frame_for_signature(fn, conv, abi)
        except Variadic:
            raise NotReconstructed("LOCAL_IN_MEMORY") from None        # its own argument list, walked in memory
        fn = _tidy(fr.settle(_tidy(fr.pairs(_tidy(fr.halves(fr.overflows(fn)), abi)), abi), conv, abi, taken), abi)
    for _ in range(ROUND):
        before = fn.blocks
        fn = _tidy(_cleaned(narrow(fn)), abi)
        if fn.blocks == before:
            break
    fn, slots = parameters(fn, conv, taken)
    for _ in range(ROUND):
        before = fn.blocks
        fn = _tidy(_cleaned(narrow(fn)), abi)
        if fn.blocks == before:
            break
    unset = [o for _b, o in fn.ops() if o.kind == "undef" and o.defs[0] not in env]
    if unset:
        raise Unset("READS_A_LOCATION_NOBODY_SET", frozenset(o.at for o in unset if o.at), _short(fn, {o.defs[0] for o in unset}))
    if signature_only:
        slots = _with_held(slots, held)
        try:
            stack = _frame_for_signature(fn, conv, abi)
        except Variadic as e:
            e.slots = (*slots, *(Slot(INT, 64) for _k in range(len(slots), e.fixed)))[:e.fixed]
            raise
        if stack:
            slots = (*slots, *(Slot(INT, 64) for _k in range(len(slots), len(conv.slots))), *stack)
        return fn, slots
    if any(o.kind == FRAME and not o.attr("size") for _b, o in fn.ops()):
        raise NotReconstructed("LOCAL_IN_MEMORY")
    reach = set(graph.reverse_postorder(fn.succ, 0))
    if any(isinstance(fn.types[v], int) and fn.width(v) > 64 for b in fn.blocks if b.id in reach for x in (*b.phis, *b.ops) for v in ((x.id,) if isinstance(x, Phi) else x.defs) if isinstance(fn.types.get(v), int)):
        raise NotReconstructed("VECTOR_VALUE")
    return fn, slots


__all__ = ["Unset", "Variadic", "expose", "lower", "narrow", "parameters"]
