# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a function's normal form shows of the calls it makes: the functions it calls, and per call site the argument
locations the caller sets and the results it reads; for a call through a value, the signature the site shows.

These are read off one normal form and nothing else, so they are filed beside normal forms, under the code that makes
normal forms and this module (`recon.core.knowledge.SITE_ROOTS`): a change here reads them again without making the
normal forms again.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Callable

from recon.core.analysis import graph
from recon.core.inference import signature as sg
from recon.core.inference.shapes import INT, Convention, Signature, Slot, outgoing
from recon.core.ir.model import QUESTIONS, Arg, Const, Fn, Op, Phi


def direct_callees(fn: Fn, held: Callable[[int], int | None] | None = None) -> tuple[int, ...]:
    """The addresses a normal form calls or jumps to as a call, in order of first appearance. With `held(address)`, the
    function whose address read-only memory at `address` holds (or None), a call through a value read from such memory
    calls that function too (D-073)."""
    out: dict[int, None] = {}
    d = {v: o for v, (_b, o) in fn.defining().items()} if held is not None else {}
    for b in fn.blocks:
        for o in (*b.ops, b.term):
            if o.kind in ("call", "tail") and o.args and isinstance(o.args[0], Const):
                if o.args[0].value not in QUESTIONS:
                    out.setdefault(o.args[0].value, None)
            elif held is not None and o.kind in ("call", "tail") and o.args:
                t = held_target(d, o.args[0], held)
                if t is not None:
                    out.setdefault(t, None)
    return tuple(out)


def held_target(d: dict, v: Arg, held: Callable[[int], int | None]) -> int | None:
    """The function a call through `v` reaches when `v` is read from read-only memory that holds a function's address."""
    o = d.get(v) if isinstance(v, int) else None
    if isinstance(o, Op) and o.kind == "load" and o.args and isinstance(o.args[0], Const):
        return held(o.args[0].value)
    return None


def computed_width(fn: Fn, d: dict, v: Arg) -> int:
    """The width a value was computed in (a 32-bit write zero-extends to the whole register)."""
    o = d.get(v) if isinstance(v, int) else None
    if isinstance(o, Op) and o.kind == "zext":
        return computed_width(fn, d, o.args[0])
    if isinstance(o, Op) and fn.width(v) > 8 and _byte_given(fn, d, o):
        return 8
    return v.width if isinstance(v, Const) else fn.width(v)


def _byte_given(fn: Fn, d: dict, o: Op) -> bool:
    """Whether the operation gives a register's low byte and leaves what was above it (`mov dl, 62`)."""
    w = fn.width(o.defs[0])
    if o.kind == "or":
        for x, y in (o.args, o.args[::-1]):
            if isinstance(d.get(x), Op) and _byte_given(fn, d, d[x]) and (y.value < 256 if isinstance(y, Const) else computed_width(fn, d, y) <= 8):
                return True
    return o.kind == "and" and o.args[1] == Const((1 << w) - 256, w)


def byte_over_rest(fn: Fn, conv: Convention, d: dict, v: Arg) -> Arg | None:
    """The low byte of `v` (as wide as `v`, nothing above the byte) when that is all the function sets of it, the rest being
    what an earlier call left there (`mov dl, 48` before a call of `memset`, which reads no more); else None."""
    o = d.get(v) if isinstance(v, int) else None
    if not isinstance(o, Op) or o.kind != "or" or not _byte_given(fn, d, o):
        return None
    rest, byte = next((x, y) for x, y in (o.args, o.args[::-1]) if isinstance(d.get(x), Op) and _byte_given(fn, d, d[x]))
    return byte if _left_by_calls(conv, d, d[rest].args[0]) else None


def _left_by_calls(conv: Convention, d: dict, v: Arg) -> bool:
    """Whether the value is, on every way, what some call left in a location no result goes to."""
    todo, seen = [v], set()
    while todo:
        x = todo.pop()
        if x in seen:
            continue
        seen.add(x)
        p = d.get(x) if isinstance(x, int) else None
        if isinstance(p, Phi):
            todo += [a for _k, a in p.args]
        elif not isinstance(p, Op) or p.kind != "call" or dict(zip(p.defs, p.attr("defs") or ())).get(x) in (None, conv.result_int, conv.result_float):  # type: ignore[call-overload]
            return False
    return True


def caller_set(fn: Fn, conv: Convention, d: dict) -> Callable[[Arg, str], bool]:
    """Whether a value in an argument location at a call site is one the caller put there of its own: a constant, or a
    value it computed, or an entry value it moved here from another location. Not an entry value it merely passes on, not an undefined one, and not what an earlier call left: the
    convention lets a callee leave anything in the volatile locations other than its result, so a caller never means them
    as arguments, though every call's normal form lists every argument location with whatever it holds. An earlier call's
    result is the caller's when the caller moved it; left where the call put it (the floating result is also the first
    floating argument location) it is not told apart from what any call leaves there, and is not counted. A merge is the
    caller's own when one of its values is (the least fixed point, so a loop of merges of nothing set is not), and none of
    its values, directly or through other merges, is what a call left in a location it may change, or nothing set."""
    params = {v: n for n, v in fn.params}
    results = (conv.result_int, conv.result_float)
    left: set[int] = set()
    placed: dict[int, str] = {}                   # an earlier call's result -> where the call left it
    for b in fn.blocks:
        for o in (*b.ops, b.term):
            if o.kind == "call":
                for n, v in zip(o.attr("defs") or (), o.defs):  # type: ignore[call-overload]
                    if n in results:
                        placed[v] = n
                    else:
                        left.add(v)
    own: set[int] = set()
    users: dict[int, list[int]] = {}
    for v, o in d.items():
        if isinstance(o, Op):
            if v not in params and v not in left and o.kind != "undef":
                own.add(v)
        elif o is not None:                       # a merge
            for _k, a in o.args:
                if isinstance(a, Const):
                    own.add(v)
                elif isinstance(a, int):
                    users.setdefault(a, []).append(v)
    work = list(own)
    while work:
        for u in users.get(work.pop(), ()):
            if u not in own:
                own.add(u)
                work.append(u)
    # a merge one of whose values is what a call left in a location it may change, or nothing set, holds that on the path
    # it comes from: no caller means it as an argument there, whatever it set on the others (D-073)
    tainted = {v for v in left} | {v for v, o in d.items() if isinstance(o, Op) and o.kind == "undef"}
    work = list(tainted)
    while work:
        for u in users.get(work.pop(), ()):
            if u not in tainted:
                tainted.add(u)
                work.append(u)
    own -= {v for v in tainted if v in d and d[v] is not None and not isinstance(d[v], Op)}
    # a merge of what calls left in one result location with nothing the caller set is left there too (D-069)
    merges = {v: [a for _k, a in o.args] for v, o in d.items() if o is not None and not isinstance(o, Op)}
    changed = True
    while changed:
        changed = False
        for v, args in merges.items():
            if v in placed:
                continue
            locs = {placed[a] for a in args if isinstance(a, int) and a in placed}
            if len(locs) == 1 and all(isinstance(a, int) and (a in placed or a not in own or a == v) for a in args):
                placed[v] = locs.pop()
                changed = True

    def set_here(v: Arg, at: str) -> bool:
        if isinstance(v, Const):
            return True
        return params[v] != at if v in params else v in own and placed.get(v) != at
    return set_here


def call_sites(fn: Fn, conv: Convention) -> dict[str, list[dict]]:
    """What a caller's normal form shows of each call it makes (tails are left out: what they pass is the caller's own).

    Per call: `set`, the argument locations the caller puts a value of its own in, with the value's width; `reads`, the
    result locations whose value it really uses after the call (`really_used`), with the width. A location it merely passes on from its own entry is
    not set: it may be an argument of the caller that the callee ignores."""
    d = {v: o for v, (_b, o) in fn.defining().items()}
    own = caller_set(fn, conv, d)
    used = really_used(fn, own)
    out: dict[str, list[dict]] = {}
    for b in fn.blocks:
        for o in b.ops:
            if o.kind != "call" or not o.args or not isinstance(o.args[0], Const):
                continue
            put = []
            for n, v in zip(o.attr("args") or (), o.args[1:]):  # type: ignore[call-overload]
                if isinstance(v, Const):
                    put.append([n, 64])
                elif own(v, n):
                    put.append([n, computed_width(fn, d, v)])
            reads = [[n, fn.width(v)] for n, v in zip(o.attr("defs") or (), o.defs)  # type: ignore[call-overload]
                     if n in (conv.result_int, conv.result_float) and v in used]
            out.setdefault(str(o.args[0].value), []).append({"set": sorted(put), "reads": sorted(reads)})
    return out


def _int_slot(w: int) -> Slot:
    return Slot(INT, next(x for x in (64, 32, 16, 8) if w >= x) if w >= 8 else 64)


def _float_slot(w: int) -> Slot:
    return Slot(sg.FLOAT, 32 if w == 32 else 64)


def really_used(fn: Fn, own: Callable[[Arg, str], bool]) -> set[int]:
    """The values something really uses (D-069): an operation that computes with it or calls through it, a branch on it,
    an argument the caller puts there of its own (`caller_set`), or a merge whose value is really used (the least fixed
    point). Not a merge nothing really uses: every location's value meets the others' at a merge, used or not. Not an
    argument location a later call lists with whatever it holds. Not a return: a value that only reaches one may merely
    have been left there."""
    out: set[int] = set()
    merged_from: dict[int, list[int]] = {}
    for b in fn.blocks:
        for o in (*b.ops, b.term):
            if o.kind == "return":
                continue
            names = o.attr("args") or () if o.kind in ("call", "tail") else ()
            for k, a in enumerate(o.args):
                if not isinstance(a, int):
                    continue
                if o.kind in ("call", "tail") and k > 0:
                    if k - 1 < len(names) and own(a, names[k - 1]):  # type: ignore[arg-type]
                        out.add(a)
                else:
                    out.add(a)
        for p in b.phis:
            merged_from[p.id] = [a for _k, a in p.args if isinstance(a, int)]
    work = [v for v in out if v in merged_from]
    while work:
        for a in merged_from[work.pop()]:
            if a not in out:
                out.add(a)
                if a in merged_from:
                    work.append(a)
    return out


def _path(d: dict, a: Arg, depth: int = 16) -> object:
    """How a value is come by from what the function is given: equal for two reads of one place, whatever was written between."""
    o = d.get(a) if isinstance(a, int) else None
    if not isinstance(o, Op) or not (o.pure or o.kind == "load") or not depth:
        return a
    return (o.kind, *(_path(d, x, depth - 1) for x in o.args))


def _through_merges(d: dict, values) -> set:
    """The values, and every value that comes to one of them through merges."""
    out = {a for a in values if isinstance(a, int)}
    work = [v for v in out if isinstance(d.get(v), Phi)]
    while work:
        for _k, a in d[work.pop()].args:
            if isinstance(a, int) and a not in out:
                out.add(a)
                if isinstance(d.get(a), Phi):
                    work.append(a)
    return out


def _spare(conv: Convention, have: dict[str, Arg], came: dict[Arg, str], last: int) -> bool:
    """Whether the last argument location only holds a copy of a value the function was given in a location that has since
    been put to another use, when an earlier argument is that value already: the copy it worked with, or what let two
    arguments change places (`b->f(a)` in a function of (a, b))."""
    before = [i_loc for i_loc, _f in conv.slots[:last]]
    v = have.get(conv.slots[last][0])
    home = came.get(v)  # type: ignore[arg-type]
    return home in before and have.get(home) != v and any(have.get(n) == v for n in before)


def indirect_signatures(fn: Fn, conv: Convention, tails: bool = False, returned: Slot | None = None) -> dict[int, Signature]:
    """For each value a call jumps through (a virtual call, a function pointer), what the call site shows of its signature:
    arguments up to the last location the caller sets with a value of its own (one it merely passes on below that counts
    too, but not what an earlier call left: the arguments stop before that), and a result where the caller reads one. For the signature of the function that makes the call; the call itself
    is still written only when its target is known.

    A tail jump through a value shows nothing: what it passes on is whatever the function was given, and its result is the
    function's own, which no use at the site reads. It has no reading here, so that the function's signature stays unknown
    rather than being read as taking nothing and returning nothing (D-051).

    With `tails`, a tail jump through a value that passes arguments the function set of its own (a callback it hands its
    last work to, `return g->warnf(g->ud, msg, 1)`) does have a reading: those arguments, and no result of its own, the
    function's being the callee's (what writes the jump gives it the result the function is written with).

    With `returned`, the result the function is written with: a call whose value in that location goes on to the return
    returns it too (`return p->f()`), though nothing in the function computes with it."""
    d = {v: o for v, (_b, o) in fn.defining().items()}
    own = caller_set(fn, conv, d)
    used = really_used(fn, own)
    given = {v for _n, v in fn.params}
    came = {v: n for n, v in fn.params}
    uses: dict[Arg, int] = {}
    for b in fn.blocks:
        for a in (a for o in (*b.ops, b.term) for a in o.args):
            uses[a] = uses.get(a, 0) + 1
    written = Written(fn, d)
    #: used by an operation or a branch, not only met by others at a merge
    direct = {a for b in fn.blocks for o in (*b.ops, *((b.term,) if b.term.kind == "branch" else ())) if o.kind != "call" for a in o.args}

    #: what such a use reaches through merges: the results of calls that meet before the value is computed with
    computed = _through_merges(d, direct)
    #: what a return hands back
    handed_back = _through_merges(d, (a for b in fn.blocks if b.term.kind == "return" for a in b.term.args))

    def width(v: Arg) -> int:
        return computed_width(fn, d, v)

    def used_elsewhere(v: Arg) -> bool:
        """Whether an operation or a branch uses the value, or what it was widened from."""
        o = d.get(v)
        return v in direct or isinstance(o, Op) and o.kind in ("zext", "sext") and uses.get(o.args[0], 0) > 1

    def idle(have: dict[str, Arg], last: int) -> bool:
        """Whether the last argument location holds, on some path, only what the function found there itself and has no
        use for, and on every other what that path had another use for: left over from its work. A value made for the
        call alone (`f(p, n)` with n set to 9 on one path) is an argument."""
        i_loc, f_loc = conv.slots[last]
        if f_loc in have and own(have[f_loc], f_loc):
            return False
        seen: set[Arg] = set()
        todo = [have.get(i_loc)]
        while todo:
            v = todo.pop()
            if v is None or v in seen:
                continue
            seen.add(v)
            if isinstance(d.get(v), Phi):
                todo += [a for _k, a in d[v].args]  # type: ignore[union-attr]
        ends = {v for v in seen if not isinstance(d.get(v), Phi)}
        found = {v for v in ends if came.get(v) == i_loc and v not in direct}
        return bool(found) and len(ends) > 1 and all(used_elsewhere(v) for v in ends - found)

    out: dict[int, Signature] = {}
    most: dict[int, int] = {}                # how many arguments the call may take
    silent: list[int] = []                   # tail jumps that show nothing themselves
    for b in fn.blocks:
        for o in (*b.ops, b.term):
            if o.kind not in ("call", *(("tail",) if tails else ())) or not o.args or not isinstance(o.args[0], int) or o.args[0] in out:
                continue
            have = dict(zip(o.attr("args") or (), o.args[1:]))  # type: ignore[call-overload]
            # a location that holds the pointer called through is where the compiler kept it, not an argument
            have = {n: v for n, v in have.items() if v != o.args[0]}
            last = max((k for k, (i_loc, f_loc) in enumerate(conv.slots) if (i_loc in have and own(have[i_loc], i_loc)) or (f_loc in have and own(have[f_loc], f_loc))), default=-1)
            # below the last, a position that holds neither a value of the caller's own nor one it was given (what an
            # earlier call left there) is no argument, and none after it is: a call that passes one sets it
            for k, (i_loc, f_loc) in enumerate(conv.slots[: last + 1]):
                if not any(n in have and (own(have[n], n) or have[n] in given) for n in (i_loc, f_loc)):
                    last = k - 1
                    break
            while last > 0 and (_spare(conv, have, came, last) or idle(have, last)):
                last -= 1
            slots = []
            for i_loc, f_loc in conv.slots[: last + 1]:
                # the first floating location is also where results are left: with what was given (an object handed on)
                # still in the first integer one, that is the argument
                handed = f_loc == conv.result_float and have.get(i_loc) in given
                if i_loc in have and own(have[i_loc], i_loc):
                    slots.append(_int_slot(width(have[i_loc])))
                elif f_loc in have and own(have[f_loc], f_loc) and not handed:
                    slots.append(_float_slot(width(have[f_loc])))
                else:
                    slots.append(Slot(INT, 64))      # passed on from the caller's own entry
            if len(slots) == len(conv.slots) and o.kind == "call":
                slots += stacked(fn, conv, o, written)
            if o.kind == "tail" and last < 0:
                silent.append(o.args[0])             # passes on only what it was given: no reading of its own (above)
                continue
            result = None
            back = dict(zip(o.attr("defs") or (), o.defs)) if o.kind == "call" else {}  # type: ignore[call-overload]
            whole = back.get(conv.result_int) in computed and back.get(conv.result_float) not in computed
            if conv.result_float in back and back[conv.result_float] in used and not whole:
                result = _float_slot(fn.width(back[conv.result_float]))
            elif conv.result_int in back and back[conv.result_int] in used:
                result = _int_slot(fn.width(back[conv.result_int]))
            elif returned is not None and back.get(conv.result(returned.kind)) in handed_back:
                result = returned
            out[o.args[0]] = Signature(tuple(slots), result, (("indirect", "SITE"),))
            # it may take more than it shows: what the function was given and leaves in place may be handed on
            n = len(slots)
            while n < len(conv.slots) and came.get(have.get(conv.slots[n][0])) == conv.slots[n][0]:  # type: ignore[arg-type]
                n += 1
            most[o.args[0]] = n
    # calls through one entry of one table take the same arguments: what one shows and another cannot take is left over
    fewest: dict[object, int] = {}
    entry = {v: _path(d, v) for v in out}
    for v in out:
        fewest[entry[v]] = min(most[v], fewest.get(entry[v], most[v]))
    read = {v: Signature(s.params[:fewest[entry[v]]], s.result, s.evidence) for v, s in out.items()}
    # and a jump that shows nothing takes what the calls through its entry do
    shown = {entry[v]: s for v, s in read.items()}
    return read | {v: replace(shown[at], result=None) for v in silent if (at := _path(d, v)) in shown}




#: the evidence of a signature read from one function's calls alone, its own code being none the engine can read
SHOWN = ("callee", "SITE")


def shown_signature(fn: Fn, conv: Convention, at: int) -> Signature | None:
    """What the calls `fn` makes of the function at `at` show of its signature, each read as a call through a value is; None
    when they show nothing, or when one sets no argument and leaves in the first place what `fn` itself was given: that may
    be handed on, and nothing here says whether it is. Of several calls, the one that sets the fewest arguments says how
    many there are."""
    first = {v for n, v in fn.params if n in conv.slots[0]}
    top = max(fn.types, default=-1) + 1
    types = dict(fn.types)
    calls: dict[int, tuple[Arg, ...]] = {}       # a value of its own for each call's target -> what its argument places hold

    def one(o):
        if o.kind not in ("call", "tail") or not o.args or o.args[0] != Const(at, 64):
            return o
        v = top + len(calls)
        calls[v], types[v] = o.args[1:1 + len(o.attr("args") or ())], 64
        return replace(o, args=(v, *o.args[1:]))
    blocks = tuple(replace(b, ops=tuple(map(one, b.ops)), term=one(b.term)) for b in fn.blocks)
    through = indirect_signatures(replace(fn, blocks=blocks, types=types), conv, tails=True)
    found = [through[v] for v in calls if v in through]
    if not found or any(v in through and not through[v].params and first & set(places) for v, places in calls.items()):
        return None
    n = min(len(s.params) for s in found)
    params = tuple(max((s.params[k] for s in found), key=lambda p: p.width) for k in range(n))
    return Signature(params, next((s.result for s in found if s.result is not None), None), (SHOWN,))


#: the evidence a declaration of a variadic function carries: its parameters are the fixed ones
VARIADIC = ("variadic", "declared")


def is_variadic(s: Signature | None) -> bool:
    return s is not None and VARIADIC in s.evidence


class Written:
    """For each call of a function, the places of the frame written on every way to it since the call before, each with a
    value written there (of one width on every way). A place the function reads itself is a variable of its own: it counts
    only when written in the call's block. Found for all the calls at once, when the first is asked about."""

    def __init__(self, fn: Fn, d: dict) -> None:
        self.fn, self.d = fn, d
        self._at: dict[int, dict[int, Arg]] | None = None        # by the identity of the call

    def before(self, call: Op) -> dict[int, Arg]:
        if self._at is None:
            self._at = self._find()
        return self._at.get(id(call), {})

    def _place(self, x: Op) -> int | None:
        at = self.d.get(x.args[0]) if isinstance(x.args[0], int) else None
        return int(at.attr("off")) if isinstance(at, Op) and at.kind == "frame" else None  # type: ignore[call-overload]

    def _after(self, x: Op, now: dict[int, Arg]) -> dict[int, Arg]:
        if x.kind == "call":
            return {}
        k = self._place(x) if x.kind == "store" else None
        return now if k is None else {**now, k: x.args[1]}

    def _find(self) -> dict[int, dict[int, Arg]]:
        fn = self.fn
        preds, order = fn.preds(), graph.reverse_postorder(fn.succ, 0)
        ends: dict[int, dict[int, Arg]] = {}      # a block not yet reached takes nothing away

        def width(v: Arg) -> int:
            return v.width if isinstance(v, Const) else fn.width(v)

        def start(b: int) -> dict[int, Arg]:
            known = [ends[p] for p in sorted(preds[b]) if p in ends]
            if b == 0 or not known:
                return {}
            return {k: v for k, v in known[0].items() if all(k in x and width(x[k]) == width(v) for x in known[1:])}

        # a block matters by its last call and the writes of the frame after it
        tail: dict[int, tuple[bool, dict[int, Arg]]] = {}
        for b in order:
            now: dict[int, Arg] = {}
            for x in fn.blocks[b].ops:
                now = self._after(x, now)
            tail[b] = any(x.kind == "call" for x in fn.blocks[b].ops), now
        changed = True
        while changed:
            changed = False
            for b in order:
                calls, last = tail[b]
                end = last if calls else {**start(b), **last}
                if b not in ends or ends[b].keys() != end.keys():
                    ends[b], changed = end, True
        read = {self._place(x) for b in fn.blocks for x in b.ops if x.kind == "load"}
        out: dict[int, dict[int, Arg]] = {}
        for b in order:
            now, here = start(b), {}
            for x in fn.blocks[b].ops:
                if x.kind == "call":
                    out[id(x)] = {k: v for k, v in now.items() if k in here or k not in read}
                now, here = self._after(x, now), self._after(x, here)
        return out


def stacked(fn: Fn, conv: Convention, o: Op, written: Written) -> list[Slot]:
    """What a call whose signature its site alone shows passes on the stack: the run of argument words from the first past
    the registers that is written on every way to the call since the call before it. (A write no call is found to read is
    refused where the frame is read, `locals.settle`: a call is never written short.)"""
    sp = o.attr("sp")
    if not isinstance(sp, int):
        return []
    d = written.d                                # what defines each value
    places = written.before(o)
    out: list[Slot] = []
    while (v := places.get(outgoing(conv, sp, len(conv.slots) + len(out)))) is not None:
        w = v.width if isinstance(v, Const) else fn.width(v)
        x = d.get(v) if isinstance(v, int) else None
        while isinstance(x, Op) and x.kind == "trunc" and isinstance(x.args[0], int):
            x = d.get(x.args[0])
        if w not in (8, 16, 32, 64):
            break
        floating = w in (32, 64) and isinstance(x, Op) and x.kind in ("fadd", "fsub", "fmul", "fdiv", "fcvt", "sitof", "fsqrt")
        out.append(Slot(sg.FLOAT if floating else INT, w))
    return out


def variadic_site(fn: Fn, conv: Convention, o: Op, s: Signature, d: dict, own: Callable[[Arg, str], bool], written: Written) -> Signature:
    """What one call of a variadic function passes: its fixed parameters, then each later argument location the caller sets
    with a value of its own, up to the last. The convention passes every variadic argument in its integer location (a
    floating one in both), so an argument is where the integer location is set; it is floating where the floating location
    is set too and the integer one holds its bits. When every register is used, those on the stack follow (`stacked`)."""
    have = dict(zip(o.attr("args") or (), o.args[1:]))  # type: ignore[call-overload]
    n = len(s.params)
    last = max((k for k, (i_loc, _f) in enumerate(conv.slots) if k >= n and i_loc in have and own(have[i_loc], i_loc)), default=n - 1)
    # a position that holds neither a value of the caller's own nor one it was given (what an earlier call left there) is
    # no argument, and none after it is: a call that passes one sets it
    given = {x for _n, x in fn.params}
    last = next((k - 1 for k in range(n, last + 1) if (v := have.get(conv.slots[k][0])) is None or not own(v, conv.slots[k][0]) and v not in given), last)
    slots = list(s.params)
    for k in range(n, last + 1):
        i_loc, f_loc = conv.slots[k]
        v = have.get(i_loc)
        if v is None or not own(v, i_loc):
            slots.append(Slot(INT, 64))
            continue
        f = have.get(f_loc)
        x = d.get(v)
        if f is not None and own(f, f_loc) and isinstance(x, Op) and f in x.args:
            slots.append(Slot(sg.FLOAT, 64))
        else:
            slots.append(_int_slot(computed_width(fn, d, v)))
    if len(slots) == len(conv.slots):
        slots += stacked(fn, conv, o, written)
    return Signature(tuple(slots), s.result, (*s.evidence, ("variadic", "SITE")))

__all__ = ["VARIADIC", "Written", "outgoing", "stacked", "call_sites", "caller_set", "computed_width", "direct_callees", "held_target", "indirect_signatures", "is_variadic",
           "really_used", "variadic_site"]
