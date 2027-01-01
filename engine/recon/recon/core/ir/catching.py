# SPDX-License-Identifier: AGPL-3.0-or-later
"""A `catch (...)` that cleans up and throws again, as part of the function's own graph.

An exception leaves a call in the middle: nothing of the function runs after it but the handler. Said with what the IR
has: right before each call the try block covers, a question with an answer nobody knows (a call of `CAUGHT`, which
stands for no function), and where the answer is yes, the handler's code, which ends the function. So whatever reads,
transforms, structures or runs the function meets the way through the handler too, and nothing has to know of exceptions
but the emitter, which writes the question and its branch as `try` and `catch`.

The handler is a function of its own in the image, handed the frame of the one it belongs to: its reads of that frame are
reads of this one's, and what it was handed in registers is nothing of its own.
"""
from __future__ import annotations

from dataclasses import replace

from recon.core.analysis.dataflow import Abi
from recon.core.ir.model import CAUGHT, FRAME, UNTHROWN, Arg, Block, Const, Fn, Op, Phi, Term

#: how many copies of the handler one function gets, one per call its try block covers
MAX_GUARDS = 24


class Uncatchable(ValueError):
    """The handler or what it covers is not of this shape."""


def splice(fn: Fn, handler: Fn, frame_at: str, base: int, guarded: frozenset[int], abi: Abi, widths: dict[str, int]) -> Fn:
    """`fn`, without memory tokens, with `handler` (the same, every exit of it a rethrow) entered where a call comes back to
    an address in `guarded`. `frame_at`: the location in which the handler is given the frame, whose `base` offset it is.
    With nothing guarded (the compiler found that no call in the try block throws) the handler is entered once, where the
    last thing it reads has been put in the frame: never, as the program runs, but it is what the source says."""
    if any(o.kind == FRAME for _b, o in handler.ops()):
        raise Uncatchable("the handler keeps something in a frame of its own")
    given = dict(handler.params)
    types = dict(fn.types)
    params = dict(fn.params)
    frames = {int(o.attr("off")): o.defs[0] for o in fn.blocks[0].ops if o.kind == FRAME}  # type: ignore[call-overload]

    def fresh(t) -> int:
        v = max(types, default=-1) + 1
        types[v] = t
        return v

    def frame(off: int) -> int:
        if off not in frames:
            frames[off] = fresh(8 * abi.word)
        return frames[off]

    def param(loc: str) -> int:
        if loc not in params:
            params[loc] = fresh(widths[loc])
        return params[loc]

    # the handler's addresses in this frame: what it was given, moved by a constant
    place: dict[int, int] = {given[frame_at]: base} if frame_at in given else {}
    for b in handler.blocks:
        for o in b.ops:
            x = next((a for a in o.args if a in place), None) if o.kind in ("add", "sub") else None
            k = next((a for a in o.args if isinstance(a, Const)), None)
            if x is not None and k is not None and (o.kind == "add" or o.args[0] == x):
                n = k.value - (1 << k.width) if k.value >> k.width - 1 else k.value
                place[o.defs[0]] = place[x] + (n if o.kind == "add" else -n)
    read = set()
    for _b, o in handler.ops():
        if o.kind == "load" and o.args[0] in place:
            read.add(place[o.args[0]])
        elif o.kind == "store" and o.args[0] in place:
            raise Uncatchable("the handler writes to the frame")

    def copy(first: int, sp: int) -> list[Block]:
        """The handler's blocks, numbered from `first`, entered with the stack pointer at `sp`."""
        new = {v: fresh(t) for v, t in handler.types.items() if v not in place and v not in given.values()}
        names = {v: n for n, v in handler.params}

        def arg(a: Arg, passed: bool = False) -> Arg:
            if not isinstance(a, int):
                return a
            if a in names and (passed or a not in place):
                return param(names[a])            # a register the handler never set: whatever was there
            return frame(place[a]) if a in place else new[a]
        out = []
        for b in handler.blocks:
            ops = []
            for o in b.ops:
                if o.defs and o.defs[0] in place:
                    continue
                args = tuple(arg(a, o.kind == "call" and k > 0) for k, a in enumerate(o.args))
                attrs = tuple(sorted({**dict(o.attrs), "state": -1, "sp": sp}.items())) if o.kind == "call" else o.attrs
                ops.append(Op(o.kind, tuple(new[v] for v in o.defs), args, attrs, (), o.at))
            phis = tuple(Phi(new[p.id], tuple((k + first, arg(a)) for k, a in p.args)) for p in b.phis)
            out.append(Block(first + b.id, b.start, phis, tuple(ops), replace(b.term, args=tuple(map(arg, b.term.args)), targets=tuple(t + first for t in b.term.targets))))
        return out

    def asks(o: Op) -> bool:
        return o.kind == "call" and bool(guarded & set(o.at))

    points: set[tuple[int, int]] = {(b.id, k) for b in fn.blocks for k, o in enumerate(b.ops) if asks(o)}
    if not guarded:
        offs = {v: off for off, v in frames.items()}
        kept = [(max(o.at, default=0), b.id, k + 1) for b in fn.blocks for k, o in enumerate(b.ops)
                if o.kind == "store" and offs.get(o.args[0]) in read]  # type: ignore[arg-type]
        if not kept:
            raise Uncatchable("nothing is kept for the handler")
        points = {max(kept)[1:]}
    if not points or len(points) > MAX_GUARDS:
        raise Uncatchable("no call, or too many, to guard")
    low = min((int(o.attr("sp")) for _b, o in fn.ops() if o.kind == "call"), default=0)  # type: ignore[call-overload]
    more: list[Block] = []
    heads: dict[int, Block] = {}
    last: dict[int, int] = {}                     # a block split -> the one that now ends as it did
    n = len(fn.blocks)
    names = tuple(sorted(abi.arguments))
    for b in fn.blocks:
        cuts = sorted(k for at, k in points if at == b.id)
        ids = [b.id]
        for i, k in enumerate((*cuts, None)):
            begin = cuts[i - 1] if i else 0
            ops = b.ops[begin:k]
            if k is None:
                done = Block(ids[-1], b.start if not i else -1, b.phis if not i else (), ops, b.term)
            else:
                o = b.ops[k] if k < len(b.ops) else None
                at = o.at if o is not None and o.kind == "call" else ops[-1].at
                sp = int(o.attr("sp")) if o is not None and o.kind == "call" else low  # type: ignore[call-overload]
                answer, yes = fresh(8 * abi.word), fresh(1)
                ask = Op("call", (answer,), (Const(CAUGHT if guarded else UNTHROWN, 8 * abi.word), *(param(x) for x in names)),
                         (("args", names), ("defs", (min(abi.results, key=lambda x: (widths[x], x)),)), ("sp", sp), ("state", -1)), (), at)
                copied = copy(n, sp)
                n += len(copied)
                rest = n
                n += 1
                more += copied
                done = Block(ids[-1], b.start if not i else -1, b.phis if not i else (), (*ops, ask, Op("trunc", (yes,), (answer,), (), (), at)),
                             Term("branch", (yes,), (copied[0].id, rest), (), (), at))
                ids.append(rest)
            if i:
                more.append(done)
            else:
                heads[b.id] = done
        last[b.id] = ids[-1]
    blocks = []
    for x in sorted((*heads.values(), *more), key=lambda x: x.id):
        phis = tuple(Phi(p.id, tuple(sorted((last[k], a) for k, a in p.args)), p.region) for p in x.phis) if x.id in heads else x.phis
        blocks.append(replace(x, phis=phis))
    b0 = blocks[0]
    frame_ops = tuple(Op(FRAME, (v,), (), (("off", off),)) for off, v in sorted(frames.items()))
    blocks[0] = replace(b0, ops=(*frame_ops, *(o for o in b0.ops if o.kind != FRAME)))
    return replace(fn, types=types, params=tuple(sorted(params.items())), blocks=tuple(blocks),
                   insns=tuple(sorted({*fn.insns, *handler.insns})), observations=tuple(sorted({*fn.observations, *handler.observations})),
                   assumptions=tuple(sorted({*fn.assumptions, *handler.assumptions})))


__all__ = ["MAX_GUARDS", "Uncatchable", "splice"]
