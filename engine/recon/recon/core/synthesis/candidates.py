# SPDX-License-Identifier: AGPL-3.0-or-later
"""From a function's normal form to candidates: the canonical one first, then the few alternatives that forms of C++ leave open.

A candidate is a choice for each open point. The canonical one takes the best-supported reading everywhere; an alternative
changes one point, or two. Each is checked by execution against the normal form, and only those that do the same are
candidates at all; equal trees are one candidate. No choice looks at the target's bytes.
"""
from __future__ import annotations

import hashlib
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from itertools import combinations
from typing import Callable, Iterable, Iterator

from recon.core import budget
from recon.core.analysis.dataflow import Abi
from recon.core.canonical import digest
from recon.core.emitter.cpp import Emitter, Unit
from recon.core.inference import lower as lw
from recon.core.inference import signature as sg
from recon.core.inference import types as ty
from recon.core.inference.dispatch import constants, switches
from recon.core.inference.locals import objects_of
from recon.core.inference.signature import INT, Convention, Evidence, NotReconstructed, Signature, Slot
from recon.core.inference.sites import SHOWN, call_sites, caller_set, computed_width, direct_callees, indirect_signatures, is_variadic, shown_signature  # noqa: F401
from recon.core.inference.whole import FN_CACHE, STATS, Program, _digest, _shape, ir_nodes, open_slot  # noqa: F401
from recon.core.ir import idioms
from recon.core.ir.build import UNCAUGHT
from recon.core.ir.model import HELD, Arg, Const, Fn, Op
from recon.core.ir.passes import byte_pair, split_pairs
from recon.core.knowledge import MISSING, wait_for
from recon.core.structuring import ast as A
from recon.core.structuring import cleaning
from recon.core.structuring import evaluate as ev
from recon.core.synthesis.thread import thread_locals
from recon.core.structuring.build import Builder
from recon.core.structuring.catching import inside, tried
from recon.core.structuring.cleaning import States, cleaned, objects
from recon.core.structuring.expanding import together
from recon.core.structuring.regions import Style, comparisons, structure
from recon.core.structuring.rotate import unrotate
from recon.core.synthesis.verdicts import Verdicts

#: compiler undo that the canonical form takes: the value has one natural reading
UNDO = frozenset({"unsigned-division", "signed-division", "unsigned-remainder", "signed-remainder", "multiplication",
                  "masked-value", "chosen-constant"})
MAX_UNDO = 64
#: what the calls that stand for an exception are handed: an object (`cleaning.held`)
HANDED = Signature((Slot(INT, 64),), None)
MAX_FLIPS = 4


@dataclass(frozen=True)
class Choice:
    """What a candidate decides. The default is the canonical form."""

    result: int = 0                              # which of the possible results
    style: Style = Style()
    unrotate: bool = True
    undo: bool = True
    read_again: bool = False
    keep_reads: bool = False
    name_calls: bool = False                     # a call's result among a call's arguments kept in a variable
    float_pairs: bool = False                    # eight bytes only copied, as two floating values
    byte_pairs: bool = False                     # a two-byte constant stored as two bytes
    plain: bool = False                          # what exceptions clean up left out
    flips: tuple[int, ...] = ()                  # open signs taken the other way, by position
    #: callees read another way: (the callee's place in the order of first call, which of its alternatives)
    callees: tuple[tuple[int, int], ...] = ()

    def changes(self) -> tuple[str, ...]:
        d = Choice()
        out = []
        if self.result != d.result:
            out.append(f"result:{self.result}")
        if self.style.split_returns != d.style.split_returns:
            out.append("shared-return")
        if self.style.select != d.style.select:
            out.append("select-as-if")
        if self.style.invert != d.style.invert:
            out.append("arms-exchanged")
        out += ["mirror:" + ("all" if k < 0 else str(k)) for k in self.style.mirror]
        if self.read_again:
            out.append("read-again")
        if self.keep_reads:
            out.append("reads-kept")
        if self.name_calls:
            out.append("calls-named")
        if self.float_pairs:
            out.append("float-pairs")
        if self.byte_pairs:
            out.append("byte-pairs")
        if self.plain:
            out.append("cleanups-left-out")
        if self.unrotate != d.unrotate:
            out.append("guarded-do-while")
        if self.undo != d.undo:
            out.append("no-arithmetic-undo")
        out += [f"sign:{k}" for k in self.flips]
        out += [f"callee:{i}:{j}" for i, j in self.callees]
        return tuple(out)


@dataclass(frozen=True)
class Candidate:
    choice: Choice
    unit: Unit
    body: A.Body
    digest: str
    verdict: ev.Verdict
    signature: Signature
    assumptions: tuple[str, ...]                 # the source's own
    function_assumptions: tuple[str, ...]        # those its normal form rests on
    history: tuple[str, ...]                     # the rules that led from the code to the source-level form
    #: the types the tree was made with (classes by number), for another form of the same tree
    types: ty.Types | None = field(default=None, compare=False, repr=False)


@dataclass
class Report:
    """What was tried: counts and codes only."""

    candidates: list[Candidate] = field(default_factory=list)
    tried: int = 0
    equal_trees: int = 0
    refused: dict[str, int] = field(default_factory=dict)
    disagreed: dict[str, int] = field(default_factory=dict)
    evidence: tuple[tuple[str, str], ...] = ()
    #: the budget that ran out before every choice was tried, or ""
    exhausted: str = ""
    #: trees execution rejected, kept only when asked (to measure the filter, never to compile in a search)
    rejected: list[Candidate] = field(default_factory=list)


def size_of(types: ty.Types) -> Callable[[ty.CType], int]:
    def size(t: ty.CType) -> int:
        if not isinstance(t, ty.Named):
            return t.width // 8
        lay = types.layout(t.number)
        if lay.size is not None:
            return lay.size
        end = max(m.offset + m.type.width // 8 for m in lay.members)
        align = max(m.type.width // 8 for m in lay.members)
        return -(-end // align) * align
    return size


def through_slots(fn: Fn, imported: Callable[[int], Signature | None]) -> Fn:
    """Calls and tail jumps through a value read from a slot of the import address table, as calls of the slot itself.

    `call [slot]` is how a declared import is called: the loader writes the function's address into the slot, so the value
    the call goes through names the import, not a pointer the program computed. With the slot as the target, the call is
    read with the import's declaration and written as a call of the import by name; the load is left without a use. A slot
    that declares nothing is left as it is (`imported` gives None)."""
    d = {v: o for v, (_b, o) in fn.defining().items()}

    def target(a: Arg) -> Arg:
        o = d.get(a) if isinstance(a, int) else None
        if isinstance(o, Op) and o.kind == "load" and o.args and isinstance(o.args[0], Const) and imported(o.args[0].value) is not None:
            return Const(o.args[0].value, o.args[0].width)
        return a

    blocks = []
    changed = False
    for b in fn.blocks:
        ops = tuple(replace(o, args=(target(o.args[0]), *o.args[1:])) if o.kind == "call" and o.args else o for o in b.ops)
        term = replace(b.term, args=(target(b.term.args[0]), *b.term.args[1:])) if b.term.kind == "tail" and b.term.args else b.term
        changed |= ops != b.ops or term != b.term
        blocks.append(replace(b, ops=ops, term=term))
    return replace(fn, blocks=tuple(blocks)) if changed else fn


@dataclass(frozen=True)
class Destructor:
    """A destructor the compiler wrote in line: its source, its tree to be run, how many bytes of the object it reaches,
    and its callees known not to throw."""

    unit: Unit
    runs: ev.Inline
    size: int
    quiet: frozenset[int]


def reach(fn: Fn, conv: Convention) -> int:
    """How many bytes from where its first argument points a function reaches."""
    first = dict(fn.params).get(conv.slots[0][0])
    place = {} if first is None else {first: 0}
    out = 1
    for b in fn.blocks:
        for o in b.ops:
            if o.kind == "add" and o.args[0] in place and isinstance(o.args[1], Const) and not o.args[1].value >> 31:
                place[o.defs[0]] = place[o.args[0]] + o.args[1].value  # type: ignore[index]
                out = max(out, place[o.defs[0]] + 1)
            elif o.kind in ("load", "store") and o.args[0] in place:
                out = max(out, place[o.args[0]] + fn.width(o.defs[0] if o.kind == "load" else o.args[1]) // 8)  # type: ignore[index]
    return out


def _returning_nothing(body: tuple[A.Stmt, ...]) -> tuple[A.Stmt, ...]:
    """The statements with what they return only done, when it does anything."""
    out: list[A.Stmt] = []
    for s in body:
        if isinstance(s, A.Return):
            if s.value is not None and any(isinstance(x, (A.Call, A.CallThrough)) for x in A.walk(s.value)):
                v = s.value
                while isinstance(v, (A.Cast, A.Bits)):
                    v = v.arg
                out.append(A.Do(v))
            out.append(A.Return(None))
        else:
            out.append(inside(s, _returning_nothing))
    return tuple(out)


class Generator:
    """Candidates of one function."""

    def __init__(self, program: Program, at: int, inside: frozenset[int] = frozenset()) -> None:
        """`inside`: the functions this one is written in line in."""
        self.p = program
        self.at = at
        self._inside = inside
        self._destructors: dict[int, Destructor | None] = {}
        self.inlined: dict[int, Destructor] = {}     # those the tree at hand has as the destructors of its objects
        self.settled: frozenset[int] = frozenset()   # what it calls only in them, and cannot throw as its state shows
        self.quiet = program.quiet(at)               # the callees known not to throw
        # the reaches of thread-local variables read as the variables (D-074): `thread`, where the program's image keeps them
        self.thread = getattr(program, "thread", None)
        #: what its exception states clean up, as the program's image says
        self.states = getattr(program, "cleanups", lambda at: ())(at)
        normal = program.normal(at)
        if UNCAUGHT in normal.assumptions:       # part of what it does: how it is called, and no source
            raise NotReconstructed("CATCH_BLOCKS_NOT_REPRESENTED")
        self.fn = through_slots(thread_locals(normal, self.thread), program.imported)
        #: how its direct calls are read, the same way its own signature was inferred with
        self.reading = program.reading(self.fn)
        self.results = self._results()
        self._undone: Fn | None = None
        self._lowered: dict[tuple, tuple[Fn, Signature, dict[int, Signature]]] = {}
        #: the functions it calls, in order of first call, itself left out
        self.targets = tuple(a for a in direct_callees(self.fn) if a != at)
        bare = self.fn
        self.fn = cleaning.held(self.fn, self.states, self.p.abi, self.p.conv.slots[0][0])
        self.verdicts = Verdicts(program, self.fn)
        self._alternatives: list[tuple[Signature, ...]] | None = None
        self.open = 0                            # open signs of the canonical form
        self.compared = 0                        # its comparisons of order
        self.nested = False                      # whether it writes a call among another's arguments
        self.copies = False                      # whether it copies eight bytes from memory to memory
        if self.fn is not bare:
            try:
                self.lowered(Choice())
            except NotReconstructed:             # it has source only without what exceptions would find in its objects
                self.fn, self.verdicts = bare, Verdicts(program, bare)

    def _results(self) -> list[tuple[Slot | None, Evidence]]:
        exits = [b.term for b in self.fn.blocks if b.term.kind in ("return", "tail")]
        if exits and all(t.kind == "tail" and not isinstance(t.args[0], Const) for t in exits):
            # what the function returns is what the code it jumps to returns, which nothing here shows; handing on the
            # whole location (`return p->f(x);`) leaves nothing out, whatever that is
            return [(Slot(INT, 64), Evidence.AMBIGUOUS), (None, Evidence.AMBIGUOUS)]
        found = sg.results(self.fn, self.p.conv, lambda a: self.reading(a) if isinstance(a, Const) else None, self.p.constant)
        only_void = [slot for slot, _why in found] == [None]
        own = self.p.signature(self.at) if only_void else None
        left_open = open_slot(own) if own is not None else None
        if left_open is None:
            return found
        # what a callee may have returned, and this function with it: so it does when a caller reads it
        returning = (left_open, Evidence.AMBIGUOUS)
        return [returning] if self.p.result_read(self.at, left_open.kind) else [*found, returning]

    def _bytes(self, at: int, w: int) -> int | None:
        """What the image has at an address: a jump table lies among code."""
        b = self.p.image(at, w // 8)
        return None if b is None or len(b) != w // 8 else int.from_bytes(b, "little")

    def undone(self) -> Fn:
        """The normal form with the proved arithmetic readings the canonical form takes."""
        if self._undone is None:
            fn = self.fn
            for _ in range(MAX_UNDO):
                h = next((h for h in idioms.propose(fn) if h.kind in UNDO and h.expr is not None and idioms.verify(fn, h)), None)
                if h is None:
                    break
                fn = idioms.accept(fn, h)
            self._undone = fn
        return self._undone

    def alternatives(self) -> list[tuple[Signature, ...]]:
        """For each callee, by place, the other readings of its signature (`Program.alternatives`)."""
        if self._alternatives is None:
            self._alternatives = [(*alts, *self._given(a, alts)) for a in self.targets for alts in (self.p.alternatives(a),)]
        return self._alternatives

    def _given(self, a: int, others: tuple[Signature, ...]) -> tuple[Signature, ...]:
        """The callee's signature with the integer arguments every call here sets beyond those it is known to take: one of
        several functions the linker made one (`operator delete` with a size and without) takes what its callers say."""
        best = self.p.signature(a)
        if best is None or is_variadic(best) or self.p.declaration(a) is not None or any(p.kind != INT for p in best.params):
            return ()
        sites = [dict(s["set"]) for s in self.p.sites(self.at).get(str(a), [])]
        params = list(best.params)
        for place, _f in self.p.conv.slots[len(params):]:
            widths = [next((x for x in (64, 32) if s.get(place, 0) >= x), 0) for s in sites]
            if not widths or not all(widths):
                break
            params.append(Slot(INT, max(widths)))
        if len(params) == len(best.params) or any(s.params == tuple(params) for s in others):
            return ()
        return (Signature(tuple(params), best.result, (("params", "CALLER"),)),)

    def read_as(self, c: Choice) -> dict[int, Signature]:
        """The callees the choice reads another way, by address."""
        alts = self.alternatives() if c.callees else []
        return {self.targets[i]: alts[i][j] for i, j in c.callees}

    def lowered(self, c: Choice) -> tuple[Fn, Signature, dict[int, Signature]]:
        key = (c.result, c.unrotate, c.undo, c.callees, c.byte_pairs)
        if key not in self._lowered:
            other = self.read_as(c)
            while True:
                budget.spend("irNodes", ir_nodes(self.fn))      # each reading goes through the whole function again
                try:
                    self._lowered[key] = self._lower(c, other)
                    break
                except lw.Unset as e:
                    if not self.reading.take(e):
                        raise
                    if not self._lowered:            # the canonical form comes first: its results are read the same way
                        self.results = self._results()
        return self._lowered[key]

    def _lower(self, c: Choice, other: dict[int, Signature]) -> tuple[Fn, Signature, dict[int, Signature]]:
        result, why = self.results[c.result]
        # a function that calls itself is called as it is written here
        own = Const(self.at, 8 * self.p.abi.word)
        src = constants(switches(self.undone() if c.undo else self.fn, self._bytes), self.p.constant)
        if c.byte_pairs:
            src = split_pairs(src, self.p.abi)

        # a call through a value: as the function its memory is known to hold, or what its site shows, on the form being lowered
        through = {**indirect_signatures(src, self.p.conv, tails=True, returned=result),
                   **{v: s for v, s in self.p.through_memory(src).items() if not is_variadic(s)}}
        called = {o.args[0] for _b, o in src.ops() if o.kind == "call"}
        for b in src.blocks:                 # a jump's result is the function's own
            if b.term.kind == "tail" and b.term.args[0] in through and b.term.args[0] not in called:
                through[b.term.args[0]] = replace(through[b.term.args[0]], result=result)  # type: ignore[index]

        def callee(a: Arg) -> Signature | None:
            if not isinstance(a, Const):
                return through.get(a)  # type: ignore[arg-type]
            if a == own:
                s = self.p.signature(self.at)
                return None if s is None else replace(s, result=result)
            if a.value == HELD:
                return HANDED
            if a.value in other:
                return other[a.value]
            return self.reading(a)
        f, slots = lw.lower(src, self.p.conv, self.p.abi, callee, result)
        f = ty.sign_masks(f, self.p.constant)
        if c.unrotate:
            f = unrotate(f)
        callees: dict = {}                   # by address, and a call through a value by its site
        for _b, o in f.ops():
            if o.kind == "call" and isinstance(o.args[0], Const):
                s = callee(o.args[0])
                assert s is not None
                callees[o.args[0].value] = s
                if o.attr("variadic"):
                    callees[o.attr("site")] = o.attr("variadic")      # what this call of a variadic function passes
        sites = {o.at: through[o.args[0]] for b in src.blocks for o in (*b.ops, b.term)
                 if o.kind in ("call", "tail") and isinstance(o.args[0], int) and o.args[0] in through}
        for _b, o in f.ops():
            if o.kind == "call" and not isinstance(o.args[0], Const):
                callees[o.attr("site")] = sites[o.attr("site")[1]]
        if any(SHOWN in s.evidence for s in callees.values()):
            f = replace(f, assumptions=(*f.assumptions, "callee-read-from-its-calls"))
        return f, Signature(slots, result, (("result", why.value),)), callees

    def make(self, c: Choice, seen: set[str]) -> Candidate | None:
        """The candidate, or None when its tree is one already made."""
        f, sig, callees = self.lowered(c)
        t = ty.Types(f, sig, callees, own=self.at)
        signs = t.open_signs()
        if c == Choice():
            self.open = len(signs)
        if c.flips:
            t = ty.Types(f, sig, callees, frozenset(signs[k] for k in c.flips if k < len(signs)), self.at)
        builder = Builder(f, t, self.p.constant, c.read_again, c.keep_reads, c.name_calls)
        body = structure(builder.flow(), c.style)
        if c == Choice():
            self.compared = comparisons(body)
            self.nested = builder.nested
        # two candidates are one when their trees are, and the emitter writes them the same way
        key = digest([body.digest(), *(f for f in ("float_pairs", "plain") if getattr(c, f))]) if c.float_pairs or c.plain else body.digest()
        if key in seen:
            return None
        seen.add(key)
        called = self._called(callees, self.read_as(c))
        verdict = self.verdicts.of(body, sig, called, size_of(t), objects_of(f))
        unit = self._unit(c, t, body if c.plain else self._with_destructors(body, sig, called, t, f))
        return Candidate(c, unit, body, key, verdict, sig,
                         tuple(sorted({*body.assumptions, *([ev.TRUTH] if ev.truths(body) else [])})),
                         tuple(sorted({*self.fn.assumptions, *f.assumptions})), f.history, t)

    def _unit(self, c: Choice, t: ty.Types, body: A.Body) -> Unit:
        inline = self.inlined if not c.plain else {}
        quiet = self.quiet.union(*(d.quiet for d in inline.values()), self.settled if not c.plain else ())
        rva = self.at - self.p.base
        emitter = Emitter(t, self.p.base, rva, names=self.p.name, thread_local=self.thread.holds if self.thread else lambda at: False,
                          imported=lambda at: self.p.imported(at) is not None,
                          inside=getattr(self.p, "holds", lambda at: self.p.image(at, 1) is not None), float_pairs=c.float_pairs, quiet=quiet,
                          noexcept=self.fn.noexcept, inline={at: d.unit for at, d in inline.items()},
                          function=getattr(self.p, "starts", lambda at: False))
        body, emitter.expanded = together(body, self._runtime)
        unit = emitter.unit(tried(cleaning.without_held(body)) if c.plain else cleaned(tried(body), self.states, quiet), rva)
        if c == Choice():
            self.copies = emitter.pairs
        return unit

    def _runtime(self, at: int) -> str | None:
        """The name of the runtime's function at `at`, which an import's thunk or a library's code may be."""
        d = self.p.declaration(at)
        return d[0].rsplit("!", 1)[-1] if d is not None else None

    def _with_destructors(self, body: A.Body, sig: Signature, called: dict[int, Signature], t: ty.Types, f: Fn) -> A.Body:
        """The body with calls of the destructors the machine code has in line, as far as running both shows no difference."""
        self.inlined = {}
        self.settled = frozenset()
        quiet = self.quiet.union(*(d.quiet for o in objects(self.states) if (d := self._destructor(o.function)) is not None))
        for o in objects(self.states, quiet):
            if cleaning.called(body, o):
                continue
            d = self._destructor(o.function)
            if d is None:
                continue
            one = cleaning.whole(body, o, d.size)
            for read in cleaning.readings(one, o):
                new = cleaning.folded(one, read)
                if new is not None and self._same(new, {**self.inlined, o.function: d}, quiet, sig, called, t, f):
                    body = new
                    self.inlined[o.function] = d
                    self.settled |= read.quiet - quiet
                    break
        return body

    def _same(self, new: A.Body, inlined: dict[int, Destructor], quiet: frozenset[int], sig: Signature, called: dict[int, Signature], t: ty.Types, f: Fn) -> bool:
        """Whether a body with calls of these destructors has them all written by the language, and does what the code does."""
        inline = {at: x.runs for at, x in inlined.items()}
        # written or not at all: a call left in the tree would be of a function this unit does not declare
        left = cleaned(new, self.states, quiet)
        if any(isinstance(x, A.Call) and x.target in inline for s in left.stmts for x in A.walk(s)):
            return False
        return ev.compare(new, self.fn, self.p.conv, sig, called, size_of(t), self.p.image, objects=objects_of(f), inline=inline).agree

    def _destructor(self, at: int) -> Destructor | None:
        """The function at `at` as a destructor written in line, None when it has no source that is known to do the same."""
        if at not in self._destructors:
            self._destructors[at] = None
            if at not in self._inside:
                try:
                    self._destructors[at] = Generator(self.p, at, self._inside | {self.at}).as_destructor()
                except NotReconstructed:
                    pass
        return self._destructors[at]

    def as_destructor(self) -> Destructor | None:
        """This function as the destructor of an object some other makes: of its first and only parameter, returning nothing."""
        if not self.fn.unwind and not self.fn.noexcept:
            self.quiet |= frozenset(self.targets)                # one of these could throw only through a handler of its own
        x = self.make(Choice(), set())
        if x is None or not x.verdict.agree or len(x.signature.params) != 1 or x.types is None:
            return None
        body = replace(x.body, result=ty.VOID, stmts=_returning_nothing(x.body.stmts))
        f, sig, callees = self.lowered(Choice())
        runs = ev.Inline(body, sig, self._called(callees), size_of(x.types))
        body = self._with_destructors(body, replace(sig, result=None), runs.callees, x.types, f)
        return Destructor(self._unit(Choice(), x.types, body), runs, reach(self.fn, self.p.conv), self.quiet.union(*(d.quiet for d in self.inlined.values())))

    def _called(self, callees: dict[int, Signature], other: dict[int, Signature] | None = None) -> dict[int, Signature]:
        """Signatures for every call of the normal form, which may have calls the source-level form dropped."""
        out = dict(callees)
        for b in self.fn.blocks:
            for o in (*b.ops, b.term):
                if o.kind in ("call", "tail") and isinstance(o.args[0], Const) and o.args[0].value not in out:
                    at = o.args[0].value
                    s = HANDED if at == HELD else (other or {}).get(at) or self.reading(o.args[0])
                    if s is not None:
                        out[o.args[0].value] = s
        return out

    def choices(self) -> Iterator[Choice | None]:
        """The canonical form, then by number of changes, in a fixed order. None ends the first stage."""
        base = Choice()
        yield base
        single: list[Choice] = [
            replace(base, style=Style(split_returns=False)),
            replace(base, style=Style(select="if")),
            replace(base, unrotate=False),
            replace(base, style=Style(invert=True)),
            replace(base, read_again=True),
            *([replace(base, style=Style(mirror=(-1,)))] if self.compared else []),
            *(replace(base, style=Style(mirror=(k,))) for k in range(min(self.compared, MAX_FLIPS) if self.compared > 1 else 0)),
            *(replace(base, flips=(k,)) for k in range(min(self.open, MAX_FLIPS))),
            *([replace(base, flips=tuple(range(self.open)))] if self.open > 1 else []),
            replace(base, undo=False),
        ]
        # forms of writing, offered only where the canonical tree has what they change. Before the other results: a
        # form of theirs that compiles to the same code comes first, and it returns what the code says best
        written = [*([replace(base, name_calls=True)] if self.nested else []), *([replace(base, float_pairs=True)] if self.copies else []),
                   *([replace(base, byte_pairs=True)] if any(byte_pair(o) for _b, o in self.fn.ops()) else [])]
        if self.states or self.fn.noexcept:
            written.append(replace(base, plain=True))
        yield from single
        yield from written
        last = [*(replace(base, result=k) for k in range(1, len(self.results))), replace(base, keep_reads=True)]
        yield from last
        single += last
        # callees read as their callers or their own code leave open (asked for only now: it may read the callers)
        read = [replace(base, callees=((i, j),)) for i, alts in enumerate(self.alternatives()) for j in range(len(alts))]
        yield from read
        yield None
        styles = [x for x in single if x.style != Style() or not x.unrotate or x.read_again]
        for n in range(2, len(styles) + 1):
            for some in combinations(styles, n):
                mirrors = [x.style.mirror for x in some if x.style.mirror]
                if len(mirrors) > 1 and (-1,) in mirrors:
                    continue
                yield Choice(0, Style(all(x.style.split_returns for x in some), "if" if any(x.style.select == "if" for x in some) else "expr",
                                      any(x.style.invert for x in some), tuple(sorted(k for m in mirrors for k in m))),
                             all(x.unrotate for x in some), True, any(x.read_again for x in some))
        for a in styles:
            if self.open:
                yield replace(a, flips=tuple(range(self.open)))
        for n in range(2, len({x.callees[0][0] for x in read}) + 1):   # several callees read another way at once
            for some in combinations(read, n):
                if len({x.callees[0][0] for x in some}) == n:
                    yield replace(base, callees=tuple(x.callees[0] for x in some))
        for x in read:                                                  # and with the forms of the first stage
            for a in single:
                yield replace(a, callees=x.callees)
        def with_forms(a: Choice, forms: Iterable[Choice]) -> Choice:
            return replace(a, **{f: any(getattr(x, f) for x in forms) for f in ("name_calls", "float_pairs", "byte_pairs", "plain")})
        for x in written:                                               # those with the other forms, after all else
            for a in [*styles, *read]:
                yield with_forms(a, (x,))
        for n in range(2, len(written) + 1):
            for some in combinations(written, n):
                yield with_forms(base, some)

    def stages(self, keep_rejected: bool = False) -> Iterator[Report]:
        """What has been found after the first stage, and again after the second.

        Each choice tried spends one `expansions`, each candidate kept one `candidates`, of the active budget (outside a
        search, of a budget with the defaults). When one runs out, or another runs out inside a choice, the report says
        which in `exhausted` and is the last. `keep_rejected`: keep the trees execution rejected, to measure the filter."""
        b = budget.current() or budget.Budget.of(None)
        r = Report(evidence=tuple((f"result:{k}", e.value) for k, (_s, e) in enumerate(self.results)))
        seen: set[str] = set()
        for c in self.choices():
            if c is None:
                self.verdicts.keep()
                yield r
                continue
            try:
                if not b.left("candidates"):
                    raise budget.BudgetExhausted("candidates")
                b.spend("expansions")
                r.tried += 1
                x = self.make(c, seen)
            except budget.BudgetExhausted as e:
                r.exhausted = e.kind
                break
            except NotReconstructed as e:
                r.refused[e.code] = r.refused.get(e.code, 0) + 1
                continue
            if x is None:
                r.equal_trees += 1
                continue
            if not x.verdict.agree:
                r.disagreed[x.verdict.why] = r.disagreed.get(x.verdict.why, 0) + 1
                if keep_rejected:
                    r.rejected.append(x)
                continue
            b.spend("candidates")
            r.candidates.append(x)
        self.verdicts.keep()
        yield r


__all__ = ["Candidate", "Choice", "Evidence", "Generator", "Program", "Report", "Slot", "UNDO", "ir_nodes", "size_of"]
