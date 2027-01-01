# SPDX-License-Identifier: AGPL-3.0-or-later
"""Switch dispatch: an indirect jump through a table of image-relative addresses inside the function's range.

A dispatch is resolved only when every part is evidence, not shape: the jump's target is the image base plus a 32-bit
entry loaded from the data the decoder set apart; the block before compares that same index with a constant and
leaves when it is above; its fall-through is the only way to the jump; and every entry within the bound is an
instruction of the function. A compressed table (a byte index first) is read the same way, one level deeper.
Anything else stays unresolved.

Over the function's graph (`resolve_in`) two more forms are read, each on evidence too. A constant may be held in a
register set long before the jump (the image base, `lea r13, [__ImageBase]` ahead of a loop; a case offset): it is taken
as that constant only where every path from the function's entry left it there. The dispatch may be reached by more than
one way (a loop that goes back to its `switch`): every way in must be a guard of its own (leaving when above, or going on
when below or equal) followed by blocks nothing else enters, and each must give the same table. A way may also come from
a test that the index is one constant (the compiler goes straight to the jump from there): that says nothing of how long the
table is, so it only joins a way whose guard does, for an index within that bound. The widest guard is the dispatch's.

A jump may have no guard at all: the index is then bounded by its own arithmetic in the jump's block (a mask, a shift),
and every entry up to the largest value the bits allow must be an instruction of the function.
"""
from __future__ import annotations

from dataclasses import dataclass

from recon.adapters.x64_msvc.abi import CLOBBERED
from recon.core.analysis.values import Values
from recon.core.analysis import cfg as cf
from recon.core.sem import Branch, CallTo, Const, Goto, Lifted, Put

MAX_CASES = 4096
MAX_WAY = 8                               # blocks looked through on a way into a dispatch
COMPARES = ("CMP_RM32_IMM", "CMP_EAX_IMM", "CMP_RM8_IMM8", "CMP_AL_IMM8", "CMP_RM16_IMM", "CMP_AX_IMM")


@dataclass(frozen=True)
class Dispatch:
    rva: int                              # the indirect jump
    bound: int                            # the largest index the guard lets through
    tables: tuple[tuple[int, int], ...]   # (RVA, bytes) of the tables read
    targets: tuple[int, ...]              # one per index, RVAs


def block_start(insns: list[Lifted], k: int, leaders: set[int]) -> int:
    while k > 0 and insns[k].rva not in leaders:
        k -= 1
    return k


def direct_targets(insns: list[Lifted]) -> set[int]:
    """Addresses direct branches and jumps go to."""
    out = set()
    for i in insns:
        t = i.terminator
        if isinstance(t, Branch) and isinstance(t.taken, Const):
            out.add(t.taken.value)
        elif isinstance(t, Goto) and isinstance(t.target, Const):
            out.add(t.target.value)
    return out


def _const(v: Values, n: int) -> int | None:
    x = v.nodes[n]
    return x.value if x.kind == "const" else None


def _split(v: Values, n: int) -> tuple[list[int], int]:
    """A sum as (its terms that are not constant, its constant)."""
    terms, c, work = [], 0, [n]
    while work:
        m = work.pop()
        x = v.nodes[m]
        if x.kind == "const":
            c += x.value
        elif x.kind == "op" and x.op == "add":
            work.extend(x.args)
        else:
            terms.append(m)
    return sorted(terms), c & (2**64 - 1)


def _scaled(v: Values, n: int) -> tuple[int, int]:
    x = v.nodes[n]
    if x.kind == "op" and x.op == "shl":
        c = _const(v, x.args[1])
        if c is not None and c <= 3:
            return x.args[0], 1 << c
    return n, 1


def _root32(v: Values, n: int) -> int:
    """The 32-bit value an index is extended from."""
    x = v.nodes[n]
    while x.kind == "op" and x.op in ("zext", "sext") and x.width > 32 and v.nodes[x.args[0]].width >= 32:
        n, x = x.args[0], v.nodes[x.args[0]]
    if x.kind == "op" and x.op in ("zext", "sext") and x.width > 32:
        return v.op(x.op, x.args, 32)       # extended from narrower than 32 bits: its low 32 bits are that extension
    return v.op("trunc", (n,), 32) if x.width > 32 else n


def resolve(insns: list[Lifted], image_base: int, data: tuple[int, bytes] | None, leaders: set[int]) -> dict[int, Dispatch]:
    """`data`: (RVA, bytes) of the table data the decoder set apart. `leaders`: block starts known from direct control flow."""
    out: dict[int, Dispatch] = {}
    if data is None:
        return out
    at = {i.rva for i in insns}
    into = direct_targets(insns)
    for k, i in enumerate(insns):
        t = i.terminator
        if not isinstance(t, Goto) or isinstance(t.target, Const):
            continue
        s = block_start(insns, k, leaders)
        if s == 0:
            continue
        guard = insns[s - 1].terminator
        # the only way in is the guard's fall-through
        if not isinstance(guard, Branch) or _one_value(insns[:s]) or insns[s].rva + image_base in into:
            continue
        g = block_start(insns, s - 1, leaders)
        v = Values().run(insns[g : k + 1], CLOBBERED)
        d = _dispatch(v, i.rva, insns[g:s], image_base, data, at)
        if d is not None:
            out[i.rva] = d
    return out


def _one_value(guard: list[Lifted]) -> bool:
    """Whether the block's conditional jump tells one value from the rest, and so bounds nothing by itself."""
    return guard[-1].form.startswith(("JE_REL", "JNE_REL"))


def _bound(v: Values, before: list[Lifted], taken: bool = False) -> tuple[int, int] | None:
    """(32-bit value, the largest that goes on) when the block ends in `cmp value, constant` and a jump if above (or
    equal) or not equal that leaves, or (`taken`) a jump if below or equal (or below) or equal that goes on."""
    jcc = before[-1]
    if not jcc.form.startswith(("JBE_REL", "JB_REL", "JE_REL") if taken else ("JA_REL", "JAE_REL", "JNE_REL")):
        return None
    strict = jcc.form.startswith("JB_REL" if taken else "JAE_REL")
    for i in reversed(before[:-1]):
        if not any(isinstance(s, Put) and s.loc.width == 1 for s in i.stmts):
            continue
        if not i.form.startswith(COMPARES):
            return None
        for op, args in v.ops_at.get(i.rva, ()):
            if op != "sub":
                continue
            c, x = _const(v, args[1]), v.nodes[args[0]]
            if c is None or x.kind != "op" or x.op != "zext":
                return None
            c -= strict
            return (v.op("zext", x.args, 32), c) if 0 <= c < MAX_CASES else None
        return None
    return None


def _bits(v: Values, n: int) -> int:
    """The bits a value may have set, whatever it was computed from: so no value it takes is larger."""
    x = v.nodes[n]
    full = (1 << x.width) - 1
    if x.kind == "const":
        return x.value
    if x.kind != "op":
        return full
    if x.op in ("and", "or", "xor"):
        a, b = (_bits(v, y) for y in x.args)
        return a & b if x.op == "and" else a | b
    if x.op in ("shl", "lshr") and (c := _const(v, x.args[1])) is not None and c < x.width:
        a = _bits(v, x.args[0])
        return a << c & full if x.op == "shl" else a >> c
    return _bits(v, x.args[0]) & full if x.op in ("zext", "trunc") else full


def _dispatch(v: Values, rva: int, before: list[Lifted], base: int, data: tuple[int, bytes], at: set[int], taken: bool = False) -> Dispatch | None:
    b = _bound(v, before, taken) if before else None
    if before and b is None:
        return None
    terms, c = _split(v, v.control[rva])
    if c != base or len(terms) != 1:
        return None
    entry = v.nodes[terms[0]]
    if entry.kind != "op" or entry.op not in ("zext", "sext") or v.nodes[entry.args[0]].kind != "load" or v.nodes[entry.args[0]].width != 32:
        return None
    tables: list[tuple[int, int]] = []

    def table(load: int) -> tuple[int, int, int] | None:
        """(RVA, index node, scale) of a load's address."""
        ts, off = _split(v, v.nodes[load].args[0])
        if len(ts) != 1:
            return None
        idx, scale = _scaled(v, ts[0])
        return off - base, idx, scale

    def read(r: int, size: int, n: int) -> list[int] | None:
        if r < data[0] or r + size * n > data[0] + len(data[1]):
            return None
        tables.append((r, size * n))
        o = r - data[0]
        return [int.from_bytes(data[1][o + size * k : o + size * k + size], "little") for k in range(n)]

    main = table(entry.args[0])
    if main is None or main[2] != 4:
        return None
    inner = v.nodes[main[1]]
    index32, top = b if b is not None else (None, _bits(v, main[1]))   # without a guard: by what the index can be
    if top >= MAX_CASES:
        return None
    if b is None or _root32(v, main[1]) == index32:      # the bounded value indexes the table itself (it may be a byte read from memory)
        cases = list(range(top + 1))
    elif inner.kind == "op" and inner.op == "zext" and v.nodes[inner.args[0]].kind == "load" and v.nodes[inner.args[0]].width == 8:
        first = table(inner.args[0])
        if first is None or first[2] != 1 or _root32(v, first[1]) != index32:
            return None
        cases = read(first[0], 1, top + 1)
        if cases is None:
            return None
    else:
        return None
    entries = read(main[0], 4, max(cases) + 1)
    if entries is None:
        return None
    targets = tuple(entries[n] for n in cases)
    if any(t not in at for t in targets):
        return None
    return Dispatch(rva, top, tuple(sorted(tables)), targets)


def _writes(i: Lifted) -> set[str]:
    out = {x.loc.name for x in i.stmts if isinstance(x, Put)}
    if any(isinstance(x, CallTo) for x in i.stmts):
        out |= set(CLOBBERED)
    return out


def _written(i: Lifted, have: dict[str, int], base: int) -> dict[str, int | None]:
    """What one instruction leaves in the 64-bit registers it writes: a constant when the constants held before make it
    one (`lea r13, [__ImageBase]`, `lea ebx, [r8+64h]` with r8 known), None otherwise."""
    v = Values()
    for name, c in have.items():
        v.env[name] = v.const(c, 64)
    v.run([i], CLOBBERED)
    out: dict[str, int | None] = {}
    for name in _writes(i):
        n = v.env.get(name)
        x = v.nodes[n] if n is not None else None
        out[name] = x.value if x is not None and x.kind == "const" and x.width == 64 else None
    return out


def held_constants(g: cf.Cfg, base: int) -> list[dict[str, int]]:
    """For each block, the registers that hold one constant at its start on every path from the function's entry (the
    image base, a case offset kept in a register), and that constant."""

    def through(b: cf.Block, have: dict[str, int]) -> dict[str, int]:
        have = dict(have)
        for i in b.insns:
            for name, c in _written(i, have, base).items():
                if c is None:
                    have.pop(name, None)
                else:
                    have[name] = c
        return have

    ins: list[dict[str, int] | None] = [None for _b in g.blocks]     # None: not reached yet (the top of the lattice)
    ins[g.entry] = {}
    work = [g.entry]
    while work:
        k = work.pop()
        out = through(g.blocks[k], ins[k])  # type: ignore[arg-type]
        for e in g.blocks[k].edges:
            old = ins[e.to]
            new = {} if e.to == g.entry else dict(out) if old is None else {n: c for n, c in old.items() if out.get(n) == c}
            if new != old:
                ins[e.to] = new
                work.append(e.to)
    return [x if x is not None and k in g.reachable else {} for k, x in enumerate(ins)]


def _further(g: cf.Cfg, way: list[int], preds: list[list[int]]) -> tuple[bool, list[int]] | None:
    """The same way from the conditional jump before its first block's, when nothing else enters that block."""
    k = way[0]
    while len(way) < MAX_WAY and len(preds[k]) == 1 and k != g.entry:
        p = preds[k][0]
        way = [p, *way]
        if g.blocks[p].end_kind == cf.BRANCH:
            kinds = {e.kind for e in g.blocks[p].edges if e.to == k}
            return (kinds == {"taken"}, way) if len(kinds) == 1 else None
        k = p
    return None


def _widest(got: list[tuple[Dispatch, bool] | None]) -> Dispatch | None:
    """What the ways in agree on, each given with whether its guard tells one value only: the dispatch of the widest guard
    that is a bound, when every other reads the start of the same tables."""
    ways = [x[0] for x in got if x is not None]
    bounds = [x[0] for x in got if x is not None and not x[1]]
    if not bounds or len(ways) < len(got):
        return None
    best = max(bounds, key=lambda d: d.bound)
    same = all(d.bound <= best.bound and [t for t, _n in d.tables] == [t for t, _n in best.tables] and d.targets == best.targets[:d.bound + 1] for d in ways)
    return best if same else None


def _ways_in(g: cf.Cfg, d: int, preds: list[list[int]]) -> list[tuple[bool, list[int]]] | None:
    """Each way into block `d`: whether the guard goes on by its taken edge, and the blocks from the guard (a block that
    ends in a conditional jump) down to `d`, every block after the guard entered by nothing else. None when a way has no
    such guard."""
    out = []
    for p in preds[d]:
        path, k = [d], p
        while True:
            b = g.blocks[k]
            if b.end_kind == cf.BRANCH:
                kinds = {e.kind for e in b.edges if e.to == path[0]}
                if len(kinds) != 1:
                    return None
                out.append((kinds == {"taken"}, [k, *path]))
                break
            if len(path) > 4 or len(preds[k]) != 1 or k == g.entry:
                return None
            path.insert(0, k)
            k = preds[k][0]
    return out or None


def resolve_in(g: cf.Cfg, image_base: int, data: tuple[int, bytes] | None, insns: list[Lifted], again: frozenset[int] = frozenset()) -> dict[int, Dispatch]:
    """Dispatches of the jumps the graph leaves unresolved, and of those in `again` (read this way before), by every way
    into each that the function's entry reaches (see the module's note). A way from a block the graph does not reach yet
    is only reached through a switch still unresolved: the caller reads again with that switch's cases in the graph, until
    what is read no longer changes."""
    out: dict[int, Dispatch] = {}
    if data is None:
        return out
    at = {i.rva for i in insns}
    preds: list[list[int]] = [[] for _b in g.blocks]
    for b in g.blocks:
        for e in b.edges:
            preds[e.to].append(b.index)
    held: list[dict[str, int]] | None = None
    for b in g.blocks:
        if not (b.end_kind == cf.UNRESOLVED or b.end_kind == cf.SWITCH and b.insns[-1].rva in again) or b.index not in g.reachable:
            continue
        into = [[p for p in ps if p in g.reachable] for ps in preds]
        ways = _ways_in(g, b.index, into)
        if held is None:
            held = held_constants(g, image_base)

        def read(way: list[int], guard: list[Lifted], taken: bool = False) -> Dispatch | None:
            v = Values()
            for name, c in held[way[0]].items():
                v.env[name] = v.const(c, 64)
            v.run([i for k in way for i in g.blocks[k].insns], CLOBBERED)
            return _dispatch(v, b.insns[-1].rva, guard, image_base, data, at, taken)

        def guarded(taken: bool, way: list[int]) -> tuple[Dispatch, bool] | None:
            """By the nearest conditional jump on the way that bounds the index. What comes before the jump's own block,
            when nothing else enters it, may be what says how the index was made from the part of it that is compared."""
            while True:
                guard = list(g.blocks[way[0]].insns)
                d = read(way, guard, taken)
                before = way
                while d is None and len(into[before[0]]) == 1 and before[0] != g.entry and len(before) < MAX_WAY:
                    before = [into[before[0]][0], *before]
                    d = read(before, guard, taken)
                more = _further(g, way, into) if d is None else None
                if more is None:
                    return None if d is None else (d, _one_value(guard))
                taken, way = more
        found = _widest([guarded(taken, way) for taken, way in ways or ()]) or read([b.index], [])
        if found is not None:
            out[b.insns[-1].rva] = found
    return out
