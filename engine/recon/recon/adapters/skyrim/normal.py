# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a normal form of a function of the image is made of: its extent's bytes, its unwind data and the validated forms,
and the code here and below. Nothing else of the pack's (declarations, imports, the search) reaches a normal form, so this
module, not the pack, is what the store files normal forms under (`recon.core.knowledge.NORMAL_ROOTS`)."""
from __future__ import annotations

import bisect
from dataclasses import replace

from recon.adapters.skyrim.image import PinnedImage
from recon.adapters.x64_msvc import eh
from recon.adapters.x64_msvc import program as pg
from recon.adapters.x64_msvc import unwind as uw
from recon.adapters.x64_msvc.abi import CALLING
from recon.adapters.x64_msvc.leaf import leaf_extent
from recon.core.inference.signature import NotReconstructed
from recon.core.ir import passes, validate
from recon.core.ir.build import drop_dead
from recon.core.ir.model import Const, Fn, Op

SCN_MEM_EXECUTE = 0x2000_0000


def with_fragments(image: PinnedImage, rva: int, n: int) -> int:
    """The length of the function at `rva` read with the parts its unwind data chains to it that follow on from its `n`
    bytes without a gap (D-072): the compiler splits one function's `.pdata` into chained entries where its frame changes
    shape, and the extents list the first entry's range only. A part apart from them is left out."""
    end = rva + n
    for b, e, _u in image.fragments(rva, n):
        if b != end:
            break
        end = e
    return end - rva


def normal_form(image: PinnedImage, validated: frozenset[str] | None, rva: int, n: int, kept=None, probe=None) -> Fn:
    """The admitted normal form of the function at `rva`, `n` bytes long, or NotReconstructed. `kept(address)`: what a
    call of the function there leaves as it was (`x64_msvc/writes.py`); it depends on the callees' code, which the
    caller's key must then cover (`PackFacts.key`). `probe(address)`: whether the function there is the stack probe."""
    n = with_fragments(image, rva, n)
    entries = [(b, e, uw.read_unwind(image.read, u)) for b, e, u in image.runtime_functions() if rva <= b < rva + n]
    a = pg.analyse(image.read(rva, n), rva, image.image_base, validated, entries, kept, probe)
    if isinstance(a, pg.Refusal):
        raise NotReconstructed(a.code)
    fn = pg.to_ir(a, image.image_base, entries, image.read, image.imported_through, lambda at: rethrower(image, validated, at, kept, probe))
    if isinstance(fn, pg.Refusal):
        raise NotReconstructed(fn.detail.upper().replace("-", "_"))
    return validate.require(validate.admit(passes.normalise(fn, CALLING), CALLING))


def rethrower(image: PinnedImage, validated: frozenset[str] | None, rva: int, kept=None, probe=None) -> Fn | None:
    """The code of the catch handler at `rva`, without the rethrow (`throw;`, a call of `_CxxThrowException` with nothing)
    that every way through it ends with; None when one does not, or its code is not understood."""
    own = [(b, e, replace(uw.read_unwind(image.read, u), handler=None, handler_data=None)) for b, e, u in image.runtime_functions() if b == rva]
    if len(own) != 1:
        return None
    a = pg.analyse(image.read(rva, own[0][1] - rva), rva, image.image_base, validated, own, kept, probe)
    fn = a if isinstance(a, pg.Refusal) else pg.to_ir(a, image.image_base, own)
    if isinstance(fn, pg.Refusal):
        return None
    fn = passes.drop_tokens(passes.normalise(fn, CALLING))
    blocks = []
    for b in fn.blocks:
        if not b.term.targets:
            ops = b.ops[:-1] if b.ops and b.ops[-1].kind == "trap" else b.ops      # an `int3` may follow the call
            o = ops[-1] if ops else None
            if b.term.kind != "unreachable" or o is None or o.kind != "call" or not isinstance(o.args[0], Const) or o.defs:
                return None
            thrown = dict(zip(o.attr("args"), o.args[1:]))  # type: ignore[call-overload]
            if image.imported_through(o.args[0].value - image.image_base) != "_CxxThrowException" or any(thrown[n] != Const(0, 64) for n in ("rcx", "rdx")):
                return None
            b = replace(b, ops=(*ops[:-1], Op("trap", (), (Const(1, 1),), (("why", "breakpoint"),), (), o.at)))      # the function ends here
        blocks.append(b)
    return drop_dead(replace(fn, blocks=tuple(blocks), regions=()), "dead")


def quiet_callees(image: PinnedImage, rva: int) -> frozenset[int]:
    """The functions (RVAs) the catch handlers of the function at `rva` call that its exception data shows cannot throw: the
    compiler gives a handler's code a state from its first call that may, and none to the calls before it."""
    from recon.adapters.x64_msvc.decode import _iced
    ic = _iced()
    at = {b: (e, u) for b, e, u in image.runtime_functions()}
    if rva not in at:
        return frozenset()
    try:
        info = uw.read_unwind(image.read, at[rva][1])
        f = eh.read_funcinfo(image.read, info, rva)
    except (ValueError, eh.EhError):
        return frozenset()
    if f.unwind_help is None:
        return frozenset()                       # the compact form keeps a handler's states with the handler
    out = set()
    for t in f.tries:
        end = at.get(t.handler, (t.handler, 0))[0]
        throws = min((a for a, _s in f.ip if t.handler <= a < end), default=end)
        for i in ic.Decoder(64, image.read(t.handler, end - t.handler), ip=t.handler):
            if i.next_ip <= throws and i.mnemonic == ic.Mnemonic.CALL and i.op0_kind == ic.OpKind.NEAR_BRANCH64:
                out.add(i.near_branch_target)
    return frozenset(out)


def leaf_size(image: PinnedImage, size: dict[int, int], starts: list[int], rva: int, depth: int = 4) -> int | None:
    """The size of the leaf function at `rva` (D-051), from the listed extents `size` (`starts`: their sorted starts), or
    None when no leaf starts there. A tail jump out of its bytes may lead to a listed function or to another leaf
    (`operator delete[]` jumping to `operator delete`), followed at most `depth` leaves deep."""
    k = bisect.bisect_right(starts, rva)
    if k and starts[k - 1] + size[starts[k - 1]] > rva:
        return None                                  # a place inside a listed function
    try:
        sec = image.pe.section_for(rva)
    except image.up.pecoff.Reject:
        return None
    if not sec.flags & SCN_MEM_EXECUTE:
        return None
    hi = sec.vaddr + min(sec.raw_size, sec.vsize or sec.raw_size)
    if k < len(starts):
        hi = min(hi, starts[k])
    if hi <= rva:
        return None
    def is_start(t: int) -> bool:
        return t in size or (depth > 0 and leaf_size(image, size, starts, t, depth - 1) is not None)
    return leaf_extent(image.read(rva, hi - rva), rva, image.image_base, is_start)[0]


__all__ = ["leaf_size", "normal_form", "quiet_callees", "rethrower"]
