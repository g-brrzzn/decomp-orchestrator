# SPDX-License-Identifier: AGPL-3.0-or-later
"""The volatile registers a function of the image may change, read off its code.

The convention lets a callee change every volatile register, and a caller that knows only the convention keeps nothing
there across a call. A compiler that sees the callee's code may know more: MSVC keeps a value in a volatile register
across a call to a function of its own unit that never writes it (`r10` across a static leaf). The code says so too:
a function changes at most the registers its instructions write, and those its callees change.

So the registers a function may change are those any instruction in its extent writes (the table data after its code
set apart), with the registers each function it calls or jumps to may change: the union over every function it reaches,
which a recursion does not enlarge. Anything not read that way is taken to change every volatile register: a call or a
jump through a value, a callee with no extent, an import, a range that does not decode. Flags are always taken as
changed.
"""
from __future__ import annotations

from typing import Callable

from recon.adapters.x64_msvc.abi import CALLING, VOLATILE, VOLATILE_VECTOR
from recon.adapters.x64_msvc.decode import _iced, decode_function

#: the registers this reads: those a call may change and a caller could keep
REGISTERS = frozenset(VOLATILE) | frozenset(VOLATILE_VECTOR)
#: where results are returned: never taken as kept (`Writes.kept`)
RESULTS = CALLING.results


#: how `__chkstk` starts (it keeps r10 and r11 below its caller's stack), and its read of the stack's limit (gs:[10h])
PROBE_START, PROBE_LIMIT = bytes.fromhex("4883ec104c8914244c895c2408"), bytes.fromhex("654c8b1c2510000000")
PROBE_SIZE = 0x60


def is_stack_probe(code: bytes) -> bool:
    """Whether the function is the compiler's stack probe, called before a frame larger than a page with its size in rax:
    it touches the pages the frame will use and leaves every register and the stack pointer as they were."""
    return len(code) <= PROBE_SIZE and code.startswith(PROBE_START) and PROBE_LIMIT in code


class Writes:
    """`read(rva, n)`: the image's bytes; `extent(rva)`: the length of the function starting there, or None."""

    def __init__(self, read: Callable[[int, int], bytes], extent: Callable[[int], int | None], image_base: int) -> None:
        self.read, self.extent, self.base = read, extent, image_base
        self._done: dict[int, frozenset[str]] = {}
        self._own: dict[int, tuple[frozenset[str], frozenset[int]] | None] = {}

    def changed(self, rva: int) -> frozenset[str]:
        """The volatile registers (of `REGISTERS`) the function at `rva` may change: what every function it reaches by
        calls and tail jumps writes, itself included (the least fixed point, so a recursion adds nothing of its own);
        every volatile register when any of them is not read off code."""
        got = self._done.get(rva)
        if got is not None:
            return got
        out: set[str] = set()
        seen, work = {rva}, [rva]
        while work:
            own = self._own_of(work.pop())
            if own is None:
                out = set(REGISTERS)
                break
            regs, callees = own
            out |= regs
            for c in callees:
                if c not in seen:
                    seen.add(c)
                    work.append(c)
        got = frozenset(out)
        self._done[rva] = got
        return got

    def _own_of(self, rva: int) -> tuple[frozenset[str], frozenset[int]] | None:
        if rva not in self._own:
            self._own[rva] = self._read(rva)
        return self._own[rva]

    def kept(self, rva: int) -> frozenset[str]:
        """The volatile registers a call of the function at `rva` leaves as they were, but the result registers: what is
        left in those across a call of a function that returns nothing would read as the caller's result by chance (a
        `void` caller whose last value stays in `rax`), and a compiler keeps nothing there on purpose."""
        return REGISTERS - self.changed(rva) - RESULTS

    def _read(self, rva: int) -> tuple[frozenset[str], frozenset[int]] | None:
        """What the function at `rva` writes itself, and the functions it calls or jumps to; None when not read off code."""
        n = self.extent(rva)
        if not n:
            return None
        try:
            code = self.read(rva, n)
        except ValueError:
            return None
        dec = decode_function(code, rva, self.base)
        if dec.error is not None:
            return None
        stop = dec.data_start if dec.data_start is not None else rva + n
        ix = _iced()
        F, A = ix.FlowControl, ix.OpAccess
        written = {A.WRITE, A.READ_WRITE, A.COND_WRITE, A.READ_COND_WRITE}
        info = ix.InstructionInfoFactory()
        names = {getattr(ix.Register, r.upper()): r for r in VOLATILE}
        vectors = {}
        for k, x in enumerate(VOLATILE_VECTOR):
            for kind in ("XMM", "YMM", "ZMM"):
                vectors[getattr(ix.Register, f"{kind}{k}")] = x
        full = ix.RegisterExt.full_register
        out: set[str] = set()
        callees: set[int] = set()
        for i in ix.Decoder(64, code[: stop - rva], ip=self.base + rva):
            if i.code == ix.Code.INVALID:
                return None
            fc = i.flow_control
            if fc in (F.INDIRECT_CALL, F.INTERRUPT, F.XBEGIN_XABORT_XEND):
                return None
            if fc == F.INDIRECT_BRANCH and not i.op0_kind == ix.OpKind.REGISTER:
                return None                         # a tail jump through a pointer: to what, the code does not say
            # a jump through a register stays within the function (a switch), or the extent would not hold it
            if fc == F.CALL:
                callees.add(i.near_branch_target - self.base)            # a callee (itself, too: a recursion)
            elif fc in (F.UNCONDITIONAL_BRANCH, F.CONDITIONAL_BRANCH):
                t = i.near_branch_target - self.base
                if not rva <= t < stop:
                    callees.add(t)                  # a tail jump to another function
            for r in info.info(i).used_registers():
                if r.access not in written:
                    continue
                reg = r.register
                if reg in vectors:
                    out.add(vectors[reg])
                elif not ix.RegisterExt.is_vector_register(reg):  # a preserved vector register is the convention's
                    name = names.get(full(reg))
                    if name is not None:
                        out.add(name)
            if i.mnemonic in (ix.Mnemonic.VZEROUPPER, ix.Mnemonic.VZEROALL):
                out |= set(VOLATILE_VECTOR)
        return frozenset(out), frozenset(callees)


__all__ = ["REGISTERS", "Writes", "is_stack_probe"]
