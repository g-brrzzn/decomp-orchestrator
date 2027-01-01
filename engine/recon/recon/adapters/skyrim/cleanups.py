# SPDX-License-Identifier: AGPL-3.0-or-later
"""What the cleanups of a function's exception states are: nothing the analysis reads, only how the source is written.

An exception out of a call finds the call's state, whose action is a small function of the image. Two are understood:
the one that ends the program (a call inside a function that may not throw, which the compiler wrote in line), and the
one that hands an object of the frame to a function, its destructor.
"""
from __future__ import annotations

from recon.adapters.skyrim.image import PinnedImage
from recon.adapters.x64_msvc import eh
from recon.adapters.x64_msvc import unwind as uw
from recon.core.structuring.cleaning import ENDS, OTHER, Cleanup

TERMINATE = "__std_terminate"
LEA_RCX_RDX = {b"\x48\x8d\x4a": 1, b"\x48\x8d\x8a": 4}        # lea rcx, [rdx + disp8 or disp32]


def _action(image: PinnedImage, rva: int, frame: int) -> Cleanup:
    """The action at `rva`, handed the address `frame` bytes from the function's own; `OTHER` when it is neither kind."""
    if image.imported_through(rva) == TERMINATE:
        return ENDS
    n = LEA_RCX_RDX.get(image.read(rva, 3))
    if n is None:
        return OTHER
    jump = image.read(rva + 3 + n, 5)
    if jump[0] != 0xE9:
        return OTHER
    off = int.from_bytes(image.read(rva + 3, n), "little", signed=True)
    to = rva + 8 + n + int.from_bytes(jump[1:], "little", signed=True)
    return Cleanup(off + frame, image.image_base + to)


def _data(image: PinnedImage, rva: int) -> tuple[eh.FuncInfo, int] | None:
    """The exception data of the function at `rva` and how deep its frame is, None without one that is read."""
    try:
        info = next((uw.read_unwind(image.read, u) for b, _e, u in image.runtime_functions() if b == rva), None)
        if info is None or info.handler is None:
            return None
        return eh.read_funcinfo(image.read, info, rva), eh.establisher(info)
    except (ValueError, eh.EhError):
        return None


def cleanups(image: PinnedImage, rva: int) -> tuple[tuple[int, Cleanup | None], ...]:
    """By state of the function at `rva`: the state it is inside (-1 for none), and its cleanup, None when it has none. Empty when the function has no states, or its data is not read."""
    data = _data(image, rva)
    if data is None:
        return ()
    f, depth = data
    out = []
    for s, (to, action) in enumerate(f.states):
        e = f.entries[s] if f.entries else None
        if e is not None and e.handed is not None:
            out.append((to, OTHER if e.through else Cleanup(e.handed - depth, image.image_base + action)))
            continue
        try:
            out.append((to, _action(image, action, -depth) if action else None))
        except ValueError:
            out.append((to, OTHER))
    return tuple(out)


def nothrow(image: PinnedImage, rva: int, end: int) -> frozenset[int]:
    """The functions (RVAs) the one at `rva` calls that the compiler knew cannot throw, as its exception data shows.

    The address map gets an entry before a call only when the call may throw and its state is another than the last such
    call's. Inside a function that may not throw, written in line, one call is usual: where the state that ends the program
    goes on over further calls, those are of functions declared so (a destructor, `operator delete`). And a function that
    may not throw itself jumps to another at its end only when nothing can come back out of it."""
    from recon.adapters.x64_msvc.decode import _iced
    ic = _iced()
    data = _data(image, rva)
    if data is None:
        return frozenset()
    f, _depth = data
    ends = {s for s, (_to, a) in enumerate(f.states) if a and image.imported_through(a) == TERMINATE}
    marks = [a for a, _s in f.ip]
    last = None                                  # (where the call before came back to, its state)
    yes, no = set(), set()
    for i in ic.Decoder(64, image.read(rva, end - rva), ip=rva):
        near = i.op0_kind == ic.OpKind.NEAR_BRANCH64
        if near and i.mnemonic == ic.Mnemonic.JMP and not rva <= i.near_branch_target < end and f.flags & eh.NOEXCEPT:
            yes.add(i.near_branch_target)
        if i.mnemonic != ic.Mnemonic.CALL:
            continue
        s = f.state_at(i.next_ip)
        goes_on = last is not None and last[1] == s and not any(last[0] <= m <= i.ip for m in marks)
        if near:
            (yes if s in ends and goes_on else no).add(i.near_branch_target)
        last = (i.next_ip, s)
    return frozenset(yes - no)


__all__ = ["cleanups", "nothrow"]
