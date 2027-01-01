# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a C++ frame handler's data (FuncInfo, version 3, or its compact form, `eh4`) says about one function: the unwind states, and the state at each address.

The state of a call is the one its return address is in, which is how the runtime looks it up. A catch block comes back
into the function, and those edges are not built: a function that has one is represented as what it does when no
exception is caught, and says so (`build.UNCAUGHT`).
Anything else is a fixed reason; nothing is guessed.
"""
from __future__ import annotations

import struct
from bisect import bisect_right
from dataclasses import dataclass
from typing import Callable

from recon.adapters.x64_msvc.eh4 import Entry, NotCompact, compact
from recon.adapters.x64_msvc.unwind import FUNCINFO_MAGIC, Reader, UnwindInfo
from recon.core.ir.build import Catch, Unwinding
from recon.core.ir.model import Fn

EHS, NOEXCEPT = 1, 4
FRAME_AT = "rdx"                              # where a handler is given the establisher frame
MAX_STATES = 4096

NOT_UNDERSTOOD = "handler-not-understood"
MALFORMED = "exception-data-malformed"


@dataclass(frozen=True)
class Try:
    """A try block: the states it covers, and its first handler."""

    low: int
    high: int
    handler: int                              # RVA
    everything: bool                          # the handler is the only one and is `catch (...)`


@dataclass(frozen=True)
class FuncInfo:
    states: tuple[tuple[int, int], ...]       # (the state after its action, RVA of the action or 0)
    ip: tuple[tuple[int, int], ...]           # (RVA from which, state)
    tries: tuple["Try", ...]
    unwind_help: int | None                   # offset from the establisher frame; None: the runtime keeps nothing there
    specification: int
    flags: int
    #: the compact form's own entries, by state: some actions are destructors themselves, with the object they are handed
    entries: tuple[Entry, ...] = ()

    def state_at(self, rva: int) -> int:
        k = bisect_right([a for a, _s in self.ip], rva)
        return self.ip[k - 1][1] if k else -1


class EhError(ValueError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def read_funcinfo(read: Reader, info: UnwindInfo, rva: int) -> FuncInfo:
    """The data of the function at `rva`."""
    if info.handler_data is None:
        raise EhError(NOT_UNDERSTOOD)
    try:
        (at,) = struct.unpack("<I", read(info.handler_data, 4))
        (magic,) = struct.unpack("<I", read(at, 4))
    except (ValueError, struct.error):
        raise EhError(NOT_UNDERSTOOD) from None
    if magic != FUNCINFO_MAGIC:
        return _compact(read, at, rva)
    try:
        _m, n, umap, ntries, tmap, nip, imap, help_, spec, flags = struct.unpack("<IiIIIIIiII", read(at, 40))
        if not 0 <= n <= MAX_STATES or nip > 4 * MAX_STATES or ntries > MAX_STATES:
            raise EhError(MALFORMED)
        raw = read(umap, 8 * n) if n else b""
        states = tuple(struct.unpack_from("<iI", raw, 8 * k) for k in range(n))
        tries = tuple(_try_block(read, tmap + 20 * k, n) for k in range(ntries))
        raw = read(imap, 8 * nip) if nip else b""
        ip = tuple(struct.unpack_from("<Ii", raw, 8 * k) for k in range(nip))
    except (ValueError, struct.error) as e:
        raise e if isinstance(e, EhError) else EhError(MALFORMED) from None
    if not _coherent(states, ip):
        raise EhError(MALFORMED)
    return FuncInfo(states, ip, tries, help_, spec, flags)


def _coherent(states: tuple[tuple[int, int], ...], ip: tuple[tuple[int, int], ...]) -> bool:
    return (all(-1 <= to < s for s, (to, _a) in enumerate(states)) and all(-1 <= s < len(states) for _a, s in ip)
            and all(a < b for (a, _s), (b, _t) in zip(ip, ip[1:])))


def _compact(read: Reader, at: int, rva: int) -> FuncInfo:
    """The same from the compact form; what it does not read as is not understood."""
    try:
        c = compact(read, at, rva, MAX_STATES)
    except NotCompact:
        raise EhError(NOT_UNDERSTOOD) from None
    states = tuple((e.to, e.action) for e in c.states)
    if not _coherent(states, c.ip) or any(not 0 <= b.low <= b.high < b.catch_high < len(states) for b in c.blocks):
        raise EhError(NOT_UNDERSTOOD)
    tries = tuple(Try(b.low, b.high, b.handler, b.everything) for b in c.blocks)
    return FuncInfo(states, c.ip, tries, None, 0, EHS * c.synchronous | NOEXCEPT * c.noexcept, c.states)


def _try_block(read: Reader, at: int, states: int) -> Try:
    low, high, catch_high, n, handlers = struct.unpack("<iiiiI", read(at, 20))
    if not 0 <= low <= high < catch_high < states or not 0 < n <= MAX_STATES:
        raise EhError(MALFORMED)
    _adjectives, kind, held, handler = struct.unpack("<IIiI", read(handlers, 16))     # HandlerType
    return Try(low, high, handler, n == 1 and kind == 0 and held == 0)


def establisher(info: UnwindInfo) -> int:
    """How far below the function's own frame the establisher frame is: the stack pointer once the frame register is set up,
    or after the prologue."""
    if info.codes is None:
        raise EhError(NOT_UNDERSTOOD)
    steps = sorted(info.codes, key=lambda c: c.offset)
    sets = [c.offset for c in steps if c.sets_frame]
    return sum(c.alloc for c in steps if not sets or c.offset <= sets[0])


def unwinding(read: Reader, entries: list[tuple[int, int, UnwindInfo]], rva: int, calls: list[tuple[int, int]],
              rethrower: Callable[[int], Fn | None] = lambda at: None) -> Unwinding | None:
    """The unwinding of a function, None when it has no handler. `calls`: where each of its calls is and returns to.
    `rethrower(rva)`: the code of the handler there when it cleans up and throws again, else None."""
    with_handler = [(b, i) for b, _e, i in entries if i.handler is not None]
    if not with_handler:
        return None
    if len(with_handler) != 1 or with_handler[0][0] != rva:
        raise EhError(NOT_UNDERSTOOD)
    info = with_handler[0][1]
    f = read_funcinfo(read, info, rva)
    if not f.flags & EHS:
        raise EhError("asynchronous-exceptions-not-represented")
    if f.specification or f.flags & ~(EHS | NOEXCEPT):
        raise EhError("exception-specification-not-represented")
    depth = establisher(info)
    states = list(f.states)
    for t in f.tries:                        # an exception in the block runs the handler, which reads the frame
        to, action = states[t.low]
        states[t.low] = (to, action or t.handler)
    # the compiler leaves no call in a try block none of whose calls may throw, and still keeps in the frame what its handler
    # would read: every call of a function that catches is taken to reach one
    def found(state: int) -> int:
        k = state
        while k >= 0 and not states[k][1]:
            k = states[k][0]
        return f.tries[0].low if k < 0 and f.tries else state

    at = tuple(sorted((r, found(f.state_at(r))) for _c, r in calls))
    catch = None
    if len(f.tries) == 1 and f.tries[0].everything and not any(action for _to, action in f.states):
        t = f.tries[0]
        code = rethrower(t.handler)
        if code is not None:
            catch = Catch(code, FRAME_AT, -depth, frozenset(c for c, r in calls if t.low <= f.state_at(r) <= t.high))
    return Unwinding(tuple(states), at, None if f.unwind_help is None else f.unwind_help - depth, bool(f.flags & NOEXCEPT), bool(f.tries), catch)


#: the runtime's handler for structured exceptions, which walks a scope table (D-072)
C_SPECIFIC_HANDLER = "__C_specific_handler"
MAX_SCOPES = 64


def seh_unwinding(read: Reader, info: UnwindInfo, inside, ends: list[int]) -> Unwinding:
    """The unwinding of a function whose handler is the runtime's structured-exception handler, from its scope table: per
    scope (begin, end, handler, jump target), innermost first. Only termination scopes (`__finally`, no jump target) are
    represented: an `__except` scope comes back into the function. A scope covers code of the function and hands an exception
    to a handler outside it; scopes are nested or apart, an inner one before any that contains it. The state of a call is the
    innermost scope its return address is in; leaving it, the runtime runs that scope's handler and the next containing one's.
    `inside`: whether an RVA is code of the function."""
    if info.handler_data is None:
        raise EhError(NOT_UNDERSTOOD)
    try:
        (n,) = struct.unpack("<I", read(info.handler_data, 4))
        if not 1 <= n <= MAX_SCOPES:
            raise EhError(NOT_UNDERSTOOD)
        raw = read(info.handler_data + 4, 16 * n)
    except (ValueError, struct.error):
        raise EhError(NOT_UNDERSTOOD) from None
    scopes = [struct.unpack_from("<IIII", raw, 16 * k) for k in range(n)]
    for b, e, h, j in scopes:
        if not (b < e and inside(b) and inside(e - 1)) or h <= 1 or inside(h):
            raise EhError(NOT_UNDERSTOOD)
        if j:
            raise EhError("catch-blocks-not-represented")
    parent = []
    for k, (b, e, _h, _j) in enumerate(scopes):
        for i, (b2, e2, _h2, _j2) in enumerate(scopes):
            if i != k and b < e2 and b2 < e and not (b2 <= b and e <= e2 and i > k or b <= b2 and e2 <= e and i < k):
                raise EhError(NOT_UNDERSTOOD)        # overlapping, or an outer scope listed before an inner one
        parent.append(next((i for i in range(k + 1, n) if scopes[i][0] <= b and e <= scopes[i][1]), -1))
    state = lambda k: -1 if k < 0 else n - 1 - k  # noqa: E731  (a containing scope gets a lower state)
    states = tuple((state(parent[k]), scopes[k][2]) for k in reversed(range(n)))

    def at(r: int) -> int:
        return state(next((k for k, (b, e, _h, _j) in enumerate(scopes) if b <= r < e), -1))
    return Unwinding(states, tuple(sorted((r, at(r)) for r in ends)), None, False)
