# SPDX-License-Identifier: AGPL-3.0-or-later
"""The compact form of a C++ frame handler's data (`__CxxFrameHandler4`, Visual Studio 2019 on), read into the older form's terms.

It says what FuncInfo version 3 says with numbers of one to five bytes: a header byte that tells which maps follow, the unwind
map (each state's entry names the one it goes on to by how far back it is, and often the object its destructor is handed
instead of a function that hands it), the try blocks, and the state from each address, counted from the function's start.
There is no magic number: whatever does not read through to its end as such data is not taken for it.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from recon.adapters.x64_msvc.unwind import Reader

CATCH, SEPARATED, BBT, UNWIND_MAP, TRY_MAP, SYNCHRONOUS, NOEXCEPT, RESERVED = (1 << k for k in range(8))
ADJECTIVES, TYPE, OBJECT, CONTINUATION_RVA = 1, 2, 4, 8
NOTHING, OBJECT_AT, OBJECT_THROUGH, FUNCTION = range(4)      # what a state's entry has: how its object is named, or a function


class NotCompact(ValueError):
    """The bytes are no such data."""


class _Cursor:
    def __init__(self, read: Reader, at: int) -> None:
        self.read, self.at = read, at

    def raw(self, n: int) -> bytes:
        b = self.read(self.at, n)
        self.at += n
        return b

    def byte(self) -> int:
        return self.raw(1)[0]

    def rva(self) -> int:
        return struct.unpack("<I", self.raw(4))[0]

    def number(self) -> int:
        """A number whose first byte's low bits say how long it is: as many as it has more bytes are set, then one clear."""
        first = self.read(self.at, 1)[0]
        ones = next((k for k in range(4) if not first >> k & 1), 4)
        if ones == 4:
            return struct.unpack("<I", self.raw(5)[1:])[0]
        return int.from_bytes(self.raw(ones + 1), "little") >> ones + 1


@dataclass(frozen=True)
class Entry:
    """One state: the state after it, and its action, a function of the image. `handed`: the action is a destructor the
    runtime hands this place, an offset from the establisher frame; `through`: what that place points at, instead."""

    to: int
    action: int = 0
    handed: int | None = None
    through: bool = False


@dataclass(frozen=True)
class Block:
    low: int
    high: int
    catch_high: int
    handlers: int
    handler: int
    everything: bool


@dataclass(frozen=True)
class Compact:
    states: tuple[Entry, ...]
    blocks: tuple[Block, ...]
    ip: tuple[tuple[int, int], ...]           # (RVA from which, state)
    noexcept: bool
    synchronous: bool


def _states(read: Reader, at: int, most: int) -> tuple[Entry, ...]:
    c = _Cursor(read, at)
    n = c.number()
    if not 0 < n <= most:
        raise NotCompact
    starts: dict[int, int] = {}
    out: list[Entry] = []
    for k in range(n):
        begin = c.at
        starts[begin] = k
        v = c.number()
        kind, back = v & 3, v >> 2
        to = starts.get(begin - back, -1)
        if back == 0 or to < 0 and begin - back >= min(starts):
            raise NotCompact
        if kind == NOTHING:
            out.append(Entry(to))
        elif kind == FUNCTION:
            out.append(Entry(to, c.rva()))
        else:
            out.append(Entry(to, c.rva(), c.number(), kind == OBJECT_THROUGH))
    return tuple(out)


def _blocks(read: Reader, at: int, most: int) -> tuple[Block, ...]:
    c = _Cursor(read, at)
    n = c.number()
    if not 0 < n <= most:
        raise NotCompact
    out = []
    for _k in range(n):
        low, high, catch_high = c.number(), c.number(), c.number()
        h = _Cursor(read, c.rva())
        count = h.number()
        header = h.byte()
        if not count or header >> 6:
            raise NotCompact
        _adjectives = h.number() if header & ADJECTIVES else 0
        kind = h.rva() if header & TYPE else 0
        held = h.number() if header & OBJECT else 0
        out.append(Block(low, high, catch_high, count, h.rva(), count == 1 and not kind and not held))
    return tuple(out)


def compact(read: Reader, at: int, rva: int, most: int) -> Compact:
    """The data at `at` of the function at `rva`, or NotCompact."""
    try:
        c = _Cursor(read, at)
        header = c.byte()
        if header & (RESERVED | CATCH | SEPARATED):
            raise NotCompact                     # a handler's own, or of a function in several pieces
        if header & BBT:
            c.number()
        states = _states(read, c.rva(), most) if header & UNWIND_MAP else ()
        blocks = _blocks(read, c.rva(), most) if header & TRY_MAP else ()
        c = _Cursor(read, c.rva())
        ip = []
        n, where = c.number(), rva
        if not 0 < n <= 4 * most:
            raise NotCompact
        for _k in range(n):
            where += c.number()
            ip.append((where, c.number() - 1))
    except (ValueError, IndexError, struct.error):
        raise NotCompact from None
    return Compact(states, blocks, tuple(ip), bool(header & NOEXCEPT), bool(header & SYNCHRONOUS))


__all__ = ["Block", "Compact", "Entry", "NotCompact", "compact"]
