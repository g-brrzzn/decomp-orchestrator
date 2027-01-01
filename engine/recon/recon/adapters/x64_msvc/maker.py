# SPDX-License-Identifier: AGPL-3.0-or-later
"""Which compiler made an image, from what its linker wrote: the Rich header counts the objects by the tool that made them.

The header lies between the DOS stub and the PE header, exclusive-or'ed with a key that follows its end. Each entry is a
tool's number, its build, and how many objects it made. The C and C++ compilers from Visual Studio 2015 on have had the same
numbers; what tells their versions apart is the build, and the linker's own version in the PE header gives the part of it
before the build. An image linked by another tool, or stripped of the header, says nothing.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

COMPILERS = {0x104, 0x105}                    # C and C++, one object at a time
WHOLE_PROGRAM = {0x108}                       # code the linker had generated for the whole program (`/GL`, `/LTCG`)
LINKER = 0x102
DANS = 0x536E6144
OFFSET = 5                                    # linker 14.16 comes with compiler 19.16


@dataclass(frozen=True)
class Maker:
    version: str                              # of the compiler, as it names itself: 19.16.27054
    objects: int                              # how many of the image's objects it made
    others: int                               # how many other builds of a compiler made: the runtime's, libraries'
    whole_program: bool


def rich(blob: bytes) -> list[tuple[int, int, int]]:
    """(tool, build, objects) by entry of the Rich header; empty without one."""
    (pe,) = struct.unpack_from("<I", blob, 0x3C)
    end = blob.rfind(b"Rich", 0x40, pe)
    if end < 0 or end + 8 > pe:
        return []
    (key,) = struct.unpack_from("<I", blob, end + 4)
    words: list[int] = []
    for at in range(end - 4, 0x3C, -4):
        v = struct.unpack_from("<I", blob, at)[0] ^ key
        if v == DANS:
            words = words[::-1][3:]           # three words of padding follow the start
            return [(a >> 16, a & 0xFFFF, n) for a, n in zip(words[::2], words[1::2])]
        words.append(v)
    return []


def maker(blob: bytes) -> Maker | None:
    """The compiler the image's own objects were made by; None when the image does not say. That is the one that came with the
    linker when it made any (a small program has fewer objects than the runtime it is linked with), else the one that made most."""
    made: dict[int, int] = {}
    whole = 0
    tools = rich(blob)
    linkers = {build for tool, build, _n in tools if tool == LINKER}
    for tool, build, n in tools:
        if tool in COMPILERS | WHOLE_PROGRAM:
            made[build] = made.get(build, 0) + n
            whole += n if tool in WHOLE_PROGRAM else 0
    if not made:
        return None
    build = max(made, key=lambda b: (b in linkers, made[b], b))
    (pe,) = struct.unpack_from("<I", blob, 0x3C)
    major, minor = blob[pe + 26], blob[pe + 27]
    return Maker(f"{major + OFFSET}.{minor:02}.{build}", made[build], sum(made.values()) - made[build], whole > 0)


__all__ = ["Maker", "maker", "rich"]
