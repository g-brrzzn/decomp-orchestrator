# SPDX-License-Identifier: AGPL-3.0-or-later
"""Library functions an image carries, recognised by their code: the toolchain's own static libraries as the reference.

A program links code it did not write: the runtime's start-up, `operator new` and `delete`, string and memory routines,
exception support. Their bytes are in the toolchain's libraries (`.lib` archives of COFF objects), function by function,
with their decorated names. A function of the image whose code equals a library function's code, everywhere except the
fields its relocations fill in, is that function, and it has that name. Nothing is guessed from a name or written by hand:
the libraries are the evidence, the image is checked against them, and an identification that more than one library
function fits is no identification.

Equality alone is weak for short code (`jmp` to somewhere, `xor eax, eax; ret`), so a match also has to agree where its
relocations lead: a call or jump whose target is itself identified must land on the function the library names there.
Identifications are made in rounds until none changes; a candidate whose relocations contradict what is identified is
dropped, and one that fits several names is kept only when the others are ruled out that way.
"""
from __future__ import annotations

import hashlib
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator

from recon.adapters.x64_msvc import coff

#: bytes a relocation of each kind fills in
FIELD = {**{k: 4 for k in coff.REL32}, coff.ADDR64: 8, coff.ADDR32NB: 4, coff.SECREL: 4}
#: below this many fixed bytes, code is identified only with a relocation that agrees with what is identified elsewhere
MIN_FIXED = 12


@dataclass(frozen=True)
class Pattern:
    symbol: str                                  # decorated name
    code: bytes
    mask: bytes                                  # 1 where the byte is fixed, 0 where a relocation fills it
    #: (offset of the field, kind, target symbol) for each relocation of the code
    relocs: tuple[tuple[int, int, str], ...]
    library: str

    @property
    def fixed(self) -> int:
        return sum(self.mask)

    def fits(self, b: bytes) -> bool:
        if len(b) != len(self.code):
            return False
        return all(m == 0 or x == y for x, y, m in zip(b, self.code, self.mask))


def members(blob: bytes) -> Iterator[tuple[str, bytes]]:
    """The members of a COFF archive (`!<arch>`): (name, contents), the linker and long-name members left out."""
    if not blob.startswith(b"!<arch>\n"):
        raise ValueError("not an archive")
    at = 8
    longnames = b""
    while at + 60 <= len(blob):
        head = blob[at:at + 60]
        name = head[:16].decode("ascii", "replace").strip()
        size = int(head[48:58].decode("ascii").strip() or 0)
        body = blob[at + 60:at + 60 + size]
        at += 60 + size + (size & 1)
        if name == "/" or name == "/<ECSYMBOLS>/":
            continue
        if name == "//":
            longnames = body
            continue
        if name.startswith("/") and name[1:].isdigit():
            k = int(name[1:])
            name = longnames[k:longnames.find(b"\0", k) if b"\0" in longnames[k:] else None].decode("ascii", "replace").rstrip("/\n")
        yield name.rstrip("/"), body


def patterns_of(obj: bytes, library: str) -> list[Pattern]:
    """The external functions of one object as patterns; an import-library stub or a non-x64 object gives none."""
    if len(obj) >= 4 and obj[:4] == b"\0\0\xff\xff":       # a short import entry: no code
        return []
    try:
        o = coff.Object(obj)
    except coff.BadObject:
        return []
    out = []
    for name, f in sorted(o.functions().items()):
        if not f.code:
            continue
        mask = bytearray(b"\1" * len(f.code))
        rel = []
        for r in f.relocs:
            n = FIELD.get(r.kind)
            if n is None:
                break
            mask[r.offset:r.offset + n] = b"\0" * n
            rel.append((r.offset, r.kind, r.symbol))
        else:
            out.append(Pattern(name, f.code, bytes(mask), tuple(rel), library))
    return out


@dataclass
class Library:
    """Every function pattern of a set of archives, by code length."""

    by_length: dict[int, list[Pattern]] = field(default_factory=lambda: defaultdict(list))
    digest: str = ""

    @classmethod
    def load(cls, archives: Iterable[Path]) -> "Library":
        lib = cls()
        h = hashlib.sha256()
        seen: set[tuple[str, bytes, bytes]] = set()
        for path in sorted(archives):
            blob = path.read_bytes()
            h.update(path.name.encode() + hashlib.sha256(blob).digest())
            for member, body in members(blob):
                for p in patterns_of(body, f"{path.name}:{member}"):
                    k = (p.symbol, p.code, p.mask)
                    if k not in seen:          # the same function in several archives (debug and release) is one pattern
                        seen.add(k)
                        lib.by_length[len(p.code)].append(p)
        lib.digest = h.hexdigest()
        return lib

    def candidates(self, code: bytes) -> list[Pattern]:
        return [p for p in self.by_length.get(len(code), ()) if p.fits(code)]


def identify(lib: Library, functions: dict[int, int], read: Callable[[int, int], bytes], max_rounds: int = 8,
             same: Callable[[frozenset[str]], bool] = lambda names: len(names) == 1) -> dict[int, frozenset[str]]:
    """RVA -> the decorated names it may have, for the functions (RVA -> size) whose code library functions fit.

    A candidate's REL32 fields are followed: where the field leads to a function identified without the relocation's
    target symbol among its names, the candidate is ruled out. A candidate with few fixed bytes needs at least one
    relocation that leads where its target is identified. The names left are an identification when `same` accepts
    them: by default only one name; functions whose code is equal can also be accepted as one when what is needed of
    them (their signature) is the same. Rounds repeat until nothing changes."""
    cands: dict[int, list[Pattern]] = {}
    for rva, size in functions.items():
        try:
            code = read(rva, size)
        except ValueError:
            continue
        got = lib.candidates(code)
        if got:
            cands[rva] = got
    found: dict[int, frozenset[str]] = {}
    for _ in range(max_rounds):
        by_name: dict[str, int] = {}
        for rva, ns in found.items():
            if len(ns) == 1:
                by_name.setdefault(next(iter(ns)), rva)
        new: dict[int, frozenset[str]] = {}
        for rva, ps in cands.items():
            code = read(rva, functions[rva])
            keep = []
            for p in ps:
                agree = 0
                ok = True
                for off, kind, sym in p.relocs:
                    if kind not in coff.REL32:
                        continue
                    to = rva + off + 4 + coff.REL32[kind] + int.from_bytes(code[off:off + 4], "little", signed=True)
                    there = found.get(to)
                    if there is not None:
                        if sym not in there:
                            ok = False
                            break
                        agree += 1
                    elif sym in by_name and by_name[sym] != to:
                        ok = False
                        break
                if ok and (p.fixed >= MIN_FIXED or agree):
                    keep.append(p)
            names = frozenset(p.symbol for p in keep)
            if names and same(names):
                new[rva] = names
        if new == found:
            break
        found = new
    return found


__all__ = ["FIELD", "Library", "MIN_FIXED", "Pattern", "identify", "members", "patterns_of"]
