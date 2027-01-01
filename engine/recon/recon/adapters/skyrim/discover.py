# SPDX-License-Identifier: AGPL-3.0-or-later
"""The functions of an executable from the executable alone: no symbols, no map, no list from anyone.

Three things every x64 Windows image says of itself give them:

- its exception directory (`.pdata`) lists every function that is not a leaf, with its extent (D-049);
- its import thunks, the `jmp [slot]` the linker writes for each imported function (`solve.import_thunks`);
- a leaf has no unwind data, but something leads to it: a direct call or jump decoded in a function already found, an
  address the image holds (its base relocations: vtables, callbacks), its export table, or the start of code no function
  found covers (dead code the linker kept). Where the leaf rule (D-051) finds a function there, it is one; found leaves are
  looked at in turn, until no new one is found.

What this misses: code no unwind entry covers that is not a leaf, and leaves the rule refuses. `coverage` says how much of the executable's code the functions found cover.
"""
from __future__ import annotations

import bisect
import hashlib
import json
from pathlib import Path

from recon.adapters.skyrim.pack import Pack
from recon.adapters.skyrim.packfacts import SCN_MEM_EXECUTE
from recon.adapters.skyrim.solve import import_thunks, unwind_extents
from recon.adapters.x64_msvc.decode import _iced

ROUNDS = 8


BASERELOC_DIRECTORY = 5
IMAGE_REL_BASED_DIR64 = 10


def pointer_slots(pack: Pack) -> list[int]:
    """RVAs of every absolute address the image holds, from its base relocations: the loader must fix each when the image
    loads elsewhere, so the list is exact. An image linked to load only at its preferred address has none; then every
    aligned eight bytes outside the executable sections that hold an address of the image stand in."""
    blob = pack.image.pe.blob
    lfanew = int.from_bytes(blob[60:64], "little")
    opt = lfanew + 24
    ndirs = int.from_bytes(blob[opt + 108:opt + 112], "little")
    out: list[int] = []
    if ndirs > BASERELOC_DIRECTORY:
        at = opt + 112 + 8 * BASERELOC_DIRECTORY
        rva, size = int.from_bytes(blob[at:at + 4], "little"), int.from_bytes(blob[at + 4:at + 8], "little")
        if rva and size:
            table = pack.image.read(rva, size)
            k = 0
            while k + 8 <= len(table):
                page, n = int.from_bytes(table[k:k + 4], "little"), int.from_bytes(table[k + 4:k + 8], "little")
                if n < 8:
                    break
                for j in range(k + 8, min(k + n, len(table)) - 1, 2):
                    e = int.from_bytes(table[j:j + 2], "little")
                    if e >> 12 == IMAGE_REL_BASED_DIR64:
                        out.append(page + (e & 0xFFF))
                k += n
            return out
    for s in pack.image.pe.sections:
        if s.flags & SCN_MEM_EXECUTE or not s.raw_size:
            continue
        n = min(s.raw_size, s.vsize or s.raw_size) & ~7
        out += [s.vaddr + k for k in range(0, n, 8)]
    return out


def pointed_at(pack: Pack) -> set[int]:
    """RVAs in the executable sections that an address the image holds points at: vtable entries, callbacks, tables of
    functions."""
    base = pack.image.image_base
    out = set()
    for slot in pointer_slots(pack):
        try:
            to = int.from_bytes(pack.image.read(slot, 8), "little") - base
        except ValueError:
            continue
        if 0 < to < 1 << 31 and pack.image.is_code(to):
            out.add(to)
    return out


def functions_of(pack: Pack) -> dict[int, int]:
    """RVA -> extent of every function the image says it has (see the module). Sets `pack.size` to them."""
    pack.size = unwind_extents(pack.image, pack.size)
    pack.size |= import_thunks(pack)
    # leaves reached through an address the image holds (virtual functions, callbacks), which no direct call names
    pack._starts, pack._leaves = None, {}
    found = {to: n for to in sorted(pointed_at(pack)) if to not in pack.size and (n := pack.extent(to))}
    pack.size |= found
    pack._starts, pack._leaves = None, {}
    pack.size |= {to: n for to in exported(pack) if to not in pack.size and (n := pack.extent(to))}
    gaps: set[int] = set()
    for _ in range(ROUNDS):
        # what calls lead to first, to its end; only then the starts of code nothing found covers, the weakest evidence
        for _ in range(ROUNDS):
            pack._starts, pack._leaves = None, {}
            found = called(pack)
            if len(found) == len(pack.size):
                break
            pack.size = found
        pack._starts, pack._leaves = None, {}
        more = _in_gaps(pack)
        if not more:
            break
        gaps |= set(more)
        pack.size = _without_overlaps(pack.size | more, gaps)
    pack._starts, pack._leaves = None, {}
    return dict(pack.size)


def _in_gaps(pack: Pack) -> dict[int, int]:
    """The leaves at the starts of code nothing found covers, and those that follow one another from there."""
    out: dict[int, int] = {}
    starts = sorted(pack.size)
    for to in gap_starts(pack, pack.size):
        following = starts[bisect.bisect_right(starts, to):][:1]
        while to not in out and to not in following and pack.image.is_code(to) and (n := pack.extent(to)):
            out[to] = n
            step = _alignment(starts, to)
            to = -(-(to + n) // step) * step
    return out


def _without_overlaps(size: dict[int, int], weak: set[int]) -> dict[int, int]:
    """The extents, with a function that starts inside another left out: the one found from a gap where either is, else
    the later one."""
    out: dict[int, int] = {}
    last = None
    for r in sorted(size):
        if last is not None and r < last + out[last]:
            if last in weak and r not in weak:
                del out[last]
            else:
                continue
        out[r] = size[r]
        last = r
    return out


EXPORT_DIRECTORY = 0


def exported(pack: Pack) -> list[int]:
    """RVAs of the functions the image exports by name or by ordinal (forwarders, which point into the directory, left out)."""
    blob = pack.image.pe.blob
    lfanew = int.from_bytes(blob[60:64], "little")
    opt = lfanew + 24
    if int.from_bytes(blob[opt + 108:opt + 112], "little") <= EXPORT_DIRECTORY:
        return []
    at = opt + 112
    rva, size = int.from_bytes(blob[at:at + 4], "little"), int.from_bytes(blob[at + 4:at + 8], "little")
    if not rva or size < 40:
        return []
    try:
        d = pack.image.read(rva, 40)
        n, table = int.from_bytes(d[20:24], "little"), int.from_bytes(d[28:32], "little")
        raw = pack.image.read(table, 4 * n)
    except ValueError:
        return []
    out = []
    for k in range(n):
        to = int.from_bytes(raw[4 * k:4 * k + 4], "little")
        if to and not rva <= to < rva + size and pack.image.is_code(to):
            out.append(to)
    return out


def gap_starts(pack: Pack, size: dict[int, int]) -> list[int]:
    """Where code no function found covers begins: the first byte that is not padding after a function's end or after
    padding, in an executable section. A function nothing calls, exports or points at (dead code the linker kept) starts at
    one; the leaf rule decides whether one does."""
    out = []
    starts = sorted(size)
    ends = sorted((r, r + n) for r, n in size.items())
    for s in pack.image.pe.sections:
        if not s.flags & SCN_MEM_EXECUTE:
            continue
        raw = pack.image.read(s.vaddr, min(s.raw_size, s.vsize or s.raw_size))
        inside = bytearray(len(raw))
        for r, e in ends:
            if s.vaddr <= r < s.vaddr + len(raw):
                inside[r - s.vaddr:e - s.vaddr] = b"\1" * (min(e, s.vaddr + len(raw)) - r)
        for k, b in enumerate(raw):
            # a start the linker would place: aligned, right after a function's end or padding. A 0xCC byte alone is no
            # proof of padding (it ends `movaps xmm1, xmm4`), so a start must also be where the linker aligns functions.
            if inside[k] or b == 0xCC or (s.vaddr + k) % CLOSE:
                continue
            if (k == 0 or inside[k - 1] or raw[k - 1] == 0xCC) and (s.vaddr + k) % _alignment(starts, s.vaddr + k) == 0:
                out.append(s.vaddr + k)
    return out


#: where functions start: at 16 bytes, or at 4 where the compiler was asked for small code
ALIGN, CLOSE = 16, 4
NEIGHBOURS = 4


def _alignment(starts: list[int], at: int) -> int:
    """How the functions around `at` are placed, by the nearest found on each side (one image holds both kinds, as its
    objects were compiled): close together when any of them is."""
    k = bisect.bisect_left(starts, at)
    return CLOSE if any(r % ALIGN for r in starts[max(0, k - NEIGHBOURS):k + NEIGHBOURS]) else ALIGN


def direct_targets(pack: Pack, rva: int, n: int) -> set[int]:
    """Targets of the direct calls and jumps decoded in the function at `rva` that leave its bytes."""
    ix = _iced()
    F = ix.FlowControl
    base = pack.image.image_base
    try:
        code = pack.image.read(rva, n)
    except ValueError:
        return set()
    dec = ix.Decoder(64, code, ip=base + rva)
    out = set()
    for i in dec:
        if i.code == ix.Code.INVALID:
            continue
        if i.flow_control in (F.CALL, F.UNCONDITIONAL_BRANCH, F.CONDITIONAL_BRANCH) and i.op0_kind in (ix.OpKind.NEAR_BRANCH64,):
            t = i.near_branch_target - base
            if not rva <= t < rva + n:
                out.add(t)
    return out


def called(pack: Pack) -> dict[int, int]:
    """The functions found, and the leaves their decoded direct calls and jumps lead to."""
    out = dict(pack.size)
    for rva, n in sorted(pack.size.items()):
        for t in sorted(direct_targets(pack, rva, n)):
            if t not in out and pack.image.is_code(t):
                m = pack.extent(t)
                if m:
                    out[t] = m
    return out


def prepared(pack: Pack, checkout: Path | None, tool) -> Pack:
    """The pack with what the image says of itself, as `reconstruct` reads it: its imports and what the platform's headers
    declare of them (D-052), every function it has (above), and the library functions it carries, recognised by their code
    against the toolchain's static libraries, with the signatures their decorated names give."""
    if checkout is not None:
        from recon.adapters.skyrim.solve import with_imports
        pack = with_imports(pack, checkout)
    functions_of(pack)
    if checkout is not None:
        from recon.adapters.skyrim.library import with_library
        pack = with_library(pack, tool, checkout / ".local/orchestrator/recon/library")
    return pack


def coverage(pack: Pack) -> dict:
    """The functions found and the share of the image's code they cover: of the bytes of its executable sections that are
    not padding (int3 between functions, zero fill), how many lie in a function found."""
    inside = bytearray()
    code = covered = 0
    for s in pack.image.pe.sections:
        if not s.flags & SCN_MEM_EXECUTE:
            continue
        raw = pack.image.read(s.vaddr, min(s.raw_size, s.vsize or s.raw_size))
        inside = bytearray(len(raw))
        for r, n in pack.size.items():
            if s.vaddr <= r < s.vaddr + len(raw):
                inside[r - s.vaddr:r - s.vaddr + n] = b"\1" * min(n, len(raw) - (r - s.vaddr))
        for k, b in enumerate(raw):
            if inside[k]:
                code += 1
                covered += 1
            elif b not in (0xCC, 0x00):
                code += 1
    return {"functions": len(pack.size), "function_bytes": sum(pack.size.values()), "code_bytes": code,
            "pct_code_covered": round(100 * covered / code, 1) if code else 0.0}


def write_pack(exe: Path, out: Path, worktree: str | Path, validated: frozenset[str]) -> tuple[Path, dict]:
    """A pack (image and the functions it says it has) for `exe` under `out`; its path and the coverage."""
    blob = exe.read_bytes()
    out.mkdir(parents=True, exist_ok=True)
    (out / "image.bin").write_bytes(blob)
    head = {"schema": 1, "build_id": "synthetic", "image": "image.bin", "image_sha256": hashlib.sha256(blob).hexdigest()}
    path = out / "pack.json"
    path.write_text(json.dumps({**head, "functions": []}), encoding="utf-8")
    pack = Pack.load(path, worktree, validated)
    functions_of(pack)
    path.write_text(json.dumps({**head, "functions": [{"rva": r, "size": n} for r, n in sorted(pack.size.items())]}, indent=1),
                    encoding="utf-8", newline="\n")
    return path, coverage(pack)


__all__ = ["coverage", "prepared", "exported", "gap_starts", "pointed_at", "pointer_slots", "functions_of", "write_pack"]
