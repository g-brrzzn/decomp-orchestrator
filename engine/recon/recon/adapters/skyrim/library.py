# SPDX-License-Identifier: AGPL-3.0-or-later
"""The library functions a pack's image carries, recognised against the toolchain's static libraries (`x64_msvc/libsig`).

Which functions are looked at: every function the pack knows an extent of, and every target of a direct call or jump in
them whose extent the leaf rule finds. Each identification gets its signature from the decorated names it may have
(`x64_msvc/decorated`); names whose code is the same are one identification only when their signatures agree. The result
is derived once for an image, a toolchain and the deriving code, and kept privately beside the import signatures.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from recon.adapters.skyrim.pack import Pack
from recon.adapters.skyrim.solve import replace_shared
from recon.adapters.x64_msvc import decorated, libsig
from recon.adapters.x64_msvc.cl import Toolchain
from recon.core import knowledge as kn

#: the toolset's static libraries a program links code from, and the SDK's static C runtime
TOOLSET_LIBS = ("msvcrt.lib", "libcmt.lib", "libvcruntime.lib", "vcruntime.lib", "legacy_stdio_definitions.lib", "libcpmt.lib",
                "msvcprt.lib", "libconcrt.lib")
SDK_LIBS = ("ucrt/x64/libucrt.lib",)


def archives(tool: Toolchain) -> list[Path]:
    out = [tool.root / "lib/x64" / n for n in TOOLSET_LIBS]
    kits = tool.root.parents[3] / "Windows Kits/10/Lib"
    if kits.is_dir():
        sdk = sorted(kits.iterdir())[-1]
        out += [sdk / n for n in SDK_LIBS]
    return [p for p in out if p.is_file()]


def looked_at(pack: Pack) -> dict[int, int]:
    """RVA -> extent of every function the pack knows, and of the direct call and jump targets the leaf rule finds."""
    out = dict(pack.size)
    for rva, n in sorted(pack.size.items()):
        try:
            code = pack.image.read(rva, n)
        except ValueError:
            continue
        for k in range(len(code) - 4):
            if code[k] in (0xE8, 0xE9):
                to = rva + k + 5 + int.from_bytes(code[k + 1:k + 5], "little", signed=True)
                if to not in out and pack.image.is_code(to):
                    size = pack.extent(to)
                    if size:
                        out[to] = size
    return out


def one_signature(names: frozenset[str]) -> bool:
    sigs = {decorated.signature(n) for n in names}
    return len(sigs) == 1 and None not in sigs


def with_library(pack: Pack, tool: Toolchain, data: Path) -> Pack:
    libs = archives(tool)
    code = kn.code_digest(files={"adapters/x64_msvc/libsig.py", "adapters/x64_msvc/decorated.py", "adapters/x64_msvc/coff.py",
                                 "adapters/skyrim/library.py"})
    key = hashlib.sha256(json.dumps([pack.image.sha256, sorted(pack.size.items()), code,
                                     [(p.name, p.stat().st_size) for p in libs]]).encode()).hexdigest()[:32]
    path = data / f"{key}.json"
    if path.is_file():
        found = {int(k): v for k, v in json.loads(path.read_text(encoding="utf-8")).items()}
    else:
        lib = libsig.Library.load(libs)
        ids = libsig.identify(lib, looked_at(pack), pack.image.read, same=one_signature)
        found = {rva: min(names) for rva, names in sorted(ids.items())}
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps({str(k): v for k, v in found.items()}, sort_keys=True), encoding="utf-8")
        replace_shared(tmp, path)
    for rva, name in found.items():
        sig = decorated.signature(name)
        if sig is not None and rva not in pack.declarations:
            pack.library[rva] = (name, sig)
            pack.size.setdefault(rva, pack.extent(rva) or 0)
    pack.size = {r: n for r, n in pack.size.items() if n}
    return pack


__all__ = ["archives", "looked_at", "with_library"]
