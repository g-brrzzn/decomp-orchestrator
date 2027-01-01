# SPDX-License-Identifier: AGPL-3.0-or-later
"""Signatures from decorated names, and library functions recognised by their code (synthetic inputs only)."""
import struct

from recon.adapters.x64_msvc import decorated, libsig
from recon.core.inference.signature import FLOAT, INT, Slot

I64, I32, I8, F32, F64 = Slot(INT, 64), Slot(INT, 32), Slot(INT, 8), Slot(FLOAT, 32), Slot(FLOAT, 64)


def sig(name):
    s = decorated.signature(name)
    return None if s is None else (s.params, s.result)


def test_global_functions_read_their_parameters_and_result():
    assert sig("?Mix@@YAHHH@Z") == ((I32, I32), I32)                       # int Mix(int, int)
    assert sig("?Scale@@YANN@Z") == ((F64,), F64)                          # double Scale(double)
    assert sig("?Clear@@YAXXZ") == ((), None)                              # void Clear()
    assert sig("?Size@@YA_KPEBD@Z") == ((I64,), I64)                       # size_t Size(const char*)
    assert sig("?Ok@@YA_NAEBUThing@@@Z") == ((I64,), I8)                   # bool Ok(const Thing&)
    assert sig("?Pick@@YAMW4Kind@@M@Z") == ((I32, F32), F32)               # float Pick(Kind, float)


def test_back_references_repeat_an_earlier_parameter_type():
    assert sig("?Join@@YAHPEAD_KPEBD0@Z") == ((I64, I64, I64, I64), I32)  # int Join(char*, size_t, const char*, size_t)


def test_members_take_this_and_constructors_give_it_back():
    assert sig("?Get@Box@@QEBAHXZ") == ((I64,), I32)                       # int Box::Get() const
    assert sig("?Make@Box@@SAPEAV1@H@Z") == ((I32,), I64)                  # static Box* Box::Make(int)
    assert sig("??0Box@@QEAA@H@Z") == ((I64, I32), I64)                    # Box::Box(int)
    assert sig("??1Box@@UEAA@XZ") == ((I64,), None)                        # virtual Box::~Box()
    assert sig("??2@YAPEAX_K@Z") == ((I64,), I64)                          # operator new(size_t)


def test_what_no_register_carries_says_nothing():
    assert sig("?Take@@YAXUPair@@@Z") is None                              # a structure by value
    assert sig("?Print@@YAHPEBDZZ") is None                                # variadic
    assert sig("?Print@@YAXP6AXHZZ@Z") is None                             # a pointer to a variadic function
    assert sig("??$Max@H@@YA?AUPair@@HH@Z") is None                        # a structure returned
    assert sig("plain_c_name") is None
    assert sig("?Broken@@YAH") is None


def _object(code: bytes, relocs: list[tuple[int, str]]) -> bytes:
    """A minimal x64 COFF object: one code section holding `code`, an external function at its start, REL32 relocations."""
    names = ["f"] + [s for _o, s in relocs]
    nsym = len(names)
    sect = 20 + 40
    data_at = sect
    rel_at = data_at + len(code)
    sym_at = rel_at + 10 * len(relocs)
    head = struct.pack("<HHIIIHH", 0x8664, 1, 0, sym_at, nsym, 0, 0)
    sec = struct.pack("<8sIIIIIIHHI", b".text$mn", 0, 0, len(code), data_at, rel_at if relocs else 0, 0, len(relocs), 0, 0x60000020)
    rel = b"".join(struct.pack("<IIH", o, k + 1, 4) for k, (o, _s) in enumerate(relocs))
    syms = b"".join(struct.pack("<8sIhHBB", n.encode().ljust(8, b"\0")[:8], 0, 1 if k == 0 else 0, 0x20, 2, 0) for k, n in enumerate(names))
    return head + sec + code + rel + syms + struct.pack("<I", 4)


def _archive(members: list[tuple[str, bytes]]) -> bytes:
    out = b"!<arch>\n"
    for name, body in [("/", b"\0\0\0\0"), *members]:
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{0:<8}{len(body):<10}`\n".encode() + body + (b"\n" if len(body) & 1 else b"")
    return out


def test_archive_members_and_patterns_mask_relocated_fields():
    obj = _object(bytes([0x48, 0x83, 0xEC, 0x28, 0xE8, 0, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3]), [(5, "g")])
    got = list(libsig.members(_archive([("one.obj", obj)])))
    assert [n for n, _b in got] == ["one.obj"]
    (p,) = libsig.patterns_of(got[0][1], "lib")
    assert p.symbol == "f" and p.relocs == ((5, 4, "g"),) and p.mask[5:9] == b"\0" * 4 and p.fixed == 10
    assert p.fits(bytes([0x48, 0x83, 0xEC, 0x28, 0xE8, 1, 2, 3, 4, 0x48, 0x83, 0xC4, 0x28, 0xC3]))
    assert not p.fits(bytes([0x48, 0x83, 0xEC, 0x20, 0xE8, 1, 2, 3, 4, 0x48, 0x83, 0xC4, 0x28, 0xC3]))


def test_short_code_is_identified_only_where_its_relocation_agrees():
    body = bytes([0x48, 0x8D, 0x05, 9, 9, 9, 9, 0x48, 0x89, 0x01, 0x48, 0x89, 0x41, 0x08, 0x48, 0x8B, 0xC1, 0xC3])   # 18 bytes, 14 fixed
    jump = bytes([0xE9, 0, 0, 0, 0])
    lib = libsig.Library()
    for p in [libsig.Pattern("big", body, b"\1\1\1\0\0\0\0" + b"\1" * 11, ((3, 4, "data"),), "t"),
              libsig.Pattern("to_big", jump, b"\1\0\0\0\0", ((1, 4, "big"),), "t"),
              libsig.Pattern("to_other", jump, b"\1\0\0\0\0", ((1, 4, "other"),), "t")]:
        lib.by_length[len(p.code)].append(p)
    image = bytearray(0x200)
    image[0x100:0x100 + len(body)] = body
    image[0x40:0x45] = bytes([0xE9]) + (0x100 - 0x45).to_bytes(4, "little", signed=True)     # jumps to `big`
    image[0x60:0x65] = bytes([0xE9]) + (0x180 - 0x65).to_bytes(4, "little", signed=True)     # jumps to nothing identified
    found = libsig.identify(lib, {0x100: len(body), 0x40: 5, 0x60: 5}, lambda rva, n: bytes(image[rva:rva + n]))
    assert found == {0x100: frozenset({"big"}), 0x40: frozenset({"to_big"})}


def test_pointers_to_functions_and_templates_are_read():
    assert sig("?Call@@YAXP6AXH@Z@Z") == ((I64,), None)                    # void Call(void (*)(int))
    assert sig("??$Max@H@@YAHHH@Z") == ((I32, I32), I32)                   # int Max<int>(int, int)
