# SPDX-License-Identifier: AGPL-3.0-or-later
"""The compact form of a C++ frame handler's data, read into the older form's terms (`x64_msvc/eh4.py`)."""
from __future__ import annotations

import struct

import pytest

from recon.adapters.x64_msvc import eh, eh4
from recon.adapters.x64_msvc.unwind import UnwindCode, UnwindInfo

AT, FN = 0x8000, 0x1000
DTOR, ENDS, HANDLER = 0x2000, 0x2100, 0x2200


def number(v: int, size: int | None = None) -> bytes:
    n = size or next((n for n in range(1, 5) if v < 1 << 7 * n), 5)
    return b"\x0f" + struct.pack("<I", v) if n == 5 else (v << n | (1 << n - 1) - 1).to_bytes(n, "little")


def image(header: int, states: bytes = b"", blocks: bytes = b"", ip=((0, 0),), handlers: bytes = b""):
    """A reader over: the data's address, the data, and its maps, each at a place of its own."""
    place = {"states": AT + 0x100, "blocks": AT + 0x200, "ip": AT + 0x300, "handlers": AT + 0x400}
    data = bytes([header])
    data += struct.pack("<I", place["states"]) if header & eh4.UNWIND_MAP else b""
    data += struct.pack("<I", place["blocks"]) if header & eh4.TRY_MAP else b""
    data += struct.pack("<I", place["ip"])
    last, rows = 0, number(len(ip))
    for at, state in ip:
        rows += number(at - last) + number(state + 1)
        last = at
    blob = bytearray(0x500)
    for at, b in ((AT, struct.pack("<I", AT + 0x20)), (AT + 0x20, data), (place["states"], states), (place["blocks"], blocks), (place["ip"], rows), (place["handlers"], handlers)):
        blob[at - AT:at - AT + len(b)] = b

    def read(rva, n):
        if not 0 <= rva - AT <= len(blob) - n:
            raise ValueError("outside")
        return bytes(blob[rva - AT:rva - AT + n])
    return read


INFO = UnwindInfo(1, 3, 0, 1, None, 0x9000, AT, None, (UnwindCode(4, 0x48),))
#: an object handed to its destructor; inside it, a call that ends the program; beside them, a state that does nothing
OBJECT = number(1 << 2 | eh4.OBJECT_AT) + struct.pack("<I", DTOR) + number(0x28)
INSIDE = number(len(OBJECT) << 2 | eh4.FUNCTION) + struct.pack("<I", ENDS)
BESIDE = number(len(OBJECT + INSIDE) + 1 << 2 | eh4.NOTHING)
STATES = number(3) + OBJECT + INSIDE + BESIDE


@pytest.mark.parametrize("v,size", [(0, 1), (127, 1), (128, 2), (16383, 2), (1 << 20, 3), (1 << 27, 4), (0xFFFFFFFF, 5), (5, 2), (5, 5)])
def test_a_number_of_every_length_is_read(v, size):
    b = number(v, size)
    c = eh4._Cursor(lambda at, n: b[at:at + n], 0)
    assert (c.number(), c.at) == (v, size)


def test_the_states_and_the_places_that_have_them_are_read():
    f = eh.read_funcinfo(image(eh4.UNWIND_MAP | eh4.SYNCHRONOUS | eh4.NOEXCEPT, STATES, ip=((4, -1), (20, 1), (300, 2))), INFO, FN)
    assert f.states == ((-1, DTOR), (0, ENDS), (-1, 0)) and f.ip == ((FN + 4, -1), (FN + 20, 1), (FN + 300, 2))
    assert f.flags == eh.EHS | eh.NOEXCEPT and f.unwind_help is None
    assert [(e.handed, e.through) for e in f.entries] == [(0x28, False), (None, False), (None, False)]
    u = eh.unwinding(image(eh4.UNWIND_MAP | eh4.SYNCHRONOUS, STATES, ip=((4, 1),)), [(FN, FN + 64, INFO)], FN, [(FN + 10, FN + 15)])
    assert u.at == ((FN + 15, 1),) and u.help is None and not u.noexcept


def test_a_try_block_and_whether_its_handler_takes_everything():
    states = number(2) + number(1 << 2) + number(2 << 2)
    blocks = number(1) + number(0) + number(0) + number(1) + struct.pack("<I", AT + 0x400)
    for handlers, everything in ((number(1) + bytes([0]) + struct.pack("<I", HANDLER), True),
                                 (number(1) + bytes([eh4.TYPE]) + struct.pack("<II", 0x7000, HANDLER), False)):
        f = eh.read_funcinfo(image(eh4.UNWIND_MAP | eh4.TRY_MAP | eh4.SYNCHRONOUS, states, blocks, handlers=handlers), INFO, FN)
        assert f.tries == (eh.Try(0, 0, HANDLER, everything),)


@pytest.mark.parametrize("read", [
    image(eh4.RESERVED | eh4.SYNCHRONOUS), image(eh4.CATCH | eh4.SYNCHRONOUS), image(eh4.SEPARATED | eh4.SYNCHRONOUS),
    image(eh4.SYNCHRONOUS, ip=()),                                                     # no state anywhere
    image(eh4.SYNCHRONOUS, ip=((0, 0),)),                                              # a state there is none of
    image(eh4.UNWIND_MAP | eh4.SYNCHRONOUS, number(0)),
    image(eh4.UNWIND_MAP | eh4.SYNCHRONOUS, number(2) + OBJECT + number(2 << 2), ip=((0, 0),)),     # back into the middle of an entry
])
def test_anything_else_is_not_understood(read):
    with pytest.raises(eh.EhError) as e:
        eh.read_funcinfo(read, INFO, FN)
    assert e.value.reason == eh.NOT_UNDERSTOOD
