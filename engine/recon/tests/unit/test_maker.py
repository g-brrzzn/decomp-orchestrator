# SPDX-License-Identifier: AGPL-3.0-or-later
"""The compiler an image was made by, read from what its linker wrote."""
from __future__ import annotations

import json
import struct

import pytest

from recon.adapters.x64_msvc.maker import DANS, maker, rich
from recon.cli.decompile import RECIPE, recipe_for


def image(*tools, linker=(14, 16), key=0x1234ABCD) -> bytes:
    words = [DANS, 0, 0, 0, *(x for tool, build, n in tools for x in (tool << 16 | build, n))]
    stub = b"MZ".ljust(0x3C, b"\0")
    head = b"".join(struct.pack("<I", w ^ key) for w in words) + b"Rich" + struct.pack("<I", key) if tools else b""
    pe = 0x80 + len(head)
    return stub + struct.pack("<I", pe) + b"\0" * 0x40 + head + b"PE\0\0" + b"\0" * 22 + bytes(linker) + b"\0" * 8


def test_each_entry_is_read_back():
    tools = [(0x101, 26706, 3), (0x105, 27054, 45), (0x102, 27054, 1)]
    assert rich(image(*tools)) == tools


@pytest.mark.parametrize("tools,linker,version,whole", [
    ([(0x104, 27054, 11), (0x102, 27054, 1)], (14, 16), "19.16.27054", False),
    ([(0x105, 35207, 9), (0x105, 35229, 1), (0x102, 35229, 1)], (14, 44), "19.44.35229", False),      # one file, and the runtime
    ([(0x104, 24210, 40), (0x105, 24215, 2), (0x102, 9999, 1)], (14, 0), "19.00.24210", False),
    ([(0x108, 27054, 2), (0x102, 27054, 1)], (14, 16), "19.16.27054", True),
])
def test_the_compiler_is_the_linkers_else_the_most_used(tools, linker, version, whole):
    got = maker(image(*tools, linker=linker))
    assert (got.version, got.whole_program) == (version, whole)


def test_an_image_that_does_not_say_has_none():
    assert maker(image()) is None and maker(image((0x103, 1, 2))) is None


def test_the_recipe_is_the_makers_when_its_compiler_is_at_hand(tmp_path):
    recipes = tmp_path / "reconstruction/recipes"
    recipes.mkdir(parents=True)
    (recipes / "msvc-19.15.1-o2.json").write_text(json.dumps({"compiler": {"binary_sha256": "0" * 64}}))
    default = tmp_path / RECIPE
    for version, said in ((None, "does not say"), ("19.15.1", "not installed"), ("19.99.1", "no recipe")):
        got, why = recipe_for(version, tmp_path, tmp_path)
        assert got == default and said in why
