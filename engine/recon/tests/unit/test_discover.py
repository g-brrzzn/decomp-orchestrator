# SPDX-License-Identifier: AGPL-3.0-or-later
"""The functions of an image from the image alone (`adapters/skyrim/discover.py`): compared with the linker's map, which
only the harness reads."""
from __future__ import annotations

import json
import sys

import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

from recon.adapters.skyrim.discover import _alignment, _without_overlaps  # noqa: E402


def test_a_start_inside_another_function_is_left_out_and_a_gap_gives_way():
    assert _without_overlaps({0x100: 0x20, 0x110: 8, 0x200: 4}, set()) == {0x100: 0x20, 0x200: 4}
    assert _without_overlaps({0x100: 0x20, 0x110: 8}, {0x100}) == {0x110: 8}
    assert _without_overlaps({0x100: 0x10, 0x110: 8}, {0x100}) == {0x100: 0x10, 0x110: 8}


def test_functions_are_placed_as_those_around_them_are():
    """An image holds both kinds: its own functions at 16 bytes, say, and a library's close together."""
    wide, close = [0x1000, 0x1020, 0x1040, 0x1070, 0x1090, 0x10A0], [0x2004, 0x2010, 0x2028, 0x2030]
    assert _alignment(wide + close, 0x1010) == 16 and _alignment(wide + close, 0x2018) == 4
    assert _alignment([], 0x1000) == 16


@pytest.fixture(scope="module", params=["/O2", "/O1"])
def image(request, toolchain, upstream_worktree, tmp_path_factory):
    """Compiled for speed, its functions are 16 bytes apart; for size, 4."""
    sys.path[:0] = [str(upstream_worktree / "tools/verifier"), str(upstream_worktree / "tools")]
    import synth

    base = tmp_path_factory.mktemp("discover")
    flags = [request.param if f == "/O2" else f for f in toolchain.flags]
    s = synth.build(toolchain.tool, flags, base / "build", base / "pack", ("discover.cpp",), "discover.cpp")
    return s, base


def test_every_function_is_found_with_its_extent_from_the_image_alone(image, upstream_worktree):
    from recon.adapters.skyrim.discover import write_pack
    from recon.adapters.x64_msvc import validate as v

    s, base = image
    path, found = write_pack(base / "pack" / "image.bin", base / "bare", upstream_worktree, v.load_validated())
    got = {f["rva"]: f["size"] for f in json.loads(path.read_text())["functions"]}
    # Pick is a leaf that dispatches through a jump table: its extent ends where its table does
    truth = dict(s.sizes)
    assert {hex(r): got.get(r) for r in truth} == {hex(r): n for r, n in truth.items()}   # Add, Sub, Mul only by pointer; Unused by nothing
    assert set(got) == set(truth)                           # and nothing that is not a function
    assert found["pct_code_covered"] > 95.0
