# SPDX-License-Identifier: AGPL-3.0-or-later
"""The functions of an image from the image alone (`adapters/skyrim/discover.py`): compared with the linker's map, which
only the harness reads."""
from __future__ import annotations

import json
import sys

import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

from recon.adapters.skyrim.discover import _without_overlaps  # noqa: E402


def test_a_start_inside_another_function_is_left_out_and_a_gap_gives_way():
    assert _without_overlaps({0x100: 0x20, 0x110: 8, 0x200: 4}, set()) == {0x100: 0x20, 0x200: 4}
    assert _without_overlaps({0x100: 0x20, 0x110: 8}, {0x100}) == {0x110: 8}
    assert _without_overlaps({0x100: 0x10, 0x110: 8}, {0x100}) == {0x100: 0x10, 0x110: 8}


@pytest.fixture(scope="module")
def image(toolchain, upstream_worktree, tmp_path_factory):
    sys.path[:0] = [str(upstream_worktree / "tools/verifier"), str(upstream_worktree / "tools")]
    import synth

    base = tmp_path_factory.mktemp("discover")
    s = synth.build(toolchain.tool, toolchain.flags, base / "build", base / "pack", ("discover.cpp",), "discover.cpp")
    return s, base


def test_every_function_is_found_with_its_extent_from_the_image_alone(image, upstream_worktree):
    from recon.adapters.skyrim.discover import write_pack
    from recon.adapters.x64_msvc import validate as v

    s, base = image
    path, found = write_pack(base / "pack" / "image.bin", base / "bare", upstream_worktree, v.load_validated())
    got = {f["rva"]: f["size"] for f in json.loads(path.read_text())["functions"]}
    # A leaf that dispatches through a jump table (Pick) is not found yet: the leaf rule cannot bound `jmp rcx` (plan G5).
    pick = s.names["Pick"][0]
    truth = {rva: n for rva, n in s.sizes.items() if rva != pick}
    assert {hex(r): got.get(r) for r in truth} == {hex(r): n for r, n in truth.items()}   # Add, Sub, Mul only by pointer; Unused by nothing
    assert set(got) == set(truth)                           # and nothing that is not a function
    assert found["pct_code_covered"] > 70.0                 # all but Pick and its table
