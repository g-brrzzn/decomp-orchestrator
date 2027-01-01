# SPDX-License-Identifier: AGPL-3.0-or-later
"""Merges that merge only each other and one value are that value (`ir/build.py`, `simplify_phis`)."""
from recon.core.ir.build import simplify_phis
from recon.core.ir.model import Block, Fn, Phi, Term


def two_loops(second: int) -> Fn:
    """Two loop heads, each entered from the other too: what either holds is the other's, or what came in first."""
    given, other, a, b = range(4)
    blocks = (Block(0, 0, (), (), Term("branch", (4,), (1, 2))),
              Block(1, 1, (Phi(a, ((0, given), (2, b))),), (), Term("branch", (4,), (2, 3))),
              Block(2, 2, (Phi(b, ((0, second), (1, a))),), (), Term("goto", (), (1,))),
              Block(3, 3, (), (), Term("return", (a,))))
    return Fn(0, (("a0", given), ("a1", other), ("a2", 4)), (), {0: 64, 1: 64, 2: 64, 3: 64, 4: 1}, blocks, (), ())


def test_merges_of_each_other_and_one_value_are_that_value():
    fn = simplify_phis(two_loops(0))
    assert not any(b.phis for b in fn.blocks) and fn.blocks[3].term.args == (0,)


def test_merges_of_two_values_stay():
    fn = simplify_phis(two_loops(1))
    assert [len(b.phis) for b in fn.blocks] == [0, 1, 1, 0]
