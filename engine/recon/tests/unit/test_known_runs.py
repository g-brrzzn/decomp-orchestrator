# SPDX-License-Identifier: AGPL-3.0-or-later
"""The execution check remembers how the machine code ended, and what lies in untouched memory: for one question only."""
from recon.core.inference.signature import INT, Signature, Slot
from recon.core.structuring import evaluate as ev

ONE, TWO = Signature((), None), Signature((), Slot(INT, 32))


def ask(fn, conv, callees, image=None, bits=frozenset()):
    return ev._known(fn, conv, ONE, callees, frozenset(), (), bits, image)


def test_runs_are_shared_only_by_the_same_question():
    fn, conv = object(), object()
    first = ask(fn, conv, {1: ONE})
    assert ask(fn, conv, {1: ONE}) is first
    assert ask(fn, conv, {1: TWO}) is not first          # a callee read another way
    assert ask(object(), conv, {1: ONE}) is not first    # another function
    assert ask(fn, conv, {1: ONE}, bits=frozenset({1})) is not first
    assert ask(fn, conv, {1: ONE}) is first


def test_only_the_last_questions_are_kept():
    conv = object()
    for _ in range(ev.KEPT * 3):
        ask(object(), conv, {})
    assert len(ev._KNOWN) == ev.KEPT


def test_untouched_memory_is_that_of_the_image_asked():
    a, b = (lambda at, n: b"\1" * n if at == 64 else None), (lambda at, n: b"\2" * n if at == 64 else None)
    assert [ev.World(3, image).byte(64) for image in (a, b, a)] == [1, 2, 1]
    world = ev.World(3, a)
    world.write(64, 1, 9)
    assert world.byte(64) == 9 and ev.World(3, a).byte(64) == 1       # what one run writes no other sees
    assert ev.World(3, a).byte(4096) == ev.World(3, b).byte(4096) and ev.World(3, a).byte(4096) == ev.World(3, a)._lies(4096)
