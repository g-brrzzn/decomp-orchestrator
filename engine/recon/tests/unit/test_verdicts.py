# SPDX-License-Identifier: AGPL-3.0-or-later
"""The verdicts of the execution check kept from one search to the next: the same answer, and none that is not asked anew
when something it depends on is another."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")
pytest.importorskip("z3", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

sys.path.insert(0, str(Path(__file__).parent))
import asm as T  # noqa: E402
from asm import BASE, Asm, C, I, R, mem  # noqa: E402
from test_knowledge import program  # noqa: E402

from recon.core import knowledge as kn  # noqa: E402
from recon.core.inference.shapes import Named  # noqa: E402
from recon.core.structuring import evaluate as ev  # noqa: E402
from recon.core.synthesis import candidates as cd  # noqa: E402
from recon.core.synthesis import verdicts as vd  # noqa: E402

AT = 0x3000


def _function() -> Asm:
    """f(p, q): p->a = q->b + 1."""
    return Asm(AT)(T.load(R.RAX, mem(R.RDX, 8)))(I.create_reg_i32(C.ADD_RM64_IMM8, R.RAX, 1))(T.store(mem(R.RCX), R.RAX))(T.ret())


@pytest.fixture()
def runs(monkeypatch):
    made: list[int] = []
    real = ev.compare
    monkeypatch.setattr(ev, "compare", lambda *a, **k: made.append(1) or real(*a, **k))
    return made


def _search(store):
    r = list(cd.Generator(program(_function(), store=store), BASE + AT).stages())[-1]
    return [(x.digest, x.verdict) for x in r.candidates], r.disagreed


def test_a_search_made_again_says_the_same_and_runs_nothing(runs):
    store = kn.MemoryStore()
    first = _search(store)
    assert first[0] and runs
    runs.clear()
    assert _search(store) == first and not runs
    assert _search(None) == first and runs           # as it says without a store


def test_a_verdict_is_asked_anew_when_a_class_it_steps_over_has_another_size(monkeypatch):
    p = program(_function(), store=kn.MemoryStore())
    g = cd.Generator(p, BASE + AT)
    body, (_f, sig, callees) = g.make(cd.Choice(), set()).body, g.lowered(cd.Choice())
    asked: list[int] = []

    def compare(_body, _fn, _conv, _sig, _callees, size, _image, objects):
        asked.append(size(Named(1)))
        return ev.Verdict(True, 96, asked[-1])
    monkeypatch.setattr(ev, "compare", compare)

    def said(bytes_: int) -> int:
        v = vd.Verdicts(p, g.fn)
        got = v.of(body, sig, callees, lambda t: bytes_, ())
        v.keep()
        return got.complete
    assert [said(16), said(16), said(24), said(24), said(16)] == [16, 16, 24, 24, 16] and asked == [16, 24, 16]


def test_what_infers_types_and_signatures_is_not_the_check():
    """A change there makes other trees, which are asked anew; what was said of the same trees stays."""
    closure = kn.import_closure(kn.VERDICT_ROOTS)
    assert {"core/structuring/evaluate.py", "core/ir/interp.py", "core/evaluate.py", "core/inference/shapes.py"} <= closure
    assert not {"core/inference/types.py", "core/inference/signature.py", "core/inference/sites.py", "core/structuring/build.py"} & closure
