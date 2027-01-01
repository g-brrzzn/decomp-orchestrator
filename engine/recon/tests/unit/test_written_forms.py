# SPDX-License-Identifier: AGPL-3.0-or-later
"""Forms of writing the bytes tell apart: a string's length as the call the compiler expands, a call's result kept before
it is passed on, eight bytes copied as two floating values; and the loops that are no string's length."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")
pytest.importorskip("z3", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

sys.path.insert(0, str(Path(__file__).parent))
from test_end_to_end import _build, engine  # noqa: E402

from recon.core.emitter.cpp import Emitter  # noqa: E402
from recon.core.inference import types as ty  # noqa: E402
from recon.core.structuring import ast as A  # noqa: E402

BYTE = ty.Int(8, True)
WORD = ty.Int(64, False)


@pytest.fixture(scope="module")
def target(toolchain, upstream_worktree, tmp_path_factory):
    return _build(toolchain, upstream_worktree, tmp_path_factory.mktemp("forms"), ("forms.cpp", "forms_callees.cpp"), "forms.cpp")


@pytest.fixture(scope="module")
def done(target, toolchain, upstream_worktree, tmp_path_factory):
    out = tmp_path_factory.mktemp("engine")
    _p, res = engine(target, toolchain, upstream_worktree, out)
    assert res is not None, _p.stderr[-2000:]
    return {r["rva"]: r for r in res["functions"]}, out


@pytest.mark.parametrize("name,written", [("Print", "strlen("), ("Query", "calls-named"), ("Anchor", "FloatPair")])
def test_the_form_the_bytes_show_is_found(name, written, target, done):
    rows, out = done
    row = rows[hex(target.s.names[name][0])]
    assert row["state"] == "BYTE_MATCHED", row
    assert written in (out / "out" / row["source"]).read_text() + " ".join(row["changes"])


def _length(names=lambda at: None, width=8, step=1, against=0, offset=False, between=False) -> str:
    """`i = -1; do ++i; while (p[i] != 0);` with one thing of it changed, as the emitter writes it."""
    char = ty.Int(width, True)
    p, i = A.Local(0, ty.Ptr(char)), A.Local(1, WORD)
    at = A.Binary("+", i, A.Num(1, WORD), WORD) if offset else i
    loop = A.Loop("do", A.Binary("!=", A.Index(p, at, char), A.Num(against, char), ty.BOOL),
                  (A.Assign(i, A.Binary("+", i, A.Num(step, WORD), WORD)),))
    init = [A.Declare(i, A.Num((1 << 64) - 1, WORD))]
    if between:
        init.append(A.Do(A.Call(0x1000, (p,), ty.VOID)))
    e = Emitter(None, 0, 0, names=names)     # type: ignore[arg-type]
    e.locals = {0: "arg1", 1: "index"}
    e.taken = {names(0x1000)} - {None}
    out: list[str] = []
    e.stmts((*init, loop), 1, out)
    return "\n".join(out)


def test_a_loop_up_to_the_first_zero_is_the_strings_length():
    assert _length() == "    unsigned long long index = strlen(reinterpret_cast<const char*>(arg1));"
    assert "wcslen(reinterpret_cast<const wchar_t*>(arg1))" in _length(width=16)


@pytest.mark.parametrize("change", [dict(width=32), dict(step=2), dict(against=10), dict(offset=True), dict(between=True),
                                    dict(names=lambda at: "strlen")])
def test_any_other_loop_stays_a_loop(change):
    text = _length(**change)
    assert "do {" in text and "const char*" not in text


@pytest.mark.parametrize("name,written", [("Chosen", "? 16 : 0"), ("Otherwise", "? 0 : 16"), ("Either", "? 40 : 7"), ("Kept", "? arg2 : 0"),
                                          ("Mask", "? -1 : 0")])
def test_a_choice_made_with_a_mask_is_written_as_the_choice(name, written, target, done):
    rows, out = done
    row = rows[hex(target.s.names[name][0])]
    text = (out / "out" / row["source"]).read_text() if row.get("source") else ""
    assert row["state"] in ("BYTE_MATCHED", "COMPILED") and written in text, (row["state"], row["reason"], row.get("refused"), text)


def test_two_bytes_set_by_one_store_are_written_as_two(target, done):
    """The compiler writes a two-byte constant of the source another way: the bytes are found only this way."""
    rows, out = done
    row = rows[hex(target.s.names["Cleared"][0])]
    assert row["state"] == "BYTE_MATCHED", (row["reason"], row.get("nearest"))
    text = (out / "out" / row["source"]).read_text()
    assert "signed char member8;" in text and "signed char member9;" in text
