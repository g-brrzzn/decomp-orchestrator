# SPDX-License-Identifier: AGPL-3.0-or-later
"""The frame read as the source saw it (plan G4): arguments on the stack, objects whose address leaves, structures moved
whole; and a `switch` and a call that never returns written as such. Compiled, reconstructed blind, compiled again."""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")
pytest.importorskip("z3", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

sys.path.insert(0, str(Path(__file__).parent))
import asm as T  # noqa: E402
from asm import BASE, Asm, C, I, R, mem  # noqa: E402
from test_end_to_end import _build, engine  # noqa: E402

SOURCE = "frames.cpp"
HAS_SOURCE = ("BYTE_MATCHED", "COMPILED")


@pytest.fixture(scope="module")
def target(toolchain, upstream_worktree, tmp_path_factory):
    return _build(toolchain, upstream_worktree, tmp_path_factory.mktemp("frames"), (SOURCE, "never.cpp"), SOURCE)


@pytest.fixture(scope="module")
def done(target, toolchain, upstream_worktree, tmp_path_factory):
    out = tmp_path_factory.mktemp("engine")
    p, res = engine(target, toolchain, upstream_worktree, out)
    assert res is not None, p.stderr[-2000:]
    return {r["rva"]: r for r in res["functions"]}, out


@pytest.mark.parametrize("name, says", [
    ("Six", "arg6"), ("CallsSix", ", 3, 4, "), ("OneLocal", "&local1"), ("LocalArray", "local1["), ("LocalStruct", "Class1 local1;"),
    ("Copy", "arg2->"), ("Choose", "switch ("), ("OrStop", "__declspec(noreturn)"),
])
def test_what_the_frame_holds_is_written_as_the_source_has_it(name, says, target, done):
    rows, out = done
    row = rows[hex(target.s.names[name][0])]
    assert row["state"] in HAS_SOURCE, (row["state"], row["reason"], row.get("detail"), row.get("refused"))
    assert row["execution"]["complete"] > 0
    text = (out / "out" / row["source"]).read_text()
    assert says in text, text


@pytest.mark.parametrize("name, says", [
    ("Greater", "float Function"), ("Size", "fabs(arg1)"), ("Turned", "return -*arg1;"), ("Nothing", "return 0.0f;"), ("Flag", "char Function"),
])
def test_a_value_left_only_to_be_returned_is_returned(name, says, target, done):
    """The greater of two, a size, a turned sign, a constant and a byte: nothing else uses what is in the result register."""
    rows, out = done
    row = rows[hex(target.s.names[name][0])]
    assert row["state"] in HAS_SOURCE, (row["state"], row["reason"], row.get("detail"), row.get("refused"))
    text = (out / "out" / row["source"]).read_text()
    assert says in text and "void Function" not in text, text


@pytest.mark.parametrize("name", ["NotedIf", "Between"])
def test_what_is_returned_is_not_left_out_for_a_nearer_form(name, target, done):
    """`return false` at one exit says the call at the other is returned too; a structure is returned by its address."""
    rows, out = done
    row = rows[hex(target.s.names[name][0])]
    assert row["state"] in HAS_SOURCE, (row["state"], row["reason"])
    text = (out / "out" / row["source"]).read_text()
    assert "return" in text, text
    assert not any(line.startswith("void Function") and not line.endswith(";") for line in text.splitlines()), text


@pytest.mark.parametrize("name, call", [("Visited", "(arg2, arg1)"), ("Last", "(arg1, 7)")])
def test_a_last_call_through_a_table_is_written_and_its_result_handed_on(name, call, target, done):
    """`return v->visit(n);` is a jump. What the callee returns does not show; no argument is what only helped two change places."""
    rows, out = done
    row = rows[hex(target.s.names[name][0])]
    assert row["state"] == "BYTE_MATCHED", (row["state"], row["reason"], row.get("refused"))
    text = (out / "out" / row["source"]).read_text()
    assert text.rstrip().endswith("}") and f"{call};" in text and "return reinterpret_cast<" in text, text


@pytest.mark.parametrize("name, calls", [("Dropped", ["(arg1->member0, arg1)"]), ("Handed", ["(arg1, arg2, arg3)"])])
def test_what_is_left_in_an_argument_location_is_no_argument(name, calls, target, done):
    """Work done before a call leaves values behind; two calls through one entry take the same. What the function was
    given and hands on untouched is not taken for less."""
    rows, out = done
    row = rows[hex(target.s.names[name][0])]
    assert row["state"] in HAS_SOURCE, (row["state"], row["reason"], row.get("refused"))
    text = (out / "out" / row["source"]).read_text()
    for call in calls:
        assert f"{call};" in text, text
    assert len(set(re.findall(r"\(\*\)\(([^)]*)\)", text))) == 1, text


def test_what_was_computed_before_a_write_is_kept_not_what_was_read(target, done):
    """The product was there before the first write, so it is what the source kept; the read alone would come after it."""
    rows, out = done
    row = rows[hex(target.s.names["Crossed"][0])]
    assert row["state"] in HAS_SOURCE, (row["state"], row["reason"])
    kept = [line for line in (out / "out" / row["source"]).read_text().splitlines() if line.startswith("    float ") and "=" in line]
    assert len(kept) == 1 and "*" in kept[0], (out / "out" / row["source"]).read_text()


def test_a_loop_longer_than_a_run_is_checked_to_its_end(target, done):
    """Forty calls whatever the arguments: no run ends within the usual limits, so some are given more room. Its end is a
    comparison, not the processor's flags spelled out."""
    rows, out = done
    row = rows[hex(target.s.names["AllNames"][0])]
    assert row["state"] in HAS_SOURCE, (row["state"], row["reason"], row.get("disagreed"))
    assert row["execution"]["complete"] > 0
    text = (out / "out" / row["source"]).read_text()
    assert "^" not in text and re.search(r"<|>=|!=", text), text


@pytest.mark.parametrize("name, says, never", [("Swapped", "member", "double"), ("Joined", "float", "double"), ("Whole", "double", "float ")])
def test_two_floats_moved_as_one_are_two_and_a_double_is_one(name, says, never, target, done):
    rows, out = done
    row = rows[hex(target.s.names[name][0])]
    assert row["state"] in HAS_SOURCE, (row["state"], row["reason"], row.get("refused"))
    text = (out / "out" / row["source"]).read_text()
    assert says in text and never not in text, text


def test_a_jump_through_a_pointer_takes_what_the_calls_through_it_take(target, done):
    """The last call only hands on what the function was given; the one in the loop, through the same pointer, shows it
    takes one argument. Alone, such a jump still says nothing."""
    rows, out = done
    row = rows[hex(target.s.names["Emptied"][0])]
    assert row["state"] in HAS_SOURCE, (row["state"], row["reason"], row.get("refused"))
    assert "(arg1);" in (out / "out" / row["source"]).read_text()
    assert rows[hex(target.s.names["Silent"][0])]["reason"] == "INDIRECT_CALL"


def test_a_call_that_never_comes_back_leaves_the_result_to_its_caller(target, done, toolchain, upstream_worktree, tmp_path):
    """`Thrown` has no exit, so its code does not say it returns nothing. Who reads the result of `Option`, which ends in
    `return Thrown(p);`, is not refused; and once its callers are known, it is the `int` they read."""
    rows, _out = done
    at = {name: target.s.names[name][0] for name in ("Option", "UsesOption")}
    row = rows[hex(at["UsesOption"])]
    assert row["state"] in HAS_SOURCE, (row["state"], row["reason"], row.get("refused"))

    known = ("--knowledge", str(tmp_path / "known.db"))
    p, _res = engine(target, toolchain, upstream_worktree, tmp_path, extra=(*known, "--analyse"))
    assert p.returncode == 0, p.stderr[-2000:]
    _p, res = engine(target, toolchain, upstream_worktree, tmp_path, functions=[at["Option"]], extra=known)
    text = (tmp_path / "out" / res["functions"][0]["source"]).read_text()
    assert re.search(r"^(unsigned )?int Function", text, re.M) and re.search(r"return Function[0-9A-F]+\(arg1\);", text), text


def test_a_small_field_returned_as_an_int_is_an_int(target, done):
    """A caller that uses the whole of it keeps its own signature: read as a byte, the rest would be a value nobody set."""
    rows, out = done
    for name in ("Kind", "KindOr"):
        row = rows[hex(target.s.names[name][0])]
        assert row["state"] in HAS_SOURCE, (name, row["state"], row["reason"])
        text = (out / "out" / row["source"]).read_text()
        assert "int Function" in text and "char Function" not in text, text


def test_a_fifth_argument_the_callee_never_reads_is_passed_all_the_same():
    """h(a, b, c, d) as its own code says; g writes a fifth argument for it, so g calls it with five."""
    from recon.core.synthesis import candidates as cd
    from test_kept import program

    h = Asm(0x6000)(I.create_reg_mem(C.LEA_R64_M, R.RAX, mem(R.RCX, 0, R.RDX)))(I.create_reg_reg(C.ADD_R64_RM64, R.RAX, R.R8))
    h(I.create_reg_reg(C.ADD_R64_RM64, R.RAX, R.R9))(T.ret())
    g = Asm(0x3000)(T.sub_rsp(56))(I.create_mem_i32(C.MOV_RM32_IMM32, mem(R.RSP, 32), 9))
    g.branch(C.CALL_REL32_64, 0x6000)
    g(T.add_rsp(56))(T.ret())
    p = program(h, g, kept=False)
    assert len(p.signature(BASE + 0x6000).params) == 4
    x = cd.Generator(p, BASE + 0x3000).make(cd.Choice(), set())
    assert x is not None and x.verdict.agree and "(arg1, arg2, arg3, arg4, 9)" in x.unit.text


@pytest.mark.parametrize("read_first", [True, False])
def test_what_is_kept_in_an_arguments_place_once_it_is_read_says_nothing_of_it(read_first):
    """f(p, b, c, d, e): *p = e, then the place of e holds four flags, set a byte at a time and read as one. Where nothing
    reads what the caller left there, the place tells nothing, and the function is refused."""
    from test_kept import program

    place = mem(R.RSP, 40)
    f = Asm(0x3000)
    if read_first:
        f(T.load(R.RAX, place))(T.store(mem(R.RCX), R.RAX))
    for k in range(4):
        f(I.create_mem_i32(C.MOV_RM8_IMM8, mem(R.RSP, 40 + k), k))
    f(I.create_reg_mem(C.MOV_R32_RM32, R.EAX, place))(T.ret())
    p = program(f, kept=False)
    s = p.signature(BASE + 0x3000)
    if read_first:
        assert [(x.kind, x.width) for x in s.params][4:] == [("i", 64)]
    else:
        assert s is None and p.why_unknown(BASE + 0x3000) == "STACK_ARGUMENTS"


def test_the_check_sees_what_an_object_holds_when_its_address_is_handed_on():
    """f(n): p = {n, 7}; h(&p). A tree without the store of 7 passes h another object, and is rejected."""
    from recon.core.structuring import ast as A
    from recon.core.structuring import evaluate as ev
    from recon.core.synthesis import candidates as cd
    from recon.core.synthesis.candidates import objects_of, size_of
    from test_kept import program

    h = Asm(0x6000)(T.load(R.RAX, mem(R.RCX)))(I.create_reg_mem(C.ADD_R64_RM64, R.RAX, mem(R.RCX, 8)))(T.ret())
    f = Asm(0x3000)(T.sub_rsp(56))(T.store(mem(R.RSP, 32), R.RCX))(I.create_mem_i32(C.MOV_RM64_IMM32, mem(R.RSP, 40), 7))
    f(I.create_reg_mem(C.LEA_R64_M, R.RCX, mem(R.RSP, 32)))
    f.branch(C.CALL_REL32_64, 0x6000)
    f(T.add_rsp(56))(T.ret())
    p = program(h, f, kept=False)
    g = cd.Generator(p, BASE + 0x3000)
    x = g.make(cd.Choice(), set())
    assert x is not None and x.verdict.agree
    low, sig, callees = g.lowered(cd.Choice())
    assert len(objects_of(low)) == 1
    stores = [s for s in x.body.stmts if isinstance(s, A.Assign) and s.value == A.Num(7, s.value.type)]
    assert len(stores) == 1
    bad = A.Body(x.body.params, x.body.result, tuple(s for s in x.body.stmts if s is not stores[0]))
    v = ev.compare(bad, g.fn, p.conv, sig, callees, size_of(x.types), p.image, objects=objects_of(low))
    assert not v.agree and v.why == "calls differ"
