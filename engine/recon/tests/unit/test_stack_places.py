# SPDX-License-Identifier: AGPL-3.0-or-later
"""Places of the stack that are not what they first look like (a variable past a call's arguments, an argument's place put
to another use, an argument written before a branch), and what a call through a value returns."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")
pytest.importorskip("z3", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))
import asm as T  # noqa: E402
from asm import BASE, Asm, C, I, R, mem  # noqa: E402
from test_kept import program  # noqa: E402


def _made(p, at: int):
    from recon.core.synthesis import candidates as cd

    x = cd.Generator(p, BASE + at).make(cd.Choice(), set())
    assert x is not None and x.verdict.agree and x.verdict.complete, x and x.verdict
    return x.unit.text


def _four() -> Asm:
    """h(a, b, c, d): returns a + b + c + d."""
    h = Asm(0x6000)(I.create_reg_mem(C.LEA_R64_M, R.RAX, mem(R.RCX, 0, R.RDX)))(T.add_rr(R.RAX, R.R8))
    return h(T.add_rr(R.RAX, R.R9))(T.ret())


def _const(at: int, v: int):
    return I.create_mem_i32(C.MOV_RM64_IMM32, mem(R.RSP, at), v)


def test_a_write_no_call_can_see_is_no_argument():
    """Written after the only call that could take it: nothing is passed and nothing reads it."""
    f = Asm(0x3000)(T.sub_rsp(56))
    f.branch(C.CALL_REL32_64, 0x6000)
    f(_const(32, 9))(T.add_rsp(56))(T.ret())
    assert "9" not in _made(program(_four(), f, kept=False), 0x3000).split("\n{")[-1]


def test_a_word_past_one_nothing_wrote_is_no_argument():
    """A call writes all it passes: with the fifth place left alone, what is in the sixth is no sixth argument."""
    f = Asm(0x3000)(T.sub_rsp(56))(_const(40, 9))
    f.branch(C.CALL_REL32_64, 0x6000)
    f(T.add_rsp(56))(T.ret())
    assert "(arg1, arg2, arg3, arg4)" in _made(program(_four(), f, kept=False), 0x3000)


def test_a_word_past_the_written_arguments_may_still_be_one():
    from recon.core.inference import locals as fr
    from recon.core.ir.model import Const, Op
    from recon.adapters.x64_msvc.abi import CALLING

    call = Op("call", (), (Const(1, 64), *(Const(0, 64),) * 4), (("sp", -64),), (), (7,))
    assert fr._may_pass(call, -64 + 40, CALLING, {(7,): {-64 + 32, -64 + 40}})
    assert fr._may_pass(call, -64 + 32, CALLING, {})                    # the first past the registers needs no other
    assert not fr._may_pass(call, -64 + 40, CALLING, {(7,): {-64 + 40}})


def test_a_write_of_sixteen_bytes_writes_both_its_words():
    """The fifth and sixth words written at once, the seventh alone: none of them is missing, so the seventh may be passed."""
    from recon.core.inference import locals as fr

    f = Asm(0x3000)(T.sub_rsp(72))(I.create_reg_reg(C.ADDPS_XMM_XMMM128, R.XMM0, R.XMM1))
    f(I.create_mem_reg(C.MOVUPS_XMMM128_XMM, mem(R.RSP, 32), R.XMM0))(_const(48, 9))
    f.branch(C.CALL_REL32_64, 0x6000)
    f(T.add_rsp(72))(T.ret())
    fn = program(_four(), f, kept=False).normal(BASE + 0x3000)
    (call,) = [o for _b, o in fn.ops() if o.kind == "call"]
    sp = call.attr("sp")
    written = fr._written_for_calls(fn, fr._Frame(fn), 8)
    assert written[call.at] >= {sp + 32, sp + 40, sp + 48}, (sp, written)


def test_an_arguments_place_put_to_another_use_starts_as_the_argument():
    """f(p, b, c, d, e): *p = e, then the place of e holds four bytes, set one at a time and read as one."""
    f = Asm(0x3000)(T.load(R.RAX, mem(R.RSP, 40)))(T.store(mem(R.RCX), R.RAX))
    for k in range(4):
        f(I.create_mem_i32(C.MOV_RM8_IMM8, mem(R.RSP, 40 + k), k + 1))
    f(I.create_reg_mem(C.MOV_R32_RM32, R.EAX, mem(R.RSP, 40)))(T.ret())
    assert "arg5" in _made(program(f, kept=False), 0x3000)


def test_two_calls_are_each_passed_their_own_fifth_argument():
    h = Asm(0x6000)(T.load(R.RAX, mem(R.RSP, 40)))(T.add_rr(R.RAX, R.RCX))(T.add_rr(R.RAX, R.RDX))
    h(T.add_rr(R.RAX, R.R8))(T.add_rr(R.RAX, R.R9))(T.ret())
    f = Asm(0x3000)(T.sub_rsp(56))
    for fifth in (5, 6):
        f(_const(32, fifth))
        for reg in (R.RCX, R.RDX, R.R8, R.R9):
            f(T.mov_ri(reg, 1))
        f.branch(C.CALL_REL32_64, 0x6000)
    f(T.add_rsp(56))(T.ret())
    text = _made(program(h, f, kept=False), 0x3000)
    assert ", 5)" in text and ", 6)" in text, text


@pytest.mark.parametrize("fifth,says", [(_const(32, 9), ", 9)"), (T.store(mem(R.RSP, 32), R.R8), ", arg3)")])
def test_a_fifth_argument_written_before_a_branch_is_passed(fifth, says):
    f = Asm(0x3000)(T.sub_rsp(56))(fifth)(T.mov_rr(R.RAX, R.RCX))(T.cmp32(R.EDX, 0))
    f.branch(C.JE_REL32_64, "join")
    f(T.store(mem(R.RAX, 8), R.RDX)).label("join")
    for reg, v in ((R.RCX, 1), (R.RDX, 2), (R.R8, 3), (R.R9, 4)):
        f(T.mov_ri(reg, v))
    f(I.create_mem(C.CALL_RM64, mem(R.RAX)))(T.mov_ri(R.RAX, 0))(T.add_rsp(56))(T.ret())
    assert says in _made(program(f, kept=False), 0x3000)


def test_an_object_stops_below_the_slot_of_a_saved_register():
    """`push rbx; sub rsp, 40h; h(&buffer)` with the buffer at rsp+20h: 20h bytes of the frame are its own."""
    from recon.core.synthesis import candidates as cd

    h = Asm(0x6000)(T.load(R.RAX, mem(R.RCX)))(T.ret())
    f = Asm(0x3000)(T.push(R.RBX))(T.sub_rsp(64))(T.mov_rr(R.RBX, R.RCX))(T.lea(R.RCX, mem(R.RSP, 32)))
    f.branch(C.CALL_REL32_64, 0x6000)
    f(T.mov_rr(R.RAX, R.RBX))(T.add_rsp(64))(T.pop(R.RBX))(T.ret())
    low, _sig, _callees = cd.Generator(program(h, f, kept=False), BASE + 0x3000).lowered(cd.Choice())
    assert [o.attr("size") for _b, o in low.ops() if o.kind == "frame"] == [32]


def _site(f: Asm, **kw):
    from recon.core.inference.sites import indirect_signatures
    from recon.adapters.x64_msvc.abi import SOURCE

    p = program(f, kept=False)
    return list(indirect_signatures(p.normal(BASE + 0x3000), SOURCE, **kw).values())


def test_results_that_meet_before_they_are_computed_with_are_integers():
    """`(a ? f() : g()) == 1`, the floating location handed on afterwards all the same."""
    f = Asm(0x3000)(T.sub_rsp(56))(T.mov_rr(R.R10, R.RDX))(T.cmp32(R.ECX, 0))
    f.branch(C.JE_REL32_64, "other")
    f(I.create_mem(C.CALL_RM64, mem(R.R10)))
    f.branch(C.JMP_REL32_64, "join")
    f.label("other")(I.create_mem(C.CALL_RM64, mem(R.R10, 8)))
    f.label("join")(T.cmp32(R.EAX, 1))
    f.branch(C.JE_REL32_64, "out")
    f(I.create_reg_reg(C.MOVAPS_XMM_XMMM128, R.XMM1, R.XMM0))(I.create_mem(C.CALL_RM64, mem(R.R10, 16)))
    f.label("out")(T.add_rsp(56))(T.ret())
    assert [s.result.kind for s in _site(f)[:2]] == ["i", "i"]


def test_what_a_call_leaves_for_the_return_is_its_result_when_the_function_returns_one():
    from recon.core.inference.shapes import INT, Slot

    f = Asm(0x3000)(T.sub_rsp(40))(I.create_mem(C.CALL_RM64, mem(R.RCX)))(T.add_rsp(40))(T.ret())
    assert [s.result for s in _site(f)] == [None]
    assert [s.result for s in _site(f, returned=Slot(INT, 32))] == [Slot(INT, 32)]
