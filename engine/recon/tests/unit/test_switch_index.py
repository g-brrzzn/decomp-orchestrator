# SPDX-License-Identifier: AGPL-3.0-or-later
"""The index of a switch where no one test shows it: a guard copied into each way in, a table's base a loop carries, and
an index its own arithmetic bounds."""
import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

import asm as A  # noqa: E402
from asm import BASE, Asm, C, I, R  # noqa: E402
from irlab import analysed, to_ir  # noqa: E402

from recon.adapters.x64_msvc.abi import CALLING  # noqa: E402
from recon.core.inference import dispatch as dp  # noqa: E402
from recon.core.ir import passes  # noqa: E402
from recon.core.ir.model import Const, Term  # noqa: E402


def rip(address):
    import iced_x86 as ix

    return ix.MemoryOperand(R.RIP, R.NONE, 1, address, 8)


def jump(a: Asm, names: list[str]) -> Asm:
    """A jump through the table `names` are the entries of, by the index in eax, with the image base in rdx."""
    a.lazy(lambda m: I.create_reg_mem(C.MOV_R32_RM32, R.ECX, A.mem(R.RDX, m["table"], R.RAX, 4)))
    return a(A.add_rr(R.RCX, R.RDX))(I.create_reg(C.JMP_RM64, R.RCX))


def table(a: Asm, names: list[str]) -> Asm:
    return a.label("table").data(lambda m: b"".join(m.get(n, 0).to_bytes(4, "little") for n in names))


def index_of(a: Asm):
    """The switch's cases by index, as `dispatch.switches` reads them."""
    fn = dp.switches(passes.normalise(to_ir(a), CALLING), lambda at, w: read(a, at, w))
    (t,) = [b.term for b in fn.blocks if b.term.kind == "switch"]
    return t.attr("cases")


def read(a: Asm, at: int, w: int):
    code, _m = a.assemble()
    o = at - BASE - a.rva
    return int.from_bytes(code[o : o + w // 8], "little") if 0 <= o <= len(code) - w // 8 else None


def test_a_guard_copied_into_each_way_in_still_bounds_the_index():
    a = Asm()
    a(I.create_reg_reg(C.TEST_RM64_R64, R.R8, R.R8)).branch(C.JE_REL32_64, "second")
    for reg, name in ((R.RCX, "first"), (R.RDX, "second")):
        a.label(name)(I.create_reg_mem(C.LEA_R32_M, R.EAX, A.mem(reg, -16)))
        a(A.cmp32(R.EAX, 3)).branch(C.JA_REL32_64, "default")
        if name == "first":
            a.branch(C.JMP_REL32_64, "dispatch")
    a.label("dispatch")(I.create_reg_mem(C.LEA_R64_M, R.RDX, rip(BASE)))
    names = ["x", "y", "x", "default"]
    jump(a, names)
    a.label("x")(A.mov_ri(R.RAX, 1))(A.ret()).label("y")(A.mov_ri(R.RAX, 2))(A.ret()).label("default")(A.mov_ri(R.RAX, 3))(A.ret())
    table(a, names)
    cases = index_of(a)
    assert [i for i, _b in cases] == [0, 1, 2, 3] and cases[0][1] == cases[2][1] != cases[1][1]


def test_a_table_base_a_loop_carries_in_a_register_is_read():
    a = Asm()
    a(I.create_reg_mem(C.LEA_R64_M, R.R8, rip(BASE)))
    a.label("outer")(I.create_reg_reg(C.ADD_RM32_R32, R.R9D, R.ECX))
    a.label("inner")(A.cmp32(R.ECX, 2)).branch(C.JA_REL32_64, "out")
    a(I.create_reg_reg(C.MOV_RM32_R32, R.EAX, R.ECX))
    a.lazy(lambda m: I.create_reg_mem(C.MOV_R32_RM32, R.EAX, A.mem(R.R8, m["table"], R.RAX, 4)))
    a(A.add_rr(R.RAX, R.R8))(I.create_reg(C.JMP_RM64, R.RAX))
    a.label("a")(I.create_reg_mem(C.LEA_R64_M, R.R8, rip(BASE)))        # set again in the inner loop only: two merges
    a(I.create_reg_i32(C.ADD_RM32_IMM32, R.ECX, 1)).branch(C.JMP_REL32_64, "inner")
    a.label("b")(I.create_reg_i32(C.ADD_RM32_IMM32, R.ECX, 2)).branch(C.JMP_REL32_64, "outer")
    a.label("out")(I.create_reg_reg(C.MOV_RM32_R32, R.EAX, R.R9D))(A.ret())
    table(a, ["a", "b", "out"])
    assert [i for i, _b in index_of(a)] == [0, 1, 2]


@pytest.mark.parametrize("shift", [0, 4])
def test_an_index_its_arithmetic_bounds_needs_no_guard(shift):
    a = Asm()
    if shift:
        a(I.create_reg_i32(C.SHR_RM32_IMM8, R.ECX, shift))
    a(I.create_reg_i32(C.AND_RM32_IMM8, R.ECX, 3))(I.create_reg_reg(C.MOV_RM32_R32, R.EAX, R.ECX))
    a(I.create_reg_mem(C.LEA_R64_M, R.RDX, rip(BASE)))
    names = ["x", "y", "x", "z"]
    jump(a, names)
    a.label("x")(A.mov_ri(R.RAX, 1))(A.ret()).label("y")(A.mov_ri(R.RAX, 2))(A.ret()).label("z")(A.mov_ri(R.RAX, 3))(A.ret())
    table(a, names)
    assert [d.bound for d in analysed(a).switches.values()] == [3]
    assert [i for i, _b in index_of(a)] == [0, 1, 2, 3]


def test_what_a_guard_says_of_the_index_of_the_time_before_is_not_said_of_the_next():
    """x is merged round a loop; the way back tests the x it had and passes on x + 1, which may be one more."""
    from recon.core.ir.model import Block, Fn, Op, Phi

    start, x, more, was, first, wide, by4, place, to = range(9)
    entry = Block(0, 0, (), (Op("ult", (first,), (start, Const(1, 32))),), Term("branch", (first,), (1, 3)))
    table = BASE + 0x5000                     # four entries of 4 bytes: where each index goes
    ops = (Op("zext", (wide,), (x,)), Op("shl", (by4,), (wide, Const(2, 8))), Op("add", (place,), (by4, Const(table, 64))), Op("load", (to,), (place,)))
    cases = (("cases", ((0x50, 2), (0x51, 2), (0x52, 2), (0x53, 3))),)
    head = Block(1, 1, (Phi(x, ((0, start), (2, more))),), ops, Term("switch", (to,), (2, 3), cases))
    back = Block(2, 2, (), (Op("add", (more,), (x, Const(1, 32))), Op("ult", (was,), (x, Const(3, 32)))), Term("branch", (was,), (1, 3)))
    fn = Fn(0, (("a0", start),), (), {0: 32, 1: 32, 2: 32, 3: 1, 4: 1, 5: 64, 6: 64, 7: 64, 8: 32}, (entry, head, back, Block(3, 3, (), (), Term("return"))), (), ())
    (t,) = [b.term for b in dp.switches(fn, lambda at, w: 0x50 + (at - table) // 4).blocks if b.term.kind == "switch"]
    assert [i for i, _b in t.attr("cases")] == [0, 1, 2, 3]


def test_an_index_nothing_bounds_stays_unresolved():
    a = Asm()
    a(I.create_reg_reg(C.MOV_RM32_R32, R.EAX, R.ECX))(I.create_reg_mem(C.LEA_R64_M, R.RDX, rip(BASE)))
    names = ["x", "y"]
    jump(a, names)
    a.label("x")(A.mov_ri(R.RAX, 1))(A.ret()).label("y")(A.mov_ri(R.RAX, 2))(A.ret())
    table(a, names)
    assert not analysed(a).switches


@pytest.mark.parametrize("value,resolved", [(2, True), (5, False)])      # within the guard's bound, and beyond it
def test_a_way_from_a_test_of_one_value_joins_the_guarded_one(value, resolved):
    """`if (x != k) ...; else if (x == 2) goto the jump`: a byte is compared, and the jump is entered past the guard too."""
    a = Asm()
    a(I.create_reg_mem(C.LEA_R64_M, R.R8, rip(BASE)))
    a(I.create_reg_mem(C.MOVZX_R32_RM8, R.EAX, A.mem(R.RCX))).label("again")
    a(I.create_reg_reg(C.CMP_RM8_R8, R.DL, R.AL)).branch(C.JE_REL32_64, "guard")
    a(I.create_reg_i32(C.CMP_AL_IMM8, R.AL, value)).branch(C.JNE_REL32_64, "default")
    a(I.create_reg_i32(C.TEST_RM8_IMM8, R.DL, 64)).branch(C.JNE_REL32_64, "dispatch").branch(C.JMP_REL32_64, "default")
    a.label("guard")(I.create_reg_i32(C.CMP_AL_IMM8, R.AL, 3)).branch(C.JA_REL32_64, "default")
    names = ["x", "y", "x", "default"]
    a.label("dispatch")
    a.lazy(lambda m: I.create_reg_mem(C.MOV_R32_RM32, R.ECX, A.mem(R.R8, m["table"], R.RAX, 4)))
    a(A.add_rr(R.RCX, R.R8))(I.create_reg(C.JMP_RM64, R.RCX))
    a.label("x")(A.mov_ri(R.RAX, 1))(A.ret()).label("y")(A.mov_ri(R.RAX, 2))(A.ret()).label("default")(A.mov_ri(R.RAX, 3))(A.ret())
    table(a, names)
    assert [(d.bound, len(d.targets)) for d in analysed(a).switches.values()] == ([(3, 4)] if resolved else [])
    if not resolved:
        return
    assert [i for i, _b in index_of(a)] == [0, 1, 2, 3]


def test_an_index_bounded_by_an_earlier_test_is_found():
    a = Asm()
    a(A.cmp32(R.ECX, 2)).branch(C.JA_REL32_64, "default")(I.create_reg_reg(C.TEST_RM64_R64, R.R9, R.R9)).branch(C.JE_REL32_64, "default")
    a(I.create_reg_reg(C.MOV_RM32_R32, R.EAX, R.ECX))(I.create_reg_mem(C.LEA_R64_M, R.RDX, rip(BASE)))
    names = ["x", "y", "x"]
    jump(a, names)
    a.label("x")(A.mov_ri(R.RAX, 1))(A.ret()).label("y")(A.mov_ri(R.RAX, 2))(A.ret()).label("default")(A.mov_ri(R.RAX, 3))(A.ret())
    table(a, names)
    assert [i for i, _b in index_of(a)] == [0, 1, 2]
