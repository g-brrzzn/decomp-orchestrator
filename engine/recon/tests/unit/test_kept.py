# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a call leaves as it was: the volatile registers a function of the image may change, read off its code and its
callees' (`x64_msvc/writes.py`), and a caller that keeps a value in one of the others across the call. And what a call
leaves where its result goes: a callee whose own code leaves open whether it returns is read as returning by a caller
that uses what it leaves there; a reading of the results that contradicts the code gives way to one as well supported."""
import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

import asm as T  # noqa: E402
from asm import BASE, Asm, C, I, R, mem  # noqa: E402

from recon.adapters.x64_msvc import program as pg  # noqa: E402
from recon.adapters.x64_msvc.abi import CALLING, SOURCE  # noqa: E402
from recon.adapters.x64_msvc.writes import REGISTERS, Writes  # noqa: E402
from recon.core.inference.signature import INT, NotReconstructed, Slot  # noqa: E402
from recon.core.ir import passes, validate  # noqa: E402
from recon.core.synthesis import candidates as cd  # noqa: E402


def image(*fns: Asm):
    code = {f.rva: f.assemble()[0] for f in fns}

    def read(rva: int, n: int) -> bytes:
        return code[rva][:n]

    return Writes(read, lambda rva: len(code[rva]) if rva in code else None, BASE), code


def program(*fns: Asm, kept: bool) -> cd.Program:
    writes, code = image(*fns)

    def normal(at: int):
        rva = at - BASE
        if rva not in code:
            raise NotReconstructed("NO_SUCH_FUNCTION")
        a = pg.analyse(code[rva], rva, BASE, None, None, (lambda t: writes.kept(t - BASE)) if kept else None)
        assert isinstance(a, pg.Analysis), a
        return validate.require(validate.admit(passes.normalise(pg.to_ir(a, BASE), CALLING), CALLING))

    return cd.Program(normal, SOURCE, CALLING, BASE, lambda at, n: None, lambda a, w: None, lambda at: None)


def leaf() -> Asm:
    """f(p): returns *p, changing rax only."""
    return Asm(0x6000)(T.load(R.RAX, mem(R.RCX)))(T.ret())


def keeper() -> Asm:
    """g(p): keeps p in r10 across a call of f, then returns *(p + 8)."""
    g = Asm(0x3000)(T.mov_rr(R.R10, R.RCX))(T.sub_rsp(40))
    g.branch(C.CALL_REL32_64, 0x6000)
    return g(T.load(R.RAX, mem(R.R10, 8)))(T.add_rsp(40))(T.ret())


def test_a_function_changes_the_registers_it_writes_and_its_callees_change():
    writes, _code = image(leaf(), keeper())
    assert writes.changed(0x6000) == {"rax"}
    assert writes.changed(0x3000) == {"rax", "r10"}             # its own, and the callee's
    assert "r10" in writes.kept(0x6000) and "rax" not in writes.kept(0x6000)
    assert writes.kept(0x6000).isdisjoint({"rax", "xmm0"}) and "xmm0" not in writes.changed(0x6000)   # results: never kept


def test_what_is_not_read_off_code_changes_every_volatile_register():
    far = Asm(0x3000)(T.sub_rsp(40))
    far.branch(C.CALL_REL32_64, 0x9000)                          # a callee with no extent: an import, nothing known
    far(T.add_rsp(40))(T.ret())
    writes, _code = image(far)
    assert writes.changed(0x3000) == REGISTERS and writes.kept(0x3000) == frozenset()


def test_a_recursion_changes_only_what_its_functions_write():
    loop = Asm(0x4000)(T.load(R.RAX, mem(R.RCX)))                 # f calls itself and g, g calls f: rax and rdx, no more
    loop.branch(C.CALL_REL32_64, 0x4000)
    loop.branch(C.CALL_REL32_64, 0x4100)
    loop(T.ret())
    other = Asm(0x4100)(T.load(R.RDX, mem(R.RCX)))
    other.branch(C.CALL_REL32_64, 0x4000)
    other(T.ret())
    writes, _code = image(loop, other)
    assert writes.changed(0x4000) == writes.changed(0x4100) == {"rax", "rdx"}


def test_a_value_kept_in_a_volatile_register_the_callee_leaves_alone_is_read_after_the_call():
    assert program(leaf(), keeper(), kept=False).signature(BASE + 0x3000) is None     # the convention alone: r10 is gone
    s = program(leaf(), keeper(), kept=True).signature(BASE + 0x3000)
    assert s is not None and s.params == (Slot(INT, 64),) and s.result == Slot(INT, 64)


def test_a_caller_that_uses_what_a_callee_may_return_reads_the_callee_as_returning_it():
    h = Asm(0x6000)(I.create_reg_mem(C.MOV_R32_RM32, R.EAX, mem(R.RCX)))(I.create_mem_reg(C.MOV_RM32_R32, mem(R.RCX, 4), R.EAX))(T.ret())
    g = Asm(0x3000)(T.sub_rsp(40))                              # h(p) loads *p into eax and stores it too: a result, or left
    g.branch(C.CALL_REL32_64, 0x6000)
    g(I.create_reg_i32(C.ADD_RM32_IMM8, R.EAX, 1))(T.add_rsp(40))(T.ret())   # g computes with it: to g, h returns it
    p = program(h, g, kept=False)
    s = p.signature(BASE + 0x6000)
    assert s is not None and s.result is None and ("or-result", "i:32") in s.evidence
    s = p.signature(BASE + 0x3000)
    assert s is not None and s.result == Slot(INT, 32)


def test_a_reading_of_the_results_that_contradicts_the_code_gives_way_to_one_as_well_supported():
    f = Asm(0x5000)(I.create_mem_i32(C.CMP_RM32_IMM8, mem(R.RCX), 0))
    f.branch(C.JE_REL8_64, "L")
    f(I.create_reg_mem(C.MOV_R32_RM32, R.EAX, mem(R.RCX)))(T.ret())        # xmm0 here is what f was given
    f.label("L")(I.create_reg_mem(C.CVTSI2SD_XMM_RM64, R.XMM0, mem(R.RCX, 8)))(I.create_reg_i32(C.MOV_R32_IMM32, R.EAX, 1))(T.ret())
    p = program(f, kept=False)
    first, second = p._results(BASE + 0x5000)[:2]
    assert first[0].kind == "f" and first[1] == second[1]       # a floating result first, as well supported as the integer
    s = p.signature(BASE + 0x5000)                              # which would take position 0 in rcx and in xmm0
    assert s is not None and s.params == (Slot(INT, 64),) and s.result == Slot(INT, 32)


def call(rva: int, target: int, *after) -> Asm:
    """f(...): calls `target` with whatever it was given, then `after`."""
    f = Asm(rva)(T.sub_rsp(40))
    f.branch(C.CALL_REL32_64, target)
    for i in after:
        f(i)
    return f(T.add_rsp(40))(T.ret())


def test_a_function_that_only_hands_on_an_open_result_leaves_its_own_open():
    h = Asm(0x6000)(I.create_reg_mem(C.MOV_R32_RM32, R.EAX, mem(R.RCX)))(I.create_mem_reg(C.MOV_RM32_R32, mem(R.RCX, 4), R.EAX))(T.ret())
    g = call(0x3000, 0x6000)                                     # hands on what h leaves, using none of it
    user = call(0x4000, 0x3000, I.create_reg_i32(C.ADD_RM32_IMM8, R.EAX, 1))
    p = program(h, g, user, kept=False)
    s = p.signature(BASE + 0x3000)
    assert s is not None and s.result is None and ("or-result", "i:32") in s.evidence
    s = p.signature(BASE + 0x4000)
    assert s is not None and s.result == Slot(INT, 32)


def test_a_caller_that_uses_the_upper_half_of_a_32_bit_result_reads_the_callee_as_returning_64_bits():
    h = Asm(0x6000)(I.create_reg_mem(C.MOV_R32_RM32, R.EAX, mem(R.RCX)))(T.ret())

    def tests(rva: int, test) -> Asm:                             # f(p): h(p) ? 1 : 2, on the half or the whole of it
        f = Asm(rva)(T.sub_rsp(40))
        f.branch(C.CALL_REL32_64, 0x6000)
        f(test)
        f.branch(C.JE_REL8_64, "zero")
        f(I.create_reg_i32(C.MOV_R32_IMM32, R.EAX, 1))(T.add_rsp(40))(T.ret())
        return f.label("zero")(I.create_reg_i32(C.MOV_R32_IMM32, R.EAX, 2))(T.add_rsp(40))(T.ret())

    wide = tests(0x3000, I.create_reg_reg(C.TEST_RM64_R64, R.RAX, R.RAX))
    low = tests(0x4000, I.create_reg_reg(C.TEST_RM32_R32, R.EAX, R.EAX))
    p = program(h, wide, low, kept=False)
    s = p.signature(BASE + 0x6000)
    assert s is not None and s.result == Slot(INT, 32) and ("or-wider", "i:64") in s.evidence
    for at, width in ((0x3000, 64), (0x4000, 32)):                # the source is written with the reading its own use shows
        assert p.signature(BASE + at) is not None
        g = cd.Generator(p, BASE + at)
        c = g.make(cd.Choice(), set())
        assert c is not None and c.verdict.agree
        assert g.lowered(cd.Choice())[2][BASE + 0x6000].result == Slot(INT, width)


def test_a_caller_that_leaves_an_argument_to_chance_shows_the_callee_does_not_take_it():
    """h(p, q) hands q on to what p points to; g calls h with p only, after another call: q is what that call left."""
    h = Asm(0x6000)(T.sub_rsp(40))(T.mov_rr(R.R8, R.RCX))(I.create_mem(C.CALL_RM64, mem(R.RCX)))(T.add_rsp(40))(T.ret())
    other = Asm(0x7000)(T.load(R.RDX, mem(R.RCX)))(T.load(R.RAX, mem(R.RDX)))(T.ret())
    g = Asm(0x3000)(T.push(R.RBX))(T.sub_rsp(32))(T.mov_rr(R.RBX, R.RCX))
    g.branch(C.CALL_REL32_64, 0x7000)
    g(T.mov_rr(R.RCX, R.RBX))
    g.branch(C.CALL_REL32_64, 0x6000)
    g(T.add_rsp(32))(T.pop(R.RBX))(T.ret())
    p = program(h, other, g, kept=False)
    assert len(p.signature(BASE + 0x6000).params) == 2
    s = p.signature(BASE + 0x3000)
    assert s is not None and s.params == (Slot(INT, 64),)
    c = cd.Generator(p, BASE + 0x3000).make(cd.Choice(), set())
    assert c is not None and c.verdict.agree and "Function6000(arg1)" in c.unit.text


def test_an_entry_value_moved_to_another_argument_is_the_callers_own():
    """f(a, b): b->slot(b): the object is moved from the second argument to the first, which makes it an argument."""
    f = Asm(0x3000)(T.sub_rsp(40))(T.load(R.RAX, mem(R.RDX)))(T.mov_rr(R.RCX, R.RDX))(I.create_mem(C.CALL_RM64, mem(R.RAX, 16)))
    f(T.add_rsp(40))(T.ret())
    p = program(f, kept=False)
    (s,) = cd.indirect_signatures(p.normal(BASE + 0x3000), SOURCE).values()
    assert s.params == (Slot(INT, 64),)


def test_a_member_of_a_cycle_that_cannot_be_read_does_not_take_what_does_not_call_it():
    """a <-> b, and a also calls itself through c, which reads a register nothing set: c has no signature, so a, which
    calls it, has none, and b, which calls a, has none; the reasons say which is the root."""
    c = Asm(0x5000)(T.sub_rsp(40))
    c.branch(C.CALL_REL32_64, 0x3000)
    c(T.load(R.RAX, mem(R.R10)))(T.add_rsp(40))(T.ret())            # r10 after a call: nobody set it
    a = Asm(0x3000)(T.sub_rsp(40))
    a.branch(C.CALL_REL32_64, 0x4000)
    a.branch(C.CALL_REL32_64, 0x5000)
    a(T.add_rsp(40))(T.ret())
    b = call(0x4000, 0x3000)
    p = program(a, b, c, kept=False)
    assert [p.signature(BASE + r) for r in (0x3000, 0x4000, 0x5000)] == [None] * 3
    assert p.why_unknown(BASE + 0x5000) == "READS_A_LOCATION_NOBODY_SET"
    assert {p.why_unknown(BASE + r) for r in (0x3000, 0x4000)} == {"CALLEE_SIGNATURE_UNKNOWN"}


def test_a_member_of_a_cycle_that_fails_only_against_an_early_assumption_is_read_in_the_end():
    """The cycle starts from "takes nothing, returns 64 bits". f(p) hands p to g and uses the low half of what it
    returns; g is read as taking p only once f is, and every member ends with a signature."""
    f = Asm(0x3000)(T.sub_rsp(40))(I.create_reg_reg(C.TEST_RM64_R64, R.RCX, R.RCX))
    f.branch(C.JE_REL32_64, "end")
    f.branch(C.CALL_REL32_64, 0x4000)
    f.label("end")(I.create_reg_i32(C.MOV_R32_IMM32, R.EAX, 1))(T.add_rsp(40))(T.ret())
    g = Asm(0x4000)(T.sub_rsp(40))(T.load(R.RCX, mem(R.RCX, 8)))
    g.branch(C.CALL_REL32_64, 0x3000)
    g(I.create_reg_i32(C.ADD_RM32_IMM8, R.EAX, 1))(T.add_rsp(40))(T.ret())
    p = program(f, g, kept=False)
    for r in (0x3000, 0x4000):
        s = p.signature(BASE + r)
        assert s is not None and s.params == (Slot(INT, 64),) and s.result == Slot(INT, 32)
