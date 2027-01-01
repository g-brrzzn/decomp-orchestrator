# SPDX-License-Identifier: AGPL-3.0-or-later
"""Handlers that clean up and throw again: in the function's graph (`ir/catching.py`), and written as `try` and `catch`
(`structuring/catching.py`)."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("iced_x86", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")
pytest.importorskip("z3", reason="needs the private venv (engine/recon/scripts/setup-venv.sh)")

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))
import asm as T  # noqa: E402
import irlab as L  # noqa: E402
from asm import BASE, Asm, C, I, R, mem  # noqa: E402
from test_ir import CAUGHT, HANDLED, eh_image  # noqa: E402

from recon.adapters.skyrim import normal as nf  # noqa: E402
from recon.adapters.x64_msvc import program as pg  # noqa: E402
from recon.adapters.x64_msvc.abi import CALLING, SOURCE  # noqa: E402
from recon.adapters.x64_msvc.unwind import UnwindCode, UnwindInfo  # noqa: E402
from recon.core.inference import shapes as ty  # noqa: E402
from recon.core.inference.signature import INT, NotReconstructed, Signature, Slot  # noqa: E402
from recon.core.ir import model, passes, validate  # noqa: E402
from recon.core.ir.build import UNCAUGHT  # noqa: E402
from recon.core.structuring import ast as A  # noqa: E402
from recon.core.structuring.catching import tried  # noqa: E402

WORK, FREE, THROW, HANDLER = 0x9000, 0x9100, 0x9200, 0x9A00
PROLOGUE = (UnwindCode(16, 0x20), UnwindCode(9, 8, "rbp", True))      # of a handler, the last step first


def function() -> Asm:
    """f(p, n): keeps p for the handler, calls work(n), returns n."""
    a = Asm()(T.sub_rsp(0x48))(T.store(mem(R.RSP, 0x50), R.RCX))(T.store(mem(R.RSP, 0x30), R.RBX))(T.mov_rr(R.RBX, R.RDX))(T.mov_rr(R.RCX, R.RDX))
    a.branch(C.CALL_REL32_64, WORK)
    return a(T.mov_rr(R.RAX, R.RBX))(T.load(R.RBX, mem(R.RSP, 0x30)))(T.add_rsp(0x48))(T.ret())


def handler(thrown: int = 0, more=()) -> Asm:
    """Handed f's frame in rdx: free(p), then throws what it caught again."""
    h = Asm(HANDLER)(T.store(mem(R.RSP, 16), R.RDX))(I.create_reg(C.PUSH_R64, R.RBP))(T.sub_rsp(0x20))(T.mov_rr(R.RBP, R.RDX))
    for i in more:
        h(i)
    h(T.load(R.RCX, mem(R.RBP, 0x50)))
    h.branch(C.CALL_REL32_64, FREE)
    h(I.create_reg_i32(C.MOV_R32_IMM32, R.EDX, 0))(I.create_reg_i32(C.MOV_R32_IMM32, R.ECX, thrown))
    h.branch(C.CALL_REL32_64, THROW)
    return h(I.create(C.INT3))


def code_of(h: Asm, monkeypatch):
    """The handler's code as the image gives it, or None."""
    code = h.assemble()[0]
    image = SimpleNamespace(image_base=BASE, read=lambda rva, n: code[rva - HANDLER: rva - HANDLER + n],
                            runtime_functions=lambda: [(HANDLER, HANDLER + len(code), 0)],
                            imported_through=lambda rva: "_CxxThrowException" if rva == THROW else None)
    monkeypatch.setattr(nf.uw, "read_unwind", lambda read, u: UnwindInfo(1, 3, 16, 2, None, 0x9000, 0x9100, None, PROLOGUE))
    return nf.rethrower(image, None, HANDLER)


def normal(code, ip: int = 0):
    fn = pg.to_ir(L.analysed(function()), BASE, [(L.RVA, L.RVA + 64, HANDLED)], eh_image(**{**CAUGHT, "ip": ((L.RVA, ip),)}), rethrower=lambda at: code)
    assert not isinstance(fn, pg.Refusal), fn
    return validate.require(validate.admit(passes.normalise(fn, CALLING), CALLING))


def source(fn) -> str:
    from recon.core.synthesis import candidates as cd

    I64 = Slot(INT, 64)
    known = {BASE + WORK: ("Work", Signature((I64,), None)), BASE + FREE: ("Free", Signature((I64,), None))}
    p = cd.Program(lambda at: fn, SOURCE, CALLING, BASE, lambda at, n: None, lambda a, w: None, known.get)
    x = cd.Generator(p, BASE + L.RVA).make(cd.Choice(), set())
    assert x.verdict.agree and x.verdict.complete
    return x.unit.text


@pytest.mark.parametrize("ip,question", [(0, model.CAUGHT), (-1, model.UNTHROWN)])
def test_a_handler_that_cleans_up_is_written_as_a_catch(ip, question, monkeypatch):
    """Around the call the exception data covers, or, where the compiler found none that throws, still there."""
    fn = normal(code_of(handler(), monkeypatch), ip)
    assert UNCAUGHT not in fn.assumptions
    assert [o.args[0].value for _b, o in fn.ops() if o.kind == "call" and o.args[0].value in model.QUESTIONS] == [question]
    text = source(fn)
    assert "    } catch (...) {\n        Free(arg1);\n        throw;\n    }\n" in text and hex(question)[2:].upper() not in text.upper()
    assert ("        Work(arg2);\n    } catch" in text) == (ip == 0)


def test_a_handler_that_does_something_else_leaves_the_function_without_source(monkeypatch):
    another = code_of(handler(thrown=1), monkeypatch)                                 # throws something of its own
    assert another is None
    writes = code_of(handler(more=(T.store(mem(R.RBP, 0x50), R.RSI),)), monkeypatch)  # changes what the function keeps
    for code in (another, writes):
        fn = normal(code)
        assert UNCAUGHT in fn.assumptions
        with pytest.raises(NotReconstructed) as e:
            source(fn)
        assert e.value.code == "CATCH_BLOCKS_NOT_REPRESENTED"


# ---------------------------------------------------------------------------------------- the tree

INT32, BYTE = ty.Int(32, True), ty.Int(8, False)
X = A.Local(1, INT32)


def ask(*then: A.Stmt, sense: str = "!=", other: tuple = ()) -> A.If:
    return A.If(A.Binary(sense, A.Call(model.CAUGHT, (), BYTE), A.Num(0, INT32), ty.Bool()), then, other)


def call(at: int, *args) -> A.Do:
    return A.Do(A.Call(at, args, ty.VOID))


FREES = (call(FREE, X), A.Halt())


def body(*stmts: A.Stmt) -> A.Body:
    return A.Body((X,), ty.VOID, stmts)


def test_the_block_holds_every_call_asked_about_and_nothing_before_or_after():
    got = tried(body(call(1), ask(*FREES), call(2), A.Assign(X, X), ask(*FREES), call(3), call(4))).stmts
    assert got == (call(1), A.Try((call(2), A.Assign(X, X), call(3)), (call(FREE, X), A.Throw())), call(4))


def test_the_arms_of_a_question_may_be_written_either_way():
    want = tried(body(ask(*FREES), call(2))).stmts
    assert tried(body(ask(call(2), sense="==", other=FREES))).stmts == want
    with pytest.raises(NotReconstructed):
        tried(body(ask(*FREES, sense="=="), call(2)))           # the handler where no exception arrives


def test_a_variable_made_in_the_block_and_used_after_it_is_made_before():
    y = A.Local(2, INT32)
    got = tried(body(ask(*FREES), A.Declare(y, A.Call(2, (), INT32)), A.Return(y))).stmts
    assert got == (A.Declare(y, None), A.Try((A.Assign(y, A.Call(2, (), INT32)),), (call(FREE, X), A.Throw())), A.Return(y))


@pytest.mark.parametrize("stmts", [
    (ask(*FREES), call(2), call(9), ask(*FREES), call(3)),                            # one between them is outside the block
    (ask(*FREES), call(2), ask(call(FREE, A.Num(0, INT32)), A.Halt()), call(3)),      # another handler
    (ask(call(FREE, X)), call(2)),                                                    # one that comes back
    (ask(*FREES), A.Do(A.Call(2, (A.Call(3, (), INT32),), ty.VOID))),                 # two calls, one question
    (A.Goto(1), ask(*FREES), A.Label(1), call(2)),                                    # a way into the middle
    (A.Loop("for", None, (call(5), ask(*FREES), call(2), call(6), ask(*FREES), call(3))),),
])
def test_what_a_try_block_would_not_say_is_refused(stmts):
    with pytest.raises(NotReconstructed):
        tried(body(*stmts))


def test_a_tree_without_questions_is_left_alone():
    b = body(call(1), A.Return(None))
    assert tried(b) is b
