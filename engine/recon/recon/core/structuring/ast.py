# SPDX-License-Identifier: AGPL-3.0-or-later
"""The source-level tree: typed expressions and statements. It says what C++ the emitter writes, not how it is laid out.

Names of variables are numbers here; the emitter chooses the text. Two trees are the same candidate exactly when their
`data` is equal.
"""
from __future__ import annotations

from dataclasses import dataclass, fields
from functools import cache
from typing import Iterator, Union

from recon.core.canonical import digest
from recon.core.inference.shapes import CType


@dataclass(frozen=True, slots=True)
class Local:
    """A parameter or a local variable. Parameters have the numbers below the number of parameters."""

    id: int
    type: CType


@dataclass(frozen=True, slots=True)
class Num:
    """`value` is the bit pattern."""

    value: int
    type: CType


@dataclass(frozen=True, slots=True)
class Unary:
    op: str                      # - ~ ! and "fabs" and "sqrt", of a floating value
    arg: "Expr"
    type: CType


@dataclass(frozen=True, slots=True)
class Binary:
    op: str
    left: "Expr"
    right: "Expr"
    type: CType


@dataclass(frozen=True, slots=True)
class Cast:
    """`implicit`: the language converts by itself where the expression stands."""

    arg: "Expr"
    type: CType
    implicit: bool = False


@dataclass(frozen=True, slots=True)
class Field:
    """base->member"""

    base: "Expr"
    offset: int
    type: CType


@dataclass(frozen=True, slots=True)
class Index:
    """base[index]; with no index, *base. As the base of a member: base[index].member (`member` is its offset)."""

    base: "Expr"
    index: "Expr | None"
    type: CType
    member: int | None = None


@dataclass(frozen=True, slots=True)
class AddressOf:
    arg: "Expr"
    type: CType


@dataclass(frozen=True, slots=True)
class Global:
    address: int
    type: CType


@dataclass(frozen=True, slots=True)
class Object:
    """The address of an object of the function's own, `size` bytes at `offset` of its frame. `type`: a pointer to what it
    holds, or to void when nothing here says."""

    offset: int
    size: int
    type: CType


@dataclass(frozen=True, slots=True)
class Inside:
    """The address `offset` bytes from where a pointer points: a member's, taken as a pointer to what it holds."""

    base: "Expr"
    offset: int
    type: CType


@dataclass(frozen=True, slots=True)
class Bits:
    """The bits of a floating value as an integer, or of an integer as a floating value."""

    arg: "Expr"
    type: CType


@dataclass(frozen=True, slots=True)
class Call:
    target: int
    args: tuple["Expr", ...]
    type: CType
    state: int = -1                  # the exception state it is made in, when an exception there cleans something up


@dataclass(frozen=True, slots=True)
class CallThrough:
    """A call through a value (a function pointer, a virtual function's table entry): the pointer, the arguments, the type
    of the result, and the call's place in the machine code, which names its signature (`Types.callees`)."""
    pointer: "Expr"
    args: tuple["Expr", ...]
    type: CType
    site: tuple
    state: int = -1


@dataclass(frozen=True, slots=True)
class Quiet:
    """A call made inside a function that may not throw, written in line (`cleaning.py`)."""

    call: "Call | CallThrough"
    type: CType


@dataclass(frozen=True, slots=True)
class Choose:
    cond: "Expr"
    yes: "Expr"
    no: "Expr"
    type: CType


Expr = Union[Local, Num, Unary, Binary, Cast, Field, Index, AddressOf, Global, Object, Inside, Bits, Call, CallThrough, Quiet, Choose]


@dataclass(frozen=True, slots=True)
class Assign:
    to: Expr
    value: Expr


@dataclass(frozen=True, slots=True)
class Do:
    """An expression for its effect."""

    value: Expr


@dataclass(frozen=True, slots=True)
class If:
    cond: Expr
    then: tuple["Stmt", ...]
    other: tuple["Stmt", ...] = ()


@dataclass(frozen=True, slots=True)
class Loop:
    """`form`: "while" (cond before the body), "do" (after it) or "ever" (no cond)."""

    form: str
    cond: Expr | None
    body: tuple["Stmt", ...]


@dataclass(frozen=True, slots=True)
class Arm:
    """One body of a switch and the values that lead to it; with none, the default. It never runs into the next."""

    values: tuple[int, ...]
    body: tuple["Stmt", ...]


@dataclass(frozen=True, slots=True)
class Switch:
    cond: Expr
    arms: tuple[Arm, ...]


@dataclass(frozen=True, slots=True)
class Halt:
    """Control never comes here: what stands before it does not return. (The machine code has a breakpoint.)"""


@dataclass(frozen=True, slots=True)
class Return:
    value: Expr | None


@dataclass(frozen=True, slots=True)
class Break:
    pass


@dataclass(frozen=True, slots=True)
class Continue:
    pass


@dataclass(frozen=True, slots=True)
class Goto:
    label: int


@dataclass(frozen=True, slots=True)
class Label:
    label: int


@dataclass(frozen=True, slots=True)
class Try:
    """`try { body } catch (...) { handler }`: what the questions of a checked tree are written as (`catching.py`)."""

    body: tuple["Stmt", ...]
    handler: tuple["Stmt", ...]


@dataclass(frozen=True, slots=True)
class Throw:
    """`throw;`, the end of a handler."""


@dataclass(frozen=True, slots=True)
class Declare:
    var: Local
    value: Expr | None


@dataclass(frozen=True, slots=True)
class Scope:
    """The life of an object of the frame with a destructor (`cleaning.py`): made by `build` (one call handed the object first,
    or what its constructor does, written in line), or only declared, and destroyed at every way out of `body`. Without a `block` the body goes on to the function's end."""

    offset: int
    function: int
    build: tuple["Stmt", ...]
    body: tuple["Stmt", ...]
    block: bool


Stmt = Union[Assign, Do, If, Loop, Switch, Halt, Return, Break, Continue, Goto, Label, Declare, "Try", "Throw", "Scope"]


@dataclass(frozen=True)
class Body:
    """A function body with what it needs declared. Addresses are absolute."""

    params: tuple[Local, ...]
    result: CType
    stmts: tuple[Stmt, ...]
    assumptions: tuple[str, ...] = ()

    def digest(self) -> str:
        return digest([[data(p) for p in self.params], data(self.result), [data(s) for s in self.stmts]])


@cache
def names_of(kind: type) -> tuple[str, ...]:
    """The fields of a kind of node, looked up once: trees are walked very often."""
    return tuple(f.name for f in fields(kind))


def data(x):
    """A tree as plain data, with the kind of each node."""
    if isinstance(x, tuple):
        return [data(y) for y in x]
    if hasattr(x, "__dataclass_fields__"):
        return [type(x).__name__, *(data(getattr(x, n)) for n in names_of(type(x)))]
    return x


def parts(x) -> tuple:
    """The expressions and statements directly inside a node."""
    out: list = []
    for n in names_of(type(x)):
        v = getattr(x, n)
        if type(v) is tuple:
            out += [y for y in v if type(y) in KINDS]
        elif type(v) in KINDS:
            out.append(v)
    return tuple(out)


def walk(x) -> Iterator:
    yield x
    for p in parts(x):
        yield from walk(p)


def rebuild(x, f):
    """The node with `f` applied to each node directly inside it."""
    new = {}
    for fl in fields(x):
        v = getattr(x, fl.name)
        if isinstance(v, tuple):
            new[fl.name] = tuple(f(y) if isinstance(y, NODES) else y for y in v)
        elif isinstance(v, NODES):
            new[fl.name] = f(v)
    if all(getattr(x, k) == v for k, v in new.items()):
        return x
    return type(x)(**{fl.name: new.get(fl.name, getattr(x, fl.name)) for fl in fields(x)})


EXPRS = (Local, Num, Unary, Binary, Cast, Field, Index, AddressOf, Global, Object, Inside, Bits, Call, CallThrough, Quiet, Choose)
STMTS = (Assign, Do, If, Loop, Switch, Arm, Halt, Return, Break, Continue, Goto, Label, Declare, Try, Throw, Scope)
NODES = EXPRS + STMTS
KINDS = frozenset(NODES)

__all__ = ["AddressOf", "Arm", "Assign", "Binary", "Bits", "Body", "Break", "Call", "CallThrough", "Cast", "Choose", "Continue", "Declare", "Do", "EXPRS", "Expr", "Field", "Global", "Goto", "Halt", "If", "Index", "Inside",
           "Label", "Local", "Loop", "NODES", "Num", "Object", "Quiet", "Return", "STMTS", "Scope", "Stmt", "Switch", "Throw", "Try", "Unary", "data", "parts", "rebuild", "walk"]
