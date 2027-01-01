# SPDX-License-Identifier: AGPL-3.0-or-later
"""What signatures and source-level types are made of: the data alone, apart from the code that infers them, so that what
only reads them (a tree, its execution) does not depend on how they are found."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Union


class Evidence(str, Enum):
    PROVEN = "PROVEN"
    CONSTRAINED = "CONSTRAINED"
    INFERRED = "INFERRED"
    AMBIGUOUS = "AMBIGUOUS"
    UNKNOWN = "UNKNOWN"


INT, FLOAT = "i", "f"


@dataclass(frozen=True, slots=True, order=True)
class Slot:
    """One argument or result: integer or floating point, and how many low bits of the location it uses."""

    kind: str
    width: int
    #: "signed" or "unsigned" when a declaration says so; code alone never decides it
    sign: str = ""


@dataclass(frozen=True)
class Signature:
    params: tuple[Slot, ...]
    result: Slot | None
    #: how well each part is supported, in a fixed order
    evidence: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Convention:
    """Where arguments and results live. `slots`: for each position the integer and the floating-point location."""

    slots: tuple[tuple[str, str], ...]
    result_int: str
    result_float: str

    def place(self, k: int, kind: str) -> str:
        """The location of position `k`; a position past the registers is on the stack, which has none (STACK_ARGUMENTS)."""
        if k >= len(self.slots):
            raise NotReconstructed("STACK_ARGUMENTS")
        return self.slots[k][0 if kind == INT else 1]

    def result(self, kind: str) -> str:
        return self.result_int if kind == INT else self.result_float


class NotReconstructed(ValueError):
    """The function needs something that is not supported. `code` is fixed text that says nothing about the function."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------------------------------- types

def signed(v: int, w: int) -> int:
    return v - (1 << w) if v >> (w - 1) & 1 else v


@dataclass(frozen=True, slots=True)
class Int:
    width: int
    signed: bool


@dataclass(frozen=True, slots=True)
class Float:
    width: int


@dataclass(frozen=True, slots=True)
class Bool:
    width: int = 8


@dataclass(frozen=True, slots=True)
class Ptr:
    to: "CType"
    width: int = 64


@dataclass(frozen=True, slots=True)
class Named:
    """A class of the layout, by number."""

    number: int
    width: int = 0


@dataclass(frozen=True, slots=True)
class Void:
    width: int = 0


CType = Union[Int, Float, Bool, Ptr, Named, Void]
BOOL, VOID = Bool(), Void()


@dataclass(frozen=True, slots=True)
class Member:
    offset: int
    type: CType
    evidence: Evidence = Evidence.CONSTRAINED


@dataclass(frozen=True, slots=True)
class Layout:
    """A class of which only the accessed members are known. `size`: known when it is the step of a pointer."""

    number: int
    members: tuple[Member, ...]
    size: int | None = None


# ---------------------------------------------------------------------------------------- the frame

def outgoing(conv: Convention, sp: int, k: int) -> int:
    """The place in the frame of the argument at position `k`, past the registers, of a call made with the stack pointer at
    `sp` (before the call): every argument has a word there, the first ones a home the caller only leaves room for."""
    return sp + 8 * k
