# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a decorated MSVC name says of its function's signature: parameters and result as the convention passes them.

A decorated name encodes the function's type: where it lives (global, static or instance member, which adds `this`), its
calling convention, its result and its parameters. This reads that encoding into the same slots the platform's headers
give imports (`headers.py`): an integer, pointer, reference or enumeration is an integer slot of its width, `float` and
`double` floating-point slots. Whatever the convention does not pass in a register as one value (a class by value, a
variadic list, a member pointer, a template argument it does not read) makes the name say nothing: None, never a guess.
"""
from __future__ import annotations

from recon.core.inference.signature import FLOAT, INT, Signature, Slot

#: one-letter types: (kind, width)
BASIC = {"C": (INT, 8), "D": (INT, 8), "E": (INT, 8), "F": (INT, 16), "G": (INT, 16), "H": (INT, 32), "I": (INT, 32),
         "J": (INT, 32), "K": (INT, 32), "M": (FLOAT, 32), "N": (FLOAT, 64), "O": (FLOAT, 64)}
#: types after an underscore
EXTENDED = {"J": (INT, 64), "K": (INT, 64), "N": (INT, 8), "W": (INT, 16), "S": (INT, 16), "U": (INT, 32)}
#: instance member functions by their access letter (each takes `this`), static members, and global functions
INSTANCE, STATIC, GLOBAL = set("AEIMQU"), set("CKS"), set("Y")
EVIDENCE = (("declared", "decorated-name"),)


class Unreadable(ValueError):
    pass


class _Reader:
    def __init__(self, s: str) -> None:
        self.s, self.k = s, 0
        self.types: list[Slot | None] = []         # parameter back-references: types longer than one letter, in order

    def peek(self, n: int = 1) -> str:
        return self.s[self.k:self.k + n]

    def take(self, n: int = 1) -> str:
        if self.k + n > len(self.s):
            raise Unreadable("truncated")
        out = self.s[self.k:self.k + n]
        self.k += n
        return out

    def name(self) -> None:
        """Scope fragments up to and including their terminating '@' (back-references are single digits)."""
        while True:
            c = self.peek()
            if c == "":
                raise Unreadable("truncated name")
            if c == "@":
                self.take()
                return
            if c.isdigit():
                self.take()
                continue
            if c == "?":
                raise Unreadable("template or nested name")
            end = self.s.find("@", self.k)
            if end < 0:
                raise Unreadable("unterminated fragment")
            self.k = end + 1

    def type(self, result: bool = False) -> Slot | None:
        """One type as a slot; None for void. Unreadable for what no register slot carries."""
        start = self.k
        c = self.take()
        if c == "X":
            return None
        if c in BASIC:
            return Slot(*BASIC[c])
        if c == "_":
            e = self.take()
            if e not in EXTENDED:
                raise Unreadable(f"type _{e}")
            return Slot(*EXTENDED[e])
        if c.isdigit() and not result:
            k = int(c)
            if k >= len(self.types):
                raise Unreadable("back-reference")
            return self.types[k]
        if c in "PQRSA" or (c == "$" and self.peek(2) == "$Q"):
            if c == "$":
                self.take(2)
            if self.peek() == "E":           # __ptr64
                self.take()
            if self.take() not in "ABCD":    # const and volatile of what it points to
                raise Unreadable("pointer qualifier")
            if self.peek() in ("6", "8") or self.peek(2) == "$$":
                raise Unreadable("pointer to function or member")
            self._pointee()
            out = Slot(INT, 64)
        elif c == "W":
            if self.take() != "4":
                raise Unreadable("enumeration base")
            self.name()
            out = Slot(INT, 32)
        else:
            raise Unreadable(f"type {c}")       # a class, structure or union by value, and the rest
        if not result and self.k - start > 1:
            self.types.append(out)
        return out

    def _pointee(self) -> None:
        """Skips what a pointer points to."""
        c = self.peek()
        if c in ("V", "U", "T"):
            self.take()
            self.name()
        else:
            saved = list(self.types)
            self.type(result=True)
            self.types = saved


def signature(symbol: str) -> Signature | None:
    """The signature a decorated function name encodes, or None when it says nothing the convention passes in registers."""
    if not symbol.startswith("?"):
        return None
    try:
        r = _Reader(symbol)
        r.take()
        structor = False
        if r.peek() == "?":
            r.take()
            if r.peek() == "$":
                return None                       # a template's name
            code = r.take()
            if code == "_":
                code += r.take()
            structor = code in ("0", "1")
        r.name()                                  # the scopes, and their terminator
        where = r.take()
        if where in INSTANCE:
            if r.take() != "E" or r.take() not in "ABCD":
                return None
            this = True
        elif where in STATIC or where in GLOBAL:
            this = False
        else:
            return None                           # thunks, special data
        if r.take() != "A":                       # __cdecl: the one convention x64 has
            return None
        if structor:
            if r.take() != "@":
                return None
            # the x64 convention's constructors give back `this` in the result register; destructors give nothing
            result = Slot(INT, 64) if code == "0" else None
        else:
            if r.peek() == "?":
                return None                       # a qualified class result
            result = r.type(result=True)
        params: list[Slot] = []
        if r.peek() == "X":
            r.take()
        else:
            while r.peek() not in ("@", "Z", ""):
                p = r.type()
                if p is None:
                    return None
                params.append(p)
            if r.peek() == "Z":
                return None                       # variadic
            r.take()                              # '@'
        if r.take() != "Z":
            return None
        if r.k != len(symbol):
            return None
        return Signature(((Slot(INT, 64),) if this else ()) + tuple(params), result, EVIDENCE)
    except Unreadable:
        return None


__all__ = ["signature"]
