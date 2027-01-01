# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a decorated MSVC name says of its function's signature: parameters and result as the convention passes them.

A decorated name encodes the function's type: where it lives (global, static or instance member, which adds `this`), its
calling convention, its result and its parameters. This reads that encoding into the same slots the platform's headers
give imports (`headers.py`): an integer, pointer, reference or enumeration is an integer slot of its width, `float` and
`double` floating-point slots. Whatever the convention does not pass in a register as one value (a class by value, a
variadic list, a member pointer, a template argument it does not read) makes the name say nothing: None, never a guess.

Template arguments say nothing of how a value is passed: they are read past, in a list of back-references of their own.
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
        self.counted = True                        # whether `types` is known to hold them all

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
                self.take()
                if self.take() != "$":
                    raise Unreadable("nested name")       # a name local to a function, an unnamed namespace
                self._fragment()
                self.template_arguments()
                continue
            self._fragment()

    def _fragment(self) -> None:
        end = self.s.find("@", self.k)
        if end <= self.k or self.peek() == "?":
            raise Unreadable("unterminated fragment")
        self.k = end + 1

    def template_arguments(self) -> None:
        """Past the arguments of a template, up to and including the '@' that ends them."""
        saved, self.types, counted, self.counted = self.types, [], self.counted, False
        while self.peek() != "@":
            if self.peek(2) == "$0":              # a number: one digit, or letters for its hexadecimal digits
                self.take(2)
                if self.peek() == "?":
                    self.take()
                if not self.take().isdigit():
                    end = self.s.find("@", self.k)
                    if end < 0 or not set(self.s[self.k:end]) <= set("ABCDEFGHIJKLMNOP"):
                        raise Unreadable("number")
                    self.k = end + 1
            elif self.peek(3) in ("$$V", "$$Z"):  # an empty pack, the end of one
                self.take(3)
            elif self.peek(4) == "$$$V":
                self.take(4)
            else:
                self._pointee()
        self.take()
        self.types, self.counted = saved, counted

    def _function(self) -> None:
        """Past the type of a function something points to. Its parameters are counted among the back-references in a way
        not relied on here: one that follows is not read."""
        if self.take() != "A":
            raise Unreadable("calling convention")
        self._pointee()
        while self.peek() not in ("X", "@", "Z"):
            self._pointee()
        if self.peek() == "Z":
            raise Unreadable("variadic")
        self.take()
        if self.take() != "Z":
            raise Unreadable("exception specification")
        self.counted = False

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
            if not self.counted:
                raise Unreadable("back-reference after a type read past")
            if k >= len(self.types):
                raise Unreadable("back-reference")
            return self.types[k]
        if c in "PQRSA" or (c == "$" and self.peek(2) == "$Q"):
            if c == "$":
                self.take(2)
            if self.peek() == "6":
                self.take()
                self._function()
            else:
                if self.peek() == "E":           # __ptr64
                    self.take()
                if self.take() not in "ABCD":    # const and volatile of what it points to
                    raise Unreadable("pointer qualifier")
                if self.peek() == "8" or self.peek(2) == "$$":
                    raise Unreadable("pointer to member")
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
        """Skips what a pointer points to, or a type that only has to be read past."""
        c = self.peek()
        if c in ("V", "U", "T"):
            self.take()
            self.name()
        elif c.isdigit() and not self.counted:
            self.take()                            # one of a list not kept: nothing is asked of it
        elif self.peek(3) == "$$C":                # a qualified type as a template argument
            self.take(3)
            if self.take() not in "ABCD":
                raise Unreadable("qualifier")
            self._pointee()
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
            template = r.peek() == "$"
            if template:
                r.take()
            if template and r.peek() != "?":
                code = ""
                r._fragment()
            else:
                if template:
                    r.take()
                code = r.take()
            if code == "_":
                code += r.take()
            structor = code in ("0", "1")
            if code == "B":
                return None                       # a conversion: its result is written elsewhere
            if template:
                r.template_arguments()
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
