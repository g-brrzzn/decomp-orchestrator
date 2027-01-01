# SPDX-License-Identifier: AGPL-3.0-or-later
"""C++ text of a body and of what it needs declared. A pure function of the tree: the same tree gives the same bytes.

Names are neutral and stable: a class is named by its number, a member by its offset, a callee and a global by their
address, a local by its role. Nothing is named after what it might mean.
"""
from __future__ import annotations

import math
import struct
import re
from dataclasses import dataclass, field, replace
from typing import Callable, Iterable

from recon.core.inference import types as ty
from recon.core.inference.sites import is_variadic
from recon.core.inference.signature import NotReconstructed
from recon.core.structuring import ast as A
from recon.core.structuring.expanding import ROOT

INTS = {(8, True): "signed char", (8, False): "unsigned char", (16, True): "short", (16, False): "unsigned short",
        (32, True): "int", (32, False): "unsigned int", (64, True): "long long", (64, False): "unsigned long long"}
LEVEL = {"*": 13, "/": 13, "%": 13, "+": 12, "-": 12, "<<": 11, ">>": 11, "<": 10, "<=": 10, ">": 10, ">=": 10, "==": 9, "!=": 9, "&": 8, "^": 7, "|": 6, "&&": 5, "||": 4}
UNARY, POSTFIX, PRIMARY, CHOOSE, ASSIGN = 14, 15, 16, 3, 2
MAX_LAYOUT = 1 << 24
#: how many bytes of a frame after an object may be there for alignment alone
PADDING = 16
CLASS = re.compile(r"\bClass(\d+)\b")
#: the largest float: a literal above it, though it would round to it, is refused by the compiler (C2177)
FLOAT_MAX = (2 - 2 ** -23) * 2.0 ** 127
#: by the width of a character: the function that gives a string's length, and the type its argument has
LENGTH = {8: ("strlen", "char"), 16: ("wcslen", "wchar_t")}


@dataclass(frozen=True)
class Unit:
    """What one function needs: its text, and the names it gave to addresses."""

    text: str
    name: str
    callees: tuple[tuple[str, int], ...]      # (declared name, absolute address)
    globals: tuple[tuple[str, int], ...]
    lines: int
    parts: Parts | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class Parts:
    """A unit's text before it is put together, for a function that is written inside another's."""

    layouts: tuple[str, ...]
    declarations: tuple[str, ...]
    given: tuple[str, str]                    # the type and the name of its first parameter
    lines: tuple[str, ...]


def _renumbered(lines: Iterable[str], by: int) -> list[str]:
    """Lines of another unit, its classes numbered after this one's."""
    return [CLASS.sub(lambda m: f"Class{int(m[1]) + by}", x) for x in lines]


def type_name(t: ty.CType) -> str:
    if isinstance(t, ty.Int):
        return INTS[t.width, t.signed]
    if isinstance(t, ty.Float):
        return "float" if t.width == 32 else "double"
    if isinstance(t, ty.Bool):
        return "bool"
    if isinstance(t, ty.Ptr):
        return type_name(t.to) + "*"
    if isinstance(t, ty.Named):
        return f"Class{t.number}"
    return "void"


def float_text(bits: int, w: int) -> str:
    v = struct.unpack("<f", struct.pack("<I", bits))[0] if w == 32 else struct.unpack("<d", struct.pack("<Q", bits))[0]
    if math.isinf(v):
        return ("-" if v < 0 else "") + ("(1e300 * 1e300)" if w == 64 else "static_cast<float>(1e300 * 1e300)")
    if math.isnan(v):
        sign, rest = bits >> w - 1, bits & (1 << w - 1) - 1
        if rest != (0x7FC00000 if w == 32 else 0x7FF8 << 48):
            raise NotReconstructed("FLOAT_LITERAL")          # one with something to say in its low bits
        return ("-" if sign else "") + ("__builtin_nanf(\"0\")" if w == 32 else "__builtin_nan(\"0\")")
    if w == 64:
        return repr(v)
    for digits in range(1, 10):
        s = f"{v:.{digits}g}"
        try:
            if abs(float(s)) <= FLOAT_MAX and struct.unpack("<f", struct.pack("<f", float(s)))[0] == v:
                break
        except OverflowError:       # rounded up beyond the largest
            pass
    if "e" not in s and "." not in s:
        s += ".0"
    return s + "f"


def _view(a: str, b: str) -> str:
    """The name of the function that gives the bits of an `a` as a `b`."""
    return f"{b.replace(' ', '_')}_from_{a.replace(' ', '_')}"


class Emitter:
    inside: "Callable[[int], bool]" = staticmethod(lambda at: False)
    function: "Callable[[int], bool]" = staticmethod(lambda at: False)

    def __init__(self, types: ty.Types, image_base: int, rva: int, name: str | None = None, prefix: str = "",
                 names: "Callable[[int], str | None]" = lambda at: None, thread_local: "Callable[[int], bool]" = lambda at: False,
                 imported: "Callable[[int], bool]" = lambda at: False, inside: "Callable[[int], bool]" = lambda at: False,
                 float_pairs: bool = False, quiet: frozenset[int] = frozenset(), noexcept: bool = False, inline: "dict[int, Unit] | None" = None,
                 function: "Callable[[int], bool]" = lambda at: False) -> None:
        """`names(address)`: the name a declaration gives a callee, or None for the name made from its address;
        `quiet`: the callees known not to throw, declared `noexcept`; `noexcept`: whether the function itself is;
        `function(address)`: whether a function starts there;
        `inline`: the destructors, by address, whose bodies the function has written in line;
        `thread_local(address)`: whether the object there is a thread-local variable (D-074), declared so;
        `imported(address)`: whether a callee is an import called through its slot, declared `dllimport` with C linkage;
        `inside(address)`: whether it is a place of the image, whose address is written as an object's, not as a number;
        `float_pairs`: eight bytes only copied from memory to memory are copied as a pair of floating values."""
        self.t = types
        self.base = image_base
        self.name = name or f"Function{rva:X}"
        self.prefix = prefix
        self.names = names
        self.thread_local = thread_local
        self.imported = imported
        self.inside = inside
        self.float_pairs = float_pairs
        self.quiet = quiet
        self.noexcept = noexcept
        self.expanded: dict[int, str] = {}                              # the runtime's functions called by their own names
        self.function = function
        self.called: set[int] = set()                                   # the functions the body calls: declared with what they take
        self.pointed: dict[int, str] = {}                               # those whose address only is taken -> their names
        self.inline = inline or {}
        self.scopes: dict[int, A.Scope] = {}                            # the place of an object with a destructor -> its life
        self.quiets: dict[tuple[str, str], str] = {}                    # what calls, and may not throw: (result, the rest) -> its name
        self.classes: dict[str, str] = {}                               # the definition of such an object's class -> its name
        self.members: list[tuple[str, int]] = []                        # their constructors and destructors, (name, absolute address)
        self.pairs = False                                              # whether a copy was written as one
        self.lengths: dict[int, str] = {}                               # character width -> the length function used
        self.taken: set[str] = set()                                    # the names the body's callees are declared by
        self.callees: dict[int, str] = {}
        self.globals: dict[int, tuple[str, ty.CType | None]] = {}      # None: an object only its address is taken of
        self.locals: dict[int, str] = {}
        self.used: set[int] = set()
        self.noreturn: set[int] = set()
        self.breaks = False
        self.fabs = False
        self.roots: set[str] = set()                                    # the runtime's square roots used
        self.views: set[tuple[str, str]] = set()                        # (from, to) of the values read as another type's bits
        self.indexed: set[A.Object] = set()
        self.objects: dict[A.Object, tuple[str, int]] = {}             # an object of its own -> its name and how many elements

    # -- names ----------------------------------------------------------------------------------
    def type_name(self, t: ty.CType) -> str:
        return type_name(t)

    def local(self, v: A.Local) -> str:
        return self.locals[v.id]

    def name_locals(self, body: A.Body) -> None:
        for k, p in enumerate(body.params):
            self.locals[p.id] = f"arg{k + 1}"
        count: dict[str, int] = {}
        order: list[A.Local] = []
        for s in body.stmts:
            for x in A.walk(s):
                if isinstance(x, A.Local) and x.id not in self.locals and x not in order:
                    order.append(x)
        stepped = {s.to.id for x in body.stmts for s in A.walk(x) if isinstance(s, A.Assign) and isinstance(s.to, A.Local) and isinstance(s.value, A.Binary) and s.value.op in "+-" and s.value.left == s.to and isinstance(s.value.right, A.Num)}
        returned = {s.value.id for x in body.stmts for s in A.walk(x) if isinstance(s, A.Return) and isinstance(s.value, A.Local)}
        for x in order:
            if isinstance(x.type, ty.Ptr):
                role = "entry"
            elif x.id in returned:
                role = "result"
            elif x.id in stepped:
                role = "index"
            else:
                role = "value"
            count[role] = count.get(role, 0) + 1
            self.locals[x.id] = role if count[role] == 1 else f"{role}{count[role]}"

    def callee(self, at: int) -> str:
        if at not in self.callees:
            self.callees[at] = self.name if at == self.own else (self.names(at) or f"{self.prefix}Function{at - self.base:X}")
        return self.callees[at]

    def member(self, off: int) -> str:
        return f"member{off:X}"

    def object(self, x: A.Object) -> tuple[str, int]:
        """The object's name, and how many of what it holds it is (one is a plain variable, more an array)."""
        if x not in self.objects:
            to = x.type.to if isinstance(x.type, ty.Ptr) else ty.VOID
            # what is left of the frame after it may be padding: one word at most holds one value, else as many as fit
            one = isinstance(to, ty.Void) or x.size <= 8 and not isinstance(to, ty.Named) and x not in self.indexed
            n = (x.size if isinstance(to, ty.Void) else 1) if one else max(1, x.size // self.bytes_of(to))
            self.objects[x] = (f"local{len(self.objects) + 1}{'.value' if x.offset in self.scopes else ''}", n)
        return self.objects[x]

    def bytes_of(self, t: ty.CType) -> int:
        if not isinstance(t, ty.Named):
            return max(1, t.width // 8)
        lay = self.t.layout(t.number)
        if lay.size is not None:
            return lay.size
        if not lay.members:
            raise NotReconstructed("LAYOUT_SIZE")
        align = max(m.type.width // 8 for m in lay.members)
        return -(-max(m.offset + m.type.width // 8 for m in lay.members) // align) * align

    def has_member(self, c: ty.Named, off: int, t: ty.CType) -> bool:
        return any(m.offset == off and m.type == t for m in self.t.layout(c.number).members)

    def bytes_at(self, base: str, off: int, t: ty.CType) -> str:
        """An access the inferred layout has no member for: through the bytes at its offset (D-063)."""
        return f"*reinterpret_cast<{self.type_name(t)}*>(reinterpret_cast<unsigned char*>({base}) {'-' if off < 0 else '+'} 0x{abs(off):X})"

    def own_objects(self) -> list[str]:
        """The declarations of the function's own objects, by place in its frame."""
        out = []
        for x, (name, n) in sorted(self.objects.items(), key=lambda kv: kv[0].offset):
            if x.offset not in self.scopes:
                out.append(f"    {self._object(x, name, n)}")
        return out

    def _object(self, x: A.Object, name: str, n: int) -> str:
        to = x.type.to if isinstance(x.type, ty.Ptr) else ty.VOID
        if isinstance(to, ty.Void):
            return f"alignas(8) unsigned char {name}[0x{n:X}];"
        return f"{self.type_name(to)} {name}{f'[{n}]' if n > 1 else ''};"

    def made(self, s: A.Scope, depth: int) -> str:
        """The declaration of an object with a destructor, whose class has what the object is as its only member."""
        x = next((y for y in A.walk(s) if isinstance(y, A.Object) and y.offset == s.offset), None)
        if x is None:
            raise NotReconstructed("OBJECT_NOT_USED")
        whole, n = self.object(x)
        to = x.type.to if isinstance(x.type, ty.Ptr) else ty.VOID
        if isinstance(to, ty.Named) and n > 1 and x not in self.indexed and x.size - self.bytes_of(to) <= PADDING:
            n = 1                                    # what is left of the frame after it is padding
            self.objects[x] = (whole, n)
        name = f"Cleanup{s.function - self.base:X}"
        # words as a class with members has them: bytes aligned by a word of their own would go elsewhere in the frame
        lines = [f"long long value[{n // 8}];" if isinstance(to, ty.Void) and n % 8 == 0 else self._object(x, "value", n)]
        one = s.build[0] if len(s.build) == 1 else None
        call = one.value if isinstance(one, A.Do) and isinstance(one.value, A.Call) else None
        if call is not None:                         # its constructor is the function called
            lines.append(f"@({', '.join(f'{type_name(a.type)} arg{k + 1}' for k, a in enumerate(call.args[1:]))});")
            args = ", ".join(self.e(a, ASSIGN) for a in call.args[1:])
        elif s.build:                                # its constructor is written in line: as what it is given to do
            lines.append("template <class Make> explicit @(Make make) { make(*this); }")
            self.objects[x] = ("made.value", n)
            does: list[str] = []
            self.stmts(s.build, depth + 1, does)
            self.objects[x] = (whole, n)
            args = "\n".join(["[&](auto& made) {", *does, "    " * depth + "}"])
        else:
            args = ""
        if s.function in self.inline:
            p = self.inline[s.function].parts
            assert p is not None
            lines += ["~@()", "{", f"    {p.given[0]} {p.given[1]} = reinterpret_cast<{p.given[0]}>(this);", *p.lines, "}"]
        else:
            lines.append("~@();")
        text = "\n".join(f"    {x}" for x in lines)
        if text not in self.classes:
            self.classes[text] = name if name not in self.classes.values() else f"{name}_{len(self.classes)}"
            self.members.append((f"~{self.classes[text]}", s.function))
            if call is not None:
                self.members.append((f"{self.classes[text]}::{self.classes[text]}", call.target))
        return f"{self.classes[text]} {whole.removesuffix('.value')}{f'({args})' if args else ''};"

    def quietly(self, x: A.Call | A.CallThrough) -> str:
        """The call through a function that may not throw, which the compiler writes in line: one of its own, or where what
        is called is a value, which an argument would have computed first, one written there."""
        if isinstance(x, A.CallThrough):
            return f"[&]() noexcept {{ return {self.e(x)}; }}()"
        params = ", ".join(f"{type_name(a.type)} arg{k + 1}" for k, a in enumerate(x.args))
        does = f"({params}) noexcept {{ return {self.callee(x.target)}({', '.join(f'arg{k + 1}' for k in range(len(x.args)))}); }}"
        name = self.quiets.setdefault((type_name(x.type), does), f"Quiet{len(self.quiets) + 1}")
        return f"{name}({', '.join(self.e(a, ASSIGN) for a in x.args)})"

    def class_definitions(self) -> list[str]:
        return [x for text, name in self.classes.items() for x in (f"struct {name} {{", *text.replace("@", name).split("\n"), "};")]

    # -- expressions ----------------------------------------------------------------------------
    def e(self, x: A.Expr, level: int = 0) -> str:
        s, mine = self._e(x)
        return f"({s})" if mine < level else s

    def _e(self, x: A.Expr) -> tuple[str, int]:
        if isinstance(x, A.Local):
            return self.local(x), PRIMARY
        if isinstance(x, A.Num):
            return self.num(x)
        if isinstance(x, A.Unary) and x.op == "fabs":
            self.fabs = True             # the compiler's own, of a double
            s = f"fabs({self.e(x.arg)})"
            return (s if x.type.width == 64 else f"static_cast<float>({s})"), POSTFIX
        if isinstance(x, A.Unary) and x.op == "sqrt":
            name = ROOT[x.type.width]
            self.roots.add(name)
            return f"{name}({self.e(x.arg, ASSIGN)})", POSTFIX
        if isinstance(x, A.Unary):
            return x.op + self.e(x.arg, UNARY + (isinstance(x.arg, A.Unary) and x.arg.op == x.op)), UNARY
        if isinstance(x, A.Binary):
            n = LEVEL[x.op]
            left, right = x.left, x.right
            force = {"&", "|", "^", "<<", ">>", "&&", "||"}

            def side(y: A.Expr, more: int) -> str:
                inner = y
                while isinstance(inner, A.Cast) and inner.implicit:
                    inner = inner.arg
                mixed = isinstance(inner, A.Binary) and inner.op != x.op and (x.op in force - {"&&", "||"} or inner.op in force or x.op == "||")
                return f"({self.e(y)})" if mixed else self.e(y, n + more)
            if x.op in ("<<", ">>") and isinstance(left, A.Num) and isinstance(left.type, ty.Int):
                # the shift happens in the type of its left side, which nothing else says
                t = left.type
                first = f"{ty.signed(left.value, t.width) if t.signed else left.value}" + ("" if t.signed else "u") + ("ll" if t.width == 64 else "")
                return f"{first if left.value >> (t.width - 1) == 0 else self.e(left, n)} {x.op} {side(right, 1)}", n
            return f"{side(left, 0)} {x.op} {self.mask(right, x.op) or side(right, 1)}", n
        if isinstance(x, A.Cast):
            if x.implicit:
                return self._e(x.arg)
            how = "reinterpret_cast" if isinstance(x.type, ty.Ptr) or isinstance(x.arg.type, ty.Ptr) else "static_cast"
            return f"{how}<{self.type_name(x.type)}>({self.e(x.arg)})", POSTFIX
        if isinstance(x, A.Bits):
            self.views.add((type_name(x.arg.type), type_name(x.type)))
            return f"{_view(type_name(x.arg.type), type_name(x.type))}({self.e(x.arg)})", POSTFIX
        if isinstance(x, A.Inside):
            b = x.base.type
            if isinstance(b, ty.Ptr) and isinstance(b.to, ty.Named) and isinstance(x.type, ty.Ptr) and self.has_member(b.to, x.offset, x.type.to):
                return f"&{self._e(A.Field(x.base, x.offset, x.type.to))[0]}", UNARY
            return (f"reinterpret_cast<{self.type_name(x.type)}>(reinterpret_cast<unsigned char*>({self.e(x.base)}) "
                    f"{'-' if x.offset < 0 else '+'} 0x{abs(x.offset):X})"), POSTFIX
        if isinstance(x, A.Object):
            name, n = self.object(x)
            return (name, PRIMARY) if n > 1 or isinstance(x.type, ty.Ptr) and isinstance(x.type.to, ty.Void) else (f"&{name}", UNARY)
        if isinstance(x, A.Field):
            b = x.base.type
            if isinstance(b, ty.Ptr) and isinstance(b.to, ty.Named) and not self.has_member(b.to, x.offset, x.type):
                return self.bytes_at(self.e(x.base), x.offset, x.type), UNARY
            if isinstance(x.base, A.Object) and self.object(x.base)[1] == 1:
                return f"{self.object(x.base)[0]}.{self.member(x.offset)}", POSTFIX
            return f"{self.e(x.base, POSTFIX)}->{self.member(x.offset)}", POSTFIX
        if isinstance(x, A.Index):
            if x.index is None and isinstance(x.base, A.Object):
                name, n = self.object(x.base)
                return (name if n == 1 else f"{name}[0]"), POSTFIX
            if x.index is None:
                return f"*{self.e(x.base, UNARY)}", UNARY
            s = f"{self.e(x.base, POSTFIX)}[{self.e(x.index)}]"
            to = x.base.type.to if isinstance(x.base.type, ty.Ptr) else ty.VOID
            if x.member is not None and isinstance(to, ty.Named) and not self.has_member(to, x.member, x.type):
                return self.bytes_at(f"&{s}", x.member, x.type), UNARY
            return (s if x.member is None else f"{s}.{self.member(x.member)}"), POSTFIX
        if isinstance(x, A.AddressOf):
            return f"&{self.e(x.arg, UNARY)}", UNARY
        if isinstance(x, A.Global):
            name = f"g_data{x.address - self.base:X}"
            if x.address in self.globals and self.globals[x.address][1] is None:
                return f"*reinterpret_cast<{self.type_name(x.type)}*>({name})", UNARY
            if x.address in self.globals and self.globals[x.address][1] != x.type:
                raise NotReconstructed("LAYOUT_CONFLICT")
            self.globals[x.address] = (name, x.type)
            return name, PRIMARY
        if isinstance(x, A.Call):
            return f"{self.callee(x.target)}({', '.join(self.e(a, ASSIGN) for a in x.args)})", POSTFIX
        if isinstance(x, A.CallThrough):
            # through a function pointer of the type the call site shows
            kind = f"{self.type_name(x.type)} (*)({', '.join(self.type_name(a.type) for a in x.args)})"
            return f"reinterpret_cast<{kind}>({self.e(x.pointer)})({', '.join(self.e(a, ASSIGN) for a in x.args)})", POSTFIX
        if isinstance(x, A.Quiet):
            return self.quietly(x.call), POSTFIX
        if isinstance(x, A.Choose):
            return f"{self.e(x.cond, CHOOSE + 1)} ? {self.e(x.yes, CHOOSE)} : {self.e(x.no, CHOOSE)}", CHOOSE
        raise AssertionError(x)

    def mask(self, x: A.Expr, op: str) -> str | None:
        if op in ("&", "|", "^") and isinstance(x, A.Num) and isinstance(x.type, ty.Int) and x.value > 9:
            return f"0x{x.value:X}" + ("ull" if x.value >> 63 else "")
        return None

    def num(self, x: A.Num) -> tuple[str, int]:
        t = x.type
        if isinstance(t, ty.Bool):
            return ("true" if x.value else "false"), PRIMARY
        if isinstance(t, ty.Float):
            s = float_text(x.value, t.width)
            return s, UNARY if s[0] == "-" else PRIMARY
        if isinstance(t, (ty.Ptr, ty.Int)) and t.width == 64 and self.function(x.value) and x.value not in self.called:
            # a function's own name, so that a call through what holds it may be made straight to it
            name = self.pointed.setdefault(x.value, f"Function{x.value - self.base:X}")
            return f"reinterpret_cast<{self.type_name(t)}>({name})", POSTFIX
        if isinstance(t, (ty.Ptr, ty.Int)) and t.width == 64 and x.value and self.inside(x.value):
            name, known = self.globals.setdefault(x.value, (f"g_data{x.value - self.base:X}", None))
            return f"reinterpret_cast<{self.type_name(t)}>({'' if known is None else '&'}{name})", POSTFIX
        if isinstance(t, ty.Ptr):
            if x.value:
                return f"reinterpret_cast<{self.type_name(t)}>(0x{x.value:X})", POSTFIX
            return "nullptr", PRIMARY
        if not isinstance(t, ty.Int):
            raise NotReconstructed("CONSTANT_TYPE")
        v = ty.signed(x.value, t.width) if t.signed else x.value
        if t.signed and v == -(1 << (t.width - 1)) and t.width >= 32:
            return f"({v + 1}{'ll' if t.width == 64 else ''} - 1)", PRIMARY
        if t.signed:                # a literal of 2147483648 without a suffix is unsigned for this compiler, and so is its negative
            tail = "ll" if abs(v) > 0x7FFFFFFF else ""
        else:
            tail = "ull" if v >> 63 else "ll" if v >> 32 else "u" if v > 0x7FFFFFFF else ""
        return f"{v}{tail}", UNARY if v < 0 else PRIMARY

    # -- statements -----------------------------------------------------------------------------
    def length(self, init: A.Stmt, loop: A.Stmt) -> str | None:
        """`i = -1; do ++i; while (p[i] != 0);` counts up to the first zero: the length of a string, which the compiler
        expands back into that loop when it is written as the call (its own loop indexes the other way round)."""
        if isinstance(init, A.Declare):
            i, start = init.var, init.value
        elif isinstance(init, A.Assign):
            i, start = init.to, init.value
        else:
            return None
        if not (isinstance(i, A.Local) and isinstance(i.type, ty.Int) and i.type.width == 64
                and isinstance(start, A.Num) and start.value == (1 << 64) - 1):
            return None
        if not (isinstance(loop, A.Loop) and loop.form == "do" and len(loop.body) == 1):
            return None
        step, c = loop.body[0], loop.cond
        if not (isinstance(step, A.Assign) and step.to == i and isinstance(step.value, A.Binary) and step.value.op == "+"
                and step.value.left == i and isinstance(step.value.right, A.Num) and step.value.right.value == 1):
            return None
        if not (isinstance(c, A.Binary) and c.op == "!=" and isinstance(c.right, A.Num) and c.right.value == 0):
            return None
        at = c.left
        while isinstance(at, A.Cast) and at.implicit:
            at = at.arg
        if not (isinstance(at, A.Index) and at.member is None and at.index == i and isinstance(at.type, ty.Int)
                and at.type.width in LENGTH and isinstance(at.base.type, ty.Ptr) and at.base.type.to == at.type
                and not any(x == i or isinstance(x, (A.Call, A.CallThrough)) for x in A.walk(at.base))):
            return None
        name, char = LENGTH[at.type.width]
        if name in self.taken:
            return None                     # a callee of that name is declared with the signature read for it
        self.lengths[at.type.width] = name
        head = f"{self.type_name(i.type)} {self.local(i)}" if isinstance(init, A.Declare) else self.local(i)
        return f"{head} = {name}(reinterpret_cast<const {char}*>({self.e(at.base)}))"

    def length_declarations(self) -> list[str]:
        return [f'extern "C" unsigned long long {name}(const {LENGTH[w][1]}* text);' for w, name in sorted(self.lengths.items())]

    def float_pair(self, s: A.Assign) -> str | None:
        """Eight bytes copied from one object to another, nothing computed with them: as two floating values the compiler
        moves them through a floating register."""
        memory = (A.Field, A.Index, A.Global)
        if not (isinstance(s.to, memory) and isinstance(s.value, memory)
                and all(isinstance(x.type, ty.Int) and x.type.width == 64 for x in (s.to, s.value))):
            return None
        self.pairs = True
        if not self.float_pairs:
            return None
        return f"reinterpret_cast<FloatPair&>({self.e(s.to)}) = reinterpret_cast<const FloatPair&>({self.e(s.value)})"

    def stmts(self, body: tuple[A.Stmt, ...], depth: int, out: list[str]) -> None:
        pad = "    " * depth
        counted = False
        for k, s in enumerate(body):
            if counted:
                counted = False                         # the loop the statement before stood for
                continue
            if k + 1 < len(body) and (line := self.length(s, body[k + 1])) is not None:
                out.append(f"{pad}{line};")
                counted = True
            elif isinstance(s, A.Assign) and (line := self.float_pair(s)) is not None:
                out.append(f"{pad}{line};")
            elif isinstance(s, A.Assign):
                out.append(pad + self.assign(s) + ";")
            elif isinstance(s, A.Declare):
                head = f"{self.type_name(s.var.type)} {self.local(s.var)}"
                out.append(pad + (f"{head} = {self.e(s.value, ASSIGN)};" if s.value is not None else f"{head};"))
            elif isinstance(s, A.Do):
                out.append(f"{pad}{self.e(s.value)};")
            elif isinstance(s, A.Return):
                out.append(f"{pad}return {self.e(s.value)};" if s.value is not None else f"{pad}return;")
            elif isinstance(s, A.Break):
                out.append(pad + "break;")
            elif isinstance(s, A.Continue):
                out.append(pad + "continue;")
            elif isinstance(s, A.Goto):
                out.append(f"{pad}goto label{s.label};")
            elif isinstance(s, A.Label):
                out.append(f"{pad}label{s.label}:;")
            elif isinstance(s, A.Halt):
                before = out[-1].strip() if out else ""
                if not (body.index(s) and self._last_call(body[body.index(s) - 1]) in self.noreturn and before.endswith(";")):
                    self.breaks = True
                    out += [pad + "__debugbreak();", pad + "__assume(0);"]
            elif isinstance(s, A.Switch):
                out.append(f"{pad}switch ({self.e(s.cond)}) {{")
                t = s.cond.type
                for a in s.arms:
                    out += [f"{pad}case {self.num(A.Num(v, t if isinstance(t, ty.Int) else ty.Int(32, True)))[0]}:" for v in a.values] or [pad + "default:"]
                    out[-1] += " {"
                    self.stmts(a.body, depth + 1, out)
                    out.append(pad + "}")
                out.append(pad + "}")
            elif isinstance(s, A.If):
                out.append(f"{pad}if ({self.e(s.cond)}) {{")
                self.stmts(s.then, depth + 1, out)
                other = s.other
                while len(other) == 1 and isinstance(other[0], A.If):
                    out.append(f"{pad}}} else if ({self.e(other[0].cond)}) {{")
                    self.stmts(other[0].then, depth + 1, out)
                    other = other[0].other
                if other:
                    out.append(pad + "} else {")
                    self.stmts(other, depth + 1, out)
                out.append(pad + "}")
            elif isinstance(s, A.Try):
                out.append(pad + "try {")
                self.stmts(s.body, depth + 1, out)
                out.append(pad + "} catch (...) {")
                self.stmts(s.handler, depth + 1, out)
                out.append(pad + "}")
            elif isinstance(s, A.Scope):
                inner = pad + "    " if s.block else pad
                out += [pad + "{"] * s.block + [inner + self.made(s, depth + s.block)]
                self.stmts(s.body, depth + s.block, out)
                out += [pad + "}"] * s.block
            elif isinstance(s, A.Throw):
                out.append(pad + "throw;")
            elif isinstance(s, A.Loop):
                if s.form == "do":
                    out.append(pad + "do {")
                elif s.form == "while":
                    out.append(f"{pad}while ({self.e(s.cond)}) {{")  # type: ignore[arg-type]
                else:
                    out.append(pad + "for (;;) {")
                self.stmts(s.body, depth + 1, out)
                out.append(f"{pad}}} while ({self.e(s.cond)});" if s.form == "do" else pad + "}")  # type: ignore[arg-type]

    @staticmethod
    def _last_call(s: A.Stmt) -> int | None:
        """The callee of a statement that is a call and nothing after it."""
        x = s.value if isinstance(s, A.Do) else None
        return x.target if isinstance(x, A.Call) else None

    def _never_return(self, body: tuple[A.Stmt, ...]) -> set[int]:
        """The callees every call of which is followed by nothing the code goes on with: they are declared so."""
        calls: dict[int, int] = {}
        halted: dict[int, int] = {}

        def lists(x) -> None:
            for f in ("then", "other", "body", "handler"):
                if isinstance(b := getattr(x, f, None), tuple):
                    one(b)
            for a in getattr(x, "arms", ()):
                one(a.body)

        def one(b: tuple[A.Stmt, ...]) -> None:
            for k, s in enumerate(b):
                if isinstance(s, A.Halt) and k and (c := self._last_call(b[k - 1])) is not None:
                    halted[c] = halted.get(c, 0) + 1
                lists(s)
        one(body)
        for s in body:
            for x in A.walk(s):
                if isinstance(x, A.Call):
                    calls[x.target] = calls.get(x.target, 0) + 1
        return {c for c, n in halted.items() if calls[c] == n and c != self.own}

    def assign(self, s: A.Assign) -> str:
        to = self.e(s.to)
        v = s.value
        if isinstance(v, A.Binary) and v.left == s.to and v.op in ("+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>"):
            if v.op in "+-" and isinstance(v.right, A.Num) and v.right.value == 1 and not isinstance(v.type, ty.Float):
                return f"{v.op * 2}{to}"
            return f"{to} {v.op}= {self.mask(v.right, v.op) or self.e(v.right, ASSIGN)}"
        return f"{to} = {self.e(v, ASSIGN)}"

    # -- the unit -------------------------------------------------------------------------------
    own: int = -1

    def layouts(self, roots: list[ty.CType]) -> list[str]:
        """Class definitions, each before it is used by value; members are pointers, so a forward declaration is enough otherwise."""
        seen: dict[int, ty.Layout] = {}
        work = list(roots)
        while work:
            t = work.pop(0)
            while isinstance(t, ty.Ptr):
                t = t.to
            if isinstance(t, ty.Named) and t.number not in seen:
                seen[t.number] = self.t.layout(t.number)
                work += [m.type for m in seen[t.number].members]
        out: list[str] = []
        for n in sorted(seen):
            out.append(f"struct Class{n};")
        for n in sorted(seen):
            out += ["", f"struct Class{n} {{"]
            at = 0
            lay = seen[n]
            for m in lay.members:
                if m.offset > MAX_LAYOUT:
                    raise NotReconstructed("LAYOUT_SIZE")
                if m.offset > at:
                    natural = -(-at // (m.type.width // 8)) * (m.type.width // 8)
                    if natural != m.offset:
                        out.append(f"    unsigned char unknown{at:X}[0x{m.offset - at:X}];")
                out.append(f"    {type_name(m.type)} {self.member(m.offset)};")
                at = m.offset + m.type.width // 8
            if lay.size is not None and lay.size > at:
                align = max((m.type.width // 8 for m in lay.members), default=1)
                if -(-at // align) * align != lay.size:
                    out.append(f"    unsigned char unknown{at:X}[0x{lay.size - at:X}];")
            out.append("};")
        return out

    def unit(self, body: A.Body, rva: int) -> Unit:
        self.own = self.base + rva
        self.name_locals(body)
        self.scopes = {x.offset: x for s in body.stmts for x in A.walk(s) if isinstance(x, A.Scope)}
        self.noreturn = self._never_return(body.stmts)
        self.called = {self.own, *(x.target for s in body.stmts for x in A.walk(s) if isinstance(x, A.Call)),
                       *(a for u in self.inline.values() for _n, a in u.callees)}
        self.indexed = {x.base for s in body.stmts for x in A.walk(s) if isinstance(x, A.Index) and x.index is not None and isinstance(x.base, A.Object)}
        self.taken = {self.names(x.target) for s in body.stmts for x in A.walk(s) if isinstance(x, A.Call)} - {None}  # type: ignore[assignment]
        lines: list[str] = []
        self.stmts(body.stmts[:-1] if body.stmts and body.stmts[-1] == A.Return(None) else body.stmts, 1, lines)
        lines = self.own_objects() + lines
        head = f"{type_name(body.result)} {self.name}({', '.join(f'{type_name(p.type)} {self.local(p)}' for p in body.params)}){' noexcept' if self.noexcept else ''}"
        roots: list[ty.CType] = [body.result, *(p.type for p in body.params)]
        decls: list[str] = []
        for at, name in sorted(self.callees.items()):
            if at == self.own:
                continue
            s = self.t.callees[at]
            ps = [self.t.ctype(self.t.slot(at, k, p)) for k, p in enumerate(s.params)]
            r = ty.VOID if s.result is None else self.t.ctype(self.t.slot(at, -1, s.result))
            roots += [r, *ps]
            link = 'extern "C" __declspec(dllimport) ' if self.imported(at) else ""
            more = [", ..." if ps else "..."] if is_variadic(s) else []
            if at in self.noreturn:
                link = 'extern "C" __declspec(dllimport noreturn) ' if self.imported(at) else "__declspec(noreturn) "
            decls.append(f"{link}{type_name(r)} {name}({', '.join(type_name(p) + f' arg{k + 1}' for k, p in enumerate(ps))}{''.join(more)}){' noexcept' if at in self.quiet else ''};")
        decls += [f"void {name}(){' noexcept' if at in self.quiet else ''};" for at, name in sorted(self.pointed.items())]
        decls += self.length_declarations()
        if self.float_pairs and self.pairs:
            decls.append("struct FloatPair { float x, y; };")
        decls += [f'extern "C" {t} {n}({t});' for n, t in (("sqrtf", "float"), ("sqrt", "double")) if n in self.roots - self.taken]
        if self.fabs:
            decls.append('extern "C" double fabs(double);')
        if self.breaks:
            decls.append('extern "C" void __debugbreak();')
        for at, (name, t) in sorted(self.globals.items()):
            if t is None:
                decls.append(f"extern unsigned char {name}[];")
                continue
            roots.append(t)
            decls.append(f"extern {'thread_local ' if self.thread_local(at) else ''}{type_name(t)} {name};")
        for s in body.stmts:
            for x in A.walk(s):
                if isinstance(x, A.EXPRS):
                    roots.append(x.type)
        for a, b in sorted(self.views):
            decls.append(f"static inline {b} {_view(a, b)}({a} value) {{ union {{ {a} from; {b} to; }} bits; bits.from = value; return bits.to; }}")
        text = self.layouts(roots)
        decls += [f"static __forceinline {r} {name}{does}" for (r, does), name in self.quiets.items()]
        own = Parts(tuple(text), tuple(decls), (type_name(body.params[0].type), self.local(body.params[0])) if body.params else ("", ""), tuple(lines))
        defined = self.class_definitions()
        more: dict[str, int] = {}
        for at in sorted({x.function for x in self.scopes.values()} & set(self.inline)):
            u = self.inline[at]
            assert u.parts is not None
            by = max((int(m) for x in (*text, *defined) for m in CLASS.findall(x)), default=0)
            text += _renumbered(u.parts.layouts, by)
            decls += [x for x in _renumbered(u.parts.declarations, by) if x not in decls]
            body_of = set(u.parts.lines) | {f"    {u.parts.given[0]} {u.parts.given[1]} = reinterpret_cast<{u.parts.given[0]}>(this);"}
            defined = [_renumbered([x], by)[0] if x.startswith("    ") and x[4:] in body_of else x for x in defined]
            more |= {**dict(u.callees), **dict(u.globals)}
        if text:
            text.append("")
        text += decls + defined
        if decls or self.classes:
            text.append("")
        text += [head, "{", *lines, "}"]
        callees = dict([*((n, a) for a, n in sorted(self.callees.items()) if a != self.own), *((n, a) for a, n in sorted(self.pointed.items())), *self.members])
        return Unit("\n".join(text) + "\n", self.name, tuple({**more, **callees, **{n: a for a, n in self.expanded.items()}}.items()),
                    tuple((n, a) for a, (n, _t) in sorted(self.globals.items())), len(lines), own)


__all__ = ["Emitter", "Unit", "float_text", "type_name"]
