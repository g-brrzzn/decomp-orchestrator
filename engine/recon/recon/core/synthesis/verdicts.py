# SPDX-License-Identifier: AGPL-3.0-or-later
"""What the execution check said of a function's trees, kept from one search to the next.

The check is most of a search, and a search repeated after a change elsewhere in the engine makes mostly the same trees.
What it says depends on nothing but the tree, the normal form, the signatures, the objects, the sizes of the classes it
steps over, the image and the check's own code. The image and the code are the store's namespace (`VERDICT_ROOTS`); the
rest is the question a verdict is filed under, but for the sizes, which are kept with the answer and must still hold.
"""
from __future__ import annotations

from typing import Callable

from recon.core.canonical import digest
from recon.core.inference.shapes import Convention, CType, Named, Signature
from recon.core.inference.whole import Program
from recon.core.ir.model import Fn
from recon.core.knowledge import MISSING
from recon.core.structuring import ast as A
from recon.core.structuring import evaluate as ev

KIND = "verdicts"


class Verdicts:
    """The verdicts on the trees of one function: one fact of the store, read at the first tree and written by `keep`."""

    def __init__(self, program: Program, fn: Fn) -> None:
        self.p, self.fn = program, fn
        self._key: str | None = None
        self._before: dict[str, dict] | None = None
        self._asked: dict[str, dict] = {}        # those of this search: all that is kept, so that none outlives its use
        self._new = False

    def _known(self) -> dict[str, dict]:
        if self._before is None:
            self._key = digest([repr(self.fn), repr(self.p.conv)])
            got = self.p.kept(KIND, self._key)
            self._before = {} if got is MISSING else got  # type: ignore[assignment]
        return self._before

    def of(self, body: A.Body, sig: Signature, callees: dict[int, Signature], size: Callable[[CType], int],
           objects: tuple[tuple[int, int], ...]) -> ev.Verdict:
        if not self.p.keeps:
            return ev.compare(body, self.fn, self.p.conv, sig, callees, size, self.p.image, objects=objects)
        question = digest([body.digest(), repr(sig), sorted(map(repr, callees.items())), repr(objects)])
        got = self._known().get(question)
        if got is None or any(size(Named(n)) != bytes_ for n, bytes_ in got["sizes"]):
            sizes: dict[int, int] = {}

            def noted(t: CType) -> int:
                n = size(t)
                if isinstance(t, Named):
                    sizes[t.number] = n
                return n
            v = ev.compare(body, self.fn, self.p.conv, sig, callees, noted, self.p.image, objects=objects)
            got = {"sizes": sorted(sizes.items()), "verdict": [v.agree, v.runs, v.complete, v.why, v.signed_wraps]}
            self._new = True
        self._asked[question] = got
        return ev.Verdict(*got["verdict"])

    def keep(self) -> None:
        if self._new:
            self.p.keep(KIND, self._key, self._asked)
            self._new = False


__all__ = ["KIND", "Verdicts"]
