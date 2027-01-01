# SPDX-License-Identifier: AGPL-3.0-or-later
"""What decorated names say of a function's signature (`x64_msvc/decorated`)."""
from __future__ import annotations

import pytest

from recon.adapters.x64_msvc.decorated import signature


def _said(name: str) -> str | None:
    s = signature(name)
    if s is None:
        return None
    one = lambda x: "void" if x is None else f"{x.kind[0]}{x.width}"  # noqa: E731
    return f"({','.join(map(one, s.params))})->{one(s.result)}"


OSTREAM = "?$basic_ostream@DU?$char_traits@D@std@@@std@@"


@pytest.mark.parametrize("name,says", [
    ("?_Xlength_error@std@@YAXPEBD@Z", "(i64)->void"),
    ("?_Xbad_alloc@std@@YAXXZ", "()->void"),
    ("??6" + OSTREAM + "QEAAAEAV01@I@Z", "(i64,i32)->i64"),                        # a member of a template
    ("?write@" + OSTREAM + "QEAAAEAV12@PEBD_J@Z", "(i64,i64,i64)->i64"),
    ("?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z", "(i64,i32,i8)->void"),
    ("??$_Get_size_of_n@$07@std@@YA_K_K@Z", "(i64)->i64"),                         # a template function, with a number
    ("??6" + OSTREAM + "QEAAAEAV01@P6AAEAVios_base@1@AEAV21@@Z@Z", "(i64,i64)->i64"),    # takes a pointer to a function
    # a back-reference counts the function's own parameters, not the template's arguments
    ("?unshift@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", "(i64,i64,i64,i64,i64)->i32"),
    ("??$f@PEAMN@@YAXPEAHM0@Z", "(i64,f32,i64)->void"),
])
def test_what_a_name_says(name, says):
    assert _said(name) == says


@pytest.mark.parametrize("name", [
    "?getloc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEBA?AVlocale@2@XZ",   # returns a class
    "?f@@YAXP6AXPEAH@Z0@Z",                     # a back-reference after parameters that were only read past
    "?f@@YAXHZZ",                               # variadic
    "?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A",                             # data
    "??$f@H", "??$f@$0AA", "?f@?$g@", "??$",    # cut short
])
def test_a_name_that_says_nothing_is_not_guessed_at(name):
    assert signature(name) is None
