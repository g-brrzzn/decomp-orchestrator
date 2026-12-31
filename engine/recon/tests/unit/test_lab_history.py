# SPDX-License-Identifier: AGPL-3.0-or-later
"""The lab's history: what is counted of a run, and the page made of the entries."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lab"))
import history  # noqa: E402


def row(state, size=20, **more):
    return {"rva": "0x10", "name": "f", "size": size, "state": state, "reason": "", "seconds": 30, **more}


def entry(engine, projects, kind="tuned", when="2026-01-01 10:00"):
    return {"measured": when, "engine": engine, "label": f"change {engine}", "set": kind, "projects": projects}


def test_every_function_is_counted_once():
    m = history.measure([row("BYTE_MATCHED"), row("COMPILED", 100, nearest=3), row("SEMANTICALLY_VALID", 600), row("NONE", 40, reason="VECTOR_VALUE")])
    assert (m["functions"], m["matched"], m["source"]) == (4, 1, 3)
    assert (m["bytes"], m["matched_bytes"], m["source_bytes"]) == (760, 20, 720)
    assert m["none"] == {"VECTOR_VALUE": 1} and m["near"] == {"2-4": 1} and m["worker_s"] == 120
    assert m["sizes"] == {"1-32": [1, 1, 1], "33-128": [2, 0, 1], "129-512": [0, 0, 0], "513+": [1, 0, 1]}


def test_the_total_is_the_sum():
    a, b = history.measure([row("BYTE_MATCHED")]), history.measure([row("NONE", reason="X"), row("NONE", reason="X")])
    t = history.total({"a": a, "b": b})
    assert (t["functions"], t["matched"], t["none"], t["sizes"]["1-32"]) == (3, 1, {"X": 2}, [3, 1, 1])


@pytest.mark.skipif(sys.platform != "win32", reason="names are undecorated by the system's library")
def test_a_value_written_as_void_is_a_result_lost(tmp_path):
    lost, kept = tmp_path / "a.cpp", tmp_path / "b.cpp"
    lost.write_text("void Function10(float arg1)\n{\n}\n")
    kept.write_text("float Function10(float arg1)\n{\n    return arg1;\n}\n")
    name = "?half@@YAMM@Z"             # float half(float)
    rows = [row("COMPILED", name=name, source_path=str(p)) for p in (lost, kept)] + [row("COMPILED", name="plain_c", source_path=str(lost))]
    assert history.against_names(rows) == {"void_lost": 1, "void_known": 2, "params_more": 0, "params_known": 2}


@pytest.mark.skipif(sys.platform != "win32", reason="names are undecorated by the system's library")
@pytest.mark.parametrize("name, says", [
    ("?half@@YAMM@Z", ("float", 1, 1)),
    ("?InsertEndChild@XMLNode@tinyxml2@@QEAAPEAV12@PEAV12@@Z", ("class tinyxml2::XMLNode * __ptr64", 2, 2)),
    ("??G@YA?AUb2Vec2@@AEBU0@0@Z", ("struct b2Vec2", 2, 3)),
    ("plain_c", None),
])
def test_what_a_decorated_name_says(name, says):
    assert history._declared(name) == says


@pytest.mark.skipif(sys.platform != "win32", reason="names are undecorated by the system's library")
def test_more_parameters_than_the_name_says_are_counted(tmp_path):
    f = tmp_path / "a.cpp"
    f.write_text("float Function20(float arg1, int arg2);\n\nfloat Function10(float arg1, long long arg2)\n{\n    return Function20(arg1, 1);\n}\n")
    got = history.against_names([row("COMPILED", name="?half@@YAMM@Z", source_path=str(f))])
    assert (got["params_more"], got["params_known"]) == (1, 1)


def test_the_sets_have_their_own_tables_and_gains():
    one, two = {"p": history.measure([row("COMPILED")])}, {"p": history.measure([row("BYTE_MATCHED")])}
    text = history.page([entry("aaa", one), entry("bbb", two), entry("bbb", one, "held-out")])
    tuned, held = text.split("## Projects held out")
    assert "| 1 (+1), 100.0% |" in tuned and "`aaa`" not in held and "| 0, 0.0% |" in held


def test_a_match_an_earlier_engine_had_and_this_one_has_not_is_shown():
    a, b = row("BYTE_MATCHED"), {**row("COMPILED"), "rva": "0x20"}
    first = entry("aaa", {"p": history.measure([a, b])})
    last = entry("bbb", {"p": history.measure([{**a, "state": "COMPILED"}, {**b, "state": "BYTE_MATCHED"}])})
    assert history.matches_lost([first], last) == 1 and history.matches_lost([], first) == 0
    assert "| functions byte-matched by the first and not by the last | | 1 | |" in history.page([first, last])


def test_recording_an_engine_again_replaces_its_entry(tmp_path, monkeypatch):
    monkeypatch.setattr(history, "HISTORY", tmp_path / "h.json")
    monkeypatch.setattr(history, "PAGE", tmp_path / "p.md")
    for state in ("COMPILED", "BYTE_MATCHED"):
        history.record(entry("aaa", {"p": history.measure([row(state)])}))
    assert [e["projects"]["p"]["matched"] for e in history.load()] == [1]
    assert (tmp_path / "p.md").read_text() == history.page(history.load())


def test_long_functions_go_alone_and_short_ones_together():
    import lab

    cost = {1: 100.0, 2: 50.0, 3: 20.0, 4: 20.0, 5: 4.0, 6: 1.0}
    parts = lab.batches(list(cost), cost, 45.0, 16)
    assert [rs for _c, rs in parts] == [[1], [2], [3, 4, 5, 6]] and sorted(r for _c, rs in parts for r in rs) == list(cost)
    assert all(len(rs) <= 2 for _c, rs in lab.batches(list(cost), dict.fromkeys(cost, 1.0), 45.0, 2))


def test_the_analysis_is_dealt_out_once_and_evenly():
    from recon.cli.decompile import PART, parts

    sizes = {k: 1000 + 37 * k for k in range(300)}
    dealt = parts(sizes, 6)
    assert len(dealt) == 6 and sorted(r for p in dealt for r in p) == sorted(sizes)
    weights = [sum(sizes[r] for r in p) for p in dealt]
    assert max(weights) - min(weights) < PART / 4
    assert parts({1: PART}, 6) == [] and parts(sizes, 1) == []
