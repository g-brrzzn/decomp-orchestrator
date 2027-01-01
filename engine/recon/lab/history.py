# SPDX-License-Identifier: AGPL-3.0-or-later
"""The lab's measurements over time: `history.json` (one entry per measured engine) and the page made of it.

An entry keeps, for each project: what became of the functions, by size too, the worker time they took, the reasons left,
which functions were byte-matched (so that a match lost later shows), and how many functions are written `void` though
their decorated name says they return a value, or with more parameters than it says: no execution check can see either. The page (`docs/recon/PROGRESS.md`) is a pure function of the file: it is written again by every `record`.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

LAB = Path(__file__).resolve().parent
HISTORY = LAB / "history.json"
PAGE = LAB.parents[2] / "docs/recon/PROGRESS.md"
SOURCE = ("BYTE_MATCHED", "COMPILED", "SEMANTICALLY_VALID")
SIZES = (("1-32", 32), ("33-128", 128), ("129-512", 512), ("513+", 1 << 40))
NEAR = (("1", 1), ("2-4", 4), ("5-16", 16), ("17+", 1 << 40))
HEAD = re.compile(r"^(\S.*?) \**Function[0-9A-F]+\(([^;\n]*)\)$", re.M)


def _mark(r: dict) -> str:
    """A function's own mark within its project: enough to see it again in another entry, and no address or name in the file."""
    return hashlib.sha256(f"{r['rva']} {r.get('name')}".encode()).hexdigest()[:8]


def _band(n: int, bands) -> str:
    return next(name for name, top in bands if n <= top)


def _declared(name: str) -> tuple[str, int, int] | None:
    """(the type returned, fewest and most parameters) of a function by its decorated C++ name, `this` counted, and, in the
    most, the address of a structure it may return through; None when the name does not say (C, constructors, `...`) or
    cannot be read here (names are undecorated by the system's own library)."""
    import ctypes

    if not name.startswith("?") or name.startswith(("??0", "??1", "??_")) or not hasattr(ctypes, "WinDLL"):
        return None
    text = ctypes.create_string_buffer(4096)
    ctypes.WinDLL("dbghelp").UnDecorateSymbolName(name.encode(), text, len(text), 0)
    m = re.match(r"(?:(public|private|protected): )?((?:virtual |static )*)(.*?) ?__cdecl (.*)$", text.value.decode(errors="replace"))
    if m is None:
        return None
    access, how, kind, rest = m.groups()
    rest = re.sub(r"(const|volatile|__ptr64|\s)+$", "", rest)
    depth, start = 0, len(rest)
    while start and (depth or start == len(rest)):       # back to the parenthesis that opens the parameters
        start -= 1
        depth += (rest[start] == ")") - (rest[start] == "(")
    listed = rest[start + 1:-1]
    if "..." in listed:
        return None
    n = 0 if listed.strip() in ("", "void") else 1
    for k, c in enumerate(listed):
        depth += (c in "(<") - (c in ")>")
        n += c == "," and depth == 0
    n += access is not None and "static" not in how
    by_address = re.match(r"(struct|class|union) ", kind) is not None and not re.search(r"[*&]( __ptr64)?( const)?$", kind)
    return kind, n, n + by_address


def against_names(rows: list[dict]) -> dict[str, int]:
    """What the source says of itself against what the decorated names say, for the functions with source: `void_lost` of
    `void_known` that return something are written `void`; `params_more` of `params_known` take more than they do."""
    out = {"void_lost": 0, "void_known": 0, "params_more": 0, "params_known": 0}
    for r in rows:
        path = r.get("source_path")
        said = _declared(r.get("name") or "") if path and Path(path).is_file() else None
        heads = list(HEAD.finditer(Path(path).read_text(encoding="ascii", errors="replace"))) if said else []
        if said is None or not heads:
            continue
        kind, _fewest, most = said
        returned, params = heads[-1].groups()
        out["params_known"] += 1
        out["params_more"] += len(re.findall(r"\barg\d+\b", params)) > most
        if kind != "void":
            out["void_known"] += 1
            out["void_lost"] += returned.strip() == "void"
    return out


def measure(rows: list[dict]) -> dict:
    """The counts of one project's rows."""
    has = [r for r in rows if r["state"] in SOURCE]
    matched = [r for r in rows if r["state"] == "BYTE_MATCHED"]
    size = lambda rs: sum(r.get("size") or 0 for r in rs)  # noqa: E731
    by = {}
    for name, _top in SIZES:
        some = [r for r in rows if _band(r.get("size") or 1, SIZES) == name]
        by[name] = [len(some), sum(r["state"] == "BYTE_MATCHED" for r in some), sum(r["state"] in SOURCE for r in some)]
    near = Counter(_band(r["nearest"], NEAR) for r in rows if r["state"] == "COMPILED" and r.get("nearest"))
    return {"functions": len(rows), "bytes": size(rows), "matched": len(matched), "matched_bytes": size(matched), "source": len(has), "source_bytes": size(has),
            "worker_s": round(sum(r.get("seconds") or 0 for r in rows)), **against_names(has), "sizes": by,
            "matched_marks": " ".join(map(_mark, matched)), "near": dict(near), "none": dict(Counter(r["reason"] for r in rows if r["state"] == "NONE").most_common())}


def total(projects: dict[str, dict]) -> dict:
    out: dict = {}
    for p in projects.values():
        for k, v in p.items():
            if isinstance(v, int):
                out[k] = out.get(k, 0) + v
            elif k == "matched_marks":
                continue                 # marks of one project's functions
            elif k == "sizes":
                old = out.setdefault(k, {n: [0, 0, 0] for n in v})
                out[k] = {n: [a + b for a, b in zip(old[n], v[n])] for n in v}
            else:
                out[k] = dict(Counter(out.get(k, {})) + Counter(v))
    return out


def load() -> list[dict]:
    return json.loads(HISTORY.read_text(encoding="utf-8"))["entries"] if HISTORY.is_file() else []


def record(entry: dict) -> None:
    """Add the entry (one with the same engine and set is replaced) and write the page again."""
    entries = [e for e in load() if (e["engine"], e["set"]) != (entry["engine"], entry["set"])] + [entry]
    entries.sort(key=lambda e: e["measured"])
    HISTORY.write_text(json.dumps({"schema": 1, "entries": entries}, indent=1) + "\n", encoding="utf-8", newline="\n")
    PAGE.write_text(page(entries), encoding="utf-8", newline="\n")


def _pct(a: int, b: int) -> str:
    return f"{100 * a / b:.1f}%" if b else "-"


def _minutes(t: dict) -> str:
    return f"{t['worker_s'] / 60:.0f} min" if t["worker_s"] else "-"


def matches_lost(before: list[dict], now: dict) -> int:
    """Functions byte-matched in some earlier entry and not in this one."""
    lost = 0
    for name, p in now["projects"].items():
        ever = {a for e in before for a in e["projects"].get(name, {}).get("matched_marks", "").split()}
        lost += len(ever - set(p["matched_marks"].split()))
    return lost


def _overall(first: dict, last: dict) -> list[str]:
    a, b = total(first["projects"]), total(last["projects"])
    rows = [("byte-matched functions", "matched", "functions"), ("bytes byte-matched", "matched_bytes", "bytes"),
            ("functions with source", "source", "functions"), ("bytes with source", "source_bytes", "bytes")]
    out = [f"| | `{first['engine']}`: {first['label']} | `{last['engine']}` | times |", "|---|---:|---:|---:|"]
    for title, k, of in rows:
        times = f"{b[k] / a[k]:.1f}x" if a[k] else "-"
        out.append(f"| {title}, of {b[of]:,} | {a[k]:,} ({_pct(a[k], a[of])}) | {b[k]:,} ({_pct(b[k], b[of])}) | {times} |")
    out.append(f"| functions byte-matched by the first and not by the last | | {matches_lost([first], last)} | |")
    return out


def _steps(entries: list[dict]) -> list[str]:
    out = ["| date | engine | what changed | functions from | byte-matched | matches lost | with source | bytes with source | results lost | parameters too many | worker time |",
           "|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    before = None
    for i, e in enumerate(entries):
        t = total(e["projects"])
        gain = "" if before is None or before["functions"] != t["functions"] else f" ({t['matched'] - before['matched']:+d})"
        out.append(f"| {e['measured'][:10]} | `{e['engine']}` | {e['label']} | {e.get('functions_from', 'image')} | {t['matched']}{gain}, {_pct(t['matched'], t['functions'])} | "
                   f"{matches_lost(entries[:i], e)} | {_pct(t['source'], t['functions'])} | {_pct(t['source_bytes'], t['bytes'])} | {t['void_lost']} of {t['void_known']} | {t['params_more']} of {t['params_known']} | {_minutes(t)} |")
        before = t
    return out


def _was(first: dict | None, name: str, key: str) -> str:
    p = first["projects"].get(name) if first else None
    return f" (was {_pct(p[key], p['functions'])})" if p else ""


def _latest(e: dict, first: dict | None) -> list[str]:
    t = total(e["projects"])
    out = [f"Engine `{e['engine']}`, {e['measured'][:10]}: {e['label']}."
           + (f" *Was*: at `{first['engine']}`, {first['measured'][:10]}." if first else ""), "",
           "| project | functions | byte-matched | with source | bytes with source | results lost | parameters too many | worker time |",
           "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for name, p in [*e["projects"].items(), ("**all**", t)]:
        out.append(f"| {name} | {p['functions']} | {p['matched']}, {_pct(p['matched'], p['functions'])}{_was(first, name, 'matched')} | {_pct(p['source'], p['functions'])}{_was(first, name, 'source')} | "
                   f"{_pct(p['source_bytes'], p['bytes'])} | {p['void_lost']} of {p['void_known']} | {p['params_more']} of {p['params_known']} | {_minutes(p)} |")
    out += ["", "| size (bytes) | functions | byte-matched | with source |", "|---|---:|---:|---:|"]
    out += [f"| {n} | {a} | {_pct(b, a)} | {_pct(c, a)} |" for n, (a, b, c) in t["sizes"].items()]
    out += ["", "| no source because | functions |", "|---|---:|"]
    out += [f"| `{k}` | {n} |" for k, n in sorted(t["none"].items(), key=lambda kv: (-kv[1], kv[0]))[:10]]
    if t["near"]:
        out += ["", "| compiled, but this many instructions away | functions |", "|---|---:|", *(f"| {n} | {t['near'].get(n, 0)} |" for n, _top in NEAR)]
    return out


def page(entries: list[dict]) -> str:
    out = ["<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->", "<!-- written by engine/recon/lab/lab.py record: change history.json or history.py, not this -->",
           "# Progress of the engine on executables other than the game", "",
           "Every row is one measured engine on the same functions, of code whose source is public. *Functions from*:",
           "whether the engine found them in the image alone or was given the linker's map, which is the easier of the two. *Byte-matched*:",
           "the source compiles to the target's bytes. *With source*: that, or source that agrees with the code in the execution check. *Matches lost*: functions",
           "byte-matched by some earlier engine and not by this one. *Results lost*: functions written",
           "`void` whose decorated name says they return a value, of those where a name says so. *Parameters too many*: functions written",
           "with more than their name says. The execution check can see neither.",
           "*Worker time*: what the functions took, summed over the workers, on one desktop computer that was also doing other work: good for",
           "orders of magnitude only. Since `7a2f884` the whole-program analysis is done once, before the workers, and is not in it.", ""]
    for kind, title, about in (
            ("tuned", "The projects the engine is developed on", "What stops these functions decides the next step, so these numbers are the engine's best case."),
            ("second", "Projects added later", "The engine is developed on these too, since 2027-01-01. They are counted apart, so that the table above stays of the "
             "same functions; the first row is from before any of them was looked at."),
            ("held-out", "Projects held out", "Never looked at to decide a change: what to expect of an executable the engine has not seen. When a held-out "
             "function is studied to fix the engine, its project moves to the table above and another takes its place.")):
        some = [e for e in entries if e["set"] == kind]
        if some:
            out += [f"## {title}", "", about, "",
                    *([*_overall(some[0], some[-1]), "", "### Step by step", ""] if len(some) > 1 else []), *_steps(some), "", "### Latest", "", *_latest(some[-1], some[0] if len(some) > 1 else None), ""]
    return "\n".join(out)


__all__ = ["HISTORY", "PAGE", "load", "measure", "page", "record", "total"]
