# SPDX-License-Identifier: AGPL-3.0-or-later
"""The generic-executable lab: open-source code, compiled with a recipe's compiler, reconstructed blind, measured.

The lab is the harness, not the engine. It fetches each project of `corpus.json`, compiles and links it into a DLL of its
own, and writes a pack (the image and its functions' extents, nothing else) the way `tests/synth.py` does. The engine then
runs on the pack in separate processes, never seeing sources, objects or the map. What the lab keeps for itself
(`truth.json`: names and objects by RVA) is used only to label the report.

Every function ends at one of four levels, highest first:

  BYTE_MATCHED        the engine's source compiles to the target's bytes; upstream's comparator passed it
  COMPILED            the source agrees with the code in the engine's execution checks and compiles, bytes differ
  SEMANTICALLY_VALID  the source agrees with the code in the engine's execution checks, but does not compile
  NONE                no source; the reason says why

Commands (from engine/recon, with the venv's python):

  python lab/lab.py build  --data D --upstream U [--project P ...]
  python lab/lab.py run    --data D --upstream U [--project P ...] [--jobs 3] [--max-bytes N] [--sample N] [--shard 16]
  python lab/lab.py report --data D [--project P ...]
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import glob
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

LAB = Path(__file__).resolve().parent
ENGINE = LAB.parent
CORPUS = LAB / "corpus.json"
RECIPE = "reconstruction/recipes/msvc-19.16.27054-o2.json"
LEVELS = ("BYTE_MATCHED", "COMPILED", "SEMANTICALLY_VALID", "NONE")
BUCKETS = (16, 32, 64, 128, 256, 512, 1024, 4096, 1 << 30)

sys.path.insert(0, str(ENGINE))


def say(*a) -> None:
    print(*a, file=sys.stderr, flush=True)


def projects(names: list[str] | None, held_out: bool = False) -> list[dict]:
    """Those named, else every project of the set: the ones the engine is developed on, or the ones held out."""
    ps = json.loads(CORPUS.read_text(encoding="utf-8"))["projects"]
    if names:
        unknown = set(names) - {p["name"] for p in ps}
        if unknown:
            raise SystemExit(f"unknown project: {', '.join(sorted(unknown))}")
        return [p for p in ps if p["name"] in names]
    return [p for p in ps if bool(p.get("held_out")) == held_out]


def toolchain(upstream: Path):
    from recon.adapters.x64_msvc import cl

    rec = json.loads((upstream / RECIPE).read_text(encoding="utf-8"))
    return cl.discover(upstream, rec["compiler"]["binary_sha256"]), rec


# ------------------------------------------------------------------------------------------------------------- fetch

def _tarball(p: dict, where: Path | None) -> bytes:
    """The project's tarball: a file of `where` with the pinned digest (a package manager's cache, say), else fetched."""
    for f in sorted(where.glob(p["tarball"])) if where is not None and "tarball" in p else ():
        blob = f.read_bytes()
        if hashlib.sha256(blob).hexdigest() == p["sha256"]:
            say(f"[{p['name']}] using {f.name}")
            return blob
    say(f"[{p['name']}] fetching {p['url']}")
    req = urllib.request.Request(p["url"], headers={"User-Agent": "recon-lab"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def fetch(p: dict, data: Path, tarballs: Path | None = None) -> Path:
    """The project's source tree under data/src/<name>, from its pinned tarball (extracted with tarfile's data filter)."""
    dest = data / "src" / p["name"]
    if (dest / ".fetched").is_file():
        return dest
    blob = _tarball(p, tarballs)
    digest = hashlib.sha256(blob).hexdigest()
    if p.get("sha256") and p["sha256"] != digest:
        raise SystemExit(f"[{p['name']}] tarball sha256 {digest} is not the pinned {p['sha256']}")
    if not p.get("sha256"):
        say(f"[{p['name']}] unpinned tarball sha256 {digest}: pin it in corpus.json")
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as t:
        members = []
        for m in t.getmembers():
            parts = m.name.split("/", 1)
            if len(parts) == 2 and parts[1]:
                m.name = parts[1]
                members.append(m)
        t.extractall(dest, members=members, filter="data")
    (dest / ".fetched").write_text(digest)
    return dest


# ------------------------------------------------------------------------------------------------------------- build

def lib_dirs(tool) -> list[Path]:
    base = tool.root.parents[3]
    out = [tool.root / "lib/x64"]
    kits = base / "Windows Kits/10/Lib"
    if kits.is_dir():
        sdk = sorted(kits.iterdir())[-1]
        out += [sdk / "ucrt/x64", sdk / "um/x64"]
    return out


def sizes_of(objs: list[Path]) -> dict[str, tuple[int, str]]:
    """Each external function's size (its COMDAT section's, the recipe compiles with /Gy) and object, by decorated name."""
    import pecoff

    out: dict[str, tuple[int, str]] = {}
    for o in objs:
        c = pecoff.CoffObject(o.read_bytes())
        for s in c.symbols.values():
            if s.storage == pecoff.STORAGE_EXTERNAL and s.section > 0 and c.section(s.section).flags & pecoff.SCN_CNT_CODE:
                out[s.name] = (c.section(s.section).raw_size, o.name)
    return out


def build(p: dict, data: Path, upstream: Path, tarballs: Path | None = None) -> dict:
    src = fetch(p, data, tarballs)
    tool, rec = toolchain(upstream)
    sys.path[:0] = [str(upstream / "tools")]
    work = data / "build" / p["name"]
    pack = data / "packs" / p["name"]
    work.mkdir(parents=True, exist_ok=True)
    pack.mkdir(parents=True, exist_ok=True)
    files: list[Path] = []
    for pattern in p["sources"]:
        hits = sorted(Path(x) for x in glob.glob(str(src / pattern)))
        if not hits:
            raise SystemExit(f"[{p['name']}] no source matches {pattern}")
        files += hits
    incs = [f"/I{src / i}" for i in p.get("include", [])]
    defs = [f"/D{d}" for d in p.get("defines", [])]
    lang = ["/TC"] if p["language"] == "c" else ["/TP"]
    objs: list[Path] = []
    failed = 0
    for f in files:
        rel = f.relative_to(src).as_posix()
        obj = work / (re.sub(r"[^A-Za-z0-9]+", "_", rel) + ".obj")
        code, out = tool.run("cl", [*rec["flags"], *p.get("flags", []), *lang, *incs, *defs, f"/Fo{obj}", str(f)], work, timeout=600)
        if code:
            failed += 1
            say(f"[{p['name']}] does not compile: {rel}\n{out[-1500:]}")
            continue
        objs.append(obj)
    if not objs:
        raise SystemExit(f"[{p['name']}] nothing compiled")
    libs = [f"/LIBPATH:{d}" for d in lib_dirs(tool)]
    link = ["/nologo", "/DLL", "/NOENTRY", "/OPT:NOREF", "/OPT:NOICF", "/INCREMENTAL:NO", "/MACHINE:X64", "/Brepro",
            "/MAP:image.map", "/OUT:image.dll", *libs, *map(str, objs), "msvcrt.lib", "vcruntime.lib", "ucrt.lib",
            "kernel32.lib", "legacy_stdio_definitions.lib"]
    code, out = tool.run("link", link, work, timeout=600)
    unresolved = re.findall(r"unresolved external symbol (\S+) referenced in function (\S+)", out)
    if code and unresolved and all(fn.startswith(("__scrt_", "_CRT_", "__vcrt_", "__acrt_")) or "dllmain" in fn.lower() for _s, fn in unresolved):
        # Only the CRT's own start-up (pulled in by static initialisers) is unresolved: none of it is a lab target.
        code, out = tool.run("link", [*link, "/FORCE:UNRESOLVED"], work, timeout=600)
        code = 0 if (work / "image.dll").is_file() else code
    if code:
        raise SystemExit(f"[{p['name']}] does not link\n{out[-3000:]}")
    blob = (work / "image.dll").read_bytes()
    sizes = sizes_of(objs)
    base = 0
    truth = {}
    for line in (work / "image.map").read_text(errors="replace").splitlines():
        m = re.match(r"\s*Preferred load address is ([0-9a-f]+)", line)
        if m:
            base = int(m.group(1), 16)
        m = re.match(r"\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{16}) f\s+(?:i\s+)?(\S+)", line)
        if m and m.group(1) in sizes:
            size, obj = sizes[m.group(1)]
            if size:
                truth[int(m.group(2), 16) - base] = {"name": m.group(1), "size": size, "object": obj}
    (pack / "image.bin").write_bytes(blob)
    (pack / "pack.json").write_text(json.dumps({"schema": 1, "build_id": "synthetic", "image": "image.bin",
                                                "image_sha256": hashlib.sha256(blob).hexdigest(),
                                                "functions": [{"rva": r, "size": t["size"]} for r, t in sorted(truth.items())]}, indent=1))
    (data / "packs" / f"{p['name']}.truth.json").write_text(json.dumps({f"0x{r:x}": t for r, t in sorted(truth.items())}, indent=1))
    info = {"project": p["name"], "sources": len(files), "not_compiled": failed, "functions": len(truth),
            "bytes": sum(t["size"] for t in truth.values()), "image_bytes": len(blob)}
    say(f"[{p['name']}] {json.dumps(info)}")
    return info


# --------------------------------------------------------------------------------------------------------------- run

def _shard(args) -> tuple[list[dict], str]:
    pack, rvas, upstream, out, timeout, knowledge = args
    out.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-B", "-m", "recon", "reconstruct", "--pack", str(pack / "pack.json"), "--worktree", str(upstream),
           "--recipe", str(upstream / RECIPE), "--checkout", str(upstream), "--work", str(out / "work"), "--out", str(out / "out"), "--knowledge", str(knowledge)]
    for r in rvas:
        cmd += ["--function", hex(r)]
    env = {**os.environ, "PYTHONHASHSEED": "0"}
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, cwd=ENGINE, env=env, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return [{"rva": hex(r), "state": "NONE", "reason": "LAB_TIMEOUT"} for r in rvas], ""
    res = out / "out" / "result.json"
    if not res.is_file():
        return [{"rva": hex(r), "state": "NONE", "reason": "LAB_NO_RESULT"} for r in rvas], p.stderr[-2000:]
    rows = json.loads(res.read_text(encoding="utf-8"))["functions"]
    secs = (time.monotonic() - t0) / max(1, len(rows))
    for r in rows:
        r["seconds"] = round(secs, 2)
    return rows, ""


def stripped_pack(p: dict, data: Path, upstream: Path) -> tuple[Path, dict]:
    """The pack `recon decompile` would make of the project's image: functions from the image alone, no map."""
    sys.path.insert(0, str(ENGINE))
    from recon.adapters.skyrim.discover import write_pack
    from recon.adapters.x64_msvc import validate as v

    path, found = write_pack(data / "packs" / p["name"] / "image.bin", data / "stripped" / p["name"], upstream, v.load_validated())
    return path.parent, found


def sampled(rvas: list[int], n: int | None) -> list[int]:
    """`n` of the functions, always the same ones of a project, or all of them."""
    if n is None or n >= len(rvas):
        return sorted(rvas)
    return sorted(sorted(rvas, key=lambda r: hashlib.sha256(f"lab-sample-v1:{r}".encode()).digest())[:n])


def run(p: dict, data: Path, upstream: Path, jobs: int, max_bytes: int | None, sample: int | None, shard: int, timeout: int,
        stripped: bool = False) -> None:
    pack = data / "packs" / p["name"]
    truth = {int(k, 16): v for k, v in json.loads((data / "packs" / f"{p['name']}.truth.json").read_text()).items()}
    # a project too large to measure whole says how many functions stand for it; chosen before any is found missing
    rvas = sampled([r for r, t in truth.items() if max_bytes is None or t["size"] <= max_bytes], sample or p.get("sample"))
    sys.path.insert(0, str(ENGINE))
    missing: list[int] = []
    found: dict = {}
    if stripped:
        # The same functions, found from the image alone; one found with another extent, or not found, is not reconstructed.
        pack, found = stripped_pack(p, data, upstream)
        listed = {f["rva"]: f["size"] for f in json.loads((pack / "pack.json").read_text())["functions"]}
        missing = [r for r in rvas if listed.get(r) != truth[r]["size"]]
        rvas = [r for r in rvas if r not in missing]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    runs = data / ("runs-stripped" if stripped else "runs") / p["name"] / stamp
    chunks = [rvas[i:i + shard] for i in range(0, len(rvas), shard)]
    say(f"[{p['name']}] {len(rvas)} functions in {len(chunks)} shards, {jobs} jobs -> {runs}")
    rows: list[dict] = []
    t0 = time.monotonic()
    from recon.cli.decompile import analyse
    wrong = analyse(pack / "pack.json", upstream, upstream / RECIPE, upstream, runs / "analysis", runs / "knowledge.db", timeout)
    analysed = time.monotonic() - t0
    say(f"[{p['name']}] analysed in {analysed:.0f}s" + (f"; {wrong}" if wrong else ""))
    with cf.ThreadPoolExecutor(max_workers=jobs) as ex:
        futs = [ex.submit(_shard, (pack, c, upstream, runs / f"s{i:04d}", timeout, runs / "knowledge.db")) for i, c in enumerate(chunks)]
        for k, f in enumerate(cf.as_completed(futs), 1):
            got, err = f.result()
            rows += got
            if err:
                say(f"[{p['name']}] a shard gave no result: {err}")
            st = Counter(r["state"] for r in rows)
            say(f"[{p['name']}] {k}/{len(chunks)} shards, {len(rows)} functions, {dict(st)}, {time.monotonic() - t0:.0f}s")
    rows += [{"rva": hex(r), "state": "NONE", "reason": "NOT_FOUND"} for r in missing]
    for r in rows:
        t = truth.get(int(r["rva"], 16), {})
        r["name"], r["object"], r["size"] = t.get("name"), t.get("object"), t.get("size", r.get("size"))
        if r.get("source"):
            r["source_path"] = str(next(runs.glob(f"s*/out/{r['source']}"), ""))
    (runs / "rows.json").write_text(json.dumps(sorted(rows, key=lambda r: int(r["rva"], 16)), indent=1))
    if stripped:
        (runs / "found.json").write_text(json.dumps(found, indent=1))
    (runs / "meta.json").write_text(json.dumps({"wall_s": round(time.monotonic() - t0), "analysis_s": round(analysed), "jobs": jobs, "sample": sample or p.get("sample")}))
    latest = runs.parent / "latest.txt"
    latest.write_text(stamp)
    say(f"[{p['name']}] done in {time.monotonic() - t0:.0f}s")


# ------------------------------------------------------------------------------------------------------------ report

def bucket(size: int) -> str:
    lo = 0
    for hi in BUCKETS:
        if size <= hi:
            return f"{lo + 1}-{hi}" if hi < 1 << 30 else f">{lo}"
        lo = hi
    return "?"


def level_table(rows: list[dict]) -> dict:
    n = Counter(r["state"] for r in rows)
    b = Counter()
    for r in rows:
        b[r["state"]] += r.get("size") or 0
    total, total_b = len(rows), sum(r.get("size") or 0 for r in rows)
    out = {"functions": total, "bytes": total_b}
    for lv in LEVELS:
        out[lv] = {"functions": n[lv], "bytes": b[lv]}
    has_source = sum(n[lv] for lv in LEVELS[:3])
    has_source_b = sum(b[lv] for lv in LEVELS[:3])
    out["with_source"] = {"functions": has_source, "bytes": has_source_b,
                          "pct_functions": round(100 * has_source / total, 1) if total else 0.0,
                          "pct_bytes": round(100 * has_source_b / total_b, 1) if total_b else 0.0}
    out["byte_matched_pct"] = {"functions": round(100 * n["BYTE_MATCHED"] / total, 1) if total else 0.0,
                               "bytes": round(100 * b["BYTE_MATCHED"] / total_b, 1) if total_b else 0.0}
    return out


def last_rows(p: dict, data: Path, mapped: bool, until: str | None) -> tuple[str, list[dict]]:
    """(time stamp, rows) of the project's last finished run that began at or before `until`, if given."""
    runs = data / ("runs" if mapped else "runs-stripped") / p["name"]
    done = [d for d in sorted(runs.glob("2*")) if (d / "rows.json").is_file() and (until is None or d.name <= until)]
    if not done:
        raise SystemExit(f"[{p['name']}] has no finished run")
    rows = json.loads((done[-1] / "rows.json").read_text())
    if p.get("sample"):              # only the functions of the project's own sample, whatever the run was asked for
        truth = json.loads((data / "packs" / f"{p['name']}.truth.json").read_text())
        asked = set(sampled([int(k, 16) for k in truth], p["sample"]))
        rows = [r for r in rows if int(r["rva"], 16) in asked]
    return done[-1].name, rows


def record(names: list[str] | None, data: Path, engine: str, label: str, held_out: bool, runs: str | None, mapped: bool = False) -> None:
    """Add the last runs of the set's projects (or those that began at or before `runs`) to the history: the stripped ones, or
    `mapped`, those given the map's list of functions."""
    import history

    per, when = {}, ""
    for p in projects(names, held_out):
        stamp, rows = last_rows(p, data, mapped, runs)
        per[p["name"]] = history.measure(rows)
        when = max(when, stamp)
    history.record({"measured": f"{when[:4]}-{when[4:6]}-{when[6:8]} {when[9:11]}:{when[11:13]}", "engine": engine, "label": label,
                    "set": "held-out" if held_out else "tuned", "functions_from": "map" if mapped else "image", "projects": per})


def report(names: list[str] | None, data: Path, stripped: bool = False) -> dict:
    allrows: list[dict] = []
    per: dict[str, dict] = {}
    for p in projects(names):
        latest = data / ("runs-stripped" if stripped else "runs") / p["name"] / "latest.txt"
        if not latest.is_file():
            continue
        rows = json.loads((latest.parent / latest.read_text().strip() / "rows.json").read_text())
        for r in rows:
            r["project"] = p["name"]
        allrows += rows
        per[p["name"]] = level_table(rows)
    by_bucket: dict[str, list[dict]] = defaultdict(list)
    for r in allrows:
        by_bucket[bucket(r.get("size") or 0)].append(r)
    reasons = Counter((r["state"], r["reason"]) for r in allrows if r["state"] != "BYTE_MATCHED")
    rep = {"total": level_table(allrows), "projects": per,
           "buckets": {k: level_table(v) for k, v in sorted(by_bucket.items(), key=lambda kv: int(re.sub(r"\D.*", "", kv[0].lstrip(">")) or 0))},
           "reasons": [{"state": s, "reason": why, "functions": c} for (s, why), c in reasons.most_common(40)],
           "engine_errors": sum(1 for r in allrows if r["reason"] == "ENGINE_ERROR")}
    name = "report-stripped" if stripped else "report"
    (data / f"{name}.json").write_text(json.dumps(rep, indent=1))
    (data / f"{name}.md").write_text(markdown(rep), encoding="utf-8")
    print(markdown(rep))
    return rep


def why(names: list[str] | None, data: Path, upstream: Path) -> None:
    """Why callees have no signature, down to the root: for every function of the last run (stripped) that stops at
    CALLEE_SIGNATURE_UNKNOWN, the callees without one are followed through those that stop the same way, to the reasons
    that stop the chain. Each root reason counts once per blocked function, with its bytes."""
    sys.path.insert(0, str(ENGINE))
    from recon.adapters.skyrim.discover import prepared
    from recon.adapters.skyrim.pack import Pack
    from recon.adapters.x64_msvc import cl
    from recon.adapters.x64_msvc import validate as v
    from recon.core.inference.signature import NotReconstructed
    from recon.core.inference.sites import direct_callees

    roots: Counter = Counter()
    roots_b: Counter = Counter()
    ex: dict[str, list[str]] = defaultdict(list)
    tool = cl.discover(str(upstream))
    for p in projects(names):
        latest = data / "runs-stripped" / p["name"] / "latest.txt"
        if not latest.is_file():
            continue
        rows = json.loads((latest.parent / latest.read_text().strip() / "rows.json").read_text())
        truth = {int(k, 16): t for k, t in json.loads((data / "packs" / f"{p['name']}.truth.json").read_text()).items()}
        pack = prepared(Pack.load(data / "stripped" / p["name"] / "pack.json", upstream, v.load_validated()), upstream, tool)
        prog = pack.program()
        base = pack.image.image_base
        say(f"[{p['name']}] following {sum(r['reason'] == 'CALLEE_SIGNATURE_UNKNOWN' for r in rows)} functions")

        def callees(at: int) -> list[int]:
            try:
                return [c for c in direct_callees(prog.normal(at)) if c != at]
            except NotReconstructed:
                return []

        for r in rows:
            if r["reason"] != "CALLEE_SIGNATURE_UNKNOWN":
                continue
            found: set[str] = set()
            seen = set()
            todo = [base + int(r["rva"], 16)]
            while todo:
                at = todo.pop()
                for c in callees(at):
                    if c in seen or prog.signature(c) is not None:
                        continue
                    seen.add(c)
                    code = prog.why_unknown(c) or ("NOT_A_FUNCTION" if pack.extent(c - base) is None else "UNKNOWN")
                    if code == "CALLEE_SIGNATURE_UNKNOWN":
                        todo.append(c)
                        continue
                    found.add(code)
                    if len(ex[code]) < 6:
                        ex[code].append(f"{p['name']}:" + truth.get(c - base, {}).get("name", hex(c - base))[:40])
            for code in found or {"(none found)"}:
                roots[code] += 1
                roots_b[code] += r.get("size") or 0
    lines = ["| root reason | blocked functions | their bytes | callees, e.g. |", "|---|---:|---:|---|"]
    lines += [f"| {k} | {n} | {roots_b[k]} | {', '.join(ex.get(k, []))} |" for k, n in roots.most_common(25)]
    (data / "why.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


def markdown(rep: dict) -> str:
    def row(name, t):
        f = t["functions"] or 1
        return (f"| {name} | {t['functions']} | {t['BYTE_MATCHED']['functions']} ({100 * t['BYTE_MATCHED']['functions'] / f:.1f}%) | "
                f"{t['COMPILED']['functions']} | {t['SEMANTICALLY_VALID']['functions']} | {t['NONE']['functions']} | "
                f"{t['with_source']['pct_functions']}% / {t['with_source']['pct_bytes']}% |")
    head = "| | functions | byte-matched | compiled | semantically valid | none | with source (fn / bytes) |\n|---|---:|---:|---:|---:|---:|---:|"
    out = ["# Lab report", "", "## By project", "", head]
    out += [row(n, t) for n, t in rep["projects"].items()]
    out.append(row("**total**", rep["total"]))
    out += ["", "## By function size (bytes)", "", head]
    out += [row(k, t) for k, t in rep["buckets"].items()]
    out += ["", "## Why functions are not byte-matched", "", "| state | reason | functions |", "|---|---|---:|"]
    out += [f"| {r['state']} | {r['reason']} | {r['functions']} |" for r in rep["reasons"]]
    out += ["", f"Engine errors: {rep['engine_errors']}", ""]
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=("build", "run", "report", "all", "why", "record"))
    ap.add_argument("--data", required=True, type=Path)
    ap.add_argument("--upstream", type=Path)
    ap.add_argument("--project", action="append")
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--max-bytes", type=int)
    ap.add_argument("--sample", type=int)
    ap.add_argument("--shard", type=int, default=16)
    ap.add_argument("--timeout", type=int, default=3600, help="seconds per shard")
    ap.add_argument("--stripped", action="store_true", help="find the functions from the image alone, as `recon decompile` does, not from the map")
    ap.add_argument("--held-out", action="store_true", help="the projects held out, instead of those the engine is developed on")
    ap.add_argument("--tarballs", type=Path, help="a directory that may hold the pinned tarballs already (used only when their digest is the pinned one)")
    ap.add_argument("--engine", help="with record: the commit measured")
    ap.add_argument("--label", help="with record: what changed, in a few words")
    ap.add_argument("--mapped", action="store_true", help="with record: runs given the map's functions (an engine that cannot find them itself)")
    ap.add_argument("--runs", help="with record: the last run to count, by its time stamp (default: the latest)")
    a = ap.parse_args()
    if a.command == "record":
        if not a.engine or not a.label:
            ap.error("record needs --engine and --label")
        record(a.project, a.data, a.engine, a.label, a.held_out, a.runs, a.mapped)
        return 0
    names = a.project or [p["name"] for p in projects(None, a.held_out)]
    if a.command in ("build", "run", "all") and not a.upstream:
        ap.error("--upstream is needed")
    a.data.mkdir(parents=True, exist_ok=True)
    if a.command in ("build", "all"):
        for p in projects(names):
            build(p, a.data, a.upstream, a.tarballs)
    if a.command in ("run", "all"):
        for p in projects(names):
            run(p, a.data, a.upstream, a.jobs, a.max_bytes, a.sample, a.shard, a.timeout, a.stripped)
    if a.command == "why":
        why(names, a.data, a.upstream)
    if a.command in ("report", "all"):
        report(names, a.data, a.stripped)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
