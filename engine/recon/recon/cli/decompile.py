# SPDX-License-Identifier: AGPL-3.0-or-later
"""`recon decompile EXE`: source for as much of an executable as the engine reconstructs, from the executable alone.

The functions come from what the image says of itself (`adapters/skyrim/discover.py`); each is reconstructed in a worker
process by `recon reconstruct`, in shards, so one function's crash or time-out costs its shard only. Under --out:

    pack/                   the image and the functions found (a pack, as `reconstruct` reads it)
    knowledge.db            what the whole-program analysis found of every function, read by every shard
    shards/                 each shard's own output, the sources included
    decompiled.cpp          every function with source, in address order, each under a comment giving its address and state
    result.json             one row per function: address, size, state, reason, source file
    summary.md              counts by state, by size and by reason; how much of the image's code the functions found cover

Exit codes: 0 done; 2 an input cannot be used.
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ENGINE = Path(__file__).resolve().parents[2]
RECIPE = "reconstruction/recipes/msvc-19.16.27054-o2.json"
#: a recipe's file, by the version of the compiler it pins
RECIPES = "msvc-{version}-o2.json"
SOURCE_STATES = ("BYTE_MATCHED", "COMPILED", "SEMANTICALLY_VALID")
BUCKETS = (16, 64, 256, 1024, 1 << 40)


def recipe_for(version: str | None, worktree: Path, checkout: Path) -> tuple[Path, str]:
    """The recipe of the compiler that made the image, when it is known and at hand, else the default one; and what to say of it."""
    from recon.adapters.x64_msvc import cl

    default = worktree / RECIPE
    if version is None:
        return default, "the image does not say which compiler made it"
    for f in (d / RECIPES.format(version=version) for d in (worktree / "reconstruction/recipes", ENGINE / "lab/recipes")):
        if f.is_file():
            try:
                cl.discover(checkout, json.loads(f.read_text(encoding="utf-8"))["compiler"]["binary_sha256"])
            except cl.ToolchainUnavailable:
                return default, f"made by MSVC {version}, which is not installed here"
            return f, f"made by MSVC {version}"
    return default, f"made by MSVC {version}, for which there is no recipe"


def _command(pack: Path, worktree: Path, recipe: Path, checkout: Path | None, out: Path, knowledge: Path) -> list[str]:
    cmd = [sys.executable, "-B", "-m", "recon", "reconstruct", "--pack", str(pack), "--worktree", str(worktree), "--recipe", str(recipe),
           "--work", str(out / "work"), "--out", str(out / "out"), "--knowledge", str(knowledge)]
    return cmd + ["--checkout", str(checkout)] if checkout else cmd


#: bytes of code for which a process more is worth starting
PART = 40_000


def parts(sizes: dict[int, int], jobs: int) -> list[list[int]]:
    """The functions dealt out by size, for normal forms made by up to `jobs` processes; none when one process will do."""
    n = min(jobs, sum(sizes.values()) // PART)
    dealt = sorted(sizes, key=lambda r: (-sizes[r], r))
    return [sorted(dealt[k::n]) for k in range(n)] if n > 1 else []


def analyse(pack: Path, worktree: Path, recipe: Path, checkout: Path | None, out: Path, knowledge: Path, timeout: int, part: tuple[int, ...] = ()) -> str:
    """The whole-program analysis (every normal form, caller and signature), once, into the store every shard then reads;
    or, with `part`, the normal forms of those functions, which several processes can make at once before it.
    It is only work done early: what it does not finish, the shards do. Returns what went wrong, or an empty text."""
    some = [x for r in part for x in ("--function", hex(r))]
    try:
        p = subprocess.run([*_command(pack, worktree, recipe, checkout, out, knowledge), "--analyse", *some], cwd=ENGINE,
                           env={**os.environ, "PYTHONHASHSEED": "0"}, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "the analysis ran out of time"
    return "" if p.returncode == 0 else f"the analysis failed: {p.stderr[-2000:]}"


def _shard(job: tuple) -> list[dict]:
    pack, rvas, worktree, recipe, checkout, out, timeout, budgets, knowledge = job
    cmd = _command(pack, worktree, recipe, checkout, out, knowledge)
    for b in budgets:
        cmd += ["--budget", b]
    for r in rvas:
        cmd += ["--function", hex(r)]
    try:
        subprocess.run(cmd, cwd=ENGINE, env={**os.environ, "PYTHONHASHSEED": "0"}, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return [{"rva": hex(r), "state": "NONE", "reason": "SHARD_TIMEOUT"} for r in rvas]
    res = out / "out" / "result.json"
    if not res.is_file():
        return [{"rva": hex(r), "state": "NONE", "reason": "SHARD_FAILED"} for r in rvas]
    rows = json.loads(res.read_text(encoding="utf-8"))["functions"]
    for row in rows:
        if row.get("source"):
            row["source_path"] = str(out / "out" / row["source"])
    return rows


def _bucket(n: int) -> str:
    lo = 0
    for hi in BUCKETS:
        if n <= hi:
            return f"{lo + 1}-{hi}" if hi < 1 << 40 else f">{lo}"
        lo = hi
    return "?"


def summary(rows: list[dict], found: dict, exe: str) -> str:
    total, total_b = len(rows), sum(r["size"] for r in rows) or 1
    has = [r for r in rows if r["state"] in SOURCE_STATES]
    lines = [f"# {exe}", "",
             f"Functions found: {found['functions']}, covering {found['pct_code_covered']}% of the image's code.", "",
             f"With source: **{len(has)} of {total} functions ({100 * len(has) / max(1, total):.1f}%), "
             f"{100 * sum(r['size'] for r in has) / total_b:.1f}% of their bytes**.", "",
             f"Compiler: {found['compiler']['image'] or 'not said by the image'}; recipe used: {found['compiler']['recipe']}.", "",
             "| state | functions | bytes |", "|---|---:|---:|"]
    for s in (*SOURCE_STATES, "NONE"):
        sel = [r for r in rows if r["state"] == s]
        lines.append(f"| {s} | {len(sel)} | {sum(r['size'] for r in sel)} |")
    lines += ["", "| size (bytes) | functions | with source |", "|---|---:|---:|"]
    by = Counter(_bucket(r["size"]) for r in rows)
    ok = Counter(_bucket(r["size"]) for r in has)
    for b in sorted(by, key=lambda b: int(b.split("-")[0].lstrip(">"))):
        lines.append(f"| {b} | {by[b]} | {ok[b]} ({100 * ok[b] / by[b]:.0f}%) |")
    lines += ["", "| why not byte-matched | functions |", "|---|---:|"]
    why = Counter((r["state"], r.get("reason")) for r in rows if r["state"] != "BYTE_MATCHED")
    lines += [f"| {s} {w} | {n} |" for (s, w), n in why.most_common(15)]
    return "\n".join(lines) + "\n"


def combined(rows: list[dict]) -> str:
    out = ["// Decompiled by recon. Each function follows a comment with its address, size and state.", ""]
    for r in rows:
        p = r.get("source_path")
        if not p or not Path(p).is_file():
            continue
        out.append(f"// ---- {r['rva']} ({r['size']} bytes): {r['state']}" + (f" ({r['reason']})" if r.get("reason") else ""))
        out.append(Path(p).read_text(encoding="ascii", errors="replace").rstrip())
        out.append("")
    return "\n".join(out) + "\n"


def cmd_decompile(args) -> int:
    from recon.adapters.skyrim.discover import write_pack
    from recon.adapters.x64_msvc import validate as v
    from recon.adapters.x64_msvc.maker import maker

    exe, out = Path(args.exe), Path(args.out)
    worktree = Path(args.worktree or os.environ.get("RECON_UPSTREAM_WORKTREE", ""))
    checkout = Path(args.checkout or os.environ.get("RECON_CHECKOUT", "") or worktree)
    recipe = Path(args.recipe) if args.recipe else worktree / RECIPE
    try:
        if not exe.is_file():
            raise ValueError(f"no such file: {exe}")
        if not (worktree / "builds/target.json").is_file() or not recipe.is_file():
            raise ValueError("--worktree (or RECON_UPSTREAM_WORKTREE) must be an upstream worktree with its recipes")
        validated = v.load_validated()
        if not validated:
            raise ValueError("no usable lift_coverage.json: run validate-lift --write")
        pack, found = write_pack(exe, out / "pack", worktree, validated)
        made = maker(exe.read_bytes())
    except (OSError, ValueError) as e:
        print(f"cannot use the input: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001 - a file that is no x64 PE image, or a malformed one
        print(f"cannot read the executable: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    if not args.recipe:
        recipe, said = recipe_for(made.version if made else None, worktree, checkout)
        print(f"{said}; compiling with {recipe.stem}", file=sys.stderr, flush=True)
    found["compiler"] = {"image": made.version if made else None, "recipe": recipe.stem}
    if made is not None and made.whole_program:
        print("the program was optimised as a whole (/GL): its functions do not keep to the calling convention, so fewer will match", file=sys.stderr)
    functions = json.loads(pack.read_text(encoding="utf-8"))["functions"]
    rvas = sorted(f["rva"] for f in functions if args.max_bytes is None or f["size"] <= args.max_bytes)
    size = {f["rva"]: f["size"] for f in functions}
    print(f"{len(functions)} functions found, {found['pct_code_covered']}% of the code; reconstructing {len(rvas)}", file=sys.stderr, flush=True)
    # absolute: the workers run in the engine's own directory
    pack, knowledge = pack.resolve(), (out / "knowledge.db").resolve()
    out, worktree, recipe, checkout = out.resolve(), worktree.resolve(), recipe.resolve(), checkout.resolve()
    with cf.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as ex:
        list(ex.map(lambda part: analyse(pack, worktree, recipe, checkout, out / "analysis", knowledge, args.timeout, tuple(part)), parts(size, args.jobs)))
    wrong = analyse(pack, worktree, recipe, checkout, out / "analysis", knowledge, args.timeout)
    if wrong:
        print(wrong, file=sys.stderr, flush=True)
    chunks = [rvas[i:i + args.shard] for i in range(0, len(rvas), args.shard)]
    jobs = [(pack, c, worktree, recipe, checkout, out / "shards" / f"s{k:04d}", args.timeout, args.budget, knowledge) for k, c in enumerate(chunks)]
    rows: list[dict] = []
    t0 = time.monotonic()
    with cf.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as ex:
        for k, got in enumerate(ex.map(_shard, jobs), 1):
            rows += got
            st = Counter(r["state"] for r in rows)
            print(f"{k}/{len(chunks)} shards, {len(rows)} functions, {dict(st)}, {time.monotonic() - t0:.0f}s", file=sys.stderr, flush=True)
    for r in rows:
        r["size"] = size.get(int(r["rva"], 16), r.get("size", 0))
    rows.sort(key=lambda r: int(r["rva"], 16))
    keep = ("rva", "size", "state", "reason", "source_path", "nearest")
    (out / "result.json").write_text(json.dumps({"image": str(exe), "found": found, "functions": [{k: r[k] for k in keep if k in r} for r in rows]},
                                                indent=1), encoding="utf-8", newline="\n")
    (out / "decompiled.cpp").write_text(combined(rows), encoding="utf-8", newline="\n")
    text = summary(rows, found, exe.name)
    (out / "summary.md").write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


__all__ = ["cmd_decompile"]
