<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# recon lab: the engine on executables other than the game

The lab measures the engine on code whose source we have, so that every change can be judged on more than one target.
It fetches the open-source projects of `corpus.json` (pinned tarballs), compiles and links each into a DLL with a
recipe's compiler, and writes a **pack**: the image and its functions' extents, nothing else. The engine runs on the pack
in separate processes, exactly as `recon reconstruct` does for synthetic packs; sources, objects and the linker map stay
with the lab and only label the report.

Each function ends at one of four levels:

| Level | Meaning |
|---|---|
| `BYTE_MATCHED` | the engine's C++ compiles to the target's bytes, passed by upstream's comparator |
| `COMPILED` | C++ that agrees with the code in the engine's execution checks and compiles; bytes differ |
| `SEMANTICALLY_VALID` | C++ that agrees in the execution checks but does not compile |
| `NONE` | no C++; the reason code says which capability is missing |

"With source" (the first three) is the number that matters for an arbitrary executable, whose compiler we may not
have; `BYTE_MATCHED` is the stronger result possible when the compiler is known.

## Set up (Windows)

1. A checkout of upstream (`Mudcrab-Team/skyrim_decomp`) at a **short path** (for example `E:\sd`): the Windows SDK
   unpacks files whose paths exceed 260 characters under a longer one, and `msiexec` fails with error 1304/1603.
2. In it, `.\sr.cmd --json setup --accept-microsoft-license` after a person has read and accepted Microsoft's licence.
   This installs the pinned MSVC 19.16.27054 toolset and SDK under `.local\contrib\msvc`. The game is not needed by the lab.
3. A venv with the engine's dependencies (`iced-x86`, `capstone`, `z3-solver` at the versions of `requirements.lock`).

## Run (from `engine/recon`)

```sh
python lab/lab.py build  --data D --upstream E:\sd                 # fetch, compile, link, write packs
python lab/lab.py run    --data D --upstream E:\sd --jobs 3         # the engine on every function, blind
python lab/lab.py report --data D                                   # report.md and report.json under D
```

`--project P` (repeatable) limits any command to some projects; `--max-bytes N` and `--sample N` limit `run`.
`--stripped` (with `run` and `report`) gives the engine the functions it finds in the image alone, as `recon decompile`
does, instead of the map's list: the same functions are measured, and one not found (or found with another extent) counts
as `NONE NOT_FOUND`. Its report is `report-stripped.md`.
`D` is a directory outside this repository; of what the lab writes only the history below is committed.

### How long it takes, and the quick look

A `run` works through all its projects from one queue: each project's whole-program analysis, then its functions, the
longest first by what they took last time.

All nine projects, 2,825 functions, 11 processes on a 12-thread desktop computer, nothing kept from earlier (`--fresh`): 19 min 29 s at
`264447b`, and 16 min 24 s at `755577d` with what earlier runs had learnt. The measurement before these, with a queue for each project and the check as it was, took about 48 minutes.

```sh
python lab/lab.py quick --data D --upstream E:\sd --jobs 8 [--sample 40] [--slowest 20] [--held-out]
```

The analysis is dealt out among the processes, and what it learns of a project is kept under `D/knowledge`, filed by the
image and by the code it was learnt with: a run after a change to the inference or to the search makes no normal form
again. `run --fresh` uses nothing learnt before. What the execution check said of each tree is kept as well, filed under
everything it depends on, the check's own code included: running the trees is most of a search, and a search after a change
elsewhere makes mostly the same ones.

`quick` reconstructs a few functions of each project, always the same ones, and lists those that end at another level than in
the project's last whole measurement (exit code 1 if one ends lower). It leaves out functions that took longer than
`--slowest` seconds, so it is for use while working: a step is measured whole before it is recorded.

### Another recipe

`--recipe FILE` (with any command but `record`) compiles the projects, and the engine's source, with that recipe's options
instead of the upstream one's. Give it a `--data` of its own, so that neither its images nor its runs mix with the others';
the history is of the upstream recipe alone. `lab/recipes/msvc-19.16.27054-o1.json` is the same compiler optimising for
size (`/O1`).

With it, at `e3be9b4`, 120 functions of each of the five projects (all 66 of zlib), against the same functions compiled for
speed: 54.2% byte-matched (48.7%), 94.9% with source (96.7%), 70.9% of bytes with source (77.9%). What it showed first was
in no measurement before: functions compiled for size start at 4 bytes, not 16, and a quarter of them were not found
(36.3% byte-matched, 73.4% with source).

`lab/recipes/msvc-19.44.35229-o2.json` is the compiler of Visual Studio 2022, seven years newer. A recipe's compiler is looked
for in the upstream checkout and then among the Visual Studio and Build Tools installations of the machine, by its digest.

All eleven projects built with it, measured before anything of theirs was looked at, against the same engine on
19.16 (`001382d`), 18 min 30 s with 11 processes:

| | 19.16 | 19.44 |
|---|---:|---:|
| studied projects, byte-matched | 57.2% of 2,486 | 49.2% of 2,489 |
| with source | 98.2% | 89.6% |
| bytes with source | 87.8% | 66.0% |
| held-out projects, byte-matched | 50.7% of 839 | 48.5% of 839 |
| with source | 88.7% | 87.4% |
| bytes with source | 58.6% | 49.7% |

What stopped the studied projects' functions there and not with 19.16: 93 whose exception data is in the newer format
(`HANDLER_NOT_UNDERSTOOD`), 33 with a scalar square root (`OPERATION_FSQRT`), and 78 that call a function whose signature is
not known.

With those three read (D-080), in 18 min 31 s, against the run above:

| 19.44 | before | after |
|---|---:|---:|
| studied projects, byte-matched | 49.2% of 2,489 | 52.6% |
| with source | 89.6% | 97.7% |
| bytes with source | 66.0% | 84.8% |
| held-out projects, byte-matched | 48.5% of 839 | 48.6% |
| with source | 87.4% | 88.7% |
| bytes with source | 49.7% | 51.7% |

261 functions went up a level and 4 down; of those at the same level, 59 came nearer and 12 went farther. Most of the
byte matches are lua's (75 to 136 of 348), from the switch its table lookups have. In the two that were looked at of the 4
that went down, all lua's, a parameter of `luaC_newobj` is now read as one byte where the source has four. On 19.16 the same
engine gains 3 functions and loses none (26 min 37 s for all eleven projects, with every function analysed again).

What stops the most functions there now: in the studied projects, 14 with a callee's signature not known, 11 that read a
location nobody set, and 10 out of budget; in the held-out ones, 58 with a callee's signature not known.

With the callees' signatures of D-081, both compilers, each against its run before (26 min 18 s on 19.44 and 29 min 23 s on
19.16, every function analysed again):

| | 19.16 before | 19.16 after | 19.44 before | 19.44 after |
|---|---:|---:|---:|---:|
| studied projects, byte-matched | 57.3% | 57.5% | 52.6% | 52.9% |
| with source | 98.4% | 98.4% | 97.7% | 98.0% |
| bytes with source | 87.9% | 88.1% | 84.8% | 86.4% |
| held-out projects, byte-matched | 50.7% | 55.9% | 48.6% | 53.5% |
| with source | 88.7% | 94.9% | 88.7% | 93.8% |
| bytes with source | 58.6% | 75.1% | 51.7% | 65.4% |
| functions up, down a level | | 91, 8 | | 86, 8 |
| at the same level, nearer, farther | | 62, 12 | | 82, 13 |

Held-out functions stopped by a callee's signature on 19.44 went from 58 to 8. Of the 8 functions that went down with each
compiler, 7 are held-out. All 8 on 19.16 and 7 on 19.44 had source that did not match and now have none: a callee is read
another way, and the function then reads a place nobody set, passes arguments on the stack in a jump, or joins two values
(`READS_A_LOCATION_NOBODY_SET`, `STACK_ARGUMENTS`, `OPERATION_CAT`). One on 19.44 was byte-matched and now only compiles.

### Two sets of projects

The five projects of the measurements below are the ones the engine is developed on: what stops their functions decides
the next step. Those marked `"set": "held-out"` in `corpus.json` are measured with `--held-out` and are not looked at to decide a
change, so they say what to expect of an executable the engine has not seen. A project with `sample` is measured on that
many functions. The lab knows a function by a linker's name, so a `static` function is not measured on its own: in
sqlite, which is one file, that leaves the functions of its interface.

Projects marked `"set": "second"` (`--set second`) joined the ones the engine is developed on later: cJSON (C, small) and
yaml-cpp (C++, mostly classes and instantiated templates of the standard library; `src/fptostring.cpp` needs a newer
compiler and is left out). They are measured and recorded apart, and were measured once before any was looked at.

`--tarballs DIR` lets `build` take a pinned tarball from a directory that already holds it (a cargo cache, say); a file
whose digest is not the pinned one is not used.

### The history

```sh
python lab/lab.py record --data D --engine COMMIT --label "what changed" [--held-out] [--runs STAMP]
```

adds the last finished `--stripped` runs to [`history.json`](history.json) and writes
[`PROGRESS.md`](../../../docs/recon/PROGRESS.md) again: gains, results by project and size, what is left, and worker
time. Every measured step is recorded this way, in the commit of the step or right after it.

## Measurements

All five projects, 1,986 functions, 3 jobs, default budgets. "Source" is the first three levels.

| Engine | byte-matched | with source (functions) | with source (bytes) | `CALLEE_SIGNATURE_UNKNOWN` | `INDIRECT_CALL` |
|---|---:|---:|---:|---:|---:|
| as found (`b471e66`) | 436 (22.0%) | 34.2% | 5.8% | 767 | 340 |
| + imports declared and called by name | 462 (23.3%) | 36.8% | 6.6% | 664 | 277 |
| + `.pdata` extents, library functions recognised, signatures from decorated names | 468 (23.6%) | 37.9% | 7.1% | 615 | 283 |
| + import thunks as functions, leaf tail-jump chains | 480 (24.2%) | 41.1% | 8.1% | 495 | 285 |
| + calls through values written through function pointers (G2), functions from the image alone | 490 (24.7%) | 43.5% | 9.4% | 573 | 25 |
| + overloaded imports declared from C, variadic functions and their calls, tail jumps through values with arguments (G3) | 500 (25.2%) | 45.3% | 10.8% | 451 | 20 |
| + switches read from the whole graph, switch leaves found, the `setjmp` intrinsic's import (G5) | 500 (25.2%) | 45.3% | 10.8% | 445 | 20 |
| + what a call leaves as it was (callee-specific clobbers), a callee's open result taken by the caller that uses it | 502 (25.3%) | 46.0% | 11.0% | 397 | 20 |
| + a cycle's members keep their last reading until it settles, open and wider results taken by the callers that use them | 533 (26.8%) | 50.3% | 13.3% | 137 | 20 |
| + arguments and objects of the frame (G4), `switch`, addresses as objects, casts where no member fits, results nothing else uses | **969 (48.8%)** | **93.9%** | **74.3%** | 21 | 22 |

Up to `7a2f884` no step lost a function an earlier one had byte-matched. `a3e3c00` lost three that `7a2f884` had (none that
an engine before it had): a small field returned as an `int` was read as a byte, so a caller that used the whole of it
had no signature, and its own callers passed it one argument less. The history counts such losses at every step. A run analyses the whole program once, into a store
every shard reads.

With `--stripped` (functions from the image alone, as `recon decompile` finds them) the last row is the same: 1,983 of
the 1,986 functions are found with their exact extent and nothing that is not a function is found; the three missed
were not reconstructed with the map's list either.
