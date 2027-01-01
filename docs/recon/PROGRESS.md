<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- written by engine/recon/lab/lab.py record: change history.json or history.py, not this -->
# Progress of the engine on executables other than the game

Every row is one measured engine on the same functions, of code whose source is public. *Functions from*:
whether the engine found them in the image alone or was given the linker's map, which is the easier of the two. *Byte-matched*:
the source compiles to the target's bytes. *With source*: that, or source that agrees with the code in the execution check. *Matches lost*: functions
byte-matched by some earlier engine and not by this one. *Results lost*: functions written
`void` whose decorated name says they return a value, of those where a name says so. *Parameters too many*: functions written
with more than their name says. The execution check can see neither.
*Worker time*: what the functions took, summed over the workers, on one desktop computer that was also doing other work: good for
orders of magnitude only. Since `7a2f884` the whole-program analysis is done once, before the workers, and is not in it.

## The projects the engine is developed on

What stops these functions decides the next step, so these numbers are the engine's best case.

| | `b471e66`: upstream's engine, before this branch | `2758947` | times |
|---|---:|---:|---:|
| byte-matched functions, of 1,986 | 436 (22.0%) | 1,097 (55.2%) | 2.5x |
| bytes byte-matched, of 344,706 | 7,794 (2.3%) | 53,167 (15.4%) | 6.8x |
| functions with source, of 1,986 | 680 (34.2%) | 1,954 (98.4%) | 2.9x |
| bytes with source, of 344,706 | 19,947 (5.8%) | 304,202 (88.2%) | 15.3x |
| functions byte-matched by the first and not by the last | | 0 | |

### Step by step

| date | engine | what changed | functions from | byte-matched | matches lost | with source | bytes with source | results lost | parameters too many | worker time |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| 2026-12-09 | `b471e66` | upstream's engine, before this branch | map | 436, 22.0% | 0 | 34.2% | 5.8% | 12 of 394 | 0 of 468 | 12 min |
| 2026-12-09 | `7536a07` | imports, library functions, extents, import thunks | map | 480 (+44), 24.2% | 0 | 41.1% | 8.1% | 14 of 439 | 0 of 530 | 36 min |
| 2026-12-09 | `3afee4a` | source from the executable alone, no map | image | 480 (+0), 24.2% | 0 | 41.1% | 8.1% | 14 of 439 | 0 of 530 | 31 min |
| 2026-12-09 | `af03b41` | G2: calls through values written through function pointers | image | 490 (+10), 24.7% | 0 | 43.5% | 9.4% | 14 of 461 | 0 of 568 | 41 min |
| 2026-12-09 | `a4cea64` | G3: the signature cascade | image | 500 (+10), 25.2% | 0 | 45.3% | 10.8% | 19 of 474 | 3 of 601 | 40 min |
| 2026-12-09 | `40e322a` | G5: switches read from the whole graph | image | 500 (+0), 25.2% | 0 | 45.3% | 10.8% | 19 of 474 | 3 of 601 | 93 min |
| 2026-12-09 | `696bd63` | what a call leaves as it was, open results | image | 502 (+2), 25.3% | 0 | 46.0% | 11.0% | 18 of 480 | 3 of 608 | 113 min |
| 2026-12-31 | `7a2f884` | a cycle's readings settle before they fail | image | 533 (+31), 26.8% | 0 | 50.3% | 13.3% | 13 of 488 | 3 of 622 | 44 min |
| 2026-12-31 | `a3e3c00` | G4: the frame, switches, results | image | 969 (+436), 48.8% | 3 | 93.9% | 74.3% | 33 of 794 | 5 of 1158 | 247 min |
| 2026-12-31 | `3229567` | a small field returned as an int is an int | image | 975 (+6), 49.1% | 0 | 94.1% | 74.4% | 33 of 794 | 5 of 1158 | 301 min |
| 2026-12-31 | `619f265` | results left out, last calls through a table, arguments too many | image | 991 (+16), 49.9% | 0 | 95.4% | 76.1% | 21 of 805 | 1 of 1184 | 309 min |
| 2026-12-31 | `264447b` | what was computed is kept (G6); the check and the analysis made faster | image | 995 (+4), 50.1% | 0 | 95.4% | 76.1% | 21 of 805 | 1 of 1184 | 136 min |
| 2026-12-31 | `755577d` | long loops checked to their end, sums compared with constants | image | 996 (+1), 50.2% | 0 | 95.9% | 76.9% | 21 of 806 | 1 of 1186 | 107 min |
| 2026-12-31 | `7cfe00c` | two floats moved as one are two | image | 996 (+0), 50.2% | 0 | 96.6% | 79.3% | 21 of 809 | 1 of 1199 | 108 min |
| 2026-12-31 | `10b0da9` | a last jump takes what the calls beside it take | image | 996 (+0), 50.2% | 0 | 96.6% | 79.3% | 21 of 809 | 1 of 1200 | 116 min |
| 2026-12-31 | `b717ef5` | a call that never comes back says nothing of its result | image | 996 (+0), 50.2% | 0 | 96.6% | 79.3% | 21 of 809 | 1 of 1200 | 107 min |
| 2026-12-31 | `89a2f47` | arguments whose place is reused, switches without one guard, floating values held as integers | image | 1002 (+6), 50.5% | 0 | 97.5% | 82.4% | 21 of 821 | 1 of 1215 | 120 min |
| 2027-01-01 | `8f55028` | string lengths, named calls and float pairs; functions placed close together | image | 1049 (+47), 52.8% | 0 | 97.5% | 82.4% | 21 of 821 | 1 of 1215 | 81 min |
| 2027-01-01 | `c3b1846` | places of the stack told apart; objects end below saved registers; choices made with masks | image | 1064 (+15), 53.6% | 0 | 98.1% | 87.8% | 22 of 828 | 1 of 1224 | 135 min |
| 2027-01-01 | `097ff13` | signatures of C++ imports, of functions that catch, and of pointers that start as a declared function | image | 1065 (+1), 53.6% | 0 | 98.2% | 87.9% | 22 of 829 | 0 of 1226 | 71 min |
| 2027-01-01 | `afc261b` | handlers that clean up and throw again, written as try and catch; a two-byte constant as two bytes | image | 1065 (+0), 53.6% | 0 | 98.2% | 87.9% | 22 of 829 | 0 of 1226 | 120 min |
| 2027-01-01 | `001382d` | objects with destructors and calls that may not throw, written from what exceptions clean up | image | 1089 (+24), 54.8% | 0 | 98.2% | 87.9% | 22 of 825 | 0 of 1222 | 73 min |
| 2027-01-01 | `7d1b5f4` | square roots, compact exception data and jumps into a switch, for a newer compiler | image | 1091 (+2), 54.9% | 0 | 98.3% | 88.0% | 22 of 826 | 0 of 1223 | 147 min |
| 2027-01-01 | `2758947` | callees' signatures: fewer without one, and callers read without it | image | 1097 (+6), 55.2% | 0 | 98.4% | 88.2% | 22 of 828 | 0 of 1225 | 157 min |

### Latest

Engine `2758947`, 2027-01-01: callees' signatures: fewer without one, and callers read without it. *Was*: at `b471e66`, 2026-12-09.

| project | functions | byte-matched | with source | bytes with source | results lost | parameters too many | worker time |
|---|---:|---:|---:|---:|---:|---:|---:|
| zlib | 66 | 17, 25.8% (was 9.1%) | 98.5% (was 31.8%) | 95.6% | 0 of 0 | 0 of 0 | 15 min |
| lua | 348 | 130, 37.4% (was 8.9%) | 97.7% (was 12.4%) | 77.8% | 0 of 0 | 0 of 0 | 41 min |
| tinyxml2 | 387 | 261, 67.4% (was 19.9%) | 99.7% (was 24.0%) | 99.4% | 0 of 202 | 0 of 310 | 10 min |
| box2d | 690 | 374, 54.2% (was 24.5%) | 98.1% (was 43.6%) | 87.0% | 6 of 282 | 0 of 526 | 72 min |
| pugixml | 495 | 315, 63.6% (was 30.9%) | 98.2% (was 44.8%) | 94.9% | 16 of 344 | 0 of 389 | 19 min |
| **all** | 1986 | 1097, 55.2% | 98.4% | 88.2% | 22 of 828 | 0 of 1225 | 157 min |

| size (bytes) | functions | byte-matched | with source |
|---|---:|---:|---:|
| 1-32 | 669 | 94.9% | 99.7% |
| 33-128 | 710 | 51.7% | 99.4% |
| 129-512 | 477 | 19.3% | 98.1% |
| 513+ | 130 | 2.3% | 86.9% |

| no source because | functions |
|---|---:|
| `READS_A_LOCATION_NOBODY_SET` | 10 |
| `BUDGET_EXHAUSTED` | 6 |
| `VECTOR_VALUE` | 5 |
| `CONFLICTING_TYPES` | 2 |
| `CONVERSION` | 2 |
| `NOT_FOUND` | 2 |
| `OPERATION_CAT` | 2 |
| `STACK_ARGUMENTS` | 2 |
| `PARAMETER_IN_TWO_LOCATIONS` | 1 |

| compiled, but this many instructions away | functions |
|---|---:|
| 1 | 33 |
| 2-4 | 89 |
| 5-16 | 320 |
| 17+ | 401 |

## Projects added later

The engine is developed on these too, since 2027-01-01. They are counted apart, so that the table above stays of the same functions; the first row is from before any of them was looked at.

| | `c3b1846`: before any of these was looked at | `2758947` | times |
|---|---:|---:|---:|
| byte-matched functions, of 500 | 305 (61.0%) | 333 (66.6%) | 1.1x |
| bytes byte-matched, of 37,801 | 4,992 (13.3%) | 6,136 (16.2%) | 1.2x |
| functions with source, of 500 | 466 (93.2%) | 493 (98.6%) | 1.1x |
| bytes with source, of 37,801 | 28,980 (77.0%) | 32,872 (87.0%) | 1.1x |
| functions byte-matched by the first and not by the last | | 0 | |

### Step by step

| date | engine | what changed | functions from | byte-matched | matches lost | with source | bytes with source | results lost | parameters too many | worker time |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| 2027-01-01 | `c3b1846` | before any of these was looked at | image | 305, 61.0% | 0 | 93.2% | 77.0% | 9 of 237 | 0 of 313 | 7 min |
| 2027-01-01 | `097ff13` | signatures of C++ imports, of functions that catch, and of pointers that start as a declared function | image | 318 (+13), 63.6% | 0 | 97.4% | 85.6% | 7 of 244 | 0 of 324 | 8 min |
| 2027-01-01 | `afc261b` | handlers that clean up and throw again, written as try and catch; a two-byte constant as two bytes | image | 320 (+2), 64.0% | 0 | 98.4% | 86.9% | 9 of 247 | 0 of 327 | 10 min |
| 2027-01-01 | `001382d` | objects with destructors and calls that may not throw, written from what exceptions clean up | image | 332 (+12), 66.4% | 0 | 98.4% | 86.9% | 9 of 247 | 1 of 327 | 8 min |
| 2027-01-01 | `7d1b5f4` | square roots, compact exception data and jumps into a switch, for a newer compiler | image | 333 (+1), 66.6% | 0 | 98.6% | 87.0% | 9 of 247 | 1 of 327 | 15 min |
| 2027-01-01 | `2758947` | callees' signatures: fewer without one, and callers read without it | image | 333 (+0), 66.6% | 0 | 98.6% | 87.0% | 9 of 247 | 1 of 327 | 16 min |

### Latest

Engine `2758947`, 2027-01-01: callees' signatures: fewer without one, and callers read without it. *Was*: at `c3b1846`, 2027-01-01.

| project | functions | byte-matched | with source | bytes with source | results lost | parameters too many | worker time |
|---|---:|---:|---:|---:|---:|---:|---:|
| cjson | 100 | 49, 49.0% (was 43.0%) | 98.0% (was 91.0%) | 89.1% | 0 of 0 | 0 of 0 | 2 min |
| yaml-cpp | 400 | 284, 71.0% (was 65.5%) | 98.8% (was 93.8%) | 86.1% | 9 of 247 | 1 of 327 | 14 min |
| **all** | 500 | 333, 66.6% | 98.6% | 87.0% | 9 of 247 | 1 of 327 | 16 min |

| size (bytes) | functions | byte-matched | with source |
|---|---:|---:|---:|
| 1-32 | 293 | 96.6% | 100.0% |
| 33-128 | 122 | 39.3% | 99.2% |
| 129-512 | 75 | 2.7% | 97.3% |
| 513+ | 10 | 0.0% | 60.0% |

| no source because | functions |
|---|---:|
| `BUDGET_EXHAUSTED` | 4 |
| `CATCH_BLOCKS_NOT_REPRESENTED` | 1 |
| `INDIRECT_CALL` | 1 |
| `NOT_EQUIVALENT` | 1 |

| compiled, but this many instructions away | functions |
|---|---:|
| 1 | 7 |
| 2-4 | 30 |
| 5-16 | 45 |
| 17+ | 76 |

## Projects held out

Never looked at to decide a change: what to expect of an executable the engine has not seen. When a held-out function is studied to fix the engine, its project moves to the table above and another takes its place.

| | `b471e66`: upstream's engine, before this branch | `2758947` | times |
|---|---:|---:|---:|
| byte-matched functions, of 839 | 306 (36.5%) | 469 (55.9%) | 1.5x |
| bytes byte-matched, of 124,457 | 3,168 (2.5%) | 12,232 (9.8%) | 3.9x |
| functions with source, of 839 | 345 (41.1%) | 796 (94.9%) | 2.3x |
| bytes with source, of 124,457 | 4,563 (3.7%) | 93,465 (75.1%) | 20.5x |
| functions byte-matched by the first and not by the last | | 0 | |

### Step by step

| date | engine | what changed | functions from | byte-matched | matches lost | with source | bytes with source | results lost | parameters too many | worker time |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| 2026-12-31 | `b471e66` | upstream's engine, before this branch | map | 306, 36.5% | 0 | 41.1% | 3.7% | 1 of 185 | 0 of 230 | 11 min |
| 2026-12-31 | `a3e3c00` | G4: the frame, switches, results | image | 412 (+106), 49.1% | 0 | 84.7% | 47.2% | 10 of 249 | 0 of 329 | 41 min |
| 2026-12-31 | `619f265` | results left out, last calls through a table, arguments too many | image | 414 (+2), 49.3% | 0 | 85.8% | 53.4% | 9 of 249 | 0 of 331 | 55 min |
| 2026-12-31 | `264447b` | what was computed is kept (G6); the check and the analysis made faster | image | 414 (+0), 49.3% | 0 | 85.8% | 53.4% | 9 of 249 | 0 of 331 | 29 min |
| 2026-12-31 | `755577d` | long loops checked to their end, sums compared with constants | image | 415 (+1), 49.5% | 0 | 85.8% | 53.4% | 9 of 249 | 0 of 331 | 21 min |
| 2026-12-31 | `7cfe00c` | two floats moved as one are two | image | 415 (+0), 49.5% | 0 | 85.8% | 53.4% | 9 of 249 | 0 of 331 | 19 min |
| 2026-12-31 | `10b0da9` | a last jump takes what the calls beside it take | image | 415 (+0), 49.5% | 0 | 86.3% | 53.6% | 9 of 249 | 0 of 331 | 21 min |
| 2026-12-31 | `b717ef5` | a call that never comes back says nothing of its result | image | 415 (+0), 49.5% | 0 | 86.3% | 53.6% | 9 of 249 | 0 of 331 | 20 min |
| 2026-12-31 | `89a2f47` | arguments whose place is reused, switches without one guard, floating values held as integers | image | 415 (+0), 49.5% | 0 | 86.3% | 53.6% | 9 of 249 | 0 of 331 | 22 min |
| 2027-01-01 | `8f55028` | string lengths, named calls and float pairs; functions placed close together | image | 415 (+0), 49.5% | 0 | 86.3% | 53.6% | 9 of 249 | 0 of 331 | 23 min |
| 2027-01-01 | `c3b1846` | places of the stack told apart; objects end below saved registers; choices made with masks | image | 417 (+2), 49.7% | 0 | 87.6% | 55.4% | 9 of 249 | 0 of 331 | 23 min |
| 2027-01-01 | `097ff13` | signatures of C++ imports, of functions that catch, and of pointers that start as a declared function | image | 422 (+5), 50.3% | 0 | 88.0% | 56.6% | 9 of 250 | 1 of 333 | 19 min |
| 2027-01-01 | `afc261b` | handlers that clean up and throw again, written as try and catch; a two-byte constant as two bytes | image | 422 (+0), 50.3% | 0 | 88.7% | 58.6% | 9 of 255 | 1 of 339 | 24 min |
| 2027-01-01 | `001382d` | objects with destructors and calls that may not throw, written from what exceptions clean up | image | 425 (+3), 50.7% | 0 | 88.7% | 58.6% | 9 of 255 | 1 of 339 | 23 min |
| 2027-01-01 | `7d1b5f4` | square roots, compact exception data and jumps into a switch, for a newer compiler | image | 425 (+0), 50.7% | 0 | 88.7% | 58.6% | 9 of 255 | 1 of 339 | 36 min |
| 2027-01-01 | `2758947` | callees' signatures: fewer without one, and callers read without it | image | 469 (+44), 55.9% | 0 | 94.9% | 75.1% | 10 of 259 | 1 of 343 | 64 min |

### Latest

Engine `2758947`, 2027-01-01: callees' signatures: fewer without one, and callers read without it. *Was*: at `b471e66`, 2026-12-31.

| project | functions | byte-matched | with source | bytes with source | results lost | parameters too many | worker time |
|---|---:|---:|---:|---:|---:|---:|---:|
| zstd | 134 | 56, 41.8% (was 24.6%) | 92.5% (was 32.1%) | 88.0% | 0 of 0 | 0 of 0 | 8 min |
| blake3 | 18 | 3, 16.7% (was 0.0%) | 61.1% (was 5.6%) | 60.0% | 0 of 0 | 0 of 0 | 10 min |
| luau | 400 | 287, 71.8% (was 59.2%) | 98.8% (was 64.2%) | 82.7% | 10 of 259 | 1 of 343 | 21 min |
| sqlite | 287 | 123, 42.9% (was 12.5%) | 92.7% (was 15.3%) | 72.1% | 0 of 0 | 0 of 0 | 25 min |
| **all** | 839 | 469, 55.9% | 94.9% | 75.1% | 10 of 259 | 1 of 343 | 64 min |

| size (bytes) | functions | byte-matched | with source |
|---|---:|---:|---:|
| 1-32 | 399 | 91.0% | 97.0% |
| 33-128 | 244 | 37.3% | 97.5% |
| 129-512 | 156 | 9.6% | 92.9% |
| 513+ | 40 | 0.0% | 65.0% |

| no source because | functions |
|---|---:|
| `READS_A_LOCATION_NOBODY_SET` | 9 |
| `BUDGET_EXHAUSTED` | 6 |
| `CALLEE_SIGNATURE_UNKNOWN` | 6 |
| `STACK_ARGUMENTS` | 6 |
| `INDIRECT_CALL` | 4 |
| `OPERATION_CAT` | 4 |
| `FLOAT_LITERAL` | 3 |
| `NOT_EQUIVALENT` | 2 |
| `CATCH_BLOCKS_NOT_REPRESENTED` | 1 |
| `NOT_FOUND` | 1 |

| compiled, but this many instructions away | functions |
|---|---:|
| 1 | 11 |
| 2-4 | 42 |
| 5-16 | 130 |
| 17+ | 141 |
