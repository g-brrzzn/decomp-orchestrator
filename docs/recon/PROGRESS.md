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

| | `b471e66`: upstream's engine, before this branch | `8f55028` | times |
|---|---:|---:|---:|
| byte-matched functions, of 1,986 | 436 (22.0%) | 1,049 (52.8%) | 2.4x |
| bytes byte-matched, of 344,706 | 7,794 (2.3%) | 48,390 (14.0%) | 6.2x |
| functions with source, of 1,986 | 680 (34.2%) | 1,936 (97.5%) | 2.8x |
| bytes with source, of 344,706 | 19,947 (5.8%) | 283,920 (82.4%) | 14.2x |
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

### Latest

Engine `8f55028`, 2027-01-01: string lengths, named calls and float pairs; functions placed close together. *Was*: at `b471e66`, 2026-12-09.

| project | functions | byte-matched | with source | bytes with source | results lost | parameters too many | worker time |
|---|---:|---:|---:|---:|---:|---:|---:|
| zlib | 66 | 17, 25.8% (was 9.1%) | 95.5% (was 31.8%) | 64.9% | 0 of 0 | 0 of 0 | 10 min |
| lua | 348 | 123, 35.3% (was 8.9%) | 97.1% (was 12.4%) | 74.6% | 0 of 0 | 0 of 0 | 19 min |
| tinyxml2 | 387 | 244, 63.0% (was 19.9%) | 99.7% (was 24.0%) | 99.4% | 0 of 202 | 0 of 310 | 8 min |
| box2d | 690 | 364, 52.8% (was 24.5%) | 97.4% (was 43.6%) | 82.7% | 5 of 279 | 0 of 521 | 37 min |
| pugixml | 495 | 301, 60.8% (was 30.9%) | 96.4% (was 44.8%) | 89.5% | 16 of 340 | 1 of 384 | 8 min |
| **all** | 1986 | 1049, 52.8% | 97.5% | 82.4% | 21 of 821 | 1 of 1215 | 81 min |

| size (bytes) | functions | byte-matched | with source |
|---|---:|---:|---:|
| 1-32 | 669 | 94.2% | 99.6% |
| 33-128 | 710 | 47.5% | 99.4% |
| 129-512 | 477 | 16.6% | 96.0% |
| 513+ | 130 | 2.3% | 81.5% |

| no source because | functions |
|---|---:|
| `READS_A_LOCATION_NOBODY_SET` | 11 |
| `STACK_ARGUMENTS` | 10 |
| `CALLEE_SIGNATURE_UNKNOWN` | 7 |
| `BUDGET_EXHAUSTED` | 5 |
| `VECTOR_VALUE` | 5 |
| `CONFLICTING_TYPES` | 2 |
| `CONVERSION` | 2 |
| `FLOAT_LITERAL` | 2 |
| `NOT_FOUND` | 2 |
| `PARAMETER_IN_TWO_LOCATIONS` | 2 |

| compiled, but this many instructions away | functions |
|---|---:|
| 1 | 32 |
| 2-4 | 98 |
| 5-16 | 333 |
| 17+ | 417 |

## Projects held out

Never looked at to decide a change: what to expect of an executable the engine has not seen. When a held-out function is studied to fix the engine, its project moves to the table above and another takes its place.

| | `b471e66`: upstream's engine, before this branch | `8f55028` | times |
|---|---:|---:|---:|
| byte-matched functions, of 839 | 306 (36.5%) | 415 (49.5%) | 1.4x |
| bytes byte-matched, of 124,457 | 3,168 (2.5%) | 8,244 (6.6%) | 2.6x |
| functions with source, of 839 | 345 (41.1%) | 724 (86.3%) | 2.1x |
| bytes with source, of 124,457 | 4,563 (3.7%) | 66,661 (53.6%) | 14.6x |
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

### Latest

Engine `8f55028`, 2027-01-01: string lengths, named calls and float pairs; functions placed close together. *Was*: at `b471e66`, 2026-12-31.

| project | functions | byte-matched | with source | bytes with source | results lost | parameters too many | worker time |
|---|---:|---:|---:|---:|---:|---:|---:|
| zstd | 134 | 48, 35.8% (was 24.6%) | 76.1% (was 32.1%) | 46.1% | 0 of 0 | 0 of 0 | 2 min |
| blake3 | 18 | 3, 16.7% (was 0.0%) | 55.6% (was 5.6%) | 59.8% | 0 of 0 | 0 of 0 | 8 min |
| luau | 400 | 281, 70.2% (was 59.2%) | 95.8% (was 64.2%) | 59.4% | 9 of 249 | 0 of 331 | 5 min |
| sqlite | 287 | 83, 28.9% (was 12.5%) | 79.8% (was 15.3%) | 51.2% | 0 of 0 | 0 of 0 | 8 min |
| **all** | 839 | 415, 49.5% | 86.3% | 53.6% | 9 of 249 | 0 of 331 | 23 min |

| size (bytes) | functions | byte-matched | with source |
|---|---:|---:|---:|
| 1-32 | 399 | 86.2% | 93.5% |
| 33-128 | 244 | 26.6% | 91.8% |
| 129-512 | 156 | 3.8% | 73.7% |
| 513+ | 40 | 0.0% | 30.0% |

| no source because | functions |
|---|---:|
| `CALLEE_SIGNATURE_UNKNOWN` | 67 |
| `BUDGET_EXHAUSTED` | 15 |
| `CATCH_BLOCKS_NOT_REPRESENTED` | 8 |
| `SIGN_EXTENDED_TRUTH_VALUE` | 6 |
| `INDIRECT_CALL` | 5 |
| `READS_A_LOCATION_NOBODY_SET` | 4 |
| `FLOAT_LITERAL` | 3 |
| `OPERATION_CAT` | 3 |
| `NOT_EQUIVALENT` | 2 |
| `NOT_FOUND` | 1 |

| compiled, but this many instructions away | functions |
|---|---:|
| 1 | 13 |
| 2-4 | 42 |
| 5-16 | 123 |
| 17+ | 130 |
