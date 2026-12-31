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

| | `b471e66`: upstream's engine, before this branch | `3229567` | times |
|---|---:|---:|---:|
| byte-matched functions, of 1,986 | 436 (22.0%) | 975 (49.1%) | 2.2x |
| bytes byte-matched, of 344,706 | 7,794 (2.3%) | 40,899 (11.9%) | 5.2x |
| functions with source, of 1,986 | 680 (34.2%) | 1,868 (94.1%) | 2.7x |
| bytes with source, of 344,706 | 19,947 (5.8%) | 256,570 (74.4%) | 12.9x |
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

### Latest

Engine `3229567`, 2026-12-31: a small field returned as an int is an int. *Was*: at `b471e66`, 2026-12-09.

| project | functions | byte-matched | with source | bytes with source | results lost | parameters too many | worker time |
|---|---:|---:|---:|---:|---:|---:|---:|
| zlib | 66 | 17, 25.8% (was 9.1%) | 93.9% (was 31.8%) | 51.0% | 0 of 0 | 0 of 0 | 14 min |
| lua | 348 | 120, 34.5% (was 8.9%) | 95.4% (was 12.4%) | 71.9% | 0 of 0 | 0 of 0 | 54 min |
| tinyxml2 | 387 | 216, 55.8% (was 19.9%) | 94.8% (was 24.0%) | 91.4% | 0 of 194 | 3 of 291 | 25 min |
| box2d | 690 | 344, 49.9% (was 24.5%) | 93.8% (was 43.6%) | 73.8% | 9 of 273 | 1 of 498 | 159 min |
| pugixml | 495 | 278, 56.2% (was 30.9%) | 92.9% (was 44.8%) | 80.9% | 24 of 327 | 1 of 369 | 49 min |
| **all** | 1986 | 975, 49.1% | 94.1% | 74.4% | 33 of 794 | 5 of 1158 | 301 min |

| size (bytes) | functions | byte-matched | with source |
|---|---:|---:|---:|
| 1-32 | 669 | 92.1% | 98.5% |
| 33-128 | 710 | 42.8% | 97.9% |
| 129-512 | 477 | 11.1% | 88.9% |
| 513+ | 130 | 1.5% | 69.2% |

| no source because | functions |
|---|---:|
| `INDIRECT_CALL` | 22 |
| `CALLEE_SIGNATURE_UNKNOWN` | 21 |
| `VECTOR_VALUE` | 21 |
| `READS_A_LOCATION_NOBODY_SET` | 20 |
| `NOT_EQUIVALENT` | 7 |
| `STACK_ARGUMENTS` | 7 |
| `BUDGET_EXHAUSTED` | 6 |
| `PARAMETER_IN_TWO_LOCATIONS` | 3 |
| `CONFLICTING_TYPES` | 2 |
| `CONVERSION` | 2 |

| compiled, but this many instructions away | functions |
|---|---:|
| 1 | 65 |
| 2-4 | 101 |
| 5-16 | 333 |
| 17+ | 387 |

## Projects held out

Never looked at to decide a change: what to expect of an executable the engine has not seen. When a held-out function is studied to fix the engine, its project moves to the table above and another takes its place.

| | `b471e66`: upstream's engine, before this branch | `a3e3c00` | times |
|---|---:|---:|---:|
| byte-matched functions, of 839 | 306 (36.5%) | 412 (49.1%) | 1.3x |
| bytes byte-matched, of 124,457 | 3,168 (2.5%) | 8,065 (6.5%) | 2.5x |
| functions with source, of 839 | 345 (41.1%) | 711 (84.7%) | 2.1x |
| bytes with source, of 124,457 | 4,563 (3.7%) | 58,767 (47.2%) | 12.9x |
| functions byte-matched by the first and not by the last | | 0 | |

### Step by step

| date | engine | what changed | functions from | byte-matched | matches lost | with source | bytes with source | results lost | parameters too many | worker time |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| 2026-12-31 | `b471e66` | upstream's engine, before this branch | map | 306, 36.5% | 0 | 41.1% | 3.7% | 1 of 185 | 0 of 230 | 11 min |
| 2026-12-31 | `a3e3c00` | G4: the frame, switches, results | image | 412 (+106), 49.1% | 0 | 84.7% | 47.2% | 10 of 249 | 0 of 329 | 41 min |

### Latest

Engine `a3e3c00`, 2026-12-31: G4: the frame, switches, results. *Was*: at `b471e66`, 2026-12-31.

| project | functions | byte-matched | with source | bytes with source | results lost | parameters too many | worker time |
|---|---:|---:|---:|---:|---:|---:|---:|
| zstd | 134 | 48, 35.8% (was 24.6%) | 76.1% (was 32.1%) | 46.1% | 0 of 0 | 0 of 0 | 6 min |
| blake3 | 18 | 3, 16.7% (was 0.0%) | 50.0% (was 5.6%) | 29.3% | 0 of 0 | 0 of 0 | 10 min |
| luau | 400 | 278, 69.5% (was 59.2%) | 95.2% (was 64.2%) | 59.3% | 10 of 249 | 0 of 329 | 15 min |
| sqlite | 287 | 83, 28.9% (was 12.5%) | 76.3% (was 15.3%) | 48.9% | 0 of 0 | 0 of 0 | 9 min |
| **all** | 839 | 412, 49.1% | 84.7% | 47.2% | 10 of 249 | 0 of 329 | 41 min |

| size (bytes) | functions | byte-matched | with source |
|---|---:|---:|---:|
| 1-32 | 399 | 85.7% | 93.0% |
| 33-128 | 244 | 26.6% | 89.3% |
| 129-512 | 156 | 3.2% | 71.2% |
| 513+ | 40 | 0.0% | 27.5% |

| no source because | functions |
|---|---:|
| `CALLEE_SIGNATURE_UNKNOWN` | 75 |
| `BUDGET_EXHAUSTED` | 16 |
| `INDIRECT_CALL` | 9 |
| `CATCH_BLOCKS_NOT_REPRESENTED` | 8 |
| `SIGN_EXTENDED_TRUTH_VALUE` | 6 |
| `FLOAT_LITERAL` | 3 |
| `OPERATION_CAT` | 3 |
| `READS_A_LOCATION_NOBODY_SET` | 3 |
| `NOT_EQUIVALENT` | 2 |
| `LAB_TIMEOUT` | 1 |

| compiled, but this many instructions away | functions |
|---|---:|
| 1 | 13 |
| 2-4 | 35 |
| 5-16 | 122 |
| 17+ | 128 |
