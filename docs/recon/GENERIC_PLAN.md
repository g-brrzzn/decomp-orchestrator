<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Generic executables: the next phase

Goal: hand the engine any x64 Windows executable and get C++ for a large share of it, byte-matched where the compiler is
known, semantically checked everywhere else. Progress is measured on the lab (`engine/recon/lab`), never on the game alone.

## Where it stands (lab, 1,986 functions, `7536a07`)

| | functions | bytes |
|---|---:|---:|
| byte-matched | 480 (24.2%) | ~1% |
| with source (byte-matched + compiled + semantically valid) | 41.1% | **8.1%** |

Functions up to 16 bytes have source 94% of the time; above 256 bytes, under 3%. Coverage by bytes is decided by the
large functions, so the order below follows **bytes without source**, by first blocker (344,706 bytes in all):

| First blocker | bytes without source | share | where |
|---|---:|---:|---|
| `INDIRECT_CALL` | 97,496 | 28.3% | function pointers (zlib, Lua) and virtual calls (Box2D, tinyxml2), mostly in functions over 256 bytes |
| `CALLEE_SIGNATURE_UNKNOWN` | 89,680 | 26.0% | cascades, variadic callees (`printf`, `sscanf_s`), callees that are themselves blocked |
| `LOCAL_IN_MEMORY` | 39,925 | 11.6% | arrays, structures and address-taken locals on the stack |
| `UNRESOLVED_JUMP` | 24,820 | 7.2% | `switch` jump tables (Lua's interpreter loop) |
| `VECTOR_VALUE` | 16,128 | 4.7% | SSE values beyond scalars |
| `STACK_ARGUMENTS` | 12,500 | 3.6% | calls with more than four arguments |

Byte-matching has its own frontier: 329 functions compile but differ, 166 of them by 4 bytes or fewer.

A first blocker hides the ones behind it; every step re-measures and re-ranks.

## Steps

Each step: synthetic fixtures first, then the lab before and after, no earlier match lost, local commit with the numbers.

### G1. `recon decompile <exe>`: the honest entry point — done (`3afee4a`)

Result: 1,983 of 1,986 functions found from the image alone, exact extents, none spurious; the lab's numbers through this
path equal those with the map's list.

Today the lab gives the engine the linker map's function list, which a real executable does not have. Add a command that
builds the pack from the executable alone (`.pdata`, import thunks, leaf chains, library recognition), runs every
function, and writes one `.cpp` per function with source plus a summary. Make the lab use the same path (`--stripped`),
and report both numbers once, so the difference is known. Also report what share of the image's code bytes the found
functions cover. This is the command a user runs on an arbitrary file.

### G2. Indirect calls written as calls (28% of bytes) — part 1 done

Result of part 1: `INDIRECT_CALL` 284 -> 25 (tail jumps through a value), byte-matched 480 -> 490, source 41.1% -> 43.5%
of functions (8.1% -> 9.4% of bytes). Of the functions it unblocked, 79 now wait on `CALLEE_SIGNATURE_UNKNOWN` and 48
on `LOCAL_IN_MEMORY`: G3 and G4 are next by bytes.

The engine already reads a site's signature for a call through a value (`inference/sites.indirect_signatures`) and uses it
for the caller's own signature; it refuses to write the call. Write it:

1. A call through any value as a call through a function pointer, `((R (*)(A...))p)(args)`, with the site's signature.
   This is the semantic level for every executable.
2. Virtual calls (`call [reg+off]` where `reg` was read from the object's first field): from the image's RTTI and
   vtables (`x64_msvc/rtti.py`), the classes, their vtables and slot counts; a call through slot *k* of an object whose
   class is known becomes a virtual member call. Needed for byte-matching C++.

Gate: `INDIRECT_CALL` as first blocker falls to near zero on the lab; the evaluator's execution check covers calls through
pointers (a test where the pointer is wrong must fail).

### G3. The signature cascade (26% of bytes)

Re-rank `CALLEE_SIGNATURE_UNKNOWN` by the callee's own reason over the whole lab (a script exists in the session notes;
make it `lab.py why`). Expected work, in order of what the ranking shows:

1. Variadic callees: a call to a known variadic function (from its declaration or decorated name, `ZZ`) passes what the
   site sets; write it with the declared fixed parameters and the site's extra arguments.
2. Callees blocked by the steps above (indirect calls, stack arguments) become known when those land; re-measure.
3. Callees whose result use is ambiguous: take the reading their callers agree on (already partly there, D-069).

Done (G3): `lab.py why` follows each `CALLEE_SIGNATURE_UNKNOWN` down the chain of callees to the one that blocks it.
What it showed and what landed:

- Imports C++ overloads (`strchr`, `strstr`, `memchr`): their type is read from the compiler in C mode (warning C4113
  names it), so the headers still say it. `assert.h`, `eh.h` and the exception headers joined the probed groups.
- Variadic functions, imported and the image's own (a home slot's address taken as `va_start` does): the signature is
  the fixed parameters, marked variadic; each call passes what its site sets after them and is written against `...`.
  A call with variadic arguments on the stack is refused (`LOCAL_IN_MEMORY`), never written short.
- A tail jump through a value with arguments of its own gives the function a signature (result none).

Measured: 490 → 500 byte-matched, 9.4% → 10.8% of bytes with source, none lost. What still blocks the cascade is mostly
in Lua and waits on G5: switch jump tables (`UNRESOLVED_JUMP`, and switch leaves the leaf rule refuses,
`NOT_A_FUNCTION_OF_THE_PACK`) and `setjmp`, which returns twice.

Done after that (Lua's cycle):

- A cycle's member that fails keeps its last reading while the others still change; once they are settled, the members
  that fail are given up and the rest read again without them. What comes out is read from exactly what comes out.
- A function that only hands on what a callee may have returned leaves its own result open too (`or-result`), and a
  32-bit result whose upper half is zero may be a 64-bit one (`or-wider`): a caller whose own code uses more than the
  signature says takes the open reading (`lower.Unset`, `whole.Reading`), and the source is written with the same one.
- A variadic call's arguments stop before a position that holds what an earlier call left.

Measured: the 94 functions of the cycle all have signatures (Lua: 113 -> 334 of 348). 502 -> 533 byte-matched, 11.0% ->
13.3% of bytes.

### G4. Locals in memory (12% of bytes)

Stack arrays, structures and address-taken scalars: a frame region becomes a local of a recovered type (array of the
accessed width, or a structure whose members are the accessed offsets), passed by address where its address leaves.
The IR already models frame regions (`analysis/frame.py`, `ir/memory.py`); the refusal is in lowering and the emitter.

Done (G4), with what stood behind it:

- `inference/locals.py`: a place of the frame only read and written at a fixed offset is a value; one whose address leaves
  starts an object, which runs to the next such place or the end of the locals (`frame-objects-apart` is stated when
  there are several). Arguments on the stack are parameters and arguments like the others. A word written where a call's
  next argument would be is passed or refused, never dropped.
- The execution check compares what the function's objects hold at every call, and lets a callee write to one it is handed.
- 16-byte moves are two of 8 bytes; the overflow test of `new T[n]` is a comparison; `idiv` of an extended value is 64-bit.
- An address with no member, element or object of its own is written through a cast of the number, as is a value used as
  two kinds (a union); a member's address is `&p->member`; a floating value's bits are read through a union.
- Addresses of the image are written as objects (`g_dataN`), not as numbers, so the compiler loads them as the target does.
- A `switch` is written as one: its cases are the indexes its guard lets through, computed one by one (`dispatch.py`).
- A callee followed by a breakpoint is declared `noreturn`. A result of which only the low byte is given is a byte.
- `__chkstk` is recognised by its code, so a frame larger than a page has a known height.
- Call sites: an entry value moved to another argument location is the caller's own (the object of a virtual call); an
  argument a caller leaves to chance is none the callee takes; a register of which only the low byte is given is a byte;
  a parameter needed for a few flags only is an `int`. Readings of a cycle that go round are widened until they settle.

Then, results: a value left in a result register that nothing else uses is returned. The greater of two floats, a sign
taken off or turned (`fabs`, `-x`), a constant alone and a byte computed as one are read so; an argument moved to `rax`
(`return *this`) comes before a floating value left in `xmm0`. Short of a byte-match, the form kept is one that returns
what the code says best, not a nearer one that returns something else. No execution check can see a result that a
reading leaves out: decorated names in the lab's map are the measure of it.

Measured, with the results above: 533 -> 969 byte-matched, 50.3% -> 93.9% of functions and 13.3% -> 74.3% of bytes with
source; no function ended at a lower level than at `696bd63`. Of 794 functions with source whose decorated name says
they return a value, 33 are still written `void` (18 of 480 at `696bd63`): `RayCast`, `set_value` (a truth value on some
paths only) and structures returned through a pointer are the kinds.

What is left without source is 121 functions, a quarter of the bytes: `READS_A_LOCATION_NOBODY_SET` 23, `INDIRECT_CALL`
22 (tail jumps that pass on what was given), `VECTOR_VALUE` 21, `CALLEE_SIGNATURE_UNKNOWN` 21. The byte-match frontier
(G6) is now the larger one: 889 functions compile and differ.

On projects held out (zstd, blake3, luau's parser, sqlite: 839 functions the engine was never looked at on), against
upstream's engine `b471e66` on the same functions: byte-matched 306 -> 412, functions with source 41.1% -> 84.7%, bytes
with source 3.7% -> 47.2%, no match lost. So an unseen executable gets about half its bytes, not three quarters.
What stops it is first `CALLEE_SIGNATURE_UNKNOWN`. Two straight-line functions of 5 and 6.6 KB (blake3's compression) take
about ten minutes or more; the larger was cut off there and counts as without source. All steps: [PROGRESS.md](PROGRESS.md).

### G5. Switch tables (7% of bytes)

`x64_msvc/switch.py` reads MSVC jump tables for the game; find why the lab's (DLL, `__ImageBase`-relative tables, byte
index tables) are unresolved and cover those forms; emit `switch`.

Done (G5): every `UNRESOLVED_JUMP` of the lab is resolved. `switch.resolve_in` reads a dispatch over the function's
graph: constants held in registers on every path from the entry (the image base set before a loop, a case offset), every
way into the dispatch guarded on its own (`ja` that leaves, or `jbe` that goes on), re-read until the switches found hold.
A guarded index that is itself a byte read from memory is no compressed table. The leaf rule accepts a leaf whose jump
through a value is a resolved switch, its extent ending with its table; `jmp [fixed slot]` is a tail call also where the
function has a table. `__intrinsic_setjmp` has the signature the compiler gives `setjmp`: `_setjmp(jmp_buf)` from the
header and the frame it adds.

Measured: no function changed level (500 byte-matched, 10.8% of bytes): the six functions behind unresolved jumps now
stop at their next blocker, and Lua's cascade waits on two roots found since:

- Callee-specific clobbers. MSVC keeps a volatile register live across a call to a static function it knows does not
  write it (`luaC_barrierback_` keeps `r10` across `getgclist`); the engine takes every call to clobber every volatile
  register and refuses (`READS_A_LOCATION_NOBODY_SET`). The registers a function of the image writes, with its callees,
  are known from its code: a call should clobber only those. 235 Lua functions wait on this.
- `PARAMETER_IN_TWO_LOCATIONS` in Lua's number comparisons (`LTnum`, `LEnum`), 228 functions.

Done after G5 (the roots it found):

- What a call leaves as it was (`x64_msvc/writes.py`): the volatile registers a function of the image may change are
  what every function it reaches by calls writes (the least fixed point, so recursion adds nothing); a direct call
  changes only those, in the dataflow, the frame and the IR. The result registers are never kept (a value left in `rax`
  across a call of a `void` function would read as a result). A normal form's key covers its callees' kept registers.
- A callee whose own code leaves its result open (returns, or leaves the value it stored) records the reading if it
  returns; a caller that really uses that location after the call takes it.
- A reading of the results that contradicts the code (`PARAMETER_IN_TWO_LOCATIONS`) gives way to the next one as well
  supported (`LEnum`, `LTnum`: an integer, not a floating result).
- A call site's arguments stop before a position that holds what an earlier call left.

Measured: 502 byte-matched (+2, none lost), 11.0% of bytes. Lua's leaf roots are gone; what holds Lua now is its
94-function cycle (the interpreter's recursion). `_fixpoint` starts every member at "no parameters, a 64-bit result";
early rounds read some members wrongly (`luaG_runerror` with four parameters before it is read as variadic), their
callers then fail, and an unknown member is absorbing, so one transient failure leaves the whole cycle unknown. Next:
a fixpoint in which a member that fails keeps its last reading until the round settles, and failures caused only by
other members' assumed signatures are retried, not final.

### G6. Mismatch-directed search (byte-match frontier)

Classify every compiled-but-different candidate by what differs (register choice, block order, branch polarity,
constant form, stack layout, signedness, call or relocation) and expand only the source choices that address that kind,
as `DETERMINISTIC_MATCHING_CONVERGENCE.md` Phase 9 describes. Start with the 82 functions at distance 1 and the 84 at 2-4.

Found so far, on the lab's five projects:

- Of 536 compiled forms compared instruction by instruction, 453 differ in the instructions themselves, 57 in their order
  (24 of these in registers too), 20 in registers alone, 6 in stack offsets. There is no one large cause.
- What to keep in a variable when memory may change: the result, if the code had it by then, not what was read for it.
  Of the 57 functions this touches 38 come nearer (4 of them match), 18 stay, 1 goes farther by two instructions.
- No use: exchanging the operands of commutative operations (`a + b`, `a * b`, floating or integer). On 475 forms the
  compiler gave the same bytes every time. It is not among the choices of the search for that reason.

Forms of writing found in the functions at distance 1 to 5 (201 of the lab's 1,986 end there; none at 0):

- `i = -1; do ++i; while (p[i] != 0);` is written `i = strlen(p)` (`wcslen` of 16-bit characters): the compiler expands
  the intrinsic into that loop, indexing base first, where a loop of the source indexes the other way round.
- A call's result that is one of several arguments of another call, kept in a variable first (a choice).
- Eight bytes only copied from memory to memory, copied as a pair of floating values: a floating register moves them (a
  choice).
- Measured on 460 functions (those 201, the others with that loop, a sample of the byte-matched): 43 became byte-matched
  (4,649 bytes), 17 others nearer, none lower in level; one unmatched function of 817 bytes is one instruction farther
  (192 to 193), its length loop written as the call.

Seen and not done, outside the structuring: a local array whose address is passed reaches into the saved registers above
the frame's allocation (ten tinyxml2 functions compile to the target with it 8 bytes shorter, four more together with
`strlen`); a callee's byte parameter that the target passes a whole `int` to (`mov edx, 14h` against `mov dl, 14h`); a
`bool` result read as `void` where both ways end in their own epilogue (the `set` functions of pugixml's `xml_text`).

### G7. Other compilers and versions (later)

The semantic level needs no particular compiler; byte-matching does. Read the image's Rich header to name the linker and
compiler builds that made it, pick the matching toolset among upstream's recipes (MSVC 19.00 to 19.16), and report the
compiler a file was built with even when none is installed. Other compilers (Clang, GCC/MinGW) stay at the semantic level.

### Throughout

* Performance: Lua (348 functions) takes ~9 minutes; profile before the lab grows.
* Grow the corpus when a step stops moving numbers: add a project with heavy virtual dispatch and one with C-style
  callbacks, and keep a held-out project the steps are never tuned on.
* Keep the game's suite green: these steps touch shared code (`core/`, `x64_msvc/`).
