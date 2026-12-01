# win-stack-verify

A spoofed call stack is built to survive `RtlWalkFrameChain`. The question worth
asking is not whether a return address is present, but whether it could ever
have been one. This walks an x64 stack through the module's own unwind metadata
and checks each hop against what a `call` instruction can actually produce.

No dbghelp, no symbol server, no debugger.

```
$ stackverify.exe self
target   : self (pid 30412)
modules  : 4
walk     : 4 frame(s)

#0  00007ff7c2b363af  stackverify.exe+0x63af   delta=0xd0
#1  00007ff7c2b3c5df  stackverify.exe+0xc5df   delta=0x40
#2  00007ff9e163dda7  KERNEL32.DLL+0x2dda7     delta=0x30
#3  00007ff9e2a19c5c  ntdll.dll+0xc9c5c        delta=0x50

verdict  : clean
```

Point the same walker at a buffer where every slot holds a `ret` stub and it
stops being polite:

```
#0  00007ff9e2a28238  ntdll.dll+0xd8238   delta=0x10
#1  00007ff9e2a28238  ntdll.dll+0xd8238   delta=0x10
...
finding  : high   RET_STUB      #0 0x7ff9e2a28238 points at a ret instruction, not a call site
finding  : medium CLONED_FRAMES #2 0x7ff9e2a28238 repeats the previous frame's function
verdict  : suspicious (score 13)
```

`stackverify.exe demo` produces both of those in one run.

## The walk

A return slot for the running frame is `rsp + frame_size(function(rip))`. The
value there is a return address; the next slot is `slot + 8 +
frame_size(caller)`, because the caller pushed the return address and then
reserved its own prolog. Sizes come from decoding `UNWIND_INFO`, so every hop is
derived from metadata rather than from scanning the stack for anything that
looks like a pointer.

That property is what the checks attack. A fabricated chain has to point at
addresses whose unwind records still agree with the spacing it just invented,
and the places where that is easy to get wrong (`ret` stubs, epilogues, gaps in
`.pdata`) are exactly the places this looks.

Handled: unwind v1 and v2, small and large allocations, saved nonvolatiles,
machine frames, chained records, and the `[rsp+disp8]` SIB form that shows up
in every prolog compiled by MSVC.

`docs/unwind-notes.md` has the derivation, including the off-by-eight that cost
me an afternoon.

## Rules

| rule | severity | fires when |
|---|---|---|
| `RET_STUB` | high | the address points at a `ret`/`ret imm`, which is never a return address |
| `UNBACKED_FRAME` | high | the address is outside every loaded image |
| `EPILOGUE_ENTRY` | high | the containing function opens with an epilogue |
| `NO_CALL_SITE` | medium | no `call` encoding ends at the address |
| `CLONED_FRAMES` | medium | consecutive frames resolve to the same function |
| `NO_PDATA` | medium | inside an image but not covered by `.pdata` |
| `LARGE_DELTA` | medium | a single hop unwinds more than 32 KB |
| `SHORT_CHAIN` | low | fewer than three frames recovered |

Score 0 is clean, 1–2 is unusual, 3 and up is suspicious. `self` and `scan`
return exit code 2 for the last case, so it drops into a script without parsing
text. `demo` returns 0 when it detects the forged chain, because the demo
succeeding is the point.

## Running it

```
stackverify self
stackverify scan --pid 4711 --tid 9120
stackverify demo --json
```

MSVC only. `build.bat` finds the toolset through `vswhere`, builds the exe plus
the test exe, and runs the tests. CMake works too:

```
cmake -S . -B out -A x64
cmake --build out --config Release
ctest --test-dir out -C Release --output-on-failure
```

`self` and `demo` need no privileges. `scan` needs `PROCESS_VM_READ` and
`THREAD_GET_CONTEXT`; protected processes will refuse and say so.

## What it does not do

- **It reads `.pdata` from the file on disk**, not from the mapped image. A
  module updated while loaded no longer matches; `SizeOfImage` is compared as a
  cheap guard and the frame is reported `NO_PDATA` rather than guessed at.
- **Dynamic allocation is invisible.** `alloca`, `_chkstk` and anything that
  moves `rsp` outside the prolog makes the size a lower bound. Walking from
  inside such a function can be off by the dynamic amount.
- **Sampling is a single instant.** A thread can be between the `push` and the
  `sub rsp` when the context is taken. Mid-prolog is approximate by
  construction.
- **User mode only.** It sees what a user-mode EDR sees. A kernel callback or a
  hardware breakpoint can produce a chain that never existed in user memory.
- **`NO_CALL_SITE` has a known false-positive class.** Tail calls and exception
  thunks can push a return address that no local `call` encoded. If you get one
  on a clean process, that is usually what it is.

## Files

```
src/pe_image.*   PE headers, sections, .pdata
src/unwind.*     UNWIND_INFO decode, prolog size, chained records
src/walk.*       frame delta, the walk, a flat buffer reader for tests
src/detect.*     the rules
src/modules.*    module enumeration, lazy PE load, remote reads
src/main.cpp     self / scan / demo, text and JSON
tests/           a PE fixture with a hand-assembled .pdata and UNWIND_INFO
docs/            derivation notes, including the mistakes
```

If you only read one file, read `src/walk.cpp` — the rest is plumbing for it.

Also: [driver-ioctl-map](https://github.com/Ryokudev1/driver-ioctl-map) and
[bugcheck-triage](https://github.com/Ryokudev1/bugcheck-triage).

MIT.
