# unwind notes

Collected while getting the walk to agree with the OS. Kept because the same
three mistakes cost me most of a day.

## the delta

Frames are described by the function that is *running*, not by the one being
returned to. So when I have a return slot holding `ret`, that `ret` points into
the caller. The caller's own frame starts above it:

```
[ caller frame base - caller_size ]  ... caller locals ...
                                     [ slot ] = ret        <- rsp at the call
                                     [ slot + 8 ]          <- caller frame base
```

`caller frame base` is where the grandparent's return address sits, so:

    next_slot = slot + 8 + frame_size(caller)

`frame_size` is the sum of everything the prolog did to `rsp`: `push` of a
nonvolatile is 8, `alloc_small` is `info*8 + 8`, `alloc_large` is either
`slot*8` or a 32-bit byte count spread over two slots.

## off by eight

The first version started the walk at the sampled `rsp` and read `[rsp]` as a
return address. It reported zero frames every time.

At any point past the prolog, `[rsp]` is a local. The return address is at
`rsp + frame_size(function(rip))`, which is why the first step is different
from every step after it:

    first_slot = ctx.rsp + frame_size(module_for(ctx.rip), ctx.rip)
    then       = first_slot + 8 + frame_size(caller)

That also means the very first frame is the one that called your function, not
your function. Which is what you want, but it reads as an off-by-one in the
frame numbering until you accept it.

## why the walk survives a frame pointer

`UWOP_SET_FPREG` allocates nothing on its own. The allocation it refers to was
already counted by the `alloc` code that preceded it, so the frame register
contributes zero to the size. If you add it anyway the deltas drift by
`frame_offset * 16`.

## chained records

Thunks and some linker-generated stubs set `UNW_FLAG_CHAININFO` and point at
the record that actually describes the frame. The chained `RUNTIME_FUNCTION`
sits after the code array, 4-byte aligned. Both halves have to be summed; I
missed the parent for a while and every chained frame came out 0x20 short.

## what spoofers get right

`SilentMoonwalk`-style chains pick real `prolog` frames out of the host module
and lay them out with the deltas the unwinder expects, so the *spacing* checks
out. What does not survive:

- the return address points into the middle of a function whose call-site byte
  is not a `call`
- the frame is a `ret` gadget chosen for its `add rsp, X` size
- several frames resolve to the same function because there were only a handful
  of suitable gadgets in the image

That is why `RET_STUB` and `NO_CALL_SITE` do the heavy lifting and the delta
arithmetic mostly stops the walk from running off into garbage.

## untested

- ARM64. Needs its own `CONTEXT` offsets and a different prolog decoder.
- `UWOP_EPILOG` (v2). Parsed, skipped, does not affect size. Fine in practice,
  unproven.
- Frames split across a page boundary where the second page is not in `.pdata`.
  The read fails and the frame reports `NO_PDATA`.
