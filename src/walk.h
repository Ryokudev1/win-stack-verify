#pragma once

#include <cstdint>
#include <functional>
#include <vector>

#include "modules.h"

struct frame
{
    uint64_t                   ret   = 0;      // value at the return slot
    uint64_t                   rsp   = 0;      // where the slot was found
    uint32_t                   delta = 8;      // rsp advance used to reach the caller
    const module_info*         mod   = nullptr;
    const pe_image*            img   = nullptr;
    const runtime_function*    fn    = nullptr;
    bool                       has_unwind = false;
};

using stack_reader = std::function<bool(uint64_t addr, uint64_t& value)>;

// distance from a return slot to the caller's frame base: the pushed return
// address plus whatever the containing function reserved in its prolog
uint32_t frame_delta(const module_set& mods, const module_info& m, uint64_t ret_addr);

// bytes a function reserves below its return address. used to get from a
// sampled rsp (which points at locals) to the return slot of that frame
uint32_t frame_bytes(module_set& mods, uint64_t rip);

std::vector<frame> walk_stack(const stack_reader& read, uint64_t start_rsp,
                              module_set& mods, int max_frames = 48);

// reader over a flat buffer, used by the demo and the tests
stack_reader buffer_reader(const uint64_t* base, size_t count);
