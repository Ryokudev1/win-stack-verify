#include "walk.h"

#include "unwind.h"

namespace
{
    // anything larger than this in a single frame means either a dynamic
    // allocation or a fabricated delta; either way the walk stops there
    constexpr uint32_t MAX_FRAME_DELTA = 0x40000;
}

uint32_t frame_delta(const module_set& mods, const module_info& m, uint64_t ret_addr)
{
    (void)mods;
    if (!m.image)
        return 8;

    const uint32_t rva = static_cast<uint32_t>(ret_addr - m.base);
    const runtime_function* fn = m.image->find_function(rva);
    if (!fn || fn->unwind_rva == 0)
        return 8;

    unwind_info ui;
    if (!decode_unwind(*m.image, fn->unwind_rva, ui))
        return 8;

    uint32_t size = frame_size(ui);
    if (ui.has_chain)
    {
        unwind_info parent;
        if (decode_unwind(*m.image, ui.chained_unwind, parent))
            size += frame_size(parent);
    }

    if (size > MAX_FRAME_DELTA)
        return 8;
    return 8 + size;
}

uint32_t frame_bytes(module_set& mods, uint64_t rip)
{
    const module_info* m = mods.find(rip);
    if (!m)
        return 0;

    module_info* mm = const_cast<module_info*>(m);
    const pe_image* img = mods.image_for(*mm);
    if (!img)
        return 0;

    const uint32_t rva = static_cast<uint32_t>(rip - m->base);
    const runtime_function* fn = img->find_function(rva);
    if (!fn || fn->unwind_rva == 0)
        return 0;

    unwind_info ui;
    if (!decode_unwind(*img, fn->unwind_rva, ui))
        return 0;

    uint32_t size = frame_size(ui);
    if (ui.has_chain)
    {
        unwind_info parent;
        if (decode_unwind(*img, ui.chained_unwind, parent))
            size += frame_size(parent);
    }
    return size > MAX_FRAME_DELTA ? 0 : size;
}

std::vector<frame> walk_stack(const stack_reader& read, uint64_t start_rsp,
                             module_set& mods, int max_frames)
{
    std::vector<frame> frames;
    uint64_t rsp = start_rsp;

    for (int i = 0; i < max_frames; ++i)
    {
        uint64_t ret = 0;
        if (!read(rsp, ret) || ret == 0)
            break;

        frame f;
        f.ret = ret;
        f.rsp = rsp;
        f.mod = mods.find(ret);

        if (f.mod)
        {
            module_info* m = const_cast<module_info*>(f.mod);
            f.img = mods.image_for(*m);
            if (f.img)
            {
                const uint32_t rva = static_cast<uint32_t>(ret - m->base);
                f.fn = f.img->find_function(rva);
                f.has_unwind = f.fn != nullptr;
                f.delta = frame_delta(mods, *m, ret);
            }
        }

        frames.push_back(f);

        if (f.delta == 0 || f.delta > MAX_FRAME_DELTA)
            break;
        rsp += f.delta;
    }

    return frames;
}

stack_reader buffer_reader(const uint64_t* base, size_t count)
{
    return [base, count](uint64_t addr, uint64_t& value) -> bool
    {
        const uint64_t index = addr / sizeof(uint64_t);
        if (index >= count)
            return false;
        value = base[index];
        return true;
    };
}
