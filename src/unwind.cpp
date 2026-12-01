#include "unwind.h"

#include <cstring>

namespace
{
    constexpr uint8_t flag_ehandler = 0x01;
    constexpr uint8_t flag_uhandler = 0x02;
    constexpr uint8_t flag_chaininfo = 0x04;

    enum : uint8_t
    {
        UWOP_PUSH_NONVOL     = 0,
        UWOP_ALLOC_LARGE     = 1,
        UWOP_ALLOC_SMALL     = 2,
        UWOP_SET_FPREG       = 3,
        UWOP_SAVE_NONVOL     = 4,
        UWOP_SAVE_NONVOL_FAR = 5,
        UWOP_EPILOG          = 6,
        UWOP_SPARE           = 7,
        UWOP_SAVE_XMM128     = 8,
        UWOP_SAVE_XMM128_FAR = 9,
        UWOP_PUSH_MACHFRAME  = 10
    };
}

bool decode_unwind(const pe_image& img, uint32_t unwind_rva, unwind_info& out)
{
    out = unwind_info{};
    if (unwind_rva == 0)
        return false;

    uint8_t hdr[4] = {};
    if (!img.read(unwind_rva, hdr, sizeof(hdr)))
        return false;

    out.version        = hdr[0] & 0x07;
    out.flags          = hdr[0] >> 3;
    out.prolog_size    = hdr[1];
    out.code_count     = hdr[2];
    out.frame_register = hdr[3] & 0x0F;
    out.frame_offset   = hdr[3] >> 4;

    // version 1 and 2 are what ntoskrnl/loader produce; anything else is junk
    if (out.version != 1 && out.version != 2)
        return false;

    out.has_handler = (out.flags & (flag_ehandler | flag_uhandler)) != 0;
    out.has_chain   = (out.flags & flag_chaininfo) != 0;

    const uint32_t code_bytes = static_cast<uint32_t>(out.code_count) * 2;
    if (out.code_count > 255 || code_bytes > 0x1000)
        return false;

    std::vector<uint8_t> raw(code_bytes);
    if (code_bytes && !img.read(unwind_rva + 4, raw.data(), raw.size()))
    {
        // the table can run into the next page boundary; a partial decode is
        // still better than nothing, so pad what we managed to read
        raw.assign(code_bytes, 0);
        img.read(unwind_rva + 4, raw.data(), raw.size());
    }

    out.codes.reserve(out.code_count);
    for (uint32_t i = 0; i < code_bytes; i += 2)
    {
        unwind_code c;
        c.raw    = static_cast<uint16_t>(raw[i] | (raw[i + 1] << 8));
        c.offset = raw[i];
        c.op     = raw[i + 1] & 0x0F;
        c.info   = raw[i + 1] >> 4;
        out.codes.push_back(c);
    }

    if (out.has_chain)
    {
        // the chained RUNTIME_FUNCTION sits after the code array, 4-byte aligned
        const uint32_t tail = unwind_rva + 4 + code_bytes;
        const uint32_t aligned = (tail + 3) & ~3u;
        uint32_t rf[3] = {};
        if (img.read(aligned, rf, sizeof(rf)))
        {
            out.chained_begin  = rf[0];
            out.chained_end    = rf[1];
            out.chained_unwind = rf[2];
        }
    }

    return true;
}

uint32_t frame_size(const unwind_info& ui)
{
    uint32_t total = 0;
    const size_t n = ui.codes.size();
    size_t i = 0;

    while (i < n)
    {
        const unwind_code& c = ui.codes[i];
        switch (c.op)
        {
        case UWOP_PUSH_NONVOL:
            total += 8;
            i += 1;
            break;

        case UWOP_ALLOC_LARGE:
            if (c.info == 0)
            {
                if (i + 1 < n)
                    total += static_cast<uint32_t>(ui.codes[i + 1].raw) * 8;
                i += 2;
            }
            else
            {
                if (i + 2 < n)
                {
                    const uint32_t sz = static_cast<uint32_t>(ui.codes[i + 1].raw) |
                                        (static_cast<uint32_t>(ui.codes[i + 2].raw) << 16);
                    total += sz;
                }
                i += 3;
            }
            break;

        case UWOP_ALLOC_SMALL:
            total += static_cast<uint32_t>(c.info) * 8 + 8;
            i += 1;
            break;

        case UWOP_SET_FPREG:
            i += 1;
            break;

        case UWOP_SAVE_NONVOL:
        case UWOP_SAVE_XMM128:
            i += 2;
            break;

        case UWOP_EPILOG:
            // v2 only. carries epilog offsets for the debugger, no size impact
            i += 2;
            break;

        case UWOP_SAVE_NONVOL_FAR:
        case UWOP_SAVE_XMM128_FAR:
            i += 3;
            break;

        case UWOP_PUSH_MACHFRAME:
            total += c.info ? 0x48 : 0x40;
            i += 1;
            break;

        default: // UWOP_SPARE and anything newer
            i += 1;
            break;
        }
    }

    // the frame register, when used, keeps rsp below rbp; the allocation is
    // still counted above, so nothing extra to add here
    return total;
}

bool resolve_chained(const pe_image& img, const unwind_info& ui, uint32_t& entry_rva)
{
    if (!ui.has_chain || ui.chained_unwind == 0)
        return false;
    entry_rva = ui.chained_unwind;
    return img.find_function(ui.chained_begin) != nullptr;
}
