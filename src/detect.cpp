#include "detect.h"

#include <cstdio>

#include "unwind.h"

std::string hex(uint64_t v)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}

const char* severity_name(severity s)
{
    switch (s)
    {
    case severity::high:   return "high";
    case severity::medium: return "medium";
    default:               return "low";
    }
}

namespace
{
    struct code_view
    {
        const pe_image* img = nullptr;
        uint32_t        rva = 0;
    };

    bool read_bytes(const frame& f, uint32_t rva, uint8_t* out, uint32_t len)
    {
        if (!f.img)
            return false;
        return f.img->read(rva, out, len);
    }

    // a return address always lands immediately after a call. the forms that
    // matter here are e8 rel32, ff /2 with a register operand, and the
    // rip-relative ff 15 form
    bool has_call_before(const frame& f)
    {
        if (!f.img || f.ret < f.mod->base + 8)
            return false;

        const uint32_t rva = static_cast<uint32_t>(f.ret - f.mod->base);
        uint8_t buf[8] = {};
        if (rva < 8)
            return false;
        if (!read_bytes(f, rva - 8, buf, 8))
            return false;

        // buf[7] is the last byte before the return address
        if (buf[3] == 0xE8)                                   // call rel32
            return true;
        if (buf[6] == 0xFF && (buf[7] & 0x38) == 0x10)        // call r64
            return true;
        if (buf[5] == 0xFF && (buf[6] & 0x38) == 0x10)        // call [rsp+disp]
            return true;
        if (buf[2] == 0xFF && (buf[3] & 0x38) == 0x10)        // call [rip+disp]
            return true;
        if ((buf[4] & 0xF0) == 0x40 && buf[5] == 0xFF && (buf[6] & 0x38) == 0x10)
            return true;                                      // call r8-r15
        return false;
    }

    bool points_at_ret(const frame& f)
    {
        if (!f.img || !f.mod)
            return false;
        const uint32_t rva = static_cast<uint32_t>(f.ret - f.mod->base);
        uint8_t b = 0;
        if (!read_bytes(f, rva, &b, 1))
            return false;
        return b == 0xC3 || b == 0xC2;
    }

    bool starts_with_epilogue(const frame& f)
    {
        if (!f.img || !f.fn)
            return false;

        uint8_t b[8] = {};
        const uint32_t len = f.fn->end - f.fn->begin;
        if (len < 2)
            return false;
        if (!read_bytes(f, f.fn->begin, b, 8))
            return false;

        if (b[0] == 0xC3)
            return true;
        if (b[0] == 0x48 && b[1] == 0x83 && b[2] == 0xC4 && b[4] == 0xC3)
            return true;
        if (len >= 7 && b[0] == 0x48 && b[1] == 0x81 && b[2] == 0xC4 && b[6] == 0xC3)
            return true;
        if ((b[0] & 0xF0) == 0x50 && b[1] == 0xC3)
            return true;                                      // pop r64; ret
        return false;
    }
}

analysis analyze(const std::vector<frame>& frames, module_set& mods)
{
    (void)mods;
    analysis a;
    int unbacked_run = 0;
    const runtime_function* prev_fn = nullptr;
    int same_fn_run = 0;

    for (size_t i = 0; i < frames.size(); ++i)
    {
        const frame& f = frames[i];
        const std::string at = "#" + std::to_string(i) + " " + hex(f.ret);

        if (!f.mod)
        {
            ++unbacked_run;
            a.findings.push_back({severity::high, "UNBACKED_FRAME",
                                  at + " is not inside any loaded image"});
            a.score += 2;
            continue;
        }

        unbacked_run = 0;

        if (!f.fn)
        {
            a.findings.push_back({severity::medium, "NO_PDATA",
                                  at + " is not covered by a runtime function entry"});
            a.score += 1;
        }

        if (points_at_ret(f))
        {
            a.findings.push_back({severity::high, "RET_STUB",
                                  at + " points at a ret instruction, not a call site"});
            a.score += 3;
        }
        else if (!has_call_before(f))
        {
            a.findings.push_back({severity::medium, "NO_CALL_SITE",
                                  at + " has no call instruction in front of it"});
            a.score += 1;
        }

        if (starts_with_epilogue(f) && !points_at_ret(f))
        {
            a.findings.push_back({severity::high, "EPILOGUE_ENTRY",
                                  at + " lands on a function that opens with an epilogue"});
            a.score += 2;
        }

        if (f.fn && f.fn == prev_fn)
        {
            ++same_fn_run;
            if (same_fn_run == 2)
            {
                a.findings.push_back({severity::medium, "CLONED_FRAMES",
                                      at + " repeats the previous frame's function"});
                a.score += 1;
            }
        }
        else
        {
            same_fn_run = 0;
        }
        prev_fn = f.fn;

        if (f.delta > 0x8000)
        {
            a.findings.push_back({severity::medium, "LARGE_DELTA",
                                  at + " unwinds by " + hex(f.delta) + " bytes"});
            a.score += 1;
        }
    }

    if (frames.size() < 3)
    {
        a.findings.push_back({severity::low, "SHORT_CHAIN",
                              "only " + std::to_string(frames.size()) + " frame(s) recovered"});
        a.score += 1;
    }

    return a;
}
