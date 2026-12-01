#include <windows.h>
#include <tlhelp32.h>

#include <cstdio>
#include <cstring>
#include <intrin.h>
#include <string>
#include <vector>

#include "detect.h"
#include "modules.h"
#include "pe_image.h"
#include "walk.h"

namespace
{
    struct options
    {
        std::string mode;
        uint32_t    pid = 0;
        uint32_t    tid = 0;
        int         max_frames = 48;
        bool        json = false;
    };

    void print_usage()
    {
        std::printf(
            "stackverify - validate an x64 call stack against unwind metadata\n"
            "\n"
            "usage:\n"
            "  stackverify self   [--json] [--max N]\n"
            "  stackverify scan   --pid <pid> [--tid <tid>] [--json] [--max N]\n"
            "  stackverify demo   [--json]\n"
            "\n"
            "  self   walk the calling thread of this process\n"
            "  scan   walk a thread in another process\n"
            "  demo   build a synthetic clean chain and a synthetic forged one\n"
            "\n"
            "exit codes: 0 clean or unusual, 2 suspicious\n");
    }

    std::string json_escape(const std::string& s)
    {
        std::string out;
        for (char c : s)
        {
            if (c == '"' || c == '\\')
            {
                out.push_back('\\');
                out.push_back(c);
            }
            else if (static_cast<unsigned char>(c) < 0x20)
            {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            }
            else
            {
                out.push_back(c);
            }
        }
        return out;
    }

    std::string frame_module(const frame& f)
    {
        if (!f.mod)
            return "?";
        char buf[160];
        std::snprintf(buf, sizeof(buf), "%s+0x%llx", f.mod->name.c_str(),
                      static_cast<unsigned long long>(f.ret - f.mod->base));
        return buf;
    }

    void print_text(const std::string& target, size_t module_count,
                    const std::vector<frame>& frames, const analysis& a)
    {
        std::printf("target   : %s\n", target.c_str());
        std::printf("modules  : %zu\n", module_count);
        std::printf("walk     : %zu frame(s)\n\n", frames.size());

        for (size_t i = 0; i < frames.size(); ++i)
        {
            const frame& f = frames[i];
            std::printf("#%-2zu %016llx  %-42s delta=0x%-6x %s\n", i,
                        static_cast<unsigned long long>(f.ret), frame_module(f).c_str(),
                        f.delta, f.fn ? "" : "(no pdata)");
        }

        std::printf("\n");
        if (a.clean())
        {
            std::printf("verdict  : clean\n");
            return;
        }

        for (const auto& f : a.findings)
            std::printf("finding  : %-6s %-16s %s\n", severity_name(f.sev), f.rule.c_str(),
                        f.detail.c_str());

        std::printf("verdict  : %s (score %d)\n", a.score >= 3 ? "suspicious" : "unusual", a.score);
    }

    void print_json(const std::string& target, size_t module_count,
                    const std::vector<frame>& frames, const analysis& a)
    {
        std::printf("{\n");
        std::printf("  \"target\": \"%s\",\n", json_escape(target).c_str());
        std::printf("  \"modules\": %zu,\n", module_count);
        std::printf("  \"score\": %d,\n", a.score);
        std::printf("  \"verdict\": \"%s\",\n",
                    a.clean() ? "clean" : (a.score >= 3 ? "suspicious" : "unusual"));
        std::printf("  \"frames\": [\n");
        for (size_t i = 0; i < frames.size(); ++i)
        {
            const frame& f = frames[i];
            std::printf("    {\"index\": %zu, \"address\": \"%s\", \"module\": \"%s\", "
                        "\"delta\": %u}%s\n",
                        i, hex(f.ret).c_str(), json_escape(frame_module(f)).c_str(),
                        f.delta, i + 1 == frames.size() ? "" : ",");
        }
        std::printf("  ],\n  \"findings\": [\n");
        for (size_t i = 0; i < a.findings.size(); ++i)
        {
            const auto& f = a.findings[i];
            std::printf("    {\"severity\": \"%s\", \"rule\": \"%s\", \"detail\": \"%s\"}%s\n",
                        severity_name(f.sev), f.rule.c_str(),
                        json_escape(f.detail).c_str(),
                        i + 1 == a.findings.size() ? "" : ",");
        }
        std::printf("  ]\n}\n");
    }

    // demo: live chain next to a fabricated one

    // first `add rsp, 8; ret` in the image, used as a stand-in for the sort of
    // gadget a fabricated chain points at
    bool find_ret_gadget(const pe_image& img, uint64_t module_base, uint64_t& address)
    {
        const uint8_t pattern[] = {0x48, 0x83, 0xC4, 0x08, 0xC3};

        for (const auto& s : img.sections())
        {
            if (!(s.characteristics & IMAGE_SCN_MEM_EXECUTE))
                continue;
            for (uint32_t i = 0; i + sizeof(pattern) <= s.raw_size; i += 4)
            {
                const uint8_t* p = img.file().data() + s.raw_offset + i;
                if (std::memcmp(p, pattern, sizeof(pattern)) == 0)
                {
                    // point at the ret itself: what a fabricated frame looks
                    // like when the author does not bother hiding it
                    address = module_base + s.virtual_address + i + 4;
                    return true;
                }
            }
        }
        return false;
    }

    int run_demo(const options& opt)
    {
        std::string err;
        module_set mods;
        if (!mods.load(GetCurrentProcessId(), err))
        {
            std::printf("error: %s\n", err.c_str());
            return 1;
        }

        HANDLE proc = GetCurrentProcess();

        // ---- real chain: the live stack of the calling thread
        // GetThreadContext does not work on the running thread, so capture here
        alignas(16) CONTEXT ctx{};
        RtlCaptureContext(&ctx);

        const stack_reader live_reader = [proc](uint64_t addr, uint64_t& value) -> bool
        { return read_remote(proc, addr, &value, sizeof(value)); };

        const uint64_t first_slot = ctx.Rsp + frame_bytes(mods, ctx.Rip);
        const auto live_frames = walk_stack(live_reader, first_slot, mods, opt.max_frames);
        const auto live_result = analyze(live_frames, mods);

        // ---- forged chain: every slot points at a ret stub in ntdll
        constexpr size_t buf_qwords = 8192;
        std::vector<uint64_t> forged(buf_qwords, 0);

        uint64_t gadget = 0;
        bool have_gadget = false;
        for (auto& m : mods.all_mut())
        {
            if (m.name == "ntdll.dll")
            {
                if (const pe_image* img = mods.image_for(m))
                    have_gadget = find_ret_gadget(*img, m.base, gadget);
                break;
            }
        }
        if (have_gadget)
            for (size_t i = 0; i < buf_qwords; ++i)
                forged[i] = gadget;

        const auto forged_reader = buffer_reader(forged.data(), forged.size());
        const auto forged_frames = walk_stack(forged_reader, 0, mods, 4);
        const auto forged_result = analyze(forged_frames, mods);

        if (opt.json)
        {
            print_json("demo/live", mods.all().size(), live_frames, live_result);
            std::printf("\n");
            print_json("demo/forged", mods.all().size(), forged_frames, forged_result);
        }
        else
        {
            std::printf("=== live stack of the calling thread ===\n");
            print_text("demo/live", mods.all().size(), live_frames, live_result);
            std::printf("\n=== buffer where every slot points at a ret stub ===\n");
            if (!have_gadget)
                std::printf("(no gadget found in ntdll on this build)\n");
            print_text("demo/forged", mods.all().size(), forged_frames, forged_result);
        }

        return forged_result.score >= 3 ? 0 : 1;
    }

    // self

    int run_self(const options& opt)
    {
        std::string err;
        module_set mods;
        if (!mods.load(GetCurrentProcessId(), err))
        {
            std::printf("error: %s\n", err.c_str());
            return 1;
        }

        alignas(16) CONTEXT ctx{};
        RtlCaptureContext(&ctx);

        HANDLE proc = GetCurrentProcess();
        const stack_reader reader = [proc](uint64_t addr, uint64_t& value) -> bool
        { return read_remote(proc, addr, &value, sizeof(value)); };

        const uint64_t first_slot = ctx.Rsp + frame_bytes(mods, ctx.Rip);
        const auto frames = walk_stack(reader, first_slot, mods, opt.max_frames);
        const auto result = analyze(frames, mods);

        char target[64];
        std::snprintf(target, sizeof(target), "self (pid %lu)", GetCurrentProcessId());

        if (opt.json)
            print_json(target, mods.all().size(), frames, result);
        else
            print_text(target, mods.all().size(), frames, result);

        return result.score >= 3 ? 2 : 0;
    }

    // scan: same walk, other process

    int run_scan(const options& opt)
    {
        if (opt.pid == 0)
        {
            std::printf("error: --pid is required\n");
            return 1;
        }

        std::string err;
        module_set mods;
        if (!mods.load(opt.pid, err))
        {
            std::printf("error: %s\n", err.c_str());
            return 1;
        }

        HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, opt.pid);
        if (!proc)
        {
            std::printf("error: OpenProcess failed (%lu)\n", GetLastError());
            return 1;
        }

        uint32_t tid = opt.tid;
        if (tid == 0)
        {
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (snap != INVALID_HANDLE_VALUE)
            {
                THREADENTRY32 te{};
                te.dwSize = sizeof(te);
                if (Thread32First(snap, &te))
                {
                    do
                    {
                        if (te.th32OwnerProcessID == opt.pid)
                        {
                            tid = te.th32ThreadID;
                            break;
                        }
                    } while (Thread32Next(snap, &te));
                }
                CloseHandle(snap);
            }
        }
        if (tid == 0)
        {
            std::printf("error: no thread found for pid %lu\n", opt.pid);
            CloseHandle(proc);
            return 1;
        }

        HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME |
                                       THREAD_QUERY_INFORMATION,
                                   FALSE, tid);
        if (!thread)
        {
            std::printf("error: OpenThread %lu failed (%lu)\n", tid, GetLastError());
            CloseHandle(proc);
            return 1;
        }

        SuspendThread(thread);

        alignas(16) CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_FULL;
        const bool got = GetThreadContext(thread, &ctx) != FALSE;

        std::vector<frame> frames;
        analysis result;
        if (got)
        {
            const stack_reader reader = [proc](uint64_t addr, uint64_t& value) -> bool
            { return read_remote(proc, addr, &value, sizeof(value)); };

            frames = walk_stack(reader, ctx.Rsp + frame_bytes(mods, ctx.Rip), mods,
                                opt.max_frames);
            result = analyze(frames, mods);
        }

        ResumeThread(thread);
        CloseHandle(thread);
        CloseHandle(proc);

        if (!got)
        {
            std::printf("error: GetThreadContext failed\n");
            return 1;
        }

        char target[96];
        std::snprintf(target, sizeof(target), "pid %lu / tid %lu", opt.pid, tid);

        if (opt.json)
            print_json(target, mods.all().size(), frames, result);
        else
            print_text(target, mods.all().size(), frames, result);

        return result.score >= 3 ? 2 : 0;
    }
}

int main(int argc, char** argv)
{
    options opt;
    if (argc < 2)
    {
        print_usage();
        return 1;
    }
    opt.mode = argv[1];

    for (int i = 2; i < argc; ++i)
    {
        const std::string a = argv[i];
        if (a == "--json")
            opt.json = true;
        else if (a == "--pid" && i + 1 < argc)
            opt.pid = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        else if (a == "--tid" && i + 1 < argc)
            opt.tid = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        else if (a == "--max" && i + 1 < argc)
            opt.max_frames = std::atoi(argv[++i]);
        else if (a == "-h" || a == "--help")
        {
            print_usage();
            return 0;
        }
    }

    if (opt.mode == "demo")
        return run_demo(opt);
    if (opt.mode == "self")
        return run_self(opt);
    if (opt.mode == "scan")
        return run_scan(opt);

    print_usage();
    return 1;
}
