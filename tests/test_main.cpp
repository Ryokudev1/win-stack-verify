// test_main.cpp - no framework, just enough checks to keep regressions out
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <vector>

#include "detect.h"
#include "pe_image.h"
#include "unwind.h"
#include "walk.h"

static int g_failures = 0;

#define CHECK(cond)                                                          \
    do                                                                       \
    {                                                                        \
        if (!(cond))                                                         \
        {                                                                    \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

namespace
{
    // build a one-section x64 image with a .text stub, one UNWIND_INFO and a
    // single .pdata entry
    std::vector<uint8_t> make_test_image()
    {
        std::vector<uint8_t> img(0x2000, 0);

        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
        dos->e_magic = IMAGE_DOS_SIGNATURE;
        dos->e_lfanew = 0x40;

        const uint32_t nt = 0x40;
        *reinterpret_cast<uint32_t*>(img.data() + nt) = IMAGE_NT_SIGNATURE;

        auto* fh = reinterpret_cast<IMAGE_FILE_HEADER*>(img.data() + nt + 4);
        fh->Machine = IMAGE_FILE_MACHINE_AMD64;
        fh->NumberOfSections = 1;
        fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
        fh->Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;

        auto* opt = reinterpret_cast<IMAGE_OPTIONAL_HEADER64*>(img.data() + nt + 24);
        opt->Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        opt->ImageBase = 0x140000000ull;
        opt->SizeOfImage = 0x2000;
        opt->SizeOfHeaders = 0x400;
        opt->NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = 0x1200;
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size = 12;

        const uint32_t sh_off = nt + 24 + sizeof(IMAGE_OPTIONAL_HEADER64);
        auto* sh = reinterpret_cast<IMAGE_SECTION_HEADER*>(img.data() + sh_off);
        std::memcpy(sh->Name, ".text", 5);
        sh->VirtualAddress = 0x1000;
        sh->Misc.VirtualSize = 0x400;
        sh->PointerToRawData = 0x400;
        sh->SizeOfRawData = 0x400;
        sh->Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ |
                              IMAGE_SCN_CNT_CODE;

        // function body at rva 0x1000: prolog + ret
        const uint32_t text_off = 0x400 + (0x1000 - 0x1000);
        img[text_off + 0] = 0x48;
        img[text_off + 1] = 0x83;
        img[text_off + 2] = 0xEC;
        img[text_off + 3] = 0x20;
        img[text_off + 4] = 0xC3;

        // UNWIND_INFO at rva 0x1100
        const uint32_t uw_off = 0x400 + (0x1100 - 0x1000);
        img[uw_off + 0] = 0x01;   // version 1, no flags
        img[uw_off + 1] = 0x10;   // prolog size
        img[uw_off + 2] = 0x02;   // two codes
        img[uw_off + 3] = 0x00;   // frame register = 0

        // code slot 0: alloc_small, info 3 -> 3*8+8 = 32
        img[uw_off + 4] = 0x04;   // prolog offset
        img[uw_off + 5] = 0x32;   // op 2, info 3
        // code slot 1: push_nonvol, info 3 (rbx) -> 8
        img[uw_off + 6] = 0x00;
        img[uw_off + 7] = 0x30;   // op 0, info 3

        // .pdata at rva 0x1200
        const uint32_t pd_off = 0x400 + (0x1200 - 0x1000);
        *reinterpret_cast<uint32_t*>(img.data() + pd_off + 0) = 0x1000;
        *reinterpret_cast<uint32_t*>(img.data() + pd_off + 4) = 0x1100;
        *reinterpret_cast<uint32_t*>(img.data() + pd_off + 8) = 0x1100;

        return img;
    }

    void test_pe_and_unwind()
    {
        std::string err;
        pe_image img;
        CHECK(img.load_from_memory(make_test_image(), err));
        CHECK(img.is_valid());
        CHECK(img.size_of_image() == 0x2000);
        CHECK(img.functions().size() == 1);

        const runtime_function* fn = img.find_function(0x1050);
        CHECK(fn != nullptr);
        if (fn)
        {
            CHECK(fn->begin == 0x1000);
            CHECK(fn->end == 0x1100);
            CHECK(fn->unwind_rva == 0x1100);
        }
        CHECK(img.find_function(0x1400) == nullptr);

        unwind_info ui;
        CHECK(decode_unwind(img, 0x1100, ui));
        CHECK(ui.version == 1);
        CHECK(ui.code_count == 2);
        CHECK(frame_size(ui) == 40);

        uint8_t b = 0;
        CHECK(img.read(0x1000, &b, 1));
        CHECK(b == 0x48);
        CHECK(!img.read(0x1fff, &b, 1));   // past the raw data
    }

    void test_walk_flat()
    {
        module_set mods;
        std::vector<uint64_t> buf(64, 0);
        buf[0] = 0x140001000;
        buf[1] = 0x140002000;
        buf[2] = 0x140003000;

        const auto frames = walk_stack(buffer_reader(buf.data(), buf.size()), 0, mods, 16);
        CHECK(frames.size() == 3);
        CHECK(frames[0].delta == 8);
        CHECK(frames[0].mod == nullptr);

        const auto result = analyze(frames, mods);
        CHECK(!result.clean());
        CHECK(result.score >= 6);
        CHECK(result.findings.front().rule == "UNBACKED_FRAME");
    }

    void test_walk_terminates()
    {
        module_set mods;
        std::vector<uint64_t> buf(64, 0);
        const auto frames = walk_stack(buffer_reader(buf.data(), buf.size()), 0, mods, 16);
        CHECK(frames.empty());

        const auto result = analyze(frames, mods);
        CHECK(result.clean() == false);
        CHECK(result.findings.back().rule == "SHORT_CHAIN");
    }

    void test_helpers()
    {
        CHECK(hex(0x10) == "0x10");
        CHECK(std::string(severity_name(severity::high)) == "high");
    }
}

int main()
{
    test_pe_and_unwind();
    test_walk_flat();
    test_walk_terminates();
    test_helpers();

    if (g_failures)
    {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("all checks passed\n");
    return 0;
}
