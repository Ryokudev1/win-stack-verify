#include "pe_image.h"

#include <algorithm>
#include <cstring>

namespace
{
    template <typename T>
    bool read_at(const std::vector<uint8_t>& d, size_t off, T& out)
    {
        if (off + sizeof(T) > d.size())
            return false;
        std::memcpy(&out, d.data() + off, sizeof(T));
        return true;
    }

    bool read_whole_file(const std::wstring& path, std::vector<uint8_t>& out)
    {
        HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE)
            return false;

        LARGE_INTEGER size{};
        if (!GetFileSizeEx(f, &size) || size.QuadPart <= 0 || size.QuadPart > (64ll << 20))
        {
            CloseHandle(f);
            return false;
        }

        out.resize(static_cast<size_t>(size.QuadPart));
        DWORD got = 0;
        const bool ok = ReadFile(f, out.data(), static_cast<DWORD>(out.size()), &got, nullptr) &&
                        got == out.size();
        CloseHandle(f);
        return ok;
    }
}

bool pe_image::load(const std::wstring& path, std::string& err)
{
    path_ = path;
    if (!read_whole_file(path, data_))
    {
        err = "cannot read file";
        return false;
    }
    return parse(err);
}

bool pe_image::load_from_memory(std::vector<uint8_t> data, std::string& err)
{
    data_ = std::move(data);
    return parse(err);
}

bool pe_image::parse(std::string& err)
{
    valid_ = false;
    sections_.clear();
    functions_.clear();

    IMAGE_DOS_HEADER dos{};
    if (!read_at(data_, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE)
    {
        err = "not an MZ image";
        return false;
    }
    if (dos.e_lfanew < 0 || static_cast<size_t>(dos.e_lfanew) + 0x108 > data_.size())
    {
        err = "truncated DOS header";
        return false;
    }

    const size_t nt = static_cast<size_t>(dos.e_lfanew);
    uint32_t sig = 0;
    IMAGE_FILE_HEADER file{};
    IMAGE_OPTIONAL_HEADER64 opt{};
    if (!read_at(data_, nt, sig) || sig != IMAGE_NT_SIGNATURE ||
        !read_at(data_, nt + 4, file) || !read_at(data_, nt + 24, opt))
    {
        err = "bad NT headers";
        return false;
    }

    if (file.Machine != IMAGE_FILE_MACHINE_AMD64)
    {
        err = "not an x64 image";
        return false;
    }
    if (opt.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        err = "unexpected optional header";
        return false;
    }

    image_base_    = opt.ImageBase;
    size_of_image_ = opt.SizeOfImage;
    checksum_      = opt.CheckSum;
    timestamp_     = file.TimeDateStamp;

    if (file.NumberOfSections > 96)
    {
        err = "too many sections";
        return false;
    }

    const size_t sh_off = nt + 24 + file.SizeOfOptionalHeader;
    for (unsigned i = 0; i < file.NumberOfSections; ++i)
    {
        IMAGE_SECTION_HEADER sh{};
        if (!read_at(data_, sh_off + i * sizeof(IMAGE_SECTION_HEADER), sh))
            break;

        section_info s;
        char name[9] = {};
        std::memcpy(name, sh.Name, 8);
        s.name               = name;
        s.virtual_address    = sh.VirtualAddress;
        s.virtual_size       = sh.Misc.VirtualSize;
        s.raw_offset         = sh.PointerToRawData;
        s.raw_size           = sh.SizeOfRawData;
        s.characteristics    = sh.Characteristics;
        sections_.push_back(std::move(s));
    }

    // .pdata: array of RUNTIME_FUNCTION, sorted by BeginAddress by the linker
    const auto& dir = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (dir.VirtualAddress && dir.Size >= sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY))
    {
        const uint32_t count = dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        for (uint32_t i = 0; i < count; ++i)
        {
            IMAGE_RUNTIME_FUNCTION_ENTRY rf{};
            const uint32_t rva = dir.VirtualAddress + i * sizeof(rf);
            if (!read(rva, &rf, sizeof(rf)))
                break;
            if (rf.BeginAddress == 0 || rf.EndAddress <= rf.BeginAddress)
                continue;
            if (rf.BeginAddress >= size_of_image_)
                continue;
            functions_.push_back({rf.BeginAddress, rf.EndAddress, rf.UnwindData});
        }

        std::sort(functions_.begin(), functions_.end(),
                  [](const runtime_function& a, const runtime_function& b)
                  { return a.begin < b.begin; });
    }

    valid_ = true;
    return true;
}

const section_info* pe_image::section_for_rva(uint32_t rva) const
{
    for (const auto& s : sections_)
        if (s.contains(rva))
            return &s;
    return nullptr;
}

uint32_t pe_image::rva_to_offset(uint32_t rva) const
{
    const section_info* s = section_for_rva(rva);
    if (!s)
        return 0;
    const uint32_t delta = rva - s->virtual_address;
    if (delta >= s->raw_size)
        return 0;
    return s->raw_offset + delta;
}

bool pe_image::readable_rva(uint32_t rva, uint32_t len) const
{
    const uint32_t off = rva_to_offset(rva);
    if (off == 0 && rva != 0)
        return false;
    if (static_cast<size_t>(off) + len > data_.size())
        return false;
    const section_info* s = section_for_rva(rva);
    if (!s)
        return false;
    const uint32_t delta = rva - s->virtual_address;
    return delta + len <= s->raw_size;
}

bool pe_image::read(uint32_t rva, void* dest, size_t len) const
{
    const uint32_t off = rva_to_offset(rva);
    if (off == 0 && rva != 0)
        return false;
    if (static_cast<size_t>(off) + len > data_.size())
        return false;
    const section_info* s = section_for_rva(rva);
    if (!s)
        return false;
    if (rva - s->virtual_address + len > s->raw_size)
        return false;
    std::memcpy(dest, data_.data() + off, len);
    return true;
}

const runtime_function* pe_image::find_function(uint32_t rva) const
{
    if (functions_.empty())
        return nullptr;

    size_t lo = 0, hi = functions_.size();
    while (lo < hi)
    {
        const size_t mid = lo + (hi - lo) / 2;
        if (functions_[mid].begin <= rva)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == 0)
        return nullptr;

    const runtime_function& f = functions_[lo - 1];
    if (rva < f.end)
        return &f;
    return nullptr;
}

bool module_path_basename(const char* name, std::wstring& out)
{
    wchar_t buf[MAX_PATH * 2] = {};
    const int n = MultiByteToWideChar(CP_ACP, 0, name, -1, nullptr, 0);
    if (n <= 0)
        return false;
    std::wstring wide(static_cast<size_t>(n - 1), L'\0');
    MultiByteToWideChar(CP_ACP, 0, name, -1, wide.data(), n);

    if (!GetModuleFileNameW(GetModuleHandleW(wide.c_str()), buf, MAX_PATH * 2))
        return false;
    out = buf;
    return true;
}
