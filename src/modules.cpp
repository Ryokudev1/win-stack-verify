#include "modules.h"

#include <tlhelp32.h>
#include <algorithm>
#include <cstring>

std::string to_utf8(const std::wstring& w)
{
    if (w.empty())
        return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0)
        return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                        out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring to_wide(const std::string& s)
{
    if (s.empty())
        return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(),
                                      static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0)
        return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

bool read_remote(HANDLE proc, uint64_t addr, void* dst, size_t len)
{
    SIZE_T got = 0;
    return ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(addr), dst, len, &got) && got == len;
}

bool module_set::load(uint32_t pid, std::string& err)
{
    mods_.clear();

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE)
    {
        err = "CreateToolhelp32Snapshot failed (" + std::to_string(GetLastError()) + ")";
        return false;
    }

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);

    if (!Module32FirstW(snap, &me))
    {
        CloseHandle(snap);
        err = "Module32First failed (" + std::to_string(GetLastError()) + ")";
        return false;
    }

    do
    {
        module_info m;
        m.name = to_utf8(me.szModule);
        m.path = to_utf8(me.szExePath);
        m.base = reinterpret_cast<uint64_t>(me.modBaseAddr);
        m.size = me.modBaseSize;
        if (m.size && m.base)
            mods_.push_back(std::move(m));
    } while (Module32NextW(snap, &me));

    CloseHandle(snap);

    std::sort(mods_.begin(), mods_.end(),
              [](const module_info& a, const module_info& b) { return a.base < b.base; });

    if (mods_.empty())
    {
        err = "no modules returned; the process may have exited";
        return false;
    }
    return true;
}

const module_info* module_set::find(uint64_t addr) const
{
    size_t lo = 0, hi = mods_.size();
    while (lo < hi)
    {
        const size_t mid = lo + (hi - lo) / 2;
        if (mods_[mid].base <= addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == 0)
        return nullptr;

    const module_info& m = mods_[lo - 1];
    if (addr < m.base + m.size)
        return &m;
    return nullptr;
}

const pe_image* module_set::image_for(module_info& m)
{
    if (m.image_tried)
        return m.image.get();
    m.image_tried = true;

    if (m.path.empty())
        return nullptr;

    auto img = std::make_shared<pe_image>();
    std::string err;
    if (!img->load(to_wide(m.path), err))
        return nullptr;

    // a relocated module on disk still has the same rva layout, but a stale
    // file (updated while loaded) will not match. cheap sanity check
    if (img->size_of_image() > m.size * 4 + 0x10000)
        return nullptr;

    m.image = img;
    return m.image.get();
}
