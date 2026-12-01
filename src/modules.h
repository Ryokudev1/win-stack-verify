#pragma once

#include <windows.h>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "pe_image.h"

struct module_info
{
    std::string name;
    std::string path;
    uint64_t    base = 0;
    uint32_t    size = 0;

    std::shared_ptr<pe_image> image;
    bool                      image_tried = false;
};

class module_set
{
public:
    bool load(uint32_t pid, std::string& err);

    // module containing a runtime address, or nullptr
    const module_info* find(uint64_t addr) const;

    // lazy-load the PE for a module; returns nullptr when the file is gone
    const pe_image* image_for(module_info& m);

    const std::vector<module_info>& all() const { return mods_; }
    std::vector<module_info>&       all_mut() { return mods_; }

private:
    std::vector<module_info> mods_;
};

std::string to_utf8(const std::wstring& w);
std::wstring to_wide(const std::string& s);

bool read_remote(HANDLE proc, uint64_t addr, void* dst, size_t len);
