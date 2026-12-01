// pe_image.h - minimal PE reader for x64 modules (headers, sections, .pdata)
#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

struct section_info
{
    std::string name;
    uint32_t    virtual_address = 0;
    uint32_t    virtual_size    = 0;
    uint32_t    raw_offset      = 0;
    uint32_t    raw_size        = 0;
    uint32_t    characteristics = 0;

    bool contains(uint32_t rva) const
    {
        return rva >= virtual_address && rva < virtual_address + virtual_size;
    }
};

struct runtime_function
{
    uint32_t begin       = 0;
    uint32_t end         = 0;
    uint32_t unwind_rva  = 0;
};

class pe_image
{
public:
    bool load(const std::wstring& path, std::string& err);
    bool load_from_memory(std::vector<uint8_t> data, std::string& err);

    const std::wstring&               path() const { return path_; }
    const std::vector<uint8_t>&       file() const { return data_; }
    const std::vector<section_info>&  sections() const { return sections_; }
    const std::vector<runtime_function>& functions() const { return functions_; }

    uint64_t image_base() const { return image_base_; }
    uint32_t size_of_image() const { return size_of_image_; }
    uint32_t checksum() const { return checksum_; }
    uint32_t time_date_stamp() const { return timestamp_; }
    bool     is_valid() const { return valid_; }

    // .pdata lookup, binary search over a sorted table
    const runtime_function* find_function(uint32_t rva) const;

    uint32_t rva_to_offset(uint32_t rva) const;
    const section_info* section_for_rva(uint32_t rva) const;
    bool     readable_rva(uint32_t rva, uint32_t len) const;

    // read bytes at an rva; returns false if the range is not backed by the file
    bool read(uint32_t rva, void* dest, size_t len) const;

private:
    bool parse(std::string& err);

    std::wstring                   path_;
    std::vector<uint8_t>           data_;
    std::vector<section_info>      sections_;
    std::vector<runtime_function>  functions_;
    uint64_t image_base_    = 0;
    uint32_t size_of_image_ = 0;
    uint32_t checksum_      = 0;
    uint32_t timestamp_     = 0;
    bool     valid_         = false;
};

// resolve a module on disk by its basename using the standard search order
bool module_path_basename(const char* name, std::wstring& out);
