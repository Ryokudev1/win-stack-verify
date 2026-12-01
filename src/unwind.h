#pragma once

#include <cstdint>
#include <vector>

#include "pe_image.h"

struct unwind_code
{
    uint16_t raw    = 0;
    uint8_t  offset = 0;   // offset into the prolog
    uint8_t  op     = 0;   // UWOP_*
    uint8_t  info   = 0;   // opcode-specific operand
};

struct unwind_info
{
    uint8_t  version        = 0;
    uint8_t  flags          = 0;
    uint8_t  prolog_size    = 0;
    uint8_t  code_count     = 0;
    uint8_t  frame_register = 0;
    uint8_t  frame_offset   = 0;

    bool     has_handler    = false;
    bool     has_chain      = false;

    std::vector<unwind_code> codes;

    // populated when has_chain is set; the parent entry is what actually
    // describes the frame for chained functions
    uint32_t chained_begin  = 0;
    uint32_t chained_end    = 0;
    uint32_t chained_unwind = 0;
};

// decode the UNWIND_INFO at unwind_rva. returns false when the rva is not
// backed by the file or the record is malformed
bool decode_unwind(const pe_image& img, uint32_t unwind_rva, unwind_info& out);

// bytes the function reserves below the return address, from the prolog codes.
// does not account for dynamic (alloca) adjustments
uint32_t frame_size(const unwind_info& ui);

// follow a chained record one level (used when unwinding through thunks)
bool resolve_chained(const pe_image& img, const unwind_info& ui, uint32_t& entry_rva);
