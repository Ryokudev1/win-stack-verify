#pragma once

#include <string>
#include <vector>

#include "walk.h"

enum class severity
{
    low,
    medium,
    high
};

struct finding
{
    severity    sev = severity::low;
    std::string rule;
    std::string detail;
};

struct analysis
{
    std::vector<finding> findings;
    int                  score = 0;
    bool                 clean() const { return findings.empty(); }
};

analysis analyze(const std::vector<frame>& frames, module_set& mods);

const char* severity_name(severity s);
std::string hex(uint64_t v);
