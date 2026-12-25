#pragma once
#include <filesystem>
#include <set>
#include <string>
#include <vector>

struct Report {
    std::string hash, type = "data";
    double entropy = 0.0;
    int score = 0;                  // 0 to 100
    std::vector<std::string> reasons;
};

std::set<std::string> loadSignatures(const std::filesystem::path& file);
bool analyze(const std::filesystem::path& file,
             const std::set<std::string>& signatures, Report& report);
