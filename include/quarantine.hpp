#pragma once
#include <filesystem>
bool quarantine(const std::filesystem::path& file, const std::filesystem::path& dir,
                const std::string& hash);
