#include "quarantine.hpp"
#include <fstream>

namespace fs = std::filesystem;

// Moves the file into a locked folder and records where it came from.
bool quarantine(const fs::path& file, const fs::path& dir, const std::string& hash) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    fs::path target = dir / (hash + ".quar");
    if (ec || fs::exists(target)) return false;   // never overwrite
    fs::path original = fs::absolute(file);
    fs::rename(file, target, ec);
    if (ec) return false;                          // e.g. file is on another drive
    fs::permissions(target, fs::perms::owner_read, fs::perm_options::replace, ec);
    std::ofstream(dir / "log.txt", std::ios::app) << hash << " <- " << original.string() << '\n';
    return true;
}
