#include "analyzer.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <cmath>
#include <fstream>
#include <iterator>

namespace fs = std::filesystem;

static std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::set<std::string> loadSignatures(const fs::path& file) {
    std::set<std::string> out;
    std::ifstream in(file);
    std::string line;
    while (std::getline(in, line))
        if (line.size() >= 64 && line[0] != '#') out.insert(lower(line.substr(0, 64)));
    return out;
}

static double entropyOf(const std::string& d) {
    if (d.empty()) return 0.0;
    double count[256] = {0}, e = 0.0;
    for (unsigned char c : d) count[c]++;
    for (double n : count)
        if (n > 0) e -= (n / d.size()) * std::log2(n / d.size());
    return e;
}

bool analyze(const fs::path& file, const std::set<std::string>& signatures, Report& r) {
    std::error_code ec;
    auto size = fs::file_size(file, ec);
    if (ec || size > 50u * 1024 * 1024) return false;   // skip files over 50 MB
    std::ifstream in(file, std::ios::binary);
    if (!in) return false;
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

    auto add = [&r](int points, const std::string& why) {
        r.score = std::min(100, r.score + points);
        r.reasons.push_back(why);
    };

    r.hash = sha256(data);
    r.entropy = entropyOf(data);
    if (signatures.count(r.hash)) add(100, "Hash matches a known signature");

    if (data.rfind("MZ", 0) == 0) r.type = "Windows executable";
    else if (data.rfind("\x7f" "ELF", 0) == 0) r.type = "Linux executable";
    else if (data.rfind("#!", 0) == 0) r.type = "script";
    bool program = r.type != "data";

    std::string ext = lower(file.extension().string());
    std::string inner = lower(file.stem().extension().string());
    const std::set<std::string> docs = {".pdf", ".doc", ".docx", ".jpg", ".png", ".txt"};
    const std::set<std::string> runs = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1"};
    if (docs.count(inner) && runs.count(ext)) add(40, "Double extension (disguised file)");
    if (program && docs.count(ext)) add(40, "Program hiding behind a document extension");
    if (program && r.entropy > 7.2) add(30, "Very high entropy (possibly packed or encrypted)");

    // Words often seen in malware. One alone is weak evidence.
    const std::vector<std::pair<std::string, int>> words = {
        {"createremotethread", 20}, {"writeprocessmemory", 20}, {"virtualallocex", 15},
        {"setwindowshookex", 15},   {"isdebuggerpresent", 5},  {"urldownloadtofile", 20},
        {"powershell -enc", 30},    {"vssadmin delete shadows", 50},
        {"currentversion\\run", 15}, {"/etc/shadow", 15}};
    std::string text = lower(data);
    std::string compact;                 // zero bytes removed, to read UTF-16 text
    for (char c : text)
        if (c != '\0') compact += c;
    for (const auto& w : words)
        if (text.find(w.first) != std::string::npos || compact.find(w.first) != std::string::npos) add(w.second, "Contains \"" + w.first + "\"");
    return true;
}
