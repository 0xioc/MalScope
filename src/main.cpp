#include "analyzer.hpp"
#include "quarantine.hpp"
#include <cstdio>
#include <iostream>
#ifdef _WIN32
#include <windows.h>
#endif

namespace fs = std::filesystem;

int main(int argc, char* argv[]) {
#ifdef _WIN32
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);   // enable colors
    DWORD mode = 0;
    if (GetConsoleMode(out, &mode)) SetConsoleMode(out, mode | 0x0004);
#endif
    std::cout << "\033[36m=== MalScope : static malware scanner ===\033[0m\n";
    if (argc < 2) {
        std::cout << "Usage: malscope <file-or-folder> [--quarantine]\n";
        return 1;
    }
    fs::path root = argv[1];
    bool isolate = argc > 2 && std::string(argv[2]) == "--quarantine";
    std::error_code ec;
    if (!fs::exists(root, ec)) { std::cerr << "Path not found\n"; return 1; }

    auto signatures = loadSignatures("signatures.txt");
    std::cout << "Signatures loaded: " << signatures.size() << "\n";

    std::vector<fs::path> files;                    // collect first, then move safely
    if (fs::is_regular_file(root, ec)) files.push_back(root);
    else {
        fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end;
        for (; !ec && it != end; it.increment(ec)) {
            if (it->path().filename() == "quarantine") it.disable_recursion_pending();
            else if (!it->is_symlink(ec) && it->is_regular_file(ec)) files.push_back(it->path());
        }
    }

    int scanned = 0, flagged = 0;
    for (const auto& file : files) {
        Report r;
        if (!analyze(file, signatures, r)) continue;
        ++scanned;
        const char* color = r.score >= 70 ? "\033[31m" : r.score >= 30 ? "\033[33m" : "\033[32m";
        const char* label = r.score >= 70 ? "DANGER " : r.score >= 30 ? "SUSPECT" : "OK     ";
        std::cout << color << "[" << label << "]\033[0m " << file.string() << "\n";
        if (r.score < 30) continue;
        ++flagged;
        std::cout << "   Risk   : [" << std::string(r.score / 5, '#')
                  << std::string(20 - r.score / 5, '-') << "] " << r.score << "/100\n";
        std::printf("   Type   : %s\n   Entropy: %.2f\n", r.type.c_str(), r.entropy);
        std::cout << "   SHA-256: " << r.hash << "\n";
        for (const auto& why : r.reasons) std::cout << "    - " << why << "\n";
        if (isolate && r.score >= 70) {
            std::cout << "   Quarantine this file? (y/n): " << std::flush;
            std::string answer;
            std::getline(std::cin, answer);
            if (answer == "y")
                std::cout << (quarantine(file, "quarantine", r.hash) ? "   Moved.\n" : "   Failed.\n");
        }
    }
    std::cout << "\nScanned: " << scanned << "   Flagged: " << flagged << "\n";
}
