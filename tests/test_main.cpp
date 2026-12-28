#include "analyzer.hpp"
#include "report.hpp"
#include <fstream>
#include <iostream>

static int failures = 0;
static void check(bool ok, const char* name) {
    std::cout << (ok ? "PASS " : "FAIL ") << name << "\n";
    if (!ok) ++failures;
}

int main() {
    // Windows programs often store text as UTF-16 (a zero byte after each letter)
    std::string wide;
    for (char c : std::string("WriteProcessMemory")) { wide += c; wide += '\0'; }
    std::ofstream("wide_sample.bin", std::ios::binary) << wide;
    Report r;
    analyze("wide_sample.bin", {}, r);
    check(r.score == 20, "finds suspicious words stored as UTF-16");
    std::remove("wide_sample.bin");

    Report c;
    c.score = 90; c.type = "data"; c.hash = "abc";
    c.reasons = {"one", "two \"quoted\""};
    check(toCsvRow("a,b.txt", c) == "\"a,b.txt\",90,\"data\",\"abc\",\"one; two \"\"quoted\"\"\"",
          "CSV row escapes commas and quotes");
    check(toCsvRow("=cmd.txt", c).rfind("\"'=cmd.txt\"", 0) == 0,
          "CSV row blocks spreadsheet formulas in file names");
    return failures;
}
