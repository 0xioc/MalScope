#include "report.hpp"

static std::string quote(std::string s) {
    // A spreadsheet could run a cell starting with these as a formula
    if (!s.empty() && std::string("=+-@\t\r").find(s[0]) != std::string::npos) s.insert(0, "'");
    std::string out = "\"";
    for (char ch : s) {
        if (ch == '"') out += '"';
        out += ch;
    }
    return out + "\"";
}

std::string toCsvRow(const std::string& file, const Report& r) {
    std::string reasons;
    for (const auto& why : r.reasons) reasons += (reasons.empty() ? "" : "; ") + why;
    return quote(file) + "," + std::to_string(r.score) + "," + quote(r.type) + "," +
           quote(r.hash) + "," + quote(reasons);
}
