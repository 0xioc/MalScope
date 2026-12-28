#pragma once
#include <string>
#include "analyzer.hpp"

// One CSV line: file, score, type, SHA-256, reasons
std::string toCsvRow(const std::string& file, const Report& report);
