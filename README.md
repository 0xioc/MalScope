# MalScope

A static malware scanner written in C++17. It inspects files without running them.

## Features
- SHA-256 matching against a list of known signatures
- Entropy check for possibly packed or encrypted programs
- Detection of suspicious strings
- Detection of disguised files such as `invoice.pdf.bat`
- Risk score from 0 to 100
- Reads UTF-16 text used by Windows programs
- CSV report with `--report`
- Optional quarantine, with confirmation and a log

## Build
    g++ -std=c++17 -Iinclude src/main.cpp src/analyzer.cpp src/sha256.cpp src/quarantine.cpp src/report.cpp -o malscope

## Run
Run from the project folder so `signatures.txt` is found.

    .\malscope.exe samples                 (Windows)
    ./malscope samples --quarantine        (Linux or macOS)

## Tests
    g++ -std=c++17 -Iinclude tests/test_main.cpp src/analyzer.cpp src/sha256.cpp src/report.cpp -o tests
    ./tests

## Safe test
Create `samples/invoice.pdf.bat` containing the text `vssadmin delete shadows`.
Do not run that file.

## Project structure
| File | Purpose |
|------|---------|
| src/main.cpp | Command line, folder scanning, output |
| src/analyzer.cpp | Detection rules and risk score |
| src/sha256.cpp | File fingerprint |
| src/quarantine.cpp | Isolates dangerous files |
| include/*.hpp | Declarations |
| signatures.txt | Known bad hashes |

## Limitations
This is a learning project, not a replacement for antivirus. It can miss
malware and can raise false alarms. Files over 50 MB are skipped.
