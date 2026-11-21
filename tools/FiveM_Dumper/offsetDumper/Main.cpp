/*
 * ========================================
 *  FiveM EXTERNAL OFFSET DUMPER
 * ========================================
 *
 *  Purpose:
 *    Standalone console tool that attaches to the running FiveM game
 *    process (FiveM_GTAProcess.exe), pattern-scans the game module for
 *    critical offsets, prints them to the console and writes them to
 *    output files:
 *
 *      offsets.txt      - human readable dump of every offset
 *      FreshOffsets.h   - complete drop-in MemoryOffsets.h replacement
 *                         with freshly scanned values (copy over
 *                         Src/Game/Offsets/MemoryOffsets.h)
 *
 *  Workflow:
 *    1. Start FiveM and join a server (must be in-game).
 *    2. Run FiveMOffsetDumper.exe (as Administrator).
 *    3. Copy FreshOffsets.h over MemoryOffsets.h if offsets changed.
 *
 */

#include <windows.h>
#include <psapi.h>

#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <string>
#include <vector>
#include <thread>
#include <chrono>
#include <cstring>
#include <cstdio>
#include <algorithm>
#include <cwchar>

#include "Memory/Communication.h"
#include "Game/Config/GameConfig.h"
#include "Game/Offsets/MemoryOffsets.h"
#include "Game/Offsets/OffsetScanner.h"

#define RESET   "\033[0m"
#define RED     "\033[31m"
#define GREEN   "\033[32m"
#define YELLOW  "\033[33m"
#define CYAN    "\033[36m"
#define BRIGHT_GREEN  "\033[92m"
#define BRIGHT_YELLOW "\033[93m"
#define BRIGHT_CYAN   "\033[96m"
#define DIM     "\033[2m"

// ========================================
// CONSOLE HELPERS
// ========================================

static void EnableAnsiConsole() {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (hOut && hOut != INVALID_HANDLE_VALUE && GetConsoleMode(hOut, &mode)) {
        SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }
    SetConsoleOutputCP(CP_UTF8);
}

// Narrow a wide string (module names etc.) for char streams
static std::string Narrow(const std::wstring& w) {
    if (w.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string out(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &out[0], len, nullptr, nullptr);
    return out;
}

// ========================================
// DUMP ROW MODEL
// ========================================
// One row = one offset. The same rows drive the console table,
// the offsets.txt file AND the FreshOffsets.h generator.

enum DumpSource {
    SRC_STATIC    = 0,  // hardcoded struct offsets (not scanned)
    SRC_AUTO      = 1,  // freshly found by the pattern scanner
    SRC_FALLBACK  = 2,  // scan failed, keeping old hardcoded value
    SRC_MISSING   = 3   // scan failed and value is 0 (never resolved)
};

struct DumpRow {
    std::string section;  // console/file section header
    std::string ns;       // namespace inside namespace offsets {} ("*" = root)
    std::string name;
    uintptr_t   value;
    int         source;
};

static std::vector<DumpRow> g_rows;

static void AddRow(const char* section, const char* ns, const char* name,
                   uintptr_t value, int source) {
    g_rows.push_back({ section, ns, name, value, source });
}

static std::string Hex(uintptr_t v) {
    std::ostringstream ss;
    ss << "0x" << std::uppercase << std::hex << std::setw(8) << std::setfill('0') << v;
    return ss.str();
}

// ========================================
// COLLECT ALL ROWS FROM THE OFFSETS NAMESPACE
// ========================================

static void CollectRows() {
    g_rows.clear();

    const char* S_BASE = "BASE POINTERS (module base + offset)";
    const char* S_FUNC = "FUNCTION OFFSETS (module base +)";
    const char* S_DATA = "DATA OFFSETS";
    const char* S_STATIC = "STRUCT OFFSETS";

    // ---- Pattern-scanned entries, in scan order ----
    for (const auto& r : OffsetScanner::scanResults) {
        const char* section = S_STATIC;
        if (r.group == "BASE POINTERS")    section = S_BASE;
        else if (r.group == "FUNCTION OFFSETS") section = S_FUNC;
        else if (r.group == "DATA OFFSETS")     section = S_DATA;

        int source = SRC_AUTO;
        if (!r.found) source = (r.value == 0) ? SRC_MISSING : SRC_FALLBACK;

        AddRow(section, "*", r.name.c_str(), r.value, source);
    }

    // ---- Static struct offsets ----
    AddRow(S_STATIC, "Replay",           "VehicleInterface", offsets::Replay::VehicleInterface, SRC_STATIC);
    AddRow(S_STATIC, "Replay",           "PedInterface",     offsets::Replay::PedInterface,     SRC_STATIC);
    AddRow(S_STATIC, "Replay",           "ObjectInterface",  offsets::Replay::ObjectInterface,  SRC_STATIC);

    AddRow(S_STATIC, "PedInterface",     "PedList",   offsets::PedInterface::PedList,   SRC_STATIC);
    AddRow(S_STATIC, "PedInterface",     "MaxPeds",   offsets::PedInterface::MaxPeds,   SRC_STATIC);
    AddRow(S_STATIC, "PedInterface",     "PedStride", offsets::PedInterface::PedStride, SRC_STATIC);

    AddRow(S_STATIC, "VehicleInterface", "VehicleList",   offsets::VehicleInterface::VehicleList,   SRC_STATIC);
    AddRow(S_STATIC, "VehicleInterface", "MaxVehicles",   offsets::VehicleInterface::MaxVehicles,   SRC_STATIC);
    AddRow(S_STATIC, "VehicleInterface", "VehicleStride", offsets::VehicleInterface::VehicleStride, SRC_STATIC);

    AddRow(S_STATIC, "ObjectInterface",  "ObjectList",  offsets::ObjectInterface::ObjectList,  SRC_STATIC);
    AddRow(S_STATIC, "ObjectInterface",  "MaxObjects",  offsets::ObjectInterface::MaxObjects,  SRC_STATIC);
    AddRow(S_STATIC, "ObjectInterface",  "ObjectStride",offsets::ObjectInterface::ObjectStride, SRC_STATIC);

    AddRow(S_STATIC, "Entity",           "EntityType", offsets::Entity::EntityType, SRC_STATIC);
    AddRow(S_STATIC, "Entity",           "Navigation", offsets::Entity::Navigation, SRC_STATIC);
    AddRow(S_STATIC, "Entity",           "Rotation",   offsets::Entity::Rotation,   SRC_STATIC);
    AddRow(S_STATIC, "Entity",           "Position",   offsets::Entity::Position,   SRC_STATIC);
    AddRow(S_STATIC, "Entity",           "Velocity",   offsets::Entity::Velocity,   SRC_STATIC);

    AddRow(S_STATIC, "Ped",              "BoneMatrix",         offsets::Ped::BoneMatrix,         SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "Invisible",          offsets::Ped::Invisible,          SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "PhysicsFlags",       offsets::Ped::PhysicsFlags,       SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "SpecialPhysicsFlags",offsets::Ped::SpecialPhysicsFlags,    SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "GodFlag",            offsets::Ped::GodFlag,            SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "Hostility",          offsets::Ped::Hostility,          SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "Health",             offsets::Ped::Health,             SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "MaxHealth",          offsets::Ped::MaxHealth,          SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "BoneList",           offsets::Ped::BoneList,           SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "BoneStride",         offsets::Ped::BoneStride,         SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "Ragdoll",            offsets::Ped::Ragdoll,            SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "Vehicle",            offsets::Ped::Vehicle,            SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "PlayerInfo",         offsets::Ped::PlayerInfo,         SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "WeaponManager",      offsets::Ped::WeaponManager,      SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "PedType",            offsets::Ped::PedType,            SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "TaskFlag",           offsets::Ped::TaskFlag,           SRC_STATIC);
    AddRow(S_STATIC, "Ped",              "Armor",              offsets::Ped::Armor,              SRC_STATIC);

    AddRow(S_STATIC, "Weapon",           "CurrentWeapon", offsets::Weapon::CurrentWeapon, SRC_STATIC);
    AddRow(S_STATIC, "Weapon",           "Range",         offsets::Weapon::Range,         SRC_STATIC);
    AddRow(S_STATIC, "Weapon",           "BulletSpeed",   offsets::Weapon::BulletSpeed,   SRC_STATIC);
    AddRow(S_STATIC, "Weapon",           "Recoil",        offsets::Weapon::Recoil,        SRC_STATIC);

    AddRow(S_STATIC, "PlayerInfo",       "Name",        offsets::PlayerInfo::Name,        SRC_STATIC);
    AddRow(S_STATIC, "PlayerInfo",       "SwimSpeed",   offsets::PlayerInfo::SwimSpeed,   SRC_STATIC);
    AddRow(S_STATIC, "PlayerInfo",       "RunSpeed",    offsets::PlayerInfo::RunSpeed,    SRC_STATIC);
    AddRow(S_STATIC, "PlayerInfo",       "FrameFlags",  offsets::PlayerInfo::FrameFlags,  SRC_STATIC);
    AddRow(S_STATIC, "PlayerInfo",       "WantedLevel", offsets::PlayerInfo::WantedLevel, SRC_STATIC);
    AddRow(S_STATIC, "PlayerInfo",       "Stamina",     offsets::PlayerInfo::Stamina,     SRC_STATIC);
    AddRow(S_STATIC, "PlayerInfo",       "MaxStamina",  offsets::PlayerInfo::MaxStamina,  SRC_STATIC);

    AddRow(S_STATIC, "Vehicle",          "Speed",        offsets::VehicleOff::Speed,        SRC_STATIC);
    AddRow(S_STATIC, "Vehicle",          "GodFlag",      offsets::VehicleOff::GodFlag,      SRC_STATIC);
    AddRow(S_STATIC, "Vehicle",          "Health",       offsets::VehicleOff::Health,       SRC_STATIC);
    AddRow(S_STATIC, "Vehicle",          "MaxHealth",    offsets::VehicleOff::MaxHealth,    SRC_STATIC);
    AddRow(S_STATIC, "Vehicle",          "EngineHealth", offsets::VehicleOff::EngineHealth, SRC_STATIC);
    AddRow(S_STATIC, "Vehicle",          "HandlingData", offsets::VehicleOff::HandlingData, SRC_STATIC);
    AddRow(S_STATIC, "Vehicle",          "Gravity",      offsets::VehicleOff::Gravity,      SRC_STATIC);

    AddRow(S_STATIC, "Object",           "ModelHash", offsets::ObjectOff::ModelHash, SRC_STATIC);

    AddRow(S_STATIC, "Camera",           "FOV",            offsets::CameraOff::FOV,            SRC_STATIC);
    AddRow(S_STATIC, "Camera",           "CameraPosition", offsets::CameraOff::CameraPosition, SRC_STATIC);
    AddRow(S_STATIC, "Camera",           "ViewAngle",      offsets::CameraOff::ViewAngle,      SRC_STATIC);
    AddRow(S_STATIC, "Camera",           "Position",       offsets::CameraOff::Position,       SRC_STATIC);
    AddRow(S_STATIC, "Camera",           "ForwardVec",     offsets::CameraOff::ForwardVec,     SRC_STATIC);

    AddRow(S_STATIC, "ViewMatrix",       "Matrix", offsets::ViewMatrix::Matrix, SRC_STATIC);

    AddRow(S_STATIC, "Blip",             "BlipEntry", offsets::Blip::BlipEntry, SRC_STATIC);
    AddRow(S_STATIC, "Blip",             "BlipStride", offsets::Blip::BlipStride, SRC_STATIC);
    AddRow(S_STATIC, "Blip",             "X",    offsets::Blip::X,    SRC_STATIC);
    AddRow(S_STATIC, "Blip",             "Y",    offsets::Blip::Y,    SRC_STATIC);
    AddRow(S_STATIC, "Blip",             "Z",    offsets::Blip::Z,    SRC_STATIC);
    AddRow(S_STATIC, "Blip",             "Icon", offsets::Blip::Icon, SRC_STATIC);
    AddRow(S_STATIC, "Blip",             "Color",offsets::Blip::Color,      SRC_STATIC);

    AddRow(S_STATIC, "Navigation",       "Right",   offsets::Navigation::Right,   SRC_STATIC);
    AddRow(S_STATIC, "Navigation",       "Forward", offsets::Navigation::Forward, SRC_STATIC);
    AddRow(S_STATIC, "Navigation",       "Up",      offsets::Navigation::Up,      SRC_STATIC);
    AddRow(S_STATIC, "Navigation",       "Heading", offsets::Navigation::Heading, SRC_STATIC);
    AddRow(S_STATIC, "Navigation",       "Position",offsets::Navigation::Position,  SRC_STATIC);

    AddRow(S_STATIC, "CitizenNames",     "NamesArray", offsets::CitizenNames::NamesArray, SRC_STATIC);
    AddRow(S_STATIC, "CitizenNames",     "NamesCount", offsets::CitizenNames::NamesCount, SRC_STATIC);
}

// ========================================
// SOURCE TAGS
// ========================================

static const char* SourceTag(int source) {
    switch (source) {
        case SRC_AUTO:     return "[AUTO]";
        case SRC_FALLBACK: return "[FALLBACK]";
        case SRC_MISSING:  return "[NOT FOUND]";
        default:           return "[static]";
    }
}

static const char* SourceColor(int source) {
    switch (source) {
        case SRC_AUTO:     return GREEN;
        case SRC_FALLBACK: return YELLOW;
        case SRC_MISSING:  return RED;
        default:           return DIM;
    }
}

static const char* SourceComment(int source) {
    switch (source) {
        case SRC_AUTO:     return "// [AUTO-SCANNED]";
        case SRC_FALLBACK: return "// [AUTO-SCAN FAILED - KEEPING OLD VALUE]";
        case SRC_MISSING:  return "// [AUTO-SCAN FAILED - NOT RESOLVED]";
        default:           return "// [STATIC]";
    }
}

// ========================================
// CITIZEN PLAYER NAMES (citizen-playernames-five.dll)
// ========================================
// Reads the server player name list from the citizen-playernames-five.dll
// module (names are pushed from the server via Citizen RPC).
//
// Layout (relative to the DLL base, offsets in memory):
//   base + NamesArray      -> ptr to names array
//   namesArray + 0x8       -> ptr to list head
//   node + 0x10            -> int32 net id
//   node + 0x18            -> name string (null-terminated)
//   node + 0x8             -> ptr to next node

namespace PlayerNamesDump {

    inline const wchar_t* DLL_NAME = L"citizen-playernames-five.dll";
    inline constexpr int MAX_ENTRIES = 512;
    inline constexpr int MAX_NAME_LEN = 256;

    struct Entry {
        int netId = 0;
        std::string name;
    };

    inline std::string ReadCString(uintptr_t address) {
        std::string result;
        result.reserve(64);
        char ch = 0;
        for (int i = 0; i < MAX_NAME_LEN; i++) {
            Coms->ReadBuffer(address + i, &ch, 1);
            if (ch == 0) break;
            result += ch;
        }
        return result;
    }

    inline std::vector<Entry> Walk(uintptr_t dllBase) {
        std::vector<Entry> out;
        if (dllBase == 0) return out;

        uintptr_t arr = Coms->ReadMemory<uintptr_t>(dllBase + offsets::CitizenNames::NamesArray);
        if (arr == 0) return out;

        int sz = Coms->ReadMemory<int>(dllBase + offsets::CitizenNames::NamesCount);
        if (sz <= 0 || sz > MAX_ENTRIES) sz = 128;   // sanity clamp (5,364,870,912-like garbage reads happen)

        uintptr_t node = Coms->ReadMemory<uintptr_t>(arr + 0x8);
        for (int i = 0; i < sz && node != 0; i++) {
            int netId = Coms->ReadMemory<int>(node + 0x10);
            std::string name = ReadCString(node + 0x18);
            if (netId > 0 && !name.empty()) {
                out.push_back({ netId, name });
            }
            node = Coms->ReadMemory<uintptr_t>(node + 0x8);
        }
        return out;
    }
}

// ========================================
// CONSOLE TABLE
// ========================================

static void PrintDump() {
    // Longest name for column alignment
    size_t maxLen = 0;
    for (const auto& row : g_rows)
        maxLen = (std::max)(maxLen, row.name.size());

    std::string currentSection;
    for (const auto& row : g_rows) {
        if (row.section != currentSection) {
            currentSection = row.section;
            std::cout << "\n" << BRIGHT_CYAN << " == " << currentSection << " ==\n" << RESET;
        }

        std::cout << "  " << std::left << std::setw((int)maxLen + 1) << row.name
                  << " = " << Hex(row.value) << "   "
                  << SourceColor(row.source) << SourceTag(row.source) << RESET << "\n";
    }

    int found = 0, failed = 0;
    for (const auto& r : OffsetScanner::scanResults) {
        if (r.found) found++; else failed++;
    }

    std::cout << "\n" << BRIGHT_GREEN << "[+] Patterns found: " << found << "/"
              << (found + failed) << RESET
              << (failed > 0 ? YELLOW " ( " + std::to_string(failed) + " failed - check output above )" RESET : " ( all matched )")
              << "\n";
}

// ========================================
// offsets.txt
// ========================================

static void WriteOffsetsTxt(const std::wstring& path, uintptr_t namesDllBase,
                            const std::vector<PlayerNamesDump::Entry>& nameEntries) {
    std::ofstream out(path.c_str());
    if (!out.is_open()) {
        std::wcout << RED << L"[!] Could not write " << path << L"\n" << RESET;
        return;
    }

    size_t maxLen = 0;
    for (const auto& row : g_rows)
        maxLen = (std::max)(maxLen, row.name.size());

    out << "==========================================================================\n";
    out << "  " << GameConfig::TOOL_NAME << " v" << GameConfig::VERSION << "\n";
    out << "==========================================================================\n";

    std::string moduleName = Coms->GetModuleName().empty()
        ? Narrow(GameConfig::GAME_PROCESS_NAME)
        : Narrow(Coms->GetModuleName());
    out << "Game module  : " << moduleName << "\n";
    out << "Module base  : " << Hex(Coms->GetBase()) << "\n";
    out << "Target       : " << Narrow(GameConfig::GAME_PROCESS_NAME) << "\n";

    SYSTEMTIME st;
    GetLocalTime(&st);
    char dateBuf[64];
    snprintf(dateBuf, sizeof(dateBuf), "%04d-%02d-%02d %02d:%02d:%02d",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    out << "Dump date    : " << dateBuf << "\n";

    int found = 0, failed = 0;
    for (const auto& r : OffsetScanner::scanResults) {
        if (r.found) found++; else failed++;
    }
    out << "Patterns     : " << found + failed << " total, " << found << " found, " << failed << " failed\n";
    out << "==========================================================================\n\n";

    std::string current = "";
    for (const auto& row : g_rows) {
        if (row.section != current) {
            current = row.section;
            out << "== " << current << " ==\n";
        }

        out << "  " << std::left << std::setw((int)maxLen + 1) << row.name
            << "= " << Hex(row.value) << "   " << SourceTag(row.source) << "\n";
    }

    // ---- Live player name dump ----
    out << "\n== CITIZEN PLAYER NAMES (citizen-playernames-five.dll) ==\n";
    if (namesDllBase != 0) {
        out << "  DLL base   : " << Hex(namesDllBase) << "\n";
    } else {
        out << "  DLL base   : (not loaded - join a server in-game, then re-run)\n";
    }
    out << "  Cache size : " << nameEntries.size() << "\n";
    if (!nameEntries.empty()) {
        out << "\n  [NET ID]  Name\n";
        for (const auto& e : nameEntries) {
            out << "  [" << std::setw(7) << std::right << e.netId << "]  " << e.name << "\n";
        }
    }

    out.close();
    std::wcout << GREEN << "[+] Wrote " << path << L"\n" << RESET;
}

// ========================================
// FreshOffsets.h (drop-in MemoryOffsets.h replacement)
// ========================================

static void WriteFreshHeader(const std::wstring& path) {
    std::ofstream out(path.c_str());
    if (!out.is_open()) {
        std::wcout << RED << L"[!] Could not write " << path << L"\n" << RESET;
        return;
    }

    SYSTEMTIME st;
    GetLocalTime(&st);

    out << "#pragma once\n";
    out << "#include <cstdint>\n\n";
    out << "/*\n";
    out << " * ========================================\n";
    out << " *  FreshOffsets.h - AUTO-GENERATED BY " << GameConfig::TOOL_NAME << "\n";
    out << " * ========================================\n";
    out << " *\n";
    out << " *  Generated : " << st.wYear << "-" << st.wMonth << "-" << st.wDay
        << " " << st.wHour << ":" << st.wMinute << ":" << st.wSecond << "\n";
    out << " *  Target    : "
        << (Coms->GetModuleName().empty() ? Narrow(GameConfig::GAME_PROCESS_NAME) : Narrow(Coms->GetModuleName()))
        << "\n";
    out << " *  Module    : " << Hex(Coms->GetBase()) << "\n";
    out << " *\n";
    out << " *  Copy this file over Src/Game/Offsets/MemoryOffsets.h after a\n";
    out << " *  FiveM update to refresh all offsets (values are inline, so it\n";
    out << " *  doubles as the fallback set for a future scan).\n";
    out << " */\n\n";
    out << "namespace offsets {\n";

    // ---- Emit rows, opening/closing nested namespaces as they change ----
    std::string currentSection = "";
    std::string openNs = "";   // "*" = currently at root level inside offsets
    for (size_t i = 0; i < g_rows.size(); i++) {
        const auto& row = g_rows[i];

        if (row.ns != openNs) {
            if (openNs != "" && openNs != "*") out << "    }\n";
            if (row.ns != "*") {
                out << "\n    // ========================================\n";
                out << "    // " << row.section << "\n";
                out << "    // ========================================\n";
                out << "    namespace " << row.ns << " {\n";
            }
            openNs = row.ns;
        }

        // Section comment only at root level (nested blocks already have a header)
        if (row.ns == "*" && row.section != currentSection) {
            currentSection = row.section;
            out << "\n    // ---- " << row.section << " ----\n";
        }

        std::string indent = (row.ns == "*") ? "    " : "        ";
        out << indent << "inline uintptr_t " << row.name
            << " = " << Hex(row.value) << ";   " << SourceComment(row.source) << "\n";
    }
    if (openNs != "" && openNs != "*") out << "    }\n";

    // ---- Blip constants ----
    out << "\n    // ========================================\n";
    out << "    // Blip constants\n";
    out << "    // ========================================\n";
    out << "    namespace Blip {\n";
    out << "        inline constexpr int WAYPOINT_ICON = " << offsets::Blip::WAYPOINT_ICON << ";\n";
    out << "        inline constexpr int MAX_BLIPS    = " << offsets::Blip::MAX_BLIPS << ";\n";
    out << "    }\n";
    out << "}\n";

    out.close();
    std::wcout << GREEN << "[+] Wrote " << path << L"\n" << RESET;
}

// ========================================
// MAIN
// ========================================

int main() {
    SetConsoleTitleW(L"FiveM Offset Dumper");
    EnableAnsiConsole();

    std::cout << BRIGHT_CYAN
              << "========================================\n"
              << "  " << GameConfig::TOOL_NAME << " v" << GameConfig::VERSION << "\n"
              << "  FiveM offset scanner + dumper\n"
              << "========================================\n\n"
              << RESET;

    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hConsole && hConsole != INVALID_HANDLE_VALUE) {
        CONSOLE_CURSOR_INFO ci = { 100, TRUE };
        SetConsoleCursorInfo(hConsole, &ci);
    }

    // ========================================
    // STEP 1: Attach to the FiveM game process
    // ========================================
    std::wcout << L"[*] Searching for " << GameConfig::GAME_PROCESS_NAME << L"...\n";
    std::wcout << L"[*] Make sure FiveM is running and you're in-game!\n";
    std::wcout << L"[*] Trying to connect every 2 seconds...\n\n";

    int attempts = 0;
    while (!Coms->Connect(GameConfig::GAME_PROCESS_NAME)) {
        attempts++;
        if (attempts % 5 == 0) {
            std::wcout << L"[!] Still searching... (attempt " << attempts << L")\n";
            std::wcout << L"[!] Make sure 'FiveM_GTAProcess.exe' is running in Task Manager\n\n";
        }
        std::this_thread::sleep_for(std::chrono::seconds(2));
    }

    std::wcout << L"[+] Connected to " << GameConfig::GAME_PROCESS_NAME << L"!\n";
    std::wcout << L"[+] Game module: " << Coms->GetModuleName() << L"\n";
    std::wcout << L"[+] Module base: 0x" << std::hex << Coms->GetBase() << std::dec << "\n\n";

    // ========================================
    // STEP 2: Pattern scan for dynamic offsets
    // ========================================
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, Coms->GetPID());
    if (!hProcess) {
        std::cout << RED << "[!] Failed to open process " << Coms->GetPID()
                  << " (run as Administrator?)\n" << RESET;
        std::cout << "[*] Press ENTER to exit...";
        std::cin.get();
        return 1;
    }

    std::cout << "[*] Scanning for offsets...\n\n";
    bool scanOk = OffsetScanner::ScanAndUpdateOffsets(hProcess, Coms->GetBase());
    CloseHandle(hProcess);

    std::cout << (scanOk ? GREEN : YELLOW)
              << (scanOk ? "\n[+] Scan complete (critical offsets resolved)\n" :
                           "\n[!] Scan finished but critical offsets were NOT resolved - offsets likely outdated\n")
              << RESET << "\n";

    // ========================================
    // STEP 3: Build dump model
    // ========================================
    CollectRows();
    PrintDump();

    // ========================================
    // STEP 4: Player names DLL (citizen-playernames-five.dll)
    // ========================================
    std::wcout << L"\n[*] Resolving " << PlayerNamesDump::DLL_NAME << L"...\n";
    uintptr_t namesDllBase = Coms->FindModuleBase(PlayerNamesDump::DLL_NAME);
    if (namesDllBase != 0) {
        std::wcout << GREEN << L"[+] Names DLL base: 0x" << std::hex << namesDllBase
                   << std::dec << L"\n" << RESET;
    } else {
        std::cout << YELLOW << "[!] Names DLL not loaded - this only exists while you're "
                  << "in a server (in-game)\n" << RESET;
    }

    std::vector<PlayerNamesDump::Entry> nameEntries =
        (namesDllBase != 0) ? PlayerNamesDump::Walk(namesDllBase) : std::vector<PlayerNamesDump::Entry>{};

    if (!nameEntries.empty()) {
        std::cout << "\n" << BRIGHT_CYAN << "== CITIZEN PLAYER NAMES (live) ==\n" << RESET;
        std::cout << "  " << std::left << std::setw(9) << "[NET ID]" << " Name\n";
        int shown = 0;
        for (const auto& e : nameEntries) {
            if (shown++ >= 100) break;
            std::cout << "  " << std::left << std::setw(9) << e.netId << " " << e.name << "\n";
        }
        if (nameEntries.size() > 100) {
            std::cout << DIM << "  ... " << (nameEntries.size() - 100)
                      << " more (full list in offsets.txt)\n" << RESET;
        }
        std::cout << GREEN << "[+] Dumped " << nameEntries.size() << " player names\n" << RESET;
    } else {
        std::cout << DIM << "[.] No player names cached yet (names appear after joining a server)\n" << RESET;
    }

    // ========================================
    // STEP 5: Write output files (next to the exe)
    // ========================================
    wchar_t exePath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    std::wstring exeDir(exePath);
    size_t slash = exeDir.find_last_of(L"\\/");
    if (slash != std::wstring::npos) exeDir = exeDir.substr(0, slash);

    std::wstring txtPath = exeDir + L"\\offsets.txt";
    std::wstring hPath   = exeDir + L"\\FreshOffsets.h";

    std::cout << "\n[*] Writing output files...\n";
    WriteOffsetsTxt(txtPath, namesDllBase, nameEntries);
    WriteFreshHeader(hPath);

    std::cout << BRIGHT_GREEN << "\n[+] Done. Copy FreshOffsets.h over "
              << "Src/Game/Offsets/MemoryOffsets.h\n" << RESET;

    std::cout << "\n[*] Press ENTER to exit...";
    std::cin.get();
    return 0;
}