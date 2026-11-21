#pragma once
#include <windows.h>
#include <vector>
#include <string>
#include <sstream>
#include <cstdint>
#include <iostream>
#include "MemoryOffsets.h"

/*
 * ========================================
 * OFFSET SCANNER - FiveM
 * ========================================
 *
 * Dynamically scans for game offsets on startup using pattern matching.
 * Based on fivem-offset-dumper by @const.
 *
 */

namespace OffsetScanner {

    struct WildcardByte {
        bool is_wildcard;
        uint8_t value;
        WildcardByte() : is_wildcard(true), value(0) {}
        WildcardByte(uint8_t v) : is_wildcard(false), value(v) {}
    };

    struct PatternInfo {
        const char* name;
        const char* group;          // "BASE POINTERS" / "FUNCTION OFFSETS" / "DATA OFFSETS"
        const char* signature;
        const char* signature_alt;     // Alternate signature (nullable)
        bool should_dereference;
        bool is_rip_relative;
        uintptr_t* offset_ptr;
    };

    // ========================================
    // SCAN RESULTS (consumed by the dumper UI)
    // ========================================

    struct ScanResult {
        std::string name;
        std::string group;
        bool found;              // pattern matched in game memory
        uintptr_t value;         // offset value stored after the scan
    };

    inline std::vector<ScanResult> scanResults;

    // ========================================
    // PATTERN MATCHING
    // ========================================

    inline std::vector<WildcardByte> BuildSignature(const std::string& input) {
        std::vector<WildcardByte> sig;
        std::istringstream parser(input);
        std::string part;
        while (parser >> part) {
            if (part == "?" || part == "??") {
                sig.emplace_back();
            } else {
                sig.emplace_back(static_cast<uint8_t>(std::stoi(part, nullptr, 16)));
            }
        }
        return sig;
    }

    inline uintptr_t FindInRegion(HANDLE proc, const MEMORY_BASIC_INFORMATION& region, const std::vector<WildcardByte>& sig) {
        if (sig.empty()) return 0;

        std::vector<uint8_t> data(region.RegionSize);
        SIZE_T read_count = 0;

        if (!ReadProcessMemory(proc, region.BaseAddress, data.data(), region.RegionSize, &read_count) || read_count == 0)
            return 0;

        const size_t sig_len = sig.size();
        const size_t max_offset = read_count - sig_len;

        for (size_t pos = 0; pos <= max_offset; ++pos) {
            bool matched = true;
            for (size_t i = 0; i < sig_len; ++i) {
                if (!sig[i].is_wildcard && sig[i].value != data[pos + i]) {
                    matched = false;
                    break;
                }
            }
            if (matched) return reinterpret_cast<uintptr_t>(region.BaseAddress) + pos;
        }

        return 0;
    }

    inline uintptr_t PatternScan(HANDLE process_handle, uintptr_t base_address, const std::string& pattern) {
        if (!process_handle || pattern.empty()) return 0;

        auto signature = BuildSignature(pattern);
        if (signature.empty()) return 0;

        MEMORY_BASIC_INFORMATION info = {};
        uintptr_t cursor = base_address;

        while (VirtualQueryEx(process_handle, reinterpret_cast<LPCVOID>(cursor), &info, sizeof(info))) {
            if (info.State == MEM_COMMIT && (info.Protect & PAGE_GUARD) == 0 && info.RegionSize > 0) {
                uintptr_t result = FindInRegion(process_handle, info, signature);
                if (result != 0) return result;
            }
            cursor = reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
        }

        return 0;
    }

    inline uintptr_t GetRipRelativeAddress(HANDLE process_handle, uintptr_t instruction_address) {
        if (!process_handle || !instruction_address) return 0;

        int32_t offset = 0;
        SIZE_T bytes_read = 0;

        if (!ReadProcessMemory(process_handle, reinterpret_cast<LPCVOID>(instruction_address + 3), &offset, sizeof(offset), &bytes_read) ||
            bytes_read != sizeof(offset))
            return 0;

        return instruction_address + 7 + offset;
    }

    inline uintptr_t DereferencePointer(HANDLE process_handle, uintptr_t address) {
        if (!process_handle || !address) return 0;

        uintptr_t target = 0;
        SIZE_T bytes_read = 0;

        if (!ReadProcessMemory(process_handle, reinterpret_cast<LPCVOID>(address), &target, sizeof(target), &bytes_read) ||
            bytes_read != sizeof(target))
            return 0;

        return target;
    }

    // ========================================
    // OFFSET SCANNING
    // ========================================

    inline bool ScanAndUpdateOffsets(HANDLE process_handle, uintptr_t base_address) {
        std::cout << "[*] Scanning for FiveM offsets...\n";

        scanResults.clear();

        // Define all patterns (from fivem-offset-dumper + newpatterns.txt)
        // NOTE: Duplicate entries already in existing list (World, ViewPort, Camera/CamGameplayDirector,
        // ReplayInterface, BlipList, Bullet/BulletInstance, AimCPed/Triggerbot) are kept only once above.
        PatternInfo patterns[] = {
            // ---- Existing patterns (unchanged) ----
            {"World", "BASE POINTERS", "48 8B 05 ? ? ? ? 33 D2 48 8B 40 08 8A CA 48 85 C0 74 16 48 8B", nullptr, true, true, &offsets::World},
            {"ReplayInterface", "BASE POINTERS", "48 8D 0D ? ? ? ? 48 ? ? E8 ? ? ? ? 48 8D 0D ? ? ? ? 8A D8 E8 ? ? ? ? 84 DB 75 13 48 8D 0D ? ? ? ? 48 8B D7 E8 ? ? ? ? 84 C0 74 BC 8B 8F", nullptr, false, true, &offsets::ReplayInterface},
            {"Viewport", "BASE POINTERS", "48 8B 15 ? ? ? ? 48 8D 2D ? ? ? ? 48 8B CD", nullptr, true, true, &offsets::Viewport},
            {"BlipList", "BASE POINTERS", "4C 8D 05 ? ? ? ? 0F B7 C1", nullptr, false, true, &offsets::BlipList},
            {"Camera", "BASE POINTERS", "4C 8B 35 ? ? ? ? 33 FF 32 DB", nullptr, true, true, &offsets::Camera},
            {"Bullet", "BASE POINTERS", "F3 41 0F 10 19 F3 41 0F 10 41 04", nullptr, true, true, &offsets::Bullet},
            {"AimCPed", "BASE POINTERS", "48 8D 0D ? ? ? ? E8 ? ? ? ? 48 8B 0D ? ? ? ? 48 85 C9 74 05 E8 ? ? ? ? 8A CB", nullptr, true, true, &offsets::AimCPed},
            {"SetPedIntoVehicle", "BASE POINTERS", "48 8B C4 44 89 48 ? 44 89 40 ? 48 89 50 ? 48 89 48 ? 55 53 56 57 41 54 41 55 41 56 41 57 48 8D A8 ? ? ? ? 48 81 EC ? ? ? ? 83 BA", nullptr, true, true, &offsets::SetPedIntoVehicle},
            {"CSkySettings", "BASE POINTERS", "48 8D 0D ? ? ? ? E8 ? ? ? ? 83 25 ? ? ? ? 00 48 8D 0D ? ? ? ? F3", nullptr, true, true, &offsets::CSkySettings},

            // ---- NEW: RIP-relative data pointers ----
            {"SwapChain", "BASE POINTERS", "48 8B 0D ? ? ? ? 48 8B 01 44 8D 43 01 33 D2 FF 50 40 8B C8", nullptr, true, true, &offsets::SwapChain},
            {"Room", "BASE POINTERS", "48 8B 05 ? ? ? ? 38 98 ? ? ? ? 8A C3", nullptr, true, true, &offsets::Room},

            // ---- NEW: Function addresses (non-RIP-relative) ----
            {"PointerToHandle", "FUNCTION OFFSETS", "48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC 20 8B 15 ? ? ? ? 48 8B F9 48 83 C1 10 33 DB", nullptr, false, false, &offsets::PointerToHandle},
            {"BoneMask", "FUNCTION OFFSETS", "48 89 5C 24 ?? 48 89 6C 24 ?? 48 89 74 24 ?? 57 48 83 EC 60 48 8B 01 41 8B E8 48 8B F2 48 8B F9 33 DB", nullptr, false, false, &offsets::BoneMask},
            {"GetGameplayCamRot", "FUNCTION OFFSETS", "? ? ? ? 8B DA 48 8B F9 E8 ? ? ? ? 48 8D 4C 24 ? 48 8D 90", "48 89 5C 24 08 57 48 83 EC 30 8B DA 48 8B F9 E8 ? ? ? ?", false, false, &offsets::GetGameplayCamRot},
            {"GetFinalRenderedCamRot", "FUNCTION OFFSETS", "48 89 5C 24 08 57 48 83 EC 30 8B DA 48 8B F9 E8 ? ? ? ? 48 8D 4C 24 20 44 8B C3 48 8B D0", nullptr, false, false, &offsets::GetFinalRenderedCamRot},
            {"GetGameplayCamCoord", "FUNCTION OFFSETS", "40 53 48 83 EC ?? 48 8B D9 E8 ?? ?? ?? ?? 8B 90", "48 89 5C 24 F8 48 8D 64 24 F8 48 83 EC 60", false, false, &offsets::GetGameplayCamCoord},
            {"AttachEntityToEntity", "FUNCTION OFFSETS", "48 8B C4 48 89 58 ? 48 89 68 ? 48 89 70 ? 57 41 54 41 55 41 56 41 57 48 83 EC ? 0F 29 70 ?", nullptr, false, false, &offsets::AttachEntityToEntity},
            {"HasEntityClearLosToEntity", "FUNCTION OFFSETS", "57 48 83 EC 60 48 8B 01 41 8B E8 48 8B F2 48 8B F9 33 DB", "48 8B C4 48 89 58 ? 48 89 70 ? 48 89 78 ? 4C 89 70 ? 55 48 8D A8 ? ? ? ?", false, false, &offsets::HasEntityClearLosToEntity},
            {"SetCurrentPedWeapon", "FUNCTION OFFSETS", "48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC ? 41 8A F0 8B FA E8 ? ? ? ? 48 8B D8", nullptr, false, false, &offsets::SetCurrentPedWeapon},
            {"CreateVehicle", "FUNCTION OFFSETS", "48 89 5C 24 ? 55 56 57 41 54 41 55 41 56 41 57 48 8B EC 48 83 EC 50", nullptr, false, false, &offsets::CreateVehicle},

            // ---- NEW: Data offset patterns (non-RIP-relative) ----
            {"PlayerInfo", "DATA OFFSETS", "48 8B 80 ? ? ? ? 48 85 C0 74 ? 39 90", nullptr, false, false, &offsets::PlayerInfoData},
            {"Handling", "DATA OFFSETS", "48 8B 83 ? ? ? ? 8B D5 48 89 44 24 ? 4C 89 74 24", nullptr, false, false, &offsets::Handling},
            {"Recoil", "DATA OFFSETS", "F3 0F 10 B0 ? ? ? ? 49 8B 87", nullptr, false, false, &offsets::Recoil},
            {"NoSpread", "DATA OFFSETS", "F3 41 0F 10 B0 ? ? ? ? 48 8B CA", nullptr, false, false, &offsets::NoSpread},
            {"WeaponManager", "DATA OFFSETS", "48 8B 88 ? ? ? ? 48 83 79 ? ? 74 ? 45 33 C9", "0F 84 ? ? ? ? 48 8B 8F ? ? ? ? E8 ? ? ? ? 48 8B F0", false, false, &offsets::WeaponManager},
            {"EntityType", "DATA OFFSETS", "8B 82 ? ? ? ? C1 E0 ? C1 F8 ? 41 2B C4", nullptr, false, false, &offsets::EntityType},
            {"Health", "DATA OFFSETS", "48 8B 82 ? ? ? ? F3 0F 10 83 ? ? ? ?", nullptr, false, false, &offsets::Health},
            {"WeaponDamageModifier", "DATA OFFSETS", "F3 0F 10 88 ? ? ? ? EB ? 41 0F 28 CA", nullptr, false, false, &offsets::WeaponDamageModifier},
            {"WeaponDefenseModifier", "DATA OFFSETS", "F3 0F 11 80 ? ? ? ? F3 0F 10 87 ? ? ? ? 48", nullptr, false, false, &offsets::WeaponDefenseModifier},
            {"WeaponDefenseModifier2", "DATA OFFSETS", "F3 0F 11 ? ? ? ? ? 8A 87 ? ? ? ? C0 E0", nullptr, false, false, &offsets::WeaponDefenseModifier2},
            {"VehicleDamageModifier", "DATA OFFSETS", "74 ? 48 8B 80 ? ? ? ? F3 44 0F 59 88", nullptr, false, false, &offsets::VehicleDamageModifier},
            {"VehicleDefenseModifier", "DATA OFFSETS", "F6 C1 ? 75 ? 48 8B 83 ? ? ? ? 48 8B 4E", nullptr, false, false, &offsets::VehicleDefenseModifier},
            {"MeleeWeaponDamageModifier", "DATA OFFSETS", "48 8B 85 ? ? ? ? 0F 2F CE 77 ? 0F 28 CE 49", nullptr, false, false, &offsets::MeleeWeaponDamageModifier},
            {"MeleeWeaponDefenseModifier", "DATA OFFSETS", "45 84 ? ? 74 ? 48 8B 83", nullptr, false, false, &offsets::MeleeWeaponDefenseModifier},
            {"PlayerStamina", "DATA OFFSETS", "F3 0F 58 F2 0F 2F F0 F3 0F", nullptr, false, false, &offsets::PlayerStamina},
        };

        int found_count = 0;
        int total_patterns = sizeof(patterns) / sizeof(PatternInfo);

        for (auto& pattern : patterns) {
            std::cout << "[*] Scanning for " << pattern.name << "...\r";

            uintptr_t instruction_address = PatternScan(process_handle, base_address, pattern.signature);

            // Try alternate signature if primary fails
            if (!instruction_address && pattern.signature_alt != nullptr) {
                instruction_address = PatternScan(process_handle, base_address, pattern.signature_alt);
            }

            if (!instruction_address) {
                std::cout << "[\033[91m!\033[0m] " << pattern.name << ": pattern not found (using fallback)\n";
                scanResults.push_back({ pattern.name, pattern.group, false, *pattern.offset_ptr });
                continue;
            }

            uintptr_t offset_fix;
            if (pattern.is_rip_relative) {
                uintptr_t resolved_address = GetRipRelativeAddress(process_handle, instruction_address);
                offset_fix = resolved_address - base_address;
            } else {
                offset_fix = instruction_address - base_address;
            }

            // Update the offset variable
            *pattern.offset_ptr = offset_fix;

            scanResults.push_back({ pattern.name, pattern.group, true, offset_fix });

            std::cout << "[\033[92m+\033[0m] " << pattern.name << ": 0x" << std::hex << offset_fix << std::dec << "\n";
            found_count++;
        }

        std::cout << "\n[\033[92m+\033[0m] Found " << found_count << "/" << total_patterns << " offsets\n\n";

        // Return true if we found at least the critical offsets (World and ReplayInterface)
        return (found_count >= 2);
    }
}
