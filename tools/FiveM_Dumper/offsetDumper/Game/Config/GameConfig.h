#pragma once

/*
 * ========================================
 * DUMPER CONFIGURATION - FiveM (GTA V)
 * ========================================
 *
 * Configuration for the FiveM external offset dumper.
 * FiveM runs GTA V in a modified process (FiveM_GTAProcess.exe).
 *
 */

namespace GameConfig {

    // ========================================
    // TARGET PROCESS CONFIGURATION
    // ========================================

    inline const wchar_t* GAME_PROCESS_NAME = L"FiveM_GTAProcess.exe";
    inline const wchar_t* GAME_MODULE_NAME  = nullptr;  // Uses main executable module


    // ========================================
    // BRANDING / METADATA
    // ========================================

    inline const char* TOOL_NAME  = "AlterAra FiveM Offset Dumper";
    inline const char* VERSION    = "1.0.0";

}