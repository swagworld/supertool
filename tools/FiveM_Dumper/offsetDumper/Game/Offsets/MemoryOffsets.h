#pragma once
#include <cstdint>

/*
 * ========================================
 * MEMORY OFFSETS - FiveM (GTA V / RAGE Engine)
 * ========================================
 *
 * Offsets sourced from FiveM offset dumper (@const).
 * These offsets are relative to the FiveM_GTAProcess.exe module base.
 *
 * FiveM updates can change these offsets. Use the offset dumper
 * to get fresh values if features stop working after an update.
 *
 */

namespace offsets {

    // ========================================
    // BASE POINTERS (from module base)
    // ========================================
    // These come directly from the FiveM offset dumper

    inline uintptr_t World              = 0x25b14b0;     // CPed* local player pointer
    inline uintptr_t ReplayInterface    = 0x1fbd4f0;     // CReplayInterface* (entity lists)
    inline uintptr_t Viewport           = 0x201dba0;     // Viewport (view matrix)
    inline uintptr_t BlipList           = 0x2023400;     // Blip list base
    inline uintptr_t Camera             = 0x201ed50;     // Camera data

    // Scanned at startup but not currently used by any feature:
    inline uintptr_t Bullet             = 0x42f4bf77;    // Bullet/projectile data   [UNUSED]
    inline uintptr_t AimCPed            = 0x202c8d0;     // CPed* currently aimed at [UNUSED]
    inline uintptr_t SetPedIntoVehicle  = 0x20c4c7d3;    // Function address         [UNUSED]
    inline uintptr_t CSkySettings       = 0x2721250;     // Sky/weather settings     [UNUSED]
    // ========================================
    // NEW PATTERNS (from newpatterns.txt)
    // ========================================

    // RIP-relative data pointers (resolved via GetRipRelativeAddress)
    inline uintptr_t SwapChain          = 0x0;           // DXGI SwapChain pointer
    inline uintptr_t Room               = 0x0;           // Room/zone data

    // Function addresses (non-RIP-relative, resolved as instruction_address - base)
    inline uintptr_t PointerToHandle    = 0x0;           // [FUNCTION] ptr-to-handle conversion
    inline uintptr_t BoneMask           = 0x0;           // [FUNCTION] bone mask getter
    inline uintptr_t GetGameplayCamRot  = 0x0;           // [FUNCTION] gameplay camera rotation
    inline uintptr_t GetFinalRenderedCamRot = 0x0;       // [FUNCTION] final rendered camera rot
    inline uintptr_t GetGameplayCamCoord = 0x0;          // [FUNCTION] gameplay camera coords
    inline uintptr_t AttachEntityToEntity = 0x0;         // [FUNCTION] attach entity to entity
    inline uintptr_t HasEntityClearLosToEntity = 0x0;    // [FUNCTION] line-of-sight check
    inline uintptr_t SetCurrentPedWeapon = 0x0;          // [FUNCTION] set ped weapon
    inline uintptr_t CreateVehicle      = 0x0;           // [FUNCTION] create vehicle
    // Data offsets
    inline uintptr_t PlayerInfoData     = 0x0;           // Player info data offset
    inline uintptr_t Handling           = 0x0;           // Vehicle handling data offset
    inline uintptr_t Recoil             = 0x0;           // Recoil data offset
    inline uintptr_t NoSpread           = 0x0;           // No spread data offset
    inline uintptr_t WeaponManager      = 0x0;           // Weapon manager pointer
    inline uintptr_t EntityType         = 0x0;           // Entity type offset
    inline uintptr_t Health             = 0x0;           // Health data offset
    inline uintptr_t WeaponDamageModifier   = 0x0;       // Weapon damage modifier
    inline uintptr_t WeaponDefenseModifier  = 0x0;       // Weapon defense modifier
    inline uintptr_t WeaponDefenseModifier2 = 0x0;       // Weapon defense modifier (alt)
    inline uintptr_t VehicleDamageModifier   = 0x0;      // Vehicle damage modifier
    inline uintptr_t VehicleDefenseModifier  = 0x0;      // Vehicle defense modifier
    inline uintptr_t MeleeWeaponDamageModifier   = 0x0;  // Melee damage modifier
    inline uintptr_t MeleeWeaponDefenseModifier  = 0x0;  // Melee defense modifier
    inline uintptr_t PlayerStamina      = 0x0;           // Player stamina data


    // ========================================
    // CReplayInterface OFFSETS
    // ========================================
    // CReplayInterface contains pointers to entity sub-interfaces

    namespace Replay {
        inline uintptr_t VehicleInterface  = 0x10;       // CVehicleInterface*
        inline uintptr_t PedInterface      = 0x18;       // CPedInterface*
        inline uintptr_t ObjectInterface   = 0x28;       // CObjectInterface*
    }


    // ========================================
    // CPedInterface OFFSETS
    // ========================================

    namespace PedInterface {
        inline uintptr_t PedList    = 0x100;             // Pointer to array of CPed* entries
        inline uintptr_t MaxPeds    = 0x108;             // int32 max ped count
        inline uintptr_t PedStride  = 0x10;              // Bytes between entries in ped list
    }


    // ========================================
    // CVehicleInterface OFFSETS
    // ========================================

    namespace VehicleInterface {
        inline uintptr_t VehicleList    = 0x180;         // Pointer to array of CVehicle* entries
        inline uintptr_t MaxVehicles    = 0x188;         // int32 max vehicle count
        inline uintptr_t VehicleStride  = 0x10;          // Bytes between entries in vehicle list
    }


    // ========================================
    // CObjectInterface OFFSETS
    // ========================================

    namespace ObjectInterface {
        inline uintptr_t ObjectList     = 0x158;         // Pointer to array of CObject* entries
        inline uintptr_t MaxObjects     = 0x160;         // int32 max object count
        inline uintptr_t ObjectStride   = 0x10;          // Bytes between entries in object list
    }


    // ========================================
    // CEntity BASE OFFSETS
    // ========================================
    // Shared by CPed, CVehicle, CObject

    namespace Entity {
        inline uintptr_t EntityType   = 0x28;            // byte: 4=ped, 3=vehicle, 2=object
        inline uintptr_t Navigation   = 0x30;            // CNavigation*
        inline uintptr_t Position     = 0x90;            // Vec3 (X, Y, Z) visual position
        inline uintptr_t Rotation     = 0x70;            // Vec4 quaternion rotation
        inline uintptr_t Velocity     = 0x300;           // Vec3 velocity vector
    }


    // ========================================
    // CPed OFFSETS
    // ========================================

    namespace Ped {
        inline uintptr_t Health       = 0x280;           // float current health
        inline uintptr_t MaxHealth    = 0x2A0;           // float max health
        inline uintptr_t Armor        = 0x150C;          // float armor value
        inline uintptr_t BoneList     = 0x410;           // Bone list base (Vector3 positions)
        inline uintptr_t BoneMatrix   = 0x60;            // 4x4 transformation matrix
        inline uintptr_t Ragdoll      = 0x44C;           // byte: ragdoll flag
        inline uintptr_t Vehicle      = 0xD30;           // CVehicle* (if in vehicle)
        inline uintptr_t GodFlag      = 0x189;           // byte: god mode flag (bit 0)
        inline uintptr_t PlayerInfo   = 0x10A8;          // CPlayerInfo* (null for NPCs) - CORRECTED
        inline uintptr_t Invisible    = 0x2C;            // byte: invisibility flag
        inline uintptr_t WeaponManager = 0x10B8;         // CWeaponManager* pointer
        inline uintptr_t PedType      = 0x10D0;          // byte: ped type identifier
        inline uintptr_t Hostility    = 0x18C;           // byte: hostility state
        inline uintptr_t TaskFlag     = 0x144B;          // byte: task flags (bit 6 = TASK_DRIVING)

        // Physics flags for noclip
        inline uintptr_t PhysicsFlags = 0x40;            // Physics flags base
        inline uintptr_t SpecialPhysicsFlags = 0x42;     // +0x2 from PhysicsFlags (Freeze=2, Noclip=1)

        // Bone structure: Vector3 position (12 bytes) + 4 bytes padding = 16 bytes per bone
        inline uintptr_t BoneStride   = 0x10;            // 16 bytes between bones
    }
// ========================================
    // CWeapon OFFSETS
    // ========================================
    // From ped + Ped::WeaponManager -> + 0x20 = CurrentWeapon

    namespace Weapon {
        inline uintptr_t CurrentWeapon = 0x20;          // Offset from WeaponManager to current weapon ptr
        inline uintptr_t Recoil        = 0x2F4;         // float: weapon recoil value
        inline uintptr_t Range         = 0x28C;         // float: weapon range
        inline uintptr_t BulletSpeed   = 0xE0;          // float: bullet speed
    }


    // ========================================
    // CPlayerInfo OFFSETS
    // ========================================
    // Only available for player-controlled peds (Ped::PlayerInfo != 0)

    namespace PlayerInfo {
        inline uintptr_t Name         = 0xA4;            // char[32] player name string
        inline uintptr_t WantedLevel  = 0x888;           // int32 wanted level (0-5)

        inline uintptr_t FrameFlags   = 0x209;           // byte: frame flags
        inline uintptr_t SwimSpeed    = 0x148;           // float swim speed multiplier
        inline uintptr_t RunSpeed     = 0x150;           // float run speed multiplier
        inline uintptr_t Stamina      = 0xCF0;           // float stamina
        inline uintptr_t MaxStamina   = 0xCF4;           // float max stamina
    }


    // ========================================
    // CVehicle OFFSETS
    // ========================================

    namespace VehicleOff {
        inline uintptr_t HandlingData   = 0x938;         // CHandlingData*
        inline uintptr_t Speed          = 0x7B0;         // float current speed
        inline uintptr_t Gravity        = 0xBCC;         // float gravity
        inline uintptr_t Health         = 0x280;         // float vehicle health (same base as entity)
        inline uintptr_t MaxHealth      = 0x2A0;         // float max health
        inline uintptr_t EngineHealth   = 0x908;         // float engine health
        inline uintptr_t GodFlag        = 0x189;         // byte: god mode flag
    }


    // ========================================
    // CObject OFFSETS
    // ========================================

    namespace ObjectOff {
        inline uintptr_t ModelHash      = 0x18;          // uint32 model hash ID
    }


    // ========================================
    // CAMERA OFFSETS
    // ========================================
    // From (base + Camera) pointer

    namespace CameraOff {
        inline uintptr_t CameraPosition = 0x60;          // Vec3 camera world position
        inline uintptr_t ViewAngle      = 0x3D0;         // Vec3 camera rotation (pitch, yaw, roll)
        inline uintptr_t Position       = 0x3D0;         // Vec3 camera world position (old)
        inline uintptr_t ForwardVec     = 0x3E0;         // Vec3 camera forward direction
        inline uintptr_t FOV            = 0x30;          // float field of view
    }


    // ========================================
    // VIEW MATRIX
    // ========================================
    // From (base + Viewport) pointer - 4x4 float matrix for W2S

    namespace ViewMatrix {
        inline uintptr_t Matrix         = 0x24C;         // 16 floats (4x4 matrix)
    }


    // ========================================
    // BLIP OFFSETS
    // ========================================
    // From (base + BlipList) pointer

    namespace Blip {
        inline uintptr_t BlipEntry      = 0x0;           // Start of blip entries
        inline uintptr_t BlipStride     = 0x8;           // Pointer stride between entries
        inline uintptr_t X              = 0x10;           // float blip X position
        inline uintptr_t Y              = 0x14;           // float blip Y position
        inline uintptr_t Z              = 0x18;           // float blip Z position
        inline uintptr_t Icon           = 0x40;           // int32 blip icon type
        inline uintptr_t Color          = 0x48;           // int32 blip color

        inline constexpr int WAYPOINT_ICON = 8;           // Standard waypoint icon ID
        inline constexpr int MAX_BLIPS = 1500;            // Max blip entries to scan
    }


    // ========================================
    // CNavigation OFFSETS
    // ========================================

    namespace Navigation {
        inline uintptr_t Position       = 0x50;           // Vec3 world position
        inline uintptr_t Heading        = 0x40;           // float heading angle
        inline uintptr_t Right          = 0x00;           // Vec4 right vector
        inline uintptr_t Forward        = 0x10;           // Vec4 forward vector
        inline uintptr_t Up             = 0x20;           // Vec4 up vector
    }
// ========================================
    // FIVEM CITIZEN PLAYER NAMES
    // ========================================
    // From citizen-playernames-five.dll module base

    namespace CitizenNames {
        inline uintptr_t NamesArray     = 0x31D98;         // ptr to player names array
        inline uintptr_t NamesCount     = 0x31DA0;         // int32 name count
    }
}
