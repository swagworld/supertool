#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""qtcall.py - call a Qt function inside a live process, without a compiler.

Three ways to make the call, one resolver behind all of them:

    resolve   find the exports in the target's Qt6Core.dll and print the RVAs
    lua       emit a Cheat Engine Lua snippet that calls them with executeCodeEx
    cpp       emit a standalone injector (GetProcAddress + CreateRemoteThread)
    dbg       emit an x64dbg script that makes the call at a breakpoint

Nothing here needs a build step except `cpp`, and nothing needs the target to
be paused except `dbg`.

The primitive: a remote call is a thread started at a function address with
the Windows x64 calling convention - RCX, RDX, R8, R9 - and `executeCodeEx`
already does exactly that inside Cheat Engine's process context.  Two pointer
arguments plus a return slot covers QVariant construction and setProperty.

    python tools\\qtcall\\qtcall.py resolve --process IRONICS
    python tools\\qtcall\\qtcall.py lua --process IRONICS --object 0x1A2B3C4D
    python tools\\qtcall\\qtcall.py cpp --process IRONICS --object 0x1A2B3C4D --out call.cpp

The object pointer is the one value only you hold - the QObject you want to
touch.  Everything else is resolved from the module on disk.
"""

import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

# exports this tool knows how to drive, by intent rather than by mangled name.
# A mangled name is written `pattern` and resolved by substring, because the
# decoration changes between Qt builds and a hardcoded string rots.
EXPORTS = {
    "setProperty": "?setProperty@QObject@@QEAA_NPEBDAEBVQVariant@@@Z",
    "property": "?property@QObject@@QEBA?AVQVariant@@PEBD@Z",
    "metaObject": "?metaObject@QObject@@UEBAPEBUQMetaObject@@XZ",
    "objectName": "?objectName@QObject@@QEBA?AVQString@@XZ",
    "QVariant_bool": "??0QVariant@@QEAA@_N@Z",
    "QVariant_int": "??0QVariant@@QEAA@H@Z",
    "QVariant_cstr": "??0QVariant@@QEAA@PEBD@Z",
    "QVariant_double": "??0QVariant@@QEAA@N@Z",
}

# QVariant is 32 bytes on x64 (d-pointer + type id + flags), QObject* is 8.
# Over-allocate: a scratch buffer that is too big is free, one that is too
# small corrupts the target.
VARIANT_SIZE = 0x40


def find_pid(process):
    """pid by name or by number"""
    if str(process).isdigit():
        return int(process)
    try:
        out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq %s.exe" % process,
                              "/FO", "CSV", "/NH"],
                             capture_output=True, text=True, timeout=20)
    except Exception:
        return 0
    rows = [r.strip().strip('"') for r in (out.stdout or "").splitlines() if r.strip()]
    for row in rows:
        parts = [p.strip('"') for p in row.split('","')]
        if len(parts) > 1 and parts[1].isdigit():
            return int(parts[1])
    return 0


def module_path(pid, module):
    """full path of a loaded module, via tasklist-style module listing"""
    try:
        import psutil  # optional; the kit does not require it
        proc = psutil.Process(pid)
        for mapped in proc.memory_maps():
            if mapped.path and os.path.basename(mapped.path).lower() == module.lower():
                return mapped.path
    except Exception:
        pass
    # fall back to looking next to the executable
    try:
        import ctypes
        from ctypes import wintypes
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if handle:
            size = wintypes.DWORD(32768)
            buf = ctypes.create_unicode_buffer(size.value)
            if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                exe = buf.value
                guess = os.path.join(os.path.dirname(exe), module)
                if os.path.isfile(guess):
                    kernel32.CloseHandle(handle)
                    return guess
                guess = os.path.join(os.path.dirname(exe), "lib", module)
                if os.path.isfile(guess):
                    kernel32.CloseHandle(handle)
                    return guess
            kernel32.CloseHandle(handle)
    except Exception:
        pass
    return ""


def resolve(dll_path):
    """mangled name -> RVA, for the exports this tool drives"""
    try:
        import pefile
    except ImportError:
        raise SystemExit("pefile is required: python -m pip install pefile")
    pe = pefile.PE(dll_path, fast_load=True)
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    table = {}
    for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if sym.name:
            table[sym.name.decode("utf-8", "replace")] = sym.address
    found, missing = {}, []
    for label, mangled in EXPORTS.items():
        if mangled in table:
            found[label] = {"mangled": mangled, "rva": table[mangled]}
            continue
        hits = [n for n in table if n.startswith(mangled[:24])]
        if hits:
            found[label] = {"mangled": hits[0], "rva": table[hits[0]]}
        else:
            missing.append(label)
    return {
        "dll": dll_path,
        "image_base": pe.OPTIONAL_HEADER.ImageBase,
        "exports": found,
        "missing": missing,
        "total_exports": len(table),
    }


def cmd_resolve(args):
    pid = find_pid(args.process)
    if not pid:
        raise SystemExit("no process matching %r" % args.process)
    dll = args.dll or module_path(pid, args.module)
    if not dll or not os.path.isfile(dll):
        raise SystemExit("cannot locate %s for pid %d - pass --dll" % (args.module, pid))
    info = resolve(dll)
    info["pid"] = pid
    print(json.dumps(info, indent=1))
    return 0


def lua_script(info, object_ptr, prop_name, value_kind, value, scratch):
    """the snippet, with the addresses already resolved

    executeCodeEx(0, nil, address, a1, a2, a3) runs `address` on a new thread
    inside the opened process with rcx=a1, rdx=a2, r8=a3.  That is the whole
    trick: no compiler, no injected DLL.
    """
    exp = info["exports"]
    base = "getAddress('%s')" % os.path.basename(info["dll"])
    ctor_label = {
        "bool": "QVariant_bool",
        "int": "QVariant_int",
        "string": "QVariant_cstr",
        "double": "QVariant_double",
        "none": None,
    }[value_kind]
    lines = [
        "-- qtcall: generated by supertool tools/qtcall/qtcall.py",
        "-- target pid %d, %s" % (info["pid"], os.path.basename(info["dll"])),
        "if getOpenedProcessID() == 0 then openProcess(%d) end" % info["pid"],
        "",
        "local base = %s" % base,
        # CE allocates inside the target and returns a pointer - a hardcoded
        # address would be unmapped in most processes
        "local scratch = allocateMemory(0x100)   -- QVariant scratch, in the target",
        "local name = scratch + 0x80              -- property name string",
        "local object = 0x%X                      -- the QObject to touch" % object_ptr,
        "writeString(name, '%s', 0)" % (prop_name or ""),
        "",
        "local ctor = base + 0x%X" % exp["QVariant_bool"]["rva"]
        if ctor_label else "local ctor = nil",
        "local setProperty = base + 0x%X" % exp["setProperty"]["rva"],
        "",
    ]
    if ctor_label:
        arg = {
            "bool": "1" if value else "0",
            "int": "%d" % int(value or 0),
            "double": "%.6f" % float(value or 0),
            "string": "name",
        }[value_kind]
        lines += [
            "-- QVariant(this, value): rcx=this, rdx=value",
            "local rc = executeCodeEx(0, nil, ctor, scratch, %s)" % arg,
            "if rc == nil then print('ctor failed') end",
        ]
    else:
        lines += ["-- no value: an invalid QVariant clears the property"]
    lines += [
        "",
        "-- QObject::setProperty(this, name, value): rcx, rdx, r8",
        "local ok = executeCodeEx(0, nil, setProperty, object, name, scratch)",
        "print(string.format('setProperty returned %s', tostring(ok)))",
    ]
    return "\n".join(lines)


def cmd_lua(args):
    pid = find_pid(args.process)
    if not pid:
        raise SystemExit("no process matching %r" % args.process)
    dll = args.dll or module_path(pid, args.module)
    info = resolve(dll)
    info["pid"] = pid
    if not args.object:
        raise SystemExit("--object is required: the QObject pointer to touch")
    text = lua_script(info, args.object, args.name, args.kind, args.value,
                      args.scratch or 0x10000000)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print("wrote %s" % args.out)
    else:
        print(text)
    return 0


def cmd_cpp(args):
    pid = find_pid(args.process)
    if not pid:
        raise SystemExit("no process matching %r" % args.process)
    dll = args.dll or module_path(pid, args.module)
    info = resolve(dll)
    info["pid"] = pid
    exp = info["exports"]
    source = CPP_TEMPLATE.format(
        pid=pid,
        module=os.path.basename(info["dll"]),
        object_ptr=("0x%XULL" % args.object) if args.object else "0ULL",
        set_property="0x%X" % exp["setProperty"]["rva"],
        property_get="0x%X" % exp["property"]["rva"],
        variant_bool="0x%X" % exp["QVariant_bool"]["rva"],
        prop_name=args.name or "guardEnabled",
    )
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(source)
        print("wrote %s" % args.out)
    else:
        print(source)
    return 0


CPP_TEMPLATE = r'''// qtcall: generated by supertool tools/qtcall/qtcall.py
// Build (clang, no MSVC needed):
//   clang++ -std=c++17 -O2 call.cpp -o call.exe -lpsapi
// Build (MSVC):  cl /std:c++17 /O2 /EHsc call.cpp /link psapi.lib
//
// Calls QObject::setProperty on a live process with no injected DLL:
// allocate a scratch QVariant in the target, construct it there, then call
// setProperty through a remote thread.  x64 calling convention, so the three
// arguments are RCX, RDX, R8 and a 0x28-byte shadow slot is reserved before
// every call.

#include <windows.h>
#include <psapi.h>
#include <cstdio>
#include <cstdint>
#include <cstring>

// RtlCreateUserThread is not in the SDK headers as a linker symbol, so take
// it from ntdll by pointer.  Declared here rather than pulled from winternl.h,
// which drags in a pile of conflicting types.
typedef LONG NTSTATUS;
typedef NTSTATUS (NTAPI *RtlCreateUserThread_t)(
    HANDLE, PVOID, BOOLEAN, ULONG, SIZE_T, SIZE_T,
    PVOID, PVOID, PHANDLE, PVOID);

static const wchar_t* kModule = L"{module}";
static const DWORD      kPid = {pid};

static const uint64_t   kObjectPtr      = {object_ptr};
static const uint32_t   kSetPropertyRva = {set_property};
static const uint32_t   kPropertyRva    = {property_get};
static const uint32_t   kQVariantBool   = {variant_bool};
static const char*      kPropName       = "{prop_name}";

// One remote call: start a thread at `fn` with up to three arguments, wait
// for it, and return the thread's exit code (which is the function's rax).
static bool RemoteCall(HANDLE proc, uint64_t fn, uint64_t a1, uint64_t a2,
                       uint64_t a3, uint64_t* result) {{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto rtlCreateUserThread =
        (RtlCreateUserThread_t)GetProcAddress(ntdll, "RtlCreateUserThread");
    if (!rtlCreateUserThread) return false;

    struct Args {{ uint64_t fn, a1, a2, a3; }};
    Args args{{fn, a1, a2, a3}};
    void* remote_args = VirtualAllocEx(proc, nullptr, sizeof(Args),
                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_args) return false;
    if (!WriteProcessMemory(proc, remote_args, &args, sizeof(Args), nullptr)) {{
        VirtualFreeEx(proc, remote_args, 0, MEM_RELEASE);
        return false;
    }}

    // The thread's start routine runs the call.  Built as a tiny stub so the
    // arguments never depend on how the target was compiled:
    //   mov rax,[rsp+8] ; mov rcx,[rax] ; mov rdx,[rax+8] ; mov r8,[rax+16]
    //   mov rax,[rax+24] ; sub rsp,0x28 ; call rax ; add rsp,0x28 ; ret
    const uint8_t code[] = {{
        0x48,0x8B,0x44,0x24,0x08,
        0x48,0x8B,0x08,
        0x48,0x8B,0x50,0x08,
        0x4C,0x8B,0x40,0x10,
        0x48,0x8B,0x40,0x18,
        0x48,0x83,0xEC,0x28,
        0xFF,0xD0,
        0x48,0x83,0xC4,0x28,
        0xC3,
    }};
    const SIZE_T kStubSize = 0x100;
    void* remote_stub = VirtualAllocEx(proc, nullptr, kStubSize,
                                       MEM_COMMIT | MEM_RESERVE,
                                       PAGE_EXECUTE_READWRITE);
    if (!remote_stub) {{
        VirtualFreeEx(proc, remote_args, 0, MEM_RELEASE);
        return false;
    }}
    if (!WriteProcessMemory(proc, remote_stub, code, sizeof(code), nullptr)) {{
        VirtualFreeEx(proc, remote_stub, 0, MEM_RELEASE);
        VirtualFreeEx(proc, remote_args, 0, MEM_RELEASE);
        return false;
    }}

    HANDLE thread = nullptr;
    NTSTATUS status = rtlCreateUserThread(proc, nullptr, FALSE, 0, 0, 0,
                                          remote_stub, remote_args, &thread, nullptr);
    bool ok = false;
    if (status == 0 && thread) {{
        WaitForSingleObject(thread, 30000);
        DWORD code_out = 0;
        GetExitCodeThread(thread, &code_out);
        if (result) *result = code_out;
        CloseHandle(thread);
        ok = true;
    }}
    VirtualFreeEx(proc, remote_stub, 0, MEM_RELEASE);
    VirtualFreeEx(proc, remote_args, 0, MEM_RELEASE);
    return ok;
}}

int main() {{
    if (kObjectPtr == 0) {{
        std::printf("set the QObject pointer (--object) before building\n");
        return 2;
    }}
    HANDLE proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, kPid);
    if (!proc) {{ std::printf("OpenProcess failed: %lu\n", GetLastError()); return 1; }}

    // base of the module in the target
    uint64_t base = 0;
    HMODULE mods[1024]; DWORD needed = 0;
    if (EnumProcessModulesEx(proc, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) {{
        for (DWORD i = 0; i < needed / sizeof(HMODULE); ++i) {{
            wchar_t name[MAX_PATH]{{}};
            GetModuleBaseNameW(proc, mods[i], name, MAX_PATH);
            if (_wcsicmp(name, kModule) == 0) {{ base = (uint64_t)mods[i]; break; }}
        }}
    }}
    if (!base) {{ std::printf("%ls not loaded in the target\n", kModule); return 1; }}

    // scratch: QVariant + the property name, one allocation
    const SIZE_T kScratchSize = 0x200;
    void* scratch = VirtualAllocEx(proc, nullptr, kScratchSize,
                                   MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!scratch) {{ std::printf("VirtualAllocEx failed\n"); return 1; }}
    uint64_t name_addr = (uint64_t)scratch + 0x80;
    WriteProcessMemory(proc, (void*)name_addr, kPropName, strlen(kPropName) + 1, nullptr);

    // QVariant(this, true)
    if (!RemoteCall(proc, base + kQVariantBool, (uint64_t)scratch, 1, 0, nullptr)) {{
        std::printf("QVariant ctor failed\n"); return 1;
    }}
    // setProperty(this, name, variant)
    uint64_t rc = 0;
    if (!RemoteCall(proc, base + kSetPropertyRva, kObjectPtr, name_addr,
                    (uint64_t)scratch, &rc)) {{
        std::printf("setProperty call failed\n"); return 1;
    }}
    std::printf("setProperty(%s) -> %llu\n", kPropName, (unsigned long long)rc);
    return 0;
}}
'''


def cmd_dbg(args):
    pid = find_pid(args.process)
    if not pid:
        raise SystemExit("no process matching %r" % args.process)
    dll = args.dll or module_path(pid, args.module)
    info = resolve(dll)
    exp = info["exports"]
    if not args.object:
        raise SystemExit("--object is required")
    module_name = os.path.basename(info["dll"])
    prop = args.name or "guardEnabled"
    script = "\n".join([
        "// qtcall x64dbg script - generated by supertool tools/qtcall/qtcall.py",
        "// Attach to pid %d first, then run this from the Script tab." % pid,
        "// x64dbg calls a function by building the frame itself: set the",
        "// arguments in RCX/RDX/R8 and run to a breakpoint on the call.",
        "",
        'alloc qtcall_scratch, 0x200',
        'writesrt qtcall_scratch+0x80, "%s"' % prop,
        "",
        "// 1. QVariant(this=scratch, true)  - ctor at %s+0x%X"
        % (module_name, exp["QVariant_bool"]["rva"]),
        "//    bp on it, then:  rcx = qtcall_scratch ; rdx = 1 ; F9",
        "",
        "// 2. setProperty(this=<object>, name=scratch+0x80, value=scratch)",
        "//    at %s+0x%X" % (module_name, exp["setProperty"]["rva"]),
        "//    rcx = 0x%X" % args.object,
        "//    rdx = qtcall_scratch+0x80",
        "//    r8  = qtcall_scratch",
        "//    F9, and RAX is the QObject::setProperty result",
        "",
        "// or, without breakpoints, from the Command box:",
        '//   bp %s+0x%X' % (module_name, exp["setProperty"]["rva"]),
    ])
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(script)
        print("wrote %s" % args.out)
    else:
        print(script)
    return 0


def main():
    ap = argparse.ArgumentParser(description="call Qt functions in a live process")
    ap.add_argument("command", choices=["resolve", "lua", "cpp", "dbg"])
    ap.add_argument("--process", default="IRONICS", help="process name or pid")
    ap.add_argument("--module", default="Qt6Core.dll")
    ap.add_argument("--dll", default="", help="explicit path to the module on disk")
    ap.add_argument("--object", type=lambda v: int(v, 0), default=0,
                    help="the QObject pointer in the target")
    ap.add_argument("--name", default="guardEnabled", help="property name")
    ap.add_argument("--kind", default="bool",
                    choices=["bool", "int", "string", "double", "none"])
    ap.add_argument("--value", default="1")
    ap.add_argument("--scratch", type=lambda v: int(v, 0), default=0)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    return {"resolve": cmd_resolve, "lua": cmd_lua,
            "cpp": cmd_cpp, "dbg": cmd_dbg}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
