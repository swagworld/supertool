#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""catalog.py - every analyzer in the kit, discovered.

The MCP surface of supertool is small by default because the tool list is
context the model reads before it reads your sample.  The full set is still
there: this module finds every analyzer in the tree, describes it, and runs
it.  The server uses it for three things:

    catalog()          - the list, on demand
    run(name, ...)     - the escape hatch, any analyzer, any arguments
    enable(names)      - promote chosen analyzers to first-class MCP tools

Three kinds of entry come out of the scan:

    python   a first-party script - run as <python> <script.py> [path] [args]
    vendor   a vendored console tool (DIE, capa, FLOSS, YARA, UPX, ...) - run
             as <tool.exe> [path] [args], and only when it actually has a
             command line; the GUI ones are listed but refused with the path
             to the binary instead of a fake run
    core     the HEXPYRION modules under _hexp_inspect/tools

Every entry carries the job tags it belongs to (`pe`, `dotnet`, `unpack`,
`debug`, `dump`, `yara`, `crypto`, `frida`, `game`, `report`), so `catalog`
can be filtered by what the job is rather than by what the folder is called.

Discovery is static: no `--help` runs at start up, no import of the
analyzers (some of them have heavy imports), no network.
"""

import ast
import io
import os
import shlex
import subprocess
import time
import warnings

# Analyzers that are not part of this kit's job and are not advertised.
# FiveM_Dumper is a game-specific offset dumper: it duplicates what offset_db
# and the REA native path already do, and it is the one folder in here that
# answers a question nobody asked.  Named explicitly so the exclusion is a
# decision on the record rather than a silent skip.
EXCLUDE = {
    "FiveM_Dumper": "game-specific offset dumper - offset_db covers the job",
}

# files that are not analyzers
SKIP = {
    "nuitka_decompiler.py",      # vendored, 6 MB
    "selftest_tools.py",         # the contract suite
    "__init__.py",
}

SLOW = {"string_decrypt", "report_gen", "auto_unpack", "frida_bridge", "hash_lookup"}

# folder -> (tags, note).  The tags are what `catalog(topic=...)` filters on
# and what the agent reads when it is picking a tool.
TAGS = {
    "anti_debug_lab":   (["debug", "native"], "anti-debug technique profiler"),
    "apk_analyze":      (["android", "mobile"], "Android APK analyzer"),
    "auto_unpack":      (["unpack", "unpack"], "unpacking orchestrator"),
    "bindiff":          (["diff", "native"], "binary diff"),
    "blobread":         (["decode", "data"], "blob decoder"),
    "c2_extract":       (["malware", "c2"], "C2 config extractor"),
    "capa":             (["capability", "malware"], "capa capability detection"),
    "crypto_id":        (["crypto", "native"], "crypto algorithm identifier"),
    "CyberChef":        (["decode", "data"], "browser-based recipe workbench"),
    "DIE":              (["packer", "protect"], "Detect It Easy packer/protector ID"),
    "dll_loader":       (["inject", "native"], "DLL injection code generator"),
    "dotnet_analyze":   (["dotnet", "managed"], ".NET assembly analyzer"),
    "driver_analyze":   (["kernel", "native"], "Windows kernel driver analyzer"),
    "elf_analyze":      (["elf", "linux"], "ELF analyzer"),
    "entropy_map":      (["entropy", "unpack"], "entropy visualizer"),
    "ExtremeDumper":    (["dump", "dotnet"], ".NET process dumper (GUI)"),
    "FLOSS":            (["strings", "malware"], "FLOSS string extraction"),
    "frida_bridge":     (["frida", "dynamic"], "live Frida attach + script runner"),
    "frida_kit":        (["frida", "dynamic"], "Frida hook template generator"),
    "ghidra_bridge":    (["decompile", "native"], "Ghidra headless integration"),
    "hash_lookup":      (["malware", "lookup"], "VirusTotal / MalwareBazaar lookup"),
    "hollows_hunter":   (["unpack", "dynamic"], "process hollowing scanner"),
    "ida_bridge":       (["decompile", "native"], "IDA export importer"),
    "ImHex":            (["hex", "data"], "hex editor (GUI)"),
    "live_sync":        (["decompile", "native"], "IDA/Ghidra live sync server"),
    "macho_analyze":    (["macho", "apple"], "Mach-O analyzer"),
    "NoVmp":            (["unpack", "protect"], "VMProtect devirtualiser"),
    "obfuscation_detect": (["obfuscation", "native"], "obfuscation detector"),
    "offset_db":        (["game", "offsets"], "version-tracked offset database"),
    "patch_builder":    (["patch", "native"], "binary patch builder"),
    "pe-sieve":         (["dump", "dynamic"], "PE-sieve process scanner"),
    "pe_analyze":       (["pe", "native"], "native PE analyzer"),
    "protocol_decode":  (["network", "protocol"], "network protocol decoder"),
    "qtcall":           (["qt", "runtime", "call"], "call Qt functions in a live process"),
    "report_gen":       (["report"], "HTML/text report generator"),
    "retoolkit":        (["native", "suite"], "RE tool bundle"),
    "shellcode_lab":    (["shellcode", "native"], "shellcode disassembler + emulator"),
    "sig_scan":         (["pattern", "native"], "byte pattern scanner"),
    "string_decrypt":   (["strings", "crypto"], "multi-algorithm string decryptor"),
    "syscall_map":      (["syscall", "kernel"], "syscall number lookup"),
    "Themida":          (["protect", "unpack"], "Themida/WinLicense tooling"),
    "UD_SystemInformer": (["process", "dynamic"], "process/system inspector"),
    "UPX":              (["unpack", "packer"], "UPX packer/unpacker"),
    "VMProtect":        (["protect", "unpack"], "VMProtect tooling"),
    "vtable_dump":      (["vtable", "native"], "C++ vtable reconstructor"),
    "x64dbg":           (["debug", "native"], "x64dbg debugger suite"),
    "YARA":             (["yara", "detection"], "YARA engine"),
    "yara_gen":         (["yara", "detection"], "automatic YARA rule generator"),
}

# vendored binaries worth calling from a command line: folder -> exe name
VENDOR_CLI = {
    "capa": "capa.exe",
    "DIE": "diec.exe",              # the console build; die.exe is the GUI
    "FLOSS": "floss.exe",
    "hollows_hunter": "hollows_hunter64.exe",
    "pe-sieve": "pe-sieve64.exe",
    "UPX": "upx.exe",
    "YARA": "yara64.exe",
}

# vendored folders that only make sense as a GUI or a bundle
VENDOR_GUI = {
    "CyberChef": "CyberChef_v*.html",
    "ExtremeDumper": "ExtremeDumper.exe",
    "ImHex": "ImHex.exe",
    "NoVmp": "NoVmp.exe",
    "retoolkit": "the bundle folder",
    "Themida": "Themida.exe",
    "UD_SystemInformer": "UD_SYSFO.exe",
    "VMProtect": "Project1.exe",
    "x64dbg": "x96dbg.exe",
}

# A GUI cannot be driven over MCP, so "not available" is the wrong answer: the
# agent needs the headless equivalent that answers the same question.  Each
# entry is what to call instead.
HEADLESS = {
    "CyberChef": "decode the data with blobread, or reach for the REA tools "
                 "(rea_call with extract_artifact / inspect_bytes)",
    "ExtremeDumper": "run('memdump', path) for a live dump, or "
                     "analyze(kind='dotnet') for static .NET metadata",
    "ImHex": "run('sig_scan', path, '--pattern <hex bytes>') for pattern "
             "search, or triage(path) for layout and entropy",
    "NoVmp": "run('packers', path) to confirm VMProtect, then packers(path, "
             "unpack=True) for the dry-run plan",
    "retoolkit": "use the individual tools directly - catalog('pe') lists them",
    "Themida": "run('packers', path) scores Themida/WinLicense and names the "
               "next step",
    "UD_SystemInformer": "rea_call('capture_process_scenario', ...) for live "
                         "process facts, or run('hollows_hunter', path)",
    "VMProtect": "run('packers', path) to confirm VMProtect, then "
                 "packers(path, unpack=True)",
    "x64dbg": "run('anti_debug_lab', path) to profile the checks, or "
              "rea_open(path) for the disassembly and pcode",
}

# how to call the python analyzers that need more than a path.  Without this
# the catalog says a tool exists and the agent has no way to invoke it.
USAGE = {
    "bindiff_lite": 'run("bindiff", args="<fileA> <fileB>")',
    "blobread": 'run("blobread", args="<hex|base64|blob string>")',
    "dll_loader": 'run("dll_loader", args="<dll> <target process>" )',
    "frida_kit": 'run("frida_kit", args="--list") then args="<template> <target>"',
    "hash_lookup": 'run("hash_lookup", args="<hash or path>")',
    "offset_db": 'run("offset_db", args="games") or args="--set <game> <version>"',
    "sig_scan": 'run("sig_scan", path, "--pattern E8 ?? ?? ?? ?? 48 89")',
    "shellcode_lab": 'run("shellcode_lab", args="--hex <shellcode bytes>")',
    "yara_gen": 'run("yara_gen", path) or args="<sample or strings>"',
    "syscall_map": 'run("syscall_map", args="NtCreateFile") or args="0x55"',
    "ghidra_bridge": 'run("ghidra_bridge", args="analyze <file>")',
    "ida_import": 'run("ida_import", args="list") then args="import <export.json>"',
    "patch_builder": 'run("patch_builder", path, "--rva 0x1234 --bytes 90909090")',
    "ida_supertool": "an IDAPython plugin - load it inside IDA, not over MCP",
    "frida_bridge": 'run("frida_bridge", args="list") or args="attach <pid>"',
    "live_sync": 'run("live_sync", args="status") - it is a sync server',
    "report_gen": 'report(path) is the MCP-native way; run("report_gen", path, "--text") for text',

    # the analyzers that take a path but also useful flags
    "auto_unpack": 'run("auto_unpack", path, "--dry-run")',
    "string_decrypt": 'run("string_decrypt", path, "--algo xor --deep")',
    "ext_capa": 'run("ext_capa", path, "--json")',
    "ext_hollows": 'run("ext_hollows", args="<pid>") or args="--dir <out>"',
    "ext_pesieve": 'run("ext_pesieve", args="<pid> --json")',
    "ext_novmp": 'run("ext_novmp", path) or args="<file> --vtl <vtl>"',
    "hex_route": 'run("hex_route", path, "--dry --json") or args="<file> --backend ghidra"',
    "idawall": 'run("idawall", path, "--name <fn>")',
    "memdump": 'run("memdump", args="<pid> --out dumps") or args="--all --out dumps"',
    "rea_bridge": 'rea_health() / rea() / rea_open(path) are the MCP-native way',
    "reai": 'run("reai", path) - the interactive front door, non-interactive flags only',
    "reproject": 'run("reproject", args="--artifacts <dir> --out <dir>")',
    "rethemida": 'run("rethemida", path, "--json") or args="<path> --recurse"',
    "retool": 'run("retool", args="identify <file>") - subcommands: identify, route, ...',
    "selftest": 'run("selftest") - no arguments, it is the core test suite',
    "wallbreak": 'run("wallbreak", path, "--dry")',

    # HEXPYRION: the Python/Nuitka recovery pipeline.  Each stage takes the
    # previous stage's output directory, so the usage strings carry the shape.
    "cython_map": 'run("cython_map", args="<pyd> <decomp> <out>")',
    "hex_addr": 'run("hex_addr", args="<exe> <addr> [addr ...]")',
    "hex_auto": 'run("hex_auto", path) - runs the whole recovery pipeline',
    "hex_brief": 'run("hex_brief", path, "--out <dir>")',
    "hex_cleanup": 'run("hex_cleanup", args="<src> --out <dir> --apply")',
    "hex_cystrings": 'run("hex_cystrings", args="<pyd> --out <dir>")',
    "hex_delift": 'run("hex_delift", args="<src> --out <dir>")',
    "hex_helper_id": 'run("hex_helper_id", args="<src> --from-source <src>")',
    "hex_helperid": 'run("hex_helperid", args="<tree> --out <dir> --map <map>")',
    "hex_importfix": 'run("hex_importfix", args="<tree> --apply")',
    "hex_imports": 'run("hex_imports", args="<tree> --apply")',
    "hex_native": 'run("hex_native", path, "-o <out>")',
    "hex_pkgfix": 'run("hex_pkgfix", args="<tree> --apply")',
    "hex_rank": 'run("hex_rank", args="<src> --entry <module>")',
    "hex_reassemble": 'run("hex_reassemble", args="<extract dir> -o <out> --validate")',
    "hex_rebuild": 'run("hex_rebuild", args="<src> -o <out> --verify")',
    "hex_receiver": 'run("hex_receiver", path, "--apply")',
    "hex_runtime_names": 'run("hex_runtime_names", args="<file> --out <dir>")',
    "pyd_introspect": 'run("pyd_introspect", args="<pyd-or-dir> [--path DIR] [--json] [--out FILE]")',
    "hex_skeleton": 'run("hex_skeleton", args="<module> -o <out>")',
    "hex_submap": 'run("hex_submap", args="<tree> --map <map> --out <dir>")',
    "ida_decompile_all": 'run("ida_decompile_all", path) - drives IDA batch decompile',
    "pyi_extract": 'run("pyi_extract", args="<app.exe> <out dir>")',
    "qtcall": 'run("qtcall", args="resolve --process IRONICS"), then args="lua --process IRONICS --object 0xPTR"',

    # vendored console tools whose argument order is not "file first"
    "YARA": 'run("YARA", args="<rules.yar> <file>") - rules file comes first',
    "capa": 'run("capa", path, "--json") - or args="<file> -v" for verbose',
    "hollows_hunter": 'run("hollows_hunter", args="/pid <pid>") or args="/quiet" to scan all',
    "UPX": 'run("UPX", path, "-l") to list, args="<file> -d -o <out>" to unpack',
    "DIE": 'run("DIE", path) - diec.exe is the console build, die.exe is the GUI',
    "FLOSS": 'run("FLOSS", path) - or args="<file> --only decoded"',
    "pe-sieve": 'run("pe-sieve", args="/pid <pid>") - or args="<pid> /shellcode"',
}


def _doc_of(path):
    try:
        with io.open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
        doc = ast.get_docstring(tree) or ""
        for line in doc.splitlines():
            line = line.strip()
            if line:
                return line[:220]
    except Exception:
        pass
    return ""


def _takes_path(path):
    """does this analyzer take a file on the command line?"""
    try:
        with io.open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except Exception:
        return False
    for needle in ('add_argument("target"', "add_argument('target'",
                   'add_argument("path"', "add_argument('path'",
                   'add_argument("file"', "add_argument('file'",
                   'add_argument("targets"', "add_argument('targets'"):
        if needle in text:
            return True
    return False


def _find(root, folder, rel):
    """first file under tools/<folder> whose path ends with rel"""
    base = os.path.join(root, "tools", folder)
    if not os.path.isdir(base):
        return ""
    if "*" in rel:
        import fnmatch
        for dirpath, _dirs, files in os.walk(base):
            for name in files:
                if fnmatch.fnmatch(name, rel):
                    return os.path.join(dirpath, name)
        return ""
    for dirpath, _dirs, files in os.walk(base):
        candidate = os.path.join(dirpath, rel)
        if os.path.isfile(candidate):
            return candidate
    return ""


def _entry(root, name, script, group, kind, tags, note=""):
    usage = USAGE.get(name, "")
    if kind == "gui":
        usage = HEADLESS.get(name, "no headless equivalent - launch it by hand")
    entry = {
        "name": name,
        "script": script,
        "group": group,
        "kind": kind,
        "tags": tags,
        "usage": usage,
        "doc": note or _doc_of(script) or "no description",
        "takes_path": kind == "python" and _takes_path(script),
        "slow": name in SLOW,
        "relative": os.path.relpath(script, root).replace("\\", "/") if script else "",
    }
    if kind == "gui":
        entry["headless"] = HEADLESS.get(name, "")
    return entry


def discover(root, tools_dir, hexp_dir):
    """name -> entry"""
    out = {}

    def add(entry):
        if entry["name"] in out:
            return
        out[entry["name"]] = entry

    if os.path.isdir(tools_dir):
        for folder in sorted(os.listdir(tools_dir)):
            full = os.path.join(tools_dir, folder)
            if not os.path.isdir(full) or folder.startswith("_") or folder == "__pycache__":
                continue
            if folder in EXCLUDE:
                continue
            tags, note = TAGS.get(folder, ([], ""))
            scripts = [n for n in sorted(os.listdir(full))
                       if n.endswith(".py") and n not in SKIP]
            if scripts:
                for name in scripts:
                    stem = name[:-3]
                    add(_entry(root, stem if stem != folder else folder,
                               os.path.join(full, name), "analyzer", "python",
                               tags, ""))
                continue
            # no first-party script: this is a vendored binary
            if folder in VENDOR_CLI:
                exe = _find(root, folder, VENDOR_CLI[folder])
                if exe:
                    entry = _entry(root, folder, exe, "vendor", "vendor", tags, note)
                    entry["takes_path"] = True
                    add(entry)
                    continue
            exe = _find(root, folder, VENDOR_GUI.get(folder, ""))
            if not exe:
                known = [n for n in os.listdir(full)
                         if n.lower().endswith((".exe", ".html"))]
                exe = os.path.join(full, sorted(known)[0]) if known else full
            entry = _entry(root, folder, exe, "vendor", "gui", tags, note)
            entry["takes_path"] = False
            add(entry)

    if os.path.isdir(hexp_dir):
        for name in sorted(os.listdir(hexp_dir)):
            if name.endswith(".py") and name not in SKIP:
                add(_entry(root, name[:-3], os.path.join(hexp_dir, name),
                           "core", "python", ["core"], ""))
        hexpyrion = os.path.join(hexp_dir, "hexpyrion")
        if os.path.isdir(hexpyrion):
            for name in sorted(os.listdir(hexpyrion)):
                if name.endswith(".py") and name not in SKIP:
                    add(_entry(root, name[:-3], os.path.join(hexpyrion, name),
                               "hexpyrion", "python", ["hexpyrion"], ""))

    return out


def command_for(entry, python, path, args):
    if entry["kind"] == "vendor":
        cmd = [entry["script"]]
    else:
        cmd = [python, entry["script"]]
    if path:
        cmd.append(path)
    if args:
        cmd.extend(shlex.split(args, posix=False))
    return cmd


def run_analyzer(entry, python, path="", args="", timeout=120):
    """run one analyzer, capture everything, never print"""
    if entry["kind"] == "gui":
        return {"ok": False, "tool": entry["name"],
                "error": "GUI or bundle, not a command line",
                "binary": entry["script"],
                "hint": "launch it by hand; the REA tools (rea_call) cover the "
                        "same job headlessly"}
    cmd = command_for(entry, python, path, args)
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, env=env, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return {"ok": False, "tool": entry["name"], "error": "timeout after %ss" % timeout,
                "command": cmd}
    except Exception as exc:
        return {"ok": False, "tool": entry["name"], "error": repr(exc), "command": cmd}

    out = proc.stdout or ""
    err = proc.stderr or ""
    payload = None
    if out.strip().startswith("{"):
        try:
            import json
            payload = json.loads(out)
        except Exception:
            payload = None

    result = {
        "ok": proc.returncode == 0,
        "tool": entry["name"],
        "exit_code": proc.returncode,
        "seconds": round(time.time() - t0, 2),
        "command": cmd,
    }
    if payload is not None:
        result["data"] = payload
        result["summary"] = _summarize(payload)
    else:
        lines = [l for l in out.splitlines() if l.strip()]
        result["output"] = "\n".join(lines[-80:])[:12000]
        if err.strip():
            result["stderr"] = err.strip()[:2000]
    return result


def _summarize(payload):
    """one line out of a json payload"""
    if not isinstance(payload, dict):
        return ""
    for key in ("summary", "name", "message"):
        if isinstance(payload.get(key), str):
            return payload[key]
    if "classification" in payload:
        cls = payload["classification"]
        return "%s %s" % (cls.get("fmt", ""), cls.get("kind", ""))
    if "types" in payload:
        return ", ".join(payload["types"][:4])
    return ""
