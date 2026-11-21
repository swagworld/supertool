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
    return {
        "name": name,
        "script": script,
        "group": group,
        "kind": kind,
        "tags": tags,
        "doc": note or _doc_of(script) or "no description",
        "takes_path": kind == "python" and _takes_path(script),
        "slow": name in SLOW,
        "relative": os.path.relpath(script, root).replace("\\", "/") if script else "",
    }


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
