"""
ida_supertool.py — IDAPython plugin: run supertool tools from inside IDA.
Drop into IDA's plugins/ folder or run via File → Script file.

Built by Olivia — https://discord.gg/ojailbreaks

Adds menu items under Edit → Plugins → Supertool:
  - Run capa          → MITRE ATT&CK capability map
  - Run DIE           → packer/compiler detection
  - Run FLOSS         → obfuscated string extraction
  - Run retriage      → full static triage report
  - Run blobread      → decode selected bytes / clipboard blob
  - Export functions   → export function list for supertool pipeline
  - Export decompile   → batch decompile all functions to C
"""

import subprocess
import os
import json
import tempfile
import textwrap
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

try:
    import ida_kernwin
    import ida_idaapi
    import ida_funcs
    import ida_bytes
    import ida_nalt
    import idautils
    import idc
    IN_IDA = True
except ImportError:
    IN_IDA = False

SUPERTOOL_ROOT = None
PYTHON_PATH = None


def _find_supertool():
    global SUPERTOOL_ROOT, PYTHON_PATH
    candidates = [
        os.environ.get("SUPERTOOL_ROOT", ""),
        os.environ.get("SUPERTOOL_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."),
    ]
    for c in candidates:
        if c and os.path.isdir(os.path.join(c, "tools")):
            SUPERTOOL_ROOT = os.path.normpath(c)
            break

    py_candidates = [
        os.environ.get("SUPERTOOL_PYTHON", ""),
        os.environ.get("SUPERTOOL_PYTHON", ""),
        "python3",
        "python",
    ]
    for p in py_candidates:
        if p and os.path.isfile(p):
            PYTHON_PATH = p
            break
    if not PYTHON_PATH:
        PYTHON_PATH = "python"


def _get_input_path():
    if IN_IDA:
        return ida_nalt.get_input_file_path()
    return None


def _run_tool(args, title="Supertool", cwd=None):
    _find_supertool()
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=120,
            cwd=cwd or SUPERTOOL_ROOT,
        )
        output = result.stdout
        if result.stderr:
            output += "\n--- STDERR ---\n" + result.stderr
    except subprocess.TimeoutExpired:
        output = "[!] tool timed out after 120s"
    except FileNotFoundError as e:
        output = f"[!] tool not found: {e}"

    if IN_IDA:
        ida_kernwin.msg(f"\n{'='*60}\n{title}\n{'='*60}\n{output}\n")
    else:
        print(output)
    return output


def run_capa():
    _find_supertool()
    target = _get_input_path()
    if not target:
        ida_kernwin.warning("No input file loaded")
        return
    capa_exe = os.path.join(SUPERTOOL_ROOT, "tools", "capa", "capa.exe")
    if not os.path.isfile(capa_exe):
        ida_kernwin.warning(f"capa not found at {capa_exe}")
        return
    _run_tool([capa_exe, target], title=f"capa — {os.path.basename(target)}")


def run_die():
    _find_supertool()
    target = _get_input_path()
    if not target:
        ida_kernwin.warning("No input file loaded")
        return
    die_exe = os.path.join(SUPERTOOL_ROOT, "tools", "DIE", "diec.exe")
    if not os.path.isfile(die_exe):
        ida_kernwin.warning(f"DIE not found at {die_exe}")
        return
    _run_tool([die_exe, target], title=f"DIE — {os.path.basename(target)}")


def run_floss():
    _find_supertool()
    target = _get_input_path()
    if not target:
        ida_kernwin.warning("No input file loaded")
        return
    floss_exe = os.path.join(SUPERTOOL_ROOT, "tools", "FLOSS", "floss.exe")
    if not os.path.isfile(floss_exe):
        ida_kernwin.warning(f"FLOSS not found at {floss_exe}")
        return
    _run_tool([floss_exe, target], title=f"FLOSS — {os.path.basename(target)}")


def run_retriage():
    _find_supertool()
    target = _get_input_path()
    if not target:
        ida_kernwin.warning("No input file loaded")
        return
    retriage = os.path.join(SUPERTOOL_ROOT, "_hexp_inspect", "tools", "retriage.py")
    if not os.path.isfile(retriage):
        ida_kernwin.warning(f"retriage.py not found at {retriage}")
        return
    _run_tool([PYTHON_PATH, retriage, target], title=f"retriage — {os.path.basename(target)}")


def run_blobread_selection():
    _find_supertool()
    if not IN_IDA:
        return
    start = idc.read_selection_start()
    end = idc.read_selection_end()
    if start == idc.BADADDR or end == idc.BADADDR:
        ida_kernwin.warning("Select a range of bytes first (click + shift-click in hex view)")
        return
    data = ida_bytes.get_bytes(start, end - start)
    if not data:
        ida_kernwin.warning("Could not read selected bytes")
        return

    tmp = tempfile.NamedTemporaryFile(suffix=".bin", delete=False)
    tmp.write(data)
    tmp.close()

    blobread = os.path.join(SUPERTOOL_ROOT, "tools", "blobread", "blobread.py")
    _run_tool(
        [PYTHON_PATH, blobread, "-f", tmp.name],
        title=f"blobread — {end - start} bytes @ 0x{start:x}",
    )
    os.unlink(tmp.name)


def run_blobread_clipboard():
    _find_supertool()
    if not IN_IDA:
        return
    import ctypes
    ctypes.windll.user32.OpenClipboard(0)
    try:
        handle = ctypes.windll.user32.GetClipboardData(1)
        if not handle:
            ida_kernwin.warning("Clipboard is empty")
            return
        data = ctypes.c_char_p(handle).value.decode('utf-8', errors='replace')
    finally:
        ctypes.windll.user32.CloseClipboard()

    blobread = os.path.join(SUPERTOOL_ROOT, "tools", "blobread", "blobread.py")
    _run_tool(
        [PYTHON_PATH, blobread, data],
        title="blobread — clipboard",
    )


def export_functions():
    _find_supertool()
    if not IN_IDA:
        return
    target = _get_input_path()
    basename = os.path.splitext(os.path.basename(target))[0] if target else "unknown"
    out_path = os.path.join(SUPERTOOL_ROOT, "exports", f"{basename}_functions.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    funcs = []
    for ea in idautils.Functions():
        func = ida_funcs.get_func(ea)
        if not func:
            continue
        name = ida_funcs.get_func_name(ea)
        funcs.append({
            "address": f"0x{ea:x}",
            "name": name,
            "size": func.size(),
            "flags": f"0x{func.flags:x}",
        })

    export = {
        "source": "ida_supertool",
        "binary": target,
        "function_count": len(funcs),
        "functions": funcs,
    }

    with open(out_path, "w") as f:
        json.dump(export, f, indent=2)

    ida_kernwin.msg(f"\n[supertool] exported {len(funcs)} functions → {out_path}\n")
    return out_path


def export_decompile_all():
    _find_supertool()
    if not IN_IDA:
        return

    try:
        import ida_hexrays
        if not ida_hexrays.init_hexrays_plugin():
            ida_kernwin.warning("Hex-Rays decompiler not available")
            return
    except ImportError:
        ida_kernwin.warning("Hex-Rays decompiler not available")
        return

    target = _get_input_path()
    basename = os.path.splitext(os.path.basename(target))[0] if target else "unknown"
    out_path = os.path.join(SUPERTOOL_ROOT, "exports", f"{basename}_decompiled.c")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    funcs = [(ea, ida_funcs.get_func_name(ea)) for ea in idautils.Functions()]
    done = 0
    failed = 0

    with open(out_path, "w") as fh:
        fh.write(f"/* supertool x IDA decompilation of {os.path.basename(target or '?')} ({len(funcs)} functions) */\n")
        fh.write(f"/* Built by Olivia — https://discord.gg/ojailbreaks */\n\n")

        for ea, name in funcs:
            try:
                cfunc = ida_hexrays.decompile(ea)
                if cfunc is None:
                    fh.write(f"/* ---- {name} @ 0x{ea:x} : decompile returned None ---- */\n\n")
                    failed += 1
                    continue
                fh.write(f"/* ---- {name} @ 0x{ea:x} ---- */\n")
                fh.write(str(cfunc))
                fh.write("\n\n")
                done += 1
            except Exception as exc:
                fh.write(f"/* ---- {name} @ 0x{ea:x} : FAILED {exc} ---- */\n\n")
                failed += 1

    ida_kernwin.msg(f"\n[supertool] decompiled {done}/{len(funcs)} functions ({failed} failed) → {out_path}\n")
    return out_path


def export_strings():
    _find_supertool()
    if not IN_IDA:
        return
    target = _get_input_path()
    basename = os.path.splitext(os.path.basename(target))[0] if target else "unknown"
    out_path = os.path.join(SUPERTOOL_ROOT, "exports", f"{basename}_strings.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    strings = []
    sc = idautils.Strings()
    for s in sc:
        strings.append({
            "address": f"0x{s.ea:x}",
            "length": s.length,
            "type": s.strtype,
            "value": str(s),
        })

    export = {
        "source": "ida_supertool",
        "binary": target,
        "string_count": len(strings),
        "strings": strings,
    }

    with open(out_path, "w") as f:
        json.dump(export, f, indent=2)

    ida_kernwin.msg(f"\n[supertool] exported {len(strings)} strings → {out_path}\n")
    return out_path


def export_imports():
    _find_supertool()
    if not IN_IDA:
        return
    target = _get_input_path()
    basename = os.path.splitext(os.path.basename(target))[0] if target else "unknown"
    out_path = os.path.join(SUPERTOOL_ROOT, "exports", f"{basename}_imports.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    imports = []
    nimps = ida_nalt.get_import_module_qty()
    for i in range(nimps):
        mod_name = ida_nalt.get_import_module_name(i)
        entries = []
        def cb(ea, name, ordinal):
            entries.append({
                "address": f"0x{ea:x}",
                "name": name or f"ord_{ordinal}",
                "ordinal": ordinal,
            })
            return True
        ida_nalt.enum_import_names(i, cb)
        imports.append({
            "module": mod_name,
            "count": len(entries),
            "entries": entries,
        })

    export = {
        "source": "ida_supertool",
        "binary": target,
        "module_count": nimps,
        "imports": imports,
    }

    with open(out_path, "w") as f:
        json.dump(export, f, indent=2)

    ida_kernwin.msg(f"\n[supertool] exported imports from {nimps} modules → {out_path}\n")
    return out_path


# ── IDA plugin registration ──

if IN_IDA:
    class SupertoolPlugin(ida_idaapi.plugin_t):
        flags = ida_idaapi.PLUGIN_KEEP
        comment = "Supertool RE integration — Built by Olivia"
        help = "Run supertool analysis tools from inside IDA"
        wanted_name = "Supertool"
        wanted_hotkey = ""

        def init(self):
            _find_supertool()
            if not SUPERTOOL_ROOT:
                ida_kernwin.msg("[supertool] WARNING: supertool root not found. Set SUPERTOOL_ROOT env var.\n")
                return ida_idaapi.PLUGIN_SKIP

            # register actions
            actions = [
                ("supertool:capa",     "Supertool: Run capa",              "Ctrl+Alt+C", run_capa),
                ("supertool:die",      "Supertool: Run DIE",               "Ctrl+Alt+D", run_die),
                ("supertool:floss",    "Supertool: Run FLOSS",             "Ctrl+Alt+F", run_floss),
                ("supertool:retriage", "Supertool: Run retriage",          "Ctrl+Alt+T", run_retriage),
                ("supertool:blobsel",  "Supertool: blobread selection",    "Ctrl+Alt+B", run_blobread_selection),
                ("supertool:blobclip", "Supertool: blobread clipboard",    "",           run_blobread_clipboard),
                ("supertool:expfunc",  "Supertool: Export functions",      "",           export_functions),
                ("supertool:expstr",   "Supertool: Export strings",        "",           export_strings),
                ("supertool:expimp",   "Supertool: Export imports",        "",           export_imports),
                ("supertool:expdecomp","Supertool: Export decompile all",   "",           export_decompile_all),
            ]

            for act_id, label, hotkey, handler in actions:
                action_desc = ida_kernwin.action_desc_t(
                    act_id, label,
                    _ActionHandler(handler),
                    hotkey, label, -1
                )
                ida_kernwin.register_action(action_desc)
                ida_kernwin.attach_action_to_menu(
                    "Edit/Plugins/", act_id, ida_kernwin.SETMENU_APP
                )

            ida_kernwin.msg(f"[supertool] plugin loaded — root: {SUPERTOOL_ROOT}\n")
            return ida_idaapi.PLUGIN_KEEP

        def run(self, arg):
            pass

        def term(self):
            pass

    class _ActionHandler(ida_kernwin.action_handler_t):
        def __init__(self, callback):
            ida_kernwin.action_handler_t.__init__(self)
            self.callback = callback

        def activate(self, ctx):
            self.callback()
            return 1

        def update(self, ctx):
            return ida_kernwin.AST_ENABLE_ALWAYS

    def PLUGIN_ENTRY():
        return SupertoolPlugin()
