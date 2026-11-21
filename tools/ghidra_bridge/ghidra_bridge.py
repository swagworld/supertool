#!/usr/bin/env python3
"""
ghidra_bridge.py — Ghidra headless integration for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Runs Ghidra's analyzeHeadless for batch analysis, exports functions/strings/decompilation.
Imports Ghidra analysis results into supertool pipeline.

Usage:
    python ghidra_bridge.py analyze target.exe
    python ghidra_bridge.py analyze target.exe --export functions
    python ghidra_bridge.py analyze target.exe --export decompile
    python ghidra_bridge.py analyze target.exe --export all
    python ghidra_bridge.py import functions_export.json
    python ghidra_bridge.py list
"""

import sys, os, subprocess, json, argparse, tempfile, shutil

SUPERTOOL_ROOT = os.environ.get(
    "SUPERTOOL_ROOT",
    os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
)
GHIDRA_DIR = os.environ.get("GHIDRA_DIR", "")
PYTHON = os.environ.get(
    "SUPERTOOL_PYTHON",
    r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
)
EXPORTS_DIR = os.path.join(SUPERTOOL_ROOT, "exports")


def find_ghidra():
    if GHIDRA_DIR and os.path.isdir(GHIDRA_DIR):
        return GHIDRA_DIR

    candidates = [
        r"C:\ghidra",
        r"C:\Tools\ghidra",
        r"C:\Program Files\ghidra",
        os.path.expanduser("~/ghidra"),
    ]
    import glob
    for base in [r"C:\\", r"C:\Tools", r"C:\Program Files", os.path.expanduser("~")]:
        for d in glob.glob(os.path.join(base, "ghidra_*")):
            if os.path.isdir(d):
                candidates.insert(0, d)

    for c in candidates:
        headless = os.path.join(c, "support", "analyzeHeadless.bat")
        if os.path.isfile(headless):
            return c
    return None


def _gen_export_script(export_type, output_dir, binary_name):
    """Generate a Ghidra Python script for headless export."""
    scripts = {}

    scripts['functions'] = f'''# Ghidra export script — functions
# Built by Olivia — https://discord.gg/ojailbreaks
import json
from ghidra.program.model.listing import FunctionManager

fm = currentProgram.getFunctionManager()
funcs = []
for f in fm.getFunctions(True):
    funcs.append({{
        "address": str(f.getEntryPoint()),
        "name": f.getName(),
        "size": f.getBody().getNumAddresses(),
        "signature": str(f.getSignature()),
    }})

result = {{
    "source": "ghidra_supertool",
    "binary": "{binary_name}",
    "function_count": len(funcs),
    "functions": funcs,
}}

outpath = r"{os.path.join(output_dir, binary_name + '_functions.json')}"
with open(outpath, "w") as fh:
    json.dump(result, fh, indent=2)
print("[supertool] exported %d functions to %s" % (len(funcs), outpath))
'''

    scripts['strings'] = f'''# Ghidra export script — strings
# Built by Olivia — https://discord.gg/ojailbreaks
import json
from ghidra.program.util import DefinedDataIterator

strings = []
for d in DefinedDataIterator.definedStrings(currentProgram):
    val = d.getValue()
    if val and len(str(val)) >= 4:
        strings.append({{
            "address": str(d.getAddress()),
            "value": str(val),
            "length": len(str(val)),
        }})

result = {{
    "source": "ghidra_supertool",
    "binary": "{binary_name}",
    "string_count": len(strings),
    "strings": strings,
}}

outpath = r"{os.path.join(output_dir, binary_name + '_strings.json')}"
with open(outpath, "w") as fh:
    json.dump(result, fh, indent=2)
print("[supertool] exported %d strings to %s" % (len(strings), outpath))
'''

    scripts['decompile'] = f'''# Ghidra export script — decompile all
# Built by Olivia — https://discord.gg/ojailbreaks
from ghidra.app.decompiler import DecompInterface

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

decomp = DecompInterface()
decomp.openProgram(currentProgram)

fm = currentProgram.getFunctionManager()
outpath = r"{os.path.join(output_dir, binary_name + '_decompiled.c')}"

done = 0
failed = 0
with open(outpath, "w") as fh:
    fh.write("/* Ghidra decompilation of %s */\\n" % "{binary_name}")
    fh.write("/* Built by Olivia — https://discord.gg/ojailbreaks */\\n\\n")
    for f in fm.getFunctions(True):
        try:
            result = decomp.decompileFunction(f, 30, None)
            if result and result.decompileCompleted():
                fh.write("/* ---- %s @ %s ---- */\\n" % (f.getName(), str(f.getEntryPoint())))
                fh.write(str(result.getDecompiledFunction().getC()))
                fh.write("\\n\\n")
                done += 1
            else:
                fh.write("/* ---- %s @ %s : FAILED ---- */\\n\\n" % (f.getName(), str(f.getEntryPoint())))
                failed += 1
        except Exception as e:
            fh.write("/* ---- %s : ERROR %s ---- */\\n\\n" % (f.getName(), str(e)))
            failed += 1

decomp.dispose()
print("[supertool] decompiled %d/%d functions (%d failed) to %s" % (done, done+failed, failed, outpath))
'''

    scripts['imports'] = f'''# Ghidra export script — imports
# Built by Olivia — https://discord.gg/ojailbreaks
import json
from ghidra.program.model.symbol import SymbolType

st = currentProgram.getSymbolTable()
imports = {{}}
for sym in st.getAllSymbols(True):
    if sym.getSymbolType() == SymbolType.FUNCTION and sym.isExternal():
        ns = sym.getParentNamespace().getName()
        if ns not in imports:
            imports[ns] = []
        imports[ns].append({{
            "name": sym.getName(),
            "address": str(sym.getAddress()),
        }})

result = {{
    "source": "ghidra_supertool",
    "binary": "{binary_name}",
    "module_count": len(imports),
    "imports": [
        {{"module": mod, "count": len(entries), "entries": entries}}
        for mod, entries in imports.items()
    ],
}}

outpath = r"{os.path.join(output_dir, binary_name + '_imports.json')}"
with open(outpath, "w") as fh:
    json.dump(result, fh, indent=2)
print("[supertool] exported imports from %d modules to %s" % (len(imports), outpath))
'''

    return scripts.get(export_type, '')


def cmd_analyze(args):
    ghidra = find_ghidra()
    if not ghidra:
        print("  [!] Ghidra not found. Set GHIDRA_DIR env var or install Ghidra.")
        print("  [!] Expected: GHIDRA_DIR/support/analyzeHeadless.bat")
        return

    headless = os.path.join(ghidra, "support", "analyzeHeadless.bat")
    target = os.path.abspath(args.target)
    binary_name = os.path.splitext(os.path.basename(target))[0]

    if not os.path.isfile(target):
        print(f"  [!] file not found: {target}")
        return

    # temp project
    proj_dir = tempfile.mkdtemp(prefix="supertool_ghidra_")
    proj_name = "supertool_analysis"

    os.makedirs(EXPORTS_DIR, exist_ok=True)

    exports = args.export or []
    if 'all' in exports:
        exports = ['functions', 'strings', 'imports', 'decompile']

    # generate scripts
    script_dir = os.path.join(proj_dir, "scripts")
    os.makedirs(script_dir)

    post_scripts = []
    for exp_type in exports:
        script_content = _gen_export_script(exp_type, EXPORTS_DIR, binary_name)
        if script_content:
            script_path = os.path.join(script_dir, f"export_{exp_type}.py")
            with open(script_path, 'w') as f:
                f.write(script_content)
            post_scripts.extend(["-postScript", script_path])

    # build command
    cmd = [
        headless, proj_dir, proj_name,
        "-import", target,
        "-overwrite",
    ]
    cmd.extend(post_scripts)

    print(f"  [*] running Ghidra headless analysis...")
    print(f"  [*] target: {target}")
    print(f"  [*] exports: {', '.join(exports) if exports else 'none (analysis only)'}")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        if result.returncode == 0:
            print(f"  [+] analysis complete")
        else:
            print(f"  [!] Ghidra exited with code {result.returncode}")

        for line in result.stdout.splitlines():
            if '[supertool]' in line:
                print(f"  {line.strip()}")

        if result.stderr:
            errors = [l for l in result.stderr.splitlines() if 'ERROR' in l or 'Exception' in l]
            for e in errors[:5]:
                print(f"  [!] {e.strip()}")

    except subprocess.TimeoutExpired:
        print(f"  [!] Ghidra timed out after 600s")
    except FileNotFoundError:
        print(f"  [!] could not run: {headless}")

    # cleanup project
    try:
        shutil.rmtree(proj_dir, ignore_errors=True)
    except Exception:
        pass


def cmd_import(args):
    """Import Ghidra exports into supertool pipeline (same as ida_import)."""
    ida_import = os.path.join(SUPERTOOL_ROOT, 'tools', 'ida_bridge', 'ida_import.py')
    if os.path.isfile(ida_import):
        print(f"  [*] using ida_import.py for analysis (compatible format)")
        cmd = [PYTHON, ida_import, 'info', args.file]
        subprocess.run(cmd)
    else:
        data = json.load(open(args.file, encoding='utf-8-sig'))
        print(f"\n  source:    {data.get('source', '?')}")
        print(f"  binary:    {data.get('binary', '?')}")
        for key in data:
            if key.endswith('_count'):
                print(f"  {key}: {data[key]}")


def cmd_list(args):
    if not os.path.isdir(EXPORTS_DIR):
        print(f"  no exports directory")
        return
    from pathlib import Path
    files = sorted(Path(EXPORTS_DIR).glob("*"))
    if not files:
        print(f"  no exports found")
        return
    print(f"\n  === EXPORTS ({EXPORTS_DIR}) ===\n")
    for f in files:
        size = f.stat().st_size
        source = ''
        if f.suffix == '.json':
            try:
                d = json.load(open(f, encoding='utf-8-sig'))
                source = d.get('source', '')
            except Exception:
                pass
        print(f"  {f.name:<45s}  {size:>10,} bytes  {source}")
    print()


def main():
    ap = argparse.ArgumentParser(description='ghidra_bridge — Ghidra headless integration. Built by Olivia.')
    sub = ap.add_subparsers(dest='command')

    p = sub.add_parser('analyze', help='analyze binary with Ghidra headless')
    p.add_argument('target', help='binary to analyze')
    p.add_argument('--export', nargs='*', choices=['functions', 'strings', 'imports', 'decompile', 'all'],
                   help='what to export')

    p = sub.add_parser('import', help='import Ghidra export for analysis')
    p.add_argument('file', help='JSON export file')

    sub.add_parser('list', help='list available exports')

    args = ap.parse_args()
    if not args.command:
        ap.print_help()
        return

    {'analyze': cmd_analyze, 'import': cmd_import, 'list': cmd_list}[args.command](args)


if __name__ == '__main__':
    main()
