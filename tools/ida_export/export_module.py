"""IDA batch export: modules, imports, strings, functions, decompiled C.

Run by idat via -S.  IDA Pro with Hex-Rays decompiles; without it the script
still exports everything else.  Output is one JSON file so the caller reads
facts, not console text.

    idat64 -A -S"export_module.py <out.json>" target.pyd
"""
import json
import os
import sys

import idaapi
import idautils
import idc

OUT = None


def arg_path():
    """where to write the JSON.

    idat's -S does not survive an argument list passed through a shell: the
    second token is read as an input file and the run dies with 'could not
    locate file'.  So the script path is the only argument, and the output is
    derived from the input's own name next to it.

    When the target is an .i64 database rather than a .pyd, there is no
    'input file path' at all - get_input_file_path() returns None - so fall
    back to the database path.
    """
    for token in sys.argv:
        if token.lower().endswith(".json"):
            return token
    base = idc.get_input_file_path()
    if not base:
        try:
            base = idaapi.get_idb_path()
        except Exception:
            base = ""
    if not base:
        base = os.path.join(os.path.expanduser("~"), "ida_export")
    return base + ".ida.json"


def collect():
    out = {}
    out["input"] = idc.get_input_file_path()
    out["imagebase"] = hex(idaapi.get_imagebase())
    out["processor"] = idaapi.get_inf_structure().procname if hasattr(idaapi, "get_inf_structure") else ""

    out["segments"] = []
    for seg in idautils.Segments():
        s = idaapi.getseg(seg)
        if not s:
            continue
        out["segments"].append({
            "name": idc.get_segm_name(seg),
            "start": hex(s.start_ea),
            "end": hex(s.end_ea),
            "perm": s.perm,
        })

    out["entrypoints"] = []
    for i in range(idaapi.get_entry_qty()):
        ordinal = idaapi.get_entry_ordinal(i)
        ea = idaapi.get_entry(ordinal)
        try:
            name = idaapi.get_entry_name(ordinal) or idc.get_func_name(ea) or ""
        except Exception:
            name = ""
        out["entrypoints"].append({"name": name, "addr": hex(ea)})

    # imports: a CPython extension's imports say which API surface it uses
    imports = {}
    for i in range(idaapi.get_import_module_qty()):
        mod = idaapi.get_import_module_name(i)
        names = []

        def cb(ea, name, ordinal, _mod=mod):
            names.append(name or ("#%d" % ordinal))
            return True

        idaapi.enum_import_names(i, cb)
        imports[mod] = names[:400]
    out["imports"] = imports

    # strings: the schema keys and error text
    strings = []
    for ea in idautils.Strings():
        try:
            text = str(ea)
        except Exception:
            continue
        if text:
            strings.append({"addr": hex(ea.ea), "text": text[:200]})
        if len(strings) >= 4000:
            break
    out["strings"] = strings

    # functions, with their thunks resolved
    funcs = []
    for ea in idautils.Functions():
        funcs.append({"addr": hex(ea), "name": idc.get_func_name(ea),
                      "size": idc.get_func_attr(ea, idc.FUNCATTR_END) - ea})
    out["functions"] = funcs

    # decompile: every function if Hex-Rays is present
    decompiled = {}
    have_hexrays = idaapi.init_hexrays_plugin()
    out["hexrays"] = bool(have_hexrays)
    if have_hexrays:
        import ida_hexrays
        for item in funcs[:400]:
            ea = int(item["addr"], 16)
            try:
                cfunc = ida_hexrays.decompile(ea)
            except Exception:
                continue
            if cfunc:
                decompiled[item["name"]] = str(cfunc)
    out["decompiled"] = decompiled
    return out


def main():
    global OUT
    OUT = arg_path() or os.path.join(os.path.dirname(idc.get_input_file_path()),
                                     "ida_export.json")
    data = collect()
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    idc.qexit(0)


main()
