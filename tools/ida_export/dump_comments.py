"""Dump every comment and named item from an IDA database.

The .i64 files shipped inside the Liberty bundle were produced by analysing the
.pyd, so the expected win is not function names - it is comments, structure
names and bookmarks, the things a person leaves while working.
"""
import json
import os
import sys

import idaapi
import idautils
import idc


def out_path():
    base = idc.get_input_file_path()
    if not base:
        try:
            base = idaapi.get_idb_path()
        except Exception:
            base = ""
    if not base:
        base = os.path.join(os.path.expanduser("~"), "ida_comments")
    return base + ".comments.json"


def collect():
    data = {"input": idc.get_input_file_path() or
                     (idaapi.get_idb_path() if hasattr(idaapi, "get_idb_path") else ""),
            "function_comments": {}, "comments": {}, "extra": {}}

    for ea in idautils.Functions():
        cmt = idaapi.get_func_cmt(ea, False) or idaapi.get_func_cmt(ea, True)
        if cmt:
            data["function_comments"][idc.get_func_name(ea)] = cmt[:4000]

    for ea in idautils.Heads():
        cmt = idc.get_cmt(ea, False)
        if cmt:
            data["comments"][hex(ea)] = cmt[:400]

    # every name that is not IDA's own auto-generated form
    named = {}
    for ea, name in idautils.Names():
        if name.startswith(("sub_", "FUN_", "loc_", "off_", "byte_", "word_", "dword_",
                            "qword_", "unk_", "a", "flt_", "dbl_", "stru_")):
            continue
        named[hex(ea)] = name
    data["named"] = named

    # structs and enums the analyst kept
    try:
        import ida_typeinf
        types = []
        limit = ida_typeinf.get_ordinal_qty(None)
        for ordinal in range(1, min(limit, 4000)):
            t = ida_typeinf.tinfo_t()
            if ida_typeinf.get_numbered_type(None, ordinal, t):
                name = t.get_type_name() or ""
                if name:
                    types.append(name)
        data["types"] = types[:500]
    except Exception as exc:
        data["types_error"] = repr(exc)[:120]
    return data


def main():
    path = out_path()
    data = collect()
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    idc.qexit(0)


main()
