"""pyd_introspect — read a compiled Python extension module's real API.

The problem this solves
-----------------------
A Nuitka- or Cython-built `.pyd` hides its bodies, and when the constants blob is
protected (`no_crc_verified_candidate`, `unknown constant tag`) even the function
names are gone. Static extraction stops there.

But the module is still an ordinary CPython extension. Import it into a matching
interpreter and every signature is available through `inspect`:

    functions, real arg lists, docstrings (the first line usually says what the
    function is for), classes, class members, and module-level data.

That is how Plugged Vision's whole licence gate was mapped without running the
app: `pv_authority`, `native_keyauth_client`, `license_models`,
`auth_session`, `activation_engine` all imported clean in stock Python 3.11 and
handed over `check_key`, `AuthStatus`, and `AuthorizationLease` in full.

Match the interpreter to the tag
--------------------------------
The extension tag tells you which Python to use:

    cp311-win_amd64  ->  Python 3.11 x64
    cp312-win_amd64  ->  Python 3.12 x64
    cp311-...-pyd    same thing, older tag

A mismatch fails at import with `ModuleNotFoundError` or a magic-number error.
Pass `--python` when the right one is not first on PATH.

Sibling imports
---------------
Modules import each other by bare name (`license_models`, `auth_gui_model`), so
the directory containing them has to be on `sys.path` before the load. `--path`
does that, and defaults to the target's own directory. Without it you get
`ModuleNotFoundError: No module named 'license_models'` even though the file is
right there.

Usage
-----
    python pyd_introspect.py <file-or-dir> [--path DIR] [--json] [--out FILE]

    python pyd_introspect.py "app\\payload\\lib" --json --out api.json
    python pyd_introspect.py "app\\payload\\lib\\pv_authority.cp311-win_amd64.pyd"
"""
import argparse
import importlib.util
import inspect
import json
import os
import sys
from importlib.machinery import ExtensionFileLoader


def _sig(obj):
    try:
        return str(inspect.signature(obj))
    except Exception:
        return ""


def _first_doc(obj):
    doc = inspect.getdoc(obj) or ""
    for line in doc.splitlines():
        line = line.strip()
        if line:
            return line[:220]
    return ""


def _load(path, module_name):
    spec = importlib.util.spec_from_file_location(module_name, path,
                                                  loader=ExtensionFileLoader(module_name, path))
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def describe_module(module, name):
    entry = {"module": name, "file": getattr(module, "__file__", ""),
             "functions": {}, "classes": {}, "data": {}}

    for attr in dir(module):
        if attr.startswith("__"):
            continue
        try:
            val = getattr(module, attr)
        except Exception as exc:
            entry["data"][attr] = f"<raises {type(exc).__name__}>"
            continue

        if inspect.isclass(val):
            cls = {"doc": _first_doc(val), "members": {}}
            # Only members declared on the class itself. An enum inherits forty
            # str methods and a dataclass inherits object's; listing those buries
            # the four members that matter.
            own = getattr(val, "__dict__", {})
            names = sorted(set(own) | set(getattr(val, "__annotations__", {}) or {}))
            for member in names:
                if member.startswith("__"):
                    continue
                try:
                    mv = getattr(val, member)
                except Exception:
                    continue
                if callable(mv):
                    cls["members"][member] = {"signature": _sig(mv), "doc": _first_doc(mv)}
                else:
                    try:
                        cls["members"][member] = {"value": repr(mv)[:200]}
                    except Exception:
                        pass
            entry["classes"][attr] = cls
        elif callable(val):
            entry["functions"][attr] = {"signature": _sig(val), "doc": _first_doc(val)}
        else:
            try:
                entry["data"][attr] = repr(val)[:300]
            except Exception:
                entry["data"][attr] = "<unrepresentable>"

    return entry


def print_module(entry):
    print("=" * 78)
    print(f"{entry['module']}")
    print(f"  {entry['file']}")
    print("=" * 78)

    if entry["functions"]:
        print("\n[functions]")
        for name, meta in sorted(entry["functions"].items()):
            print(f"  {name:<32} {meta['signature']:<44} {meta['doc']}")

    if entry["classes"]:
        print("\n[classes]")
        for cname, cls in sorted(entry["classes"].items()):
            print(f"  {cname}")
            if cls["doc"]:
                print(f"      {cls['doc']}")
            for m, meta in sorted(cls["members"].items()):
                if "signature" in meta:
                    print(f"      .{m:<28} {meta['signature']:<40} {meta.get('doc', '')}")
                elif "value" in meta:
                    print(f"      .{m:<28} = {meta['value']}")

    if entry["data"]:
        print("\n[data]")
        for name, value in sorted(entry["data"].items()):
            print(f"  {name:<32} = {value}")

    print()


def main():
    ap = argparse.ArgumentParser(description="introspect compiled Python extension modules")
    ap.add_argument("target", help="a .pyd/.so or a directory of them")
    ap.add_argument("--path", default="", help="extra sys.path entry (default: the target's folder)")
    ap.add_argument("--only", default="", help="comma-separated module basenames to load")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of text")
    ap.add_argument("--out", default="", help="write the report to a file")
    args = ap.parse_args()

    target = os.path.abspath(args.target)
    if os.path.isdir(target):
        base = target
        files = sorted(f for f in os.listdir(base)
                       if f.endswith((".pyd", ".so")))
    else:
        base = os.path.dirname(target)
        files = [os.path.basename(target)]

    if args.only:
        wanted = {w.strip() for w in args.only.split(",") if w.strip()}
        files = [f for f in files if any(w in f for w in wanted)]

    search = os.path.abspath(args.path) if args.path else base
    if search not in sys.path:
        sys.path.insert(0, search)

    print(f"python  {sys.version.split()[0]}  {sys.maxsize > 2**32 and 'x64' or 'x86'}", file=sys.stderr)
    print(f"search  {search}", file=sys.stderr)
    print(f"targets {len(files)}", file=sys.stderr)

    reports = []
    failures = []
    for fname in files:
        path = os.path.join(base, fname)
        module_name = fname.split(".cp3")[0].split(".so")[0].split(".pyd")[0]
        try:
            module = _load(path, module_name)
        except BaseException as exc:
            failures.append({"file": fname, "error": f"{type(exc).__name__}: {exc}"})
            continue
        reports.append(describe_module(module, module_name))

    if args.json:
        payload = json.dumps({"modules": reports, "failed": failures}, indent=2)
    else:
        lines = []
        for entry in reports:
            buf = []
            import io
            old = sys.stdout
            sys.stdout = buf = io.StringIO()
            print_module(entry)
            sys.stdout = old
            lines.append(buf.getvalue())
        if failures:
            lines.append("=" * 78)
            lines.append("[failed to load]")
            for f in failures:
                lines.append(f"  {f['file']:<52} {f['error']}")
        payload = "\n".join(lines)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload)
        print(f"wrote {args.out}", file=sys.stderr)
    else:
        print(payload)

    if failures:
        print(f"\n{len(failures)} module(s) failed to load", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
