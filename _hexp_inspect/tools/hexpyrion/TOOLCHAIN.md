# HEXPYRION toolchain — the recovery pipeline

Tools added while rebuilding 2KCV / Allstar / 2K Mate. All are **free to run**
(no model credits) and reusable on any Nuitka or PyInstaller app.

## The workflow

```
  binary ──► hex_identify ──► (routes by toolchain)
                │
                ├─ PyInstaller / .pyc / marshal blob ──► hex_pyrecover ──► source + GAPS
                │
                └─ Nuitka ──► NDX engine ──► raw source
                                   │
                                   ▼
                            hex_delift          (mechanical idioms + preamble)
                                   │
                                   ▼
                            hex_submap          (identified native helpers, tree-wide)
                                   │
                                   ▼
                            hex_brief / hex_rank (what's left, what matters)
                                   │
                                   ▼
                            hand-reconstruct only the real gaps
```

## Tools

### `hex_pyrecover.py` — one-command .pyc / marshal-blob recovery + gap isolation
Wraps raw marshal blobs with the right `.pyc` header, runs pycdc, then for every
function pycdc leaves "Decompyle incomplete" it runs **pycdas** and extracts just
that function's bytecode into `<name>_GAPS.txt`.
```
python hex_pyrecover.py app_code.bin --ref sibling.pyc --out out/
python hex_pyrecover.py extracted_dir/ --pyver 312 --out out/
```
Built after doing the Allstar Stabilizer 2.0 recovery by hand; it reproduces that
entire flow automatically. Only the flagged gaps need human work.

### `hex_delift.py` — deterministic un-lifting
AST rewrites of the lifter's mechanical idioms, each safety-gated:
slice recovery, `_type_of`→`type`, `UPDATE_STRING_DICT0`→`globals()[k]=v`,
`__import__('x')`→`x`, `via_PyErr_Format(v, <num>)`→`v * <num>`, per-scope temp
renaming, blank-run collapse, **and the Nuitka preamble strip**.

> **Preamble strip:** every recovered module carries loader boilerplate that is
> not user code and is partly broken (a bare `os.path.dirname()` with no args
> would raise on import). Stripping it is safe *and necessary*.

**Two safety gates (both matter):**
1. *Content loss* — reject the transform if it removes more than 12 statements.
2. *Undefined names* — reject if the count rises.

> Gate 1 exists because of a real bug: an early preamble strip deleted any
> top-level `class` that merely mentioned a Nuitka internal deep inside, eating
> 16,569 lines. Gate 2 did **not** catch it — deleting code also deletes its
> undefined names, so the metric *improved*. **Any cleaning transform needs a
> content-loss gate, because every quality metric improves when you delete code.**
> Always damage-check line counts before/after.

### `hex_submap.py` — identified native helpers, applied tree-wide
**Key insight: every module of an app comes from ONE binary, so a `sub_XXXX`
address means the same thing in every module.** Identify a helper once from its
usage, and one pass fixes it everywhere.
```
python hex_submap.py <tree> --map app.map --out <out> --report r.txt
```
Map kinds: `subscript` · `call:NAME` · `name:NAME` · `const:EXPR` · `identity` ·
`method:M` · `add` · `mul`

See `../2KMate_v2_base/twokmate.map` for a worked example (3,849 sites resolved).
How to identify a helper: grep its call sites and read the shape —
`f(a,b)` used as `arg=f(x,0); help=f(x,1)` is `a[b]`; `f().GaussianBlur(...)` is
`cv2`; `f()['k']=v` is `{}`; `f(x)[:64]` is `str`.

### `hex_helperid.py` — infer what each unnamed helper actually is
Automates the manual "grep the call sites and read the shape" step that feeds
`hex_submap`. Gathers evidence tree-wide per helper (arity histogram, attributes
accessed on the result, whether it's iterated / `next()`ed / indexed / sits in a
slice slot, literal arg shapes) and proposes map lines.
```
python hex_helperid.py <tree> --min 20 --out report.txt --map auto.map
```
- Matches attribute sets against module signatures (`.GaussianBlur` → `cv2`).
- Knows the CPython C-API names outright (`via_PyUnicode_Join` → `sep.join(seq)`).
- **Says AMBIGUOUS rather than guessing**, and prints the evidence so a human
  decides. Only `HIGH` confidence lands in the `--map` output.

> **Always review the generated map.** Reviewing mine caught three of my own
> bugs: (1) a bare 50% majority was being labelled HIGH — a coin-flip that would
> silently rewrite the other half; (2) "the result gets indexed" was treated as
> proof the helper *is* `a[b]`, when it only proves it *returns a container*;
> (3) a name exactly as wide as the format field produced no separating space, so
> `load_map` silently dropped that rule. Tool output is a hypothesis, not an answer.

### `hex_brief.py` — compact reconstruction brief for huge modules
Emits imports + constants + every signature, but **only** the functions that
still carry residue (with their exact lines). skele.py 47,535L → a 3,697L brief.

### `hex_rank.py` — which modules actually matter
Import graph + in-degree + reachability from entry points, plus a suggested
order. Caveat: apps that load modules dynamically will under-report — weight by
what the app actually does, not just the graph.

### `hex_cleanup.py` — triage
Buckets modules CLEAN / COSMETIC / PARTIAL / BROKEN to measure progress.

## Hard-won lessons
- **Ghidra is useless on Nuitka.** A Nuitka `.pyd` decompiles to CPython-API soup
  (669 unnamed `FUN_` functions, every `a*b` a `PyNumber_Multiply`). HEXPYRION's
  output is strictly better because it already recovered the structure. Ghidra is
  still right for genuine hand-written C/C++/Rust/Go.
- **A sibling app can rescue what another lost.** 2KCV's stabilizer timing was
  destroyed by Nuitka; Allstar Stabilizer 2.0 (PyInstaller) contained the same
  engine fully recoverable. Always check whether the user has another build.
- **Don't guess math.** Aim/timing/OCR code that is "scrambled but present" can be
  recovered; code the register simulator *overwrote* cannot. Guessing it produces
  silently-wrong behaviour — flag `# LOST` instead.
