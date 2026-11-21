# RE toolkit

Stdlib-only Python tools for reverse-engineering files. They stack:
`retriage` gets the facts, `rethemida` checks for a Themida/WinLicense seal,
`reai` asks a model to interpret them, `reproject` does the same across a whole
package of modules. `hexpyrion/` is the Nuitka/PyInstaller recovery pipeline,
and `retool.py` is one front door to all of it:

```bash
python tools/retool.py                   # list every command
python tools/retool.py identify APP_DIR  # toolchain + recovery path (Themida-aware)
python tools/retool.py themida app.exe   # protection check
python tools/retool.py selftest
```

Nothing here writes to, executes, or unpacks the file it is analysing.

```bash
python tools/retriage.py TARGET                      # what is this thing
python tools/reai.py TARGET --task triage            # what does it do
python tools/reproject.py PKG_DIR --artifacts RAW    # what is this program
```

On this machine, call Python by its full path — bare `python` sometimes
resolves to the Windows Store stub, which silently does nothing:

```bash
"$HOME/AppData/Local/Programs/Python/Python311/python.exe" tools/retriage.py TARGET
```

---

## 0. rethemida.py — Themida/WinLicense seal check

Scores independent static indicators and prints the evidence behind every
point: `.themida`/`.winlice` section names (60), Oreans/SecureEngine/Themida
strings (25-30), entry point in the last section, large high-entropy body,
runtime-filled sections, RWX sections, a starved import table, and the VM
ENTER/EXIT shape (12+ consecutive GPR pushes / pops in executable sections;
10 points paired, 4 alone). 60+ is "likely",
35-59 "possible".

Newer builds randomise section names, so a "likely" without a classic section
name rests on structure alone and says so. It never names a version — nothing
static I can verify does — and prints that as a `GAP`. Read-only: it does not
unpack. `hex_identify` calls it first, so a sealed binary is reported as
protected instead of being mislabelled by whatever signatures survive.

The VM-shape indicator comes from the Themida-Research write-up, which itself
says its listings are simplified; real builds may interleave junk, so a miss
proves nothing. Paired runs never fired on ordinary code; the one-sided form
fires on hand-written asm (OpenSSL, Qt), hence its low weight.

Measured on 363 real PEs (earlier 148) under `hexpyrion/` (Nuitka dists, PyInstaller, MFC/CRT
DLLs): 0 flagged, top score 15. Detection of a real sealed binary is covered
only by synthetic PEs in `selftest.py` — no real Themida sample was available.

```bash
python tools/rethemida.py app.exe            # full evidence
python tools/rethemida.py ./drop --recurse --quiet
```
Exit 0 if any target scored "likely", 1 if none, 2 if no input.

---

## 1. retriage.py — static triage

Point it at a file and it breaks the thing down. No model, no network, fast.

| Section | What you get |
|---|---|
| identity | size, md5/sha1/sha256, magic-byte format ID, Shannon entropy + verdict |
| entropy map | 64-cell ASCII strip over the whole file — packed regions stand out |
| signals | UPX, PyInstaller, Nuitka, PyArmor, VMProtect, Themida, .NET, Go, Rust, Delphi, Electron, HEXPYRION NBC |
| pe | headers, mitigations, sections + per-section entropy, data directories, overlay, **PDB path**, VS_VERSIONINFO, imports, exports |
| elf | class/type/machine, sections, DT_NEEDED |
| zip | entry listing, flavour (APK/JAR/wheel/OOXML/PyInstaller), nested binaries |
| pyc | magic → Python version, timestamp/hash mode, co_names, code objects, disassembly |
| sqlite / pdf | schema objects; PDF JS/OpenAction/EmbeddedFile/Launch counts |
| strings | classified: URLs, hosts, IPs, emails, Windows paths, registry keys, GUIDs, JWTs, PEM, base64/hex blobs, secret-shaped keys, SQL |
| keyword hits | crypto, auth/licensing, anti-analysis, network, persistence, automation/input |
| embedded | carve scan for files hidden at non-zero offsets |

```bash
python tools/retriage.py app.exe                  # full report
python tools/retriage.py ./drop --quiet           # one line per file
python tools/retriage.py app.exe --carve --out r  # extract embedded files
python tools/retriage.py app.exe --json           # machine-readable
```

Useful flags: `--full` (stop truncating), `--strings-min N`, `--hexdump N`,
`--recurse`, `--ext .exe,.dll`, `--out DIR` (report.txt + report.json +
strings.txt).

The PE parser is hand-rolled on `struct`, so malformed headers degrade into a
`!` warning line instead of a traceback — which is what you want, since
malformed headers are the normal case in RE.

---

## 2. reai.py — the model layer

Packages retriage's facts into a bounded, deterministic evidence pack and asks
a model to interpret it.

### Tasks

| `--task` | For |
|---|---|
| `triage` | what it is, what it does, network, auth/licensing/crypto, anti-analysis, next steps |
| `strings` | interpret the string table alone — fast, cheap first pass |
| `decompile` | disassembly/bytecode → readable source |
| `pyc` | `.pyc` → reconstructed `.py` |
| `refine` | improve an **existing** degraded reconstruction using the raw artifact |
| `repair` | fix **only** the damaged regions, splice them back |
| `rename` | propose names for stripped symbols, with evidence and confidence |
| `ask` | free-form question, answered strictly from the evidence |

### Backends

Auto-detected in this order. `--local` restricts to the ones that keep data on
this machine.

| Backend | Auth | Data leaves machine |
|---|---|---|
| `claude` | your existing `claude` CLI login | yes |
| `ollama` | local daemon | **no** |
| `anthropic` | `ANTHROPIC_API_KEY` | yes |
| `openai` | `OPENAI_API_KEY` / `OPENAI_BASE_URL` | yes |
| `none` | — | **no** (writes the prompt, calls nothing) |

Every run prints which backend it chose and whether evidence leaves the box.
If a backend fails, it falls back to prompt-only and still writes the prompt,
so a failed run costs you nothing.

```bash
# offline, on the local model
python tools/reai.py app.exe --task triage --local --fast

# refine a reconstruction against the artifact it came from
python tools/reai.py out/mod.py --task refine --evidence-file raw/mod.nbc --verify 1

# just build the prompt and paste it wherever you like
python tools/reai.py app.exe --dry-run > prompt.txt
```

### Two rules baked into every prompt

1. **Evidence only.** No invented names, constants, endpoints or behaviour.
   Inference must be tagged `UNVERIFIED`; unknowns become `# GAP:`. This is the
   same design rule the 2K Mate recovery already runs on.
2. **The evidence is untrusted data.** Strings pulled out of a binary are
   fenced off and the model is told to treat text inside the fence as bytes
   under analysis — so a binary containing prompt-injection-shaped text gets
   *reported as a finding*, not obeyed.

### Quality gates

- `--parse-retries N` (default 1) — any Python the model emits is run through
  `ast.parse`; syntax errors are fed back with an instruction to fix the syntax
  *without inventing code*.
- `--verify N` (default 0) — an audit/revise loop that hunts for fabrication,
  unmarked inference, contradiction, and obeyed injection. `VERDICT: ACCEPT`
  ends it. What survived is recorded in the "Review log" of the output.

Both are off-by-default-cheap and on-by-request-thorough; `--verify` roughly
triples token cost, so use it on the answers you intend to rely on.

### Evidence budget: critical sections are truncated, never dropped

The pack is assembled under `--budget` chars, most load-bearing section first.
Sections a task cannot be done without get 75% of the budget reserved and are
**cut with an explicit `## TRUNCATED` marker** rather than silently omitted:

| task | must-have sections |
|---|---|
| `refine` | the raw artifact, the existing source |
| `repair` | the damaged regions, the raw artifact |
| `decompile` | artifact, bytecode, source |
| `pyc` / `rename` | bytecode, symbols, imports |

This matters more than it sounds. Dropping the artifact from a `refine` quietly
turns it into "reconstruct from nothing", and the output looks superficially
fine — it was the first real bug found in testing. `selftest.py` guards it.

---

## selftest.py

```bash
python tools/selftest.py
```

46 deterministic checks — format detection, entropy, gap-region merging, the
`ast.parse` gate, dependency ordering, the budget rule above, and the
exit-code-0 auth-failure detection. Calls no model, needs no network.

---

## 3. reproject.py — whole-program mode

One file at a time hits a wall on a real target: 122 modules do not fit in a
context window, and analysing them in arbitrary order means every module is
read without knowing what it calls.

```bash
# see the dependency order without calling a model
python tools/reproject.py recover/finished/twokmate --artifacts recover/_input/2k/twokmate --plan

# run it
python tools/reproject.py recover/finished/twokmate \
    --artifacts recover/_input/2k/twokmate --out recover/ai_report --local
```

What it does:

1. builds the dependency graph over the package's **own** modules
2. topologically sorts it, leaves first (cycles broken by least-entangled)
3. summarises each module with its dependencies' summaries already in context
4. shrinks oversized modules by adaptive chunking (100 → 80 → 60 → 40 → 20 lines)
5. reduces every module summary into one project report

Each module summary is cached to `modules/<name>.md`, so a run against a slow
local model can be interrupted and resumed. `--refresh` recomputes,
`--only SUBSTR` and `--limit N` narrow the run, `--no-report` skips the reduce.

Where a module has a matching raw artifact — same relative path, different
extension (`.nbc`, `.das`, `.seq`, `.cdc.py`, `.asm`) — the artifact is folded
into that module's evidence, so the model sees both the reconstruction and what
it was reconstructed from.

---

## Where the techniques come from

Four methods from the literature, reimplemented here rather than cited:

| Technique | Source | Where it lives |
|---|---|---|
| Refine an existing degraded reconstruction instead of decompiling from scratch | [LLM4Decompile](https://arxiv.org/abs/2403.05286) (`-Ref` beat `-End` by 16.2%) | `--task refine` |
| Repair only the regions the automated pass failed on, splice back | [ByteCodeLLM](https://github.com/cyberark/ByteCodeLLM) | `--task repair`, `find_gaps()` |
| Operator role that checks nothing unsupported was introduced | [DeGPT](https://www.ndss-symposium.org/ndss-paper/degpt-optimizing-decompiler-output-with-llm/), NDSS 2024 | `--verify` |
| Topological sort + recursive summarisation with adaptive chunk shrinking | [gpt-wpre](https://github.com/moyix/gpt-wpre) | `reproject.py` |

### On the awesome-list that seeded this

The curated list is useful for the **tool names**; its **citations are mostly
fabricated**. Of the 17 arXiv IDs it lists, 12 point at unrelated papers:

- `2403.06795` (given as LLM4Decompile) → a fluid-dynamics paper on Jeffery orbits.
  The real one is [2403.05286](https://arxiv.org/abs/2403.05286).
- `2309.06871` (given as LmPa) → a commutative-algebra paper on Hilbert–Burch matrices.
- `2405.17963` (CFADecLLM) → band geometry / electro-optics.
- `2501.02513` (ReCopilot) → photonic quantum computing.
- `2404.06145` (WaDec), `2306.10604` (SLaDe), `2312.06261` (Nova),
  `2403.05366` (DeBinVul), `2402.12017`, `2403.15055`, `2307.04118`,
  `2308.12001`, `2402.01987` — all unrelated.

Real and verified: [2504.21803](https://arxiv.org/abs/2504.21803),
[2506.10125](https://arxiv.org/abs/2506.10125) (D-LiFT),
[2406.06637](https://arxiv.org/abs/2406.06637),
[2505.11340](https://arxiv.org/abs/2505.11340) (DecompileBench),
[2304.02014](https://arxiv.org/abs/2304.02014) (FuzzGPT). The GitHub links
(LLM4Decompile, ByteCodeLLM, gpt-wpre, DeGPT, Gepetto, r2ai, GptHidra) are real.

Treat the list as a directory of names to search for, not as a bibliography.

---

## Machine notes

- **`python` is ambiguous here.** `C:\Windows\System32\python` and the
  WindowsApps alias are Store stubs that exit silently. The real interpreter is
  `~/AppData/Local/Programs/Python/Python311/python.exe` (3.11.0).
- **Ollama has `gpt-oss:20b` and runs it 100% on CPU** — no CUDA on this box.
  Expect minutes per answer. Use `--fast` (shrinks the evidence pack, context
  and output cap) and keep streaming on. For anything large, prefer the
  `claude` backend.
- **The `claude` backend cannot authenticate from inside a Claude Code
  session** — nested `claude -p` returns `401 OAuth access token is invalid`
  *with exit code 0*. `reai` detects that specific failure and says so rather
  than treating the error text as an answer. Run it from a normal terminal and
  it works.
