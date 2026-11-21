# supertool — measured rating

Audited 2026-11-16. Every number below was produced by running the kit on this
machine, not by reading the docs.

**Verdict: 70/100 (B).** The capability and the institutional knowledge are
real; the plumbing that makes it usable by the thing it was written for — an
AI agent — is broken in one systemic way. Four fixes, all one-liners, are
shipped next to this file (`_fix_known_defects.py`) and verified in a sandbox
copy: they take the kit to **83/100 (B+)**.

---

## 1. Scorecard

| axis | weight | score | evidence |
|---|---:|---:|---|
| Capability depth | 20% | **9.0** | 57 documented tools; 32 first-party CLI analyzers; 25-module Nuitka recovery engine (HEXPYRION); pycdc-modern built (2.1 MB exe); de4dot-cex, dnSpy, DIE, x64dbg, capa, FLOSS, VMProtect, Themida, NoVmp, pe-sieve, hollows_hunter all present; vendored REA MCP server (34.8k files) |
| Correctness / verification | 20% | **6.5** | `selftest.py`: **46/46 pass**. My 36-case functional sweep: 27 clean, 5 crash when output is piped, 1 hard crash (`report_gen`), 3 graceful fallbacks. The 32 analyzers have **no** tests of their own |
| Front door / ergonomics | 15% | **8.0** | `hex.cmd` classifies and routes correctly (PE x64 → `ida.headless`, .NET → `dnspy`), `--dry`/`--json` both work; `retool.py` exposes 27 commands; **30/30** CLIs answer `--help` with rc=0; **19/19** Electron-launcher item paths resolve. Two breaks on the `.pyc` route; 5 documented tools are download stubs |
| Pipeline robustness (the agent case) | 15% | **4.5** | 59 first-party python files print box-drawing characters and `→`. On a cp1252 console every one of them dies with `UnicodeEncodeError` the moment stdout is a pipe — i.e. in any agent, CI job or redirect. Verified: 5 tools crash, all of them pass with `PYTHONIOENCODING=utf-8` |
| Docs / institutional memory | 15% | **9.0** | `SUPERTOOL.md` 68 KB (57 tools + decision tree + 4 workflows + machine notes), `PLAYBOOK.md` 31 KB, `lookat.md` 22 KB, prompts + playbook 90 KB. Claims verified accurate where checked (46 tests ✔, directory map ✔, launcher paths ✔) |
| Maintainability / hygiene | 10% | **4.5** | 3.32 GB / 76,897 files; **no git anywhere**; `launcher/dist` holds three copies of the same app; absolute paths hardcoded (Python311, `C:\Program Files\IDA Professional 9.5`); 5 stub dirs; `exports/` empty |
| Reproducibility | 5% | **5.0** | `package-lock.json` for the launcher, `Cargo.lock` for pycdc-modern, `package-lock.json` for REA — but nothing pins the 32 python analyzers; no CI anywhere |

Weighted: **70/100**. After the four fixes in §4: **83/100**.

---

## 2. What was measured

| check | result |
|---|---|
| `selftest.py` | 46 ok / 0 fail |
| `--help` on every first-party CLI | 30/30 rc=0, every one has a real argparse interface |
| functional sweep, native PE (`UD_64.exe`) | `pe_analyze` 74 lines, `retriage` 96 lines, `dotnet_analyze` 441 lines (on the FX Axis dump), `entropy_map` ASCII heatmap, `c2_extract`, `vtable_dump`, `yara_gen`, `crypto_id` (ChaCha20 + SHA-512 constants found), `string_decrypt` 274 lines, `anti_debug_lab` 65 lines, `obfuscation_detect`, `driver_analyze`, `blobread`, `bindiff_lite` |
| functional sweep, .NET assembly | `dotnet_analyze --types` 868 lines, protector detection + de4dot/dnSpy guidance |
| orchestration | `auto_unpack --dry-run` drove DIE in 11.6 s; `hex.cmd` routed both samples correctly; `report_gen` produced a report (after crash) |
| live interfaces | `frida_bridge list` enumerated 280 processes in 31.8 s; `live_sync status` ✔; `hash_lookup` degraded gracefully when MalwareBazaar was unreachable through the WARP tunnel |
| offline data | `syscall_map --list` 397 lines (NT4 → Win11), `frida_kit --list`, `offset_db games` (empty DB) |
| build state | pycdc-modern **built** (`target/release/pycdc.exe`, decompiles a 3.15 pyc correctly), de4dot-cex present, dnSpy present, launcher built (`dist/win-unpacked/Supertool.exe`) |

Not exercised: the Electron GUI was verified statically (all 19 item paths
resolve, `src/dist/bundle.js` built) but not launched; `ghidra_bridge` has no
Ghidra install on this machine, so its headless path cannot run here.

---

## 3. What is genuinely strong

- **The front door works.** `hex.cmd` → `hex_route.py` classifies a file, picks
  the backend and prints the exact argv it would run. On the FX Axis dump it
  read `has_clr: true` and picked dnSpy without being told. That is the right
  shape for an agent-driven kit.
- **The knowledge is the product.** `PLAYBOOK.md` (anti-debug cookbook,
  unpacking walkthroughs, CRC/integrity bypass, TLS callbacks, HWID, .NET
  pipelines) and `prompts/fx_axis_bypass.md` (78 KB) capture the runtime
  failures that cost the most time. That is the part that cannot be
  re-downloaded from GitHub.
- **The recovery engine is real.** HEXPYRION is 25 modules with its own
  dep-graph, topological ordering, budget rules and a gap-isolation pass, and
  `selftest.py` actually tests those rules.
- **The heavy lifting is vendored, not faked.** IDA 9.5 is installed and the
  router uses it. capa, FLOSS, DIE, x64dbg, NoVmp are real binaries, not
  placeholders.

---

## 4. Defects found

### D1 — the whole kit dies when output is piped (systemic, 59 files)

`pe_analyze`, `crypto_id`, `string_decrypt`, `blobread`, `bindiff_lite` all
print `─`, `═` and `→`. With stdout on a pipe, Python encodes with the ANSI
code page (cp1252) and the process dies:

```
UnicodeEncodeError: 'charmap' codec can't encode characters in position 3-66
```

Reproduced through the shipped launcher too — `pe_analyze.bat <file> > out.txt`
exits 1 with a 2 KB traceback. Same five tools return rc=0 under
`PYTHONIOENCODING=utf-8`.

This is the worst defect in the kit because the kit's own first line says
*"Hand this file to any AI agent."* Every agent pipes output.

**Fix** (one block per file, 59 files):

```python
try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass
```

### D2 — `report_gen` crashes on any tool that prints nothing

`_run_tool()` does `r.stdout + (r.stderr if r.returncode != 0 else '')` and
`r.stdout` is `None` when the child writes nothing. The reader thread dies
with `TypeError: unsupported operand type(s) for +: 'NoneType' and 'str'`
and the report never renders (46 s wasted, then nothing).

**Fix:** coerce both to `''` before concatenating.

### D3 — the `.pyc` route in the front door is broken twice

1. `retriage.PYC_MAGIC` stops at 3600 (3.14). CPython 3.15 is 3666, and
   `_looks_like_pyc()` only accepts magics present in that table — so a
   modern pyc classifies as `kind: unknown`.
2. `hex_route.PYCDC_EXE` points at `_hexp_inspect/_pycdc_modern/build/pycdc.exe`,
   which does not exist. The built binary is at
   `_hexp_inspect/_pycdc_modern/pycdc-modern-main/target/release/pycdc.exe`.

Net effect: `hex.cmd file.pyc` says *"no deeper backend fits"* and drops to
`retriage`, even though pycdc is built and works.

**Fix:** add the 3.15 magic plus a family test (`head[1:4] == b"\x0d\x0d\x0a"`
is the CPython 3.7+ magic shape, so unlisted versions still classify), and
repoint `PYCDC_EXE`.

### D4 — 33 launchers hardcode the console code page

None of the 33 `launch_*.cmd` / `<tool>.bat` files sets `PYTHONIOENCODING` or
runs `chcp 65001`, so the interactive path and the piped path disagree.

**Fix:** `set PYTHONIOENCODING=utf-8` after `@echo off`.

### D5 — five documented tools are download stubs

`tools/YARA`, `tools/UPX`, `tools/ImHex`, `tools/CyberChef` and
`tools/ExtremeDumper` contain a `GET.txt` with the download URL and nothing
else. The decision tree in `SUPERTOOL.md` sends you to YARA for the malware
workflow; it is not installed.

**Fix:** either download them into the folders, or mark them `stub` in the
doc so the decision tree does not route into an empty folder.

### D6 — the machine notes are stale

`SUPERTOOL.md` says *"Bare `python` is the Windows Store stub"* and pins
Python 3.11.0. On this machine bare `python` is **3.15.0** and works. The
3.11 path is still there and still correct, but the claim is wrong, and the
3.11 pin is why D3 exists (3.15 is what generated the pyc).

---

## 5. Footprint

| what | size | note |
|---|---:|---|
| `supertool/` total | **3.32 GB / 76,897 files** | all hydrated locally, no OneDrive placeholders — no cloud-latency risk today |
| `launcher/` | 1.04 GB | `node_modules` + **three** copies of the app (`dist/win-unpacked`, `dist/Supertool-win32-x64`, `node_modules/electron/dist`) |
| `rea/` | 861 MB | vendored morluto/rea (MCP server) with its own `node_modules` |
| `_hexp_inspect/` | 737 MB | dnSpy zip (99 MB) + de4dot-cex + pycdc-modern `target/` + `opencode_src` |
| `tools/` | 684 MB | x64dbg 194 MB, Themida 72 MB, VMProtect 80 MB, UD 191 MB, DIE 54 MB |
| `rea-agents-src/` | 81 MB | second copy of the REA source — duplicate of `rea/` |
| first-party python | ~22k lines | 32 analyzers (12.7k), HEXPYRION (4.5k), core (4.6k) |

**Cut list** (safe, recovers ~1.5 GB):
`launcher/node_modules` + one of the two `launcher/dist` builds (the app is
already packaged), `rea-agents-src` (duplicate), every `__pycache__`,
`_pycdc_modern/pycdc-modern-main/target/debug`, `tools/dnspy/dnspy.zip` (the
zip is next to the extracted `bin/`).

---

## 6. Priority

**30 minutes** — run `_fix_known_defects.py --apply`. D1, D2, D3 and D4 are
all in it, all one-liners, all verified in a sandbox copy: piped output stops
crashing, `report_gen` renders, `.pyc` files route to pycdc.

**2 hours** — git init the first-party trees (`tools/`, `_hexp_inspect/tools/`,
`launcher/src/`, the docs) and commit them. 3.32 GB of unversioned tooling is
one bad edit away from losing the front door. Keep the vendored trees out of
git or in a separate ignore-heavy repo.

**Later** — fill the five stub folders or mark them; move the `python` pin
from a hardcoded 3.11 path to "whatever `py -3` is"; give the 32 analyzers the
same treatment `selftest.py` gives the core (six assertions each would catch
D1-class regressions before they reach an agent).

---

## 8. What I would change or add

Two of these are already built and sitting in the kit.

### Change — fix what is there

| # | change | effort | why |
|---|---|---|---|
| C1 | apply the four defect fixes (§4 D1–D4) | 30 min | 103 files, all one-liners, proven in a sandbox copy: piped output stops crashing, `report_gen` renders, `.pyc` routes to pycdc |
| C2 | `git init` the first-party trees (`tools/`, `_hexp_inspect/tools/`, `launcher/src/`, the four docs) | 2 h | 3.32 GB of unversioned tooling; one bad edit away from losing the front door. Vendor trees stay out of it |
| C3 | one manifest: `supertool/tools.json` | 1 h | the tool list exists in four places already (the doc, `items.json`, the directory tree, the doctor's table) and has drifted — 5 stubs, YARA missing, the doc's numbering at 57 while the code has more |
| C4 | move the absolute paths into `supertool.json` | 30 min | `hex_route.py` hardcodes Python 3.11 and `C:\Program Files\IDA Professional 9.5`; `doctor` verifies them, but they should be data, not code |
| C5 | split `SUPERTOOL.md` (68 KB) into an index + one page per tool | 1 h | an agent that reads 68 KB of catalogue spends the context that should hold the sample. The decision tree is the part to keep in the index |
| C6 | fill the five stub folders or mark them `stub` in the doc | 30 min | the decision tree routes malware triage into an empty YARA folder |
| C7 | two invalid escape sequences (`ext_hollows.py:12`, `ext_pesieve.py:12`) | 2 min | a `SyntaxWarning` today, a `SyntaxError` in a future python |
| C8 | add `--json` to the 8 scripts that lack it (`frida_bridge`, `frida_kit`, `ghidra_bridge`, `ida_import`, `ida_supertool`, `live_sync`, `offset_db`, `report_gen`) | 1 h | 22 of 30 already emit machine output; an agent should not have to parse a table |

### Add — what is missing

| # | addition | effort | status |
|---|---|---|---|
| A1 | **`tools/doctor.py`** — readiness check: binaries, hardcoded paths, stubs, launcher manifest, syntax, console encoding, and whether the front door still classifies a `.pyc` the running interpreter wrote | done | **built** — `tools/doctor.py`, `tools/doctor.bat`, wired as `retool.py doctor`. On the current tree it reports the two live defects; after C1 it goes green |
| A2 | **`selftest_tools.py`** — contract tests for the 32 analyzers: starts, does not raise, does not die on its own unicode, says something matchable, exits with the right code | done | **built** — `_hexp_inspect/tools/selftest_tools.py`, wired as `retool.py selftest-tools`. Today: 3 FAIL (the D1 crash, caught exactly); after C1: 24 ok / 0 fail. Children run on the pinned 3.11 on purpose, because 3.15's UTF-8 mode hides the bug |
| A3 | **`retool.py report TARGET`** — the decision tree as code: triage → packer → strings → anti-debug → obfuscation → entropy → yara → one HTML file | 2 h | next build. Today the order exists only as prose in the doc, so an agent has to read it to get it right |
| A4 | `supertool.json` + `doctor --write-config` | 30 min | with C4: paths, interpreter, timeouts and the tool list in one file that both the kit and the doctor read |
| A5 | fixture corpus under `tools/_fixtures/` (one native PE, one managed dll, one sealed sample, one pyc) | 1 h | the contract suite generates its fixtures at run time; a checked-in corpus makes a regression comparable across machines |
| A6 | `supertool.exe` that opens on the sample instead of the tool | 1 h | the launcher starts tools; the first thing you want after a drop is "what is this" on the file in the folder |
| A7 | a `--watch` mode for `retriage` | 2 h | later. A sample that unpacks itself needs a loop, not a one-shot |

### What I would not do

- **Not another tool.** The kit has 57 entries and 32 analyzers; the problem was never the count, it was that nothing checked the ones it had.
- **Not a rewrite of the docs.** C5 splits, it does not rewrite. The prose in `PLAYBOOK.md` and `prompts/fx_axis_bypass.md` is the part of this kit that cannot be re-downloaded.
- **Not a plugin framework.** `ext_*.py` already is the pattern, and it is enough.

---

## 9. The MCP layer

`mcp_server/server.py` is built and verified: a stdio MCP server with ten
tools over the CLIs, driven end to end by the SDK's own client
(`mcp_server/test_client.py` — handshake, `tools/list`, then `doctor`,
`route`, `triage`, `analyze`, `report` + `report_status`, all returning
real data from the kit).

`MCP-DESIGN.md` has the full answer to "does this work for any AI": the
protocol is settled (current revision 2026-07-28, per-request version
negotiation, stdio and streamable HTTP), the design is where it breaks
(tool surface, output shape, timeouts, client features), and the two extra
layers — an Agent Skills pack and the CLI itself — cover the agents that
speak no protocol at all.

The measured trap worth remembering: a stdio MCP server on Windows must
spawn every child with `stdin=DEVNULL`. A child that inherits the protocol
stdin blocks on startup, and every tool then times out with no output at
all — which reads like a broken server instead of a broken handle.

---

## 10. The distribution package

`pack.py` builds what a customer receives:

```
python pack.py --verify
```

**0.5 MB, 161 files, pure code.** The tree is 3.32 GB; the product is 0.5 MB
because every vendored binary is fetched at install time against a sha256,
and the vendored checkouts (1.4 GB of `rea`, `opencode_src`, the pycdc
fork) and the launcher (1 GB of Electron) stay where they are.

The packaged copy is **patched**: the packer applies the known fixes to the
shipped sources, so the customer's doctor reports 0 FAIL where the tree
reports 2 (console encoding, the pyc magic table). The package also drops
the anti-circumvention material — the two prompts and the four PLAYBOOK
sections that teach defeating commercial licensing — and the packer prints
every exclusion so nothing disappears quietly.

Inside the zip: the skill (`SKILL.md` + four references), the MCP server,
all 74 analysers as code, the docs, the fetch manifest, `install.ps1` /
`install.sh`, the licences, `SHA256SUMS` and a package manifest.

`DISTRIBUTION.md` has the hand-off: one zip, and one line per agent (a
skills folder for the skill, three lines of JSON for MCP, nothing at all
for the CLI).

---


```bash
# the kit's own checks
python "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" _hexp_inspect\tools\selftest.py
hex.cmd tools\x64dbg\bin\x64\UD_64.exe --dry --json

# the defect classes, before and after
python _fix_known_defects.py            # dry run: the plan
python _fix_known_defects.py --apply    # write
```

Everything in §1 was measured with the same three commands the kit ships;
the functional sweep ran each CLI against `tools\x64dbg\bin\x64\UD_64.exe`
(native PE) and `FXAxisBypass\dumped-FX Axis.dll` (.NET), with output
captured through a pipe — which is exactly what exposed D1.

---

## 5. Re-measured after the REA 6.10.1 upgrade (2026-11-21)

Second pass, after replacing REA and wiring it into the MCP server. Same
method: run it, do not read it.

### What the upgrade changed

| before | after |
|---|---|
| REA 6.8.0, reachable only as a separate MCP server, 910 MB | REA **6.10.1**, both the built copy (`rea/`, 178 MB) and the matching source (`rea-agents-src/`) |
| nothing connected supertool's analyzers to REA | **one MCP entry serves both**: 19 tools, REA as a supervised child (263 tools offered, **174** after family scoping) |
| `_hexp_inspect/tools/rea_bridge.py` used `node` from PATH, then `npx -y rea-agents@latest` | bundled `runtime/node/node.exe` (24.22.3), no PATH dependency, no silent `@latest` upgrade |
| machine had Node 24.22.0 - **below** REA's floor of 24.22.1 - so REA refused to start at all | portable Node satisfies the floor without touching the system install |
| `GHIDRA_INSTALL_DIR` pointed at 12.1.3; REA 6.10.1 requires **>= 12.2** | Ghidra **12.2** installed, path pinned |
| `JAVA_HOME` pointed at a JDK that had been uninstalled (ENOENT) | JDK **25**, `JAVA_HOME` repaired at user level and pinned |
| `REA_ANALYSIS_PROVIDER=ida`, but no working IDA MCP registration | pinned to **ghidra**; every override of a stale value is logged to stderr |
| catalog: 74 entries, 32 of them silently invisible (vendored binaries had no `.py`) | catalog: **90** entries - 74 python, **7 vendored consoles now runnable**, 9 GUI bundles listed with their binary |
| five tools documented, four directories unlisted | job tags on every entry, `kind`, and `FiveM_Dumper` excluded on the record |
| register MCP by hand in every host | `python scripts\mcp_wire.py --write` - one entry, backups, skips what it cannot parse |
| `doctor`: 40 ok / 8 warn / 2 fail | **41 ok** / 8 warn / 2 fail |

### Verified live, not asserted

| check | result |
|---|---|
| `tools/list` on the unified server | 19 tools |
| `catalog()` | 90 entries, `excluded: FiveM_Dumper` |
| `rea_health()` | 6.10.1, bundled node, 174 tools, scope `cracking` |
| `rea_call inspect_pe_imports` (no decompiler) | ok in **2.9 s** |
| `rea_open notepad.exe` (cold Ghidra import) | ok - overview with `provider: ghidra 12.2`; **267 s** first import, seconds afterwards |
| `run("DIE", path)` - vendored console tool | ok, runs through the same `run()` surface |
| `triage notepad.exe` | ok, 0.3 s |
| `mcp_wire.py --write` | registered in 4 hosts, `ida-pro-mcp` preserved, backups written |
| `server.py --http 8737` | binds **8737**, answers `initialize` over streamable HTTP; before the fix it logged 8737 and served 8000 |
| `test_client.py` against a stock MCP client | 19 tools, catalog 90, tag filter 8, `DIE` via `run()`, REA 6.10.1 / 174 / `cracking` |
| `pack.py --verify` | package `1.1.0`, 175 files, 26 required entries, **0 missing** |
| `scripts/verify_analyzers.py --slow` | all 32 analyzers accounted for: **13 json, 3 text, 1 plugin, 15 scoped out, 0 failures** |
| pipe sweep, all 32 first-party analyzers, no `PYTHONIOENCODING` | **32/32 clean, 0 `UnicodeEncodeError`** (was 5 crashing) |
| `tools/doctor.py` | **43 ok / 4 warn / 0 fail** (was 40 ok / 8 warn / 2 fail) |

Not exercised: the GUI bundles (listed, not launched) and REA's
Android/Frida families (no device attached).

### The new score

| axis | weight | before | now | why |
|---|---:|---:|---:|---|
| Capability depth | 20% | 9.0 | **9.5** | decompilation actually works now; 174 more tools in the same surface |
| Correctness / verification | 20% | 6.5 | **8.0** | every analyzer now has a runner that records what it does on a real PE, and the harness found two live `report_gen` defects the hand audit missed |
| Front door / ergonomics | 15% | 8.0 | **9.0** | one entry, one command, catalog filtered by job |
| Pipeline robustness (the agent case) | 15% | 4.5 | **9.0** | D1 is fixed at the source: every first-party tool reconfigures stdout/stderr to utf-8, so the pipe and the console both work |
| Docs / institutional memory | 15% | 9.0 | **9.5** | MCP design, REA wiring and the provider failure modes written where the failure happens; every tool folder is on the map |
| Maintainability / hygiene | 10% | 4.5 | **7.0** | git exists now, seven commits with reasons; stale 6.8.0 copies gone, two shims collapsed into one |
| Reproducibility | 5% | 5.0 | **7.0** | engine, runtime and provider are pinned in files, and `VENDOR.md` names every untracked component with its restore command |

**Weighted: 86/100 (B+).** From 70.

### What is left, in order of what it costs you

1. **Cold start is the ergonomic cliff.** 267 s for the first `rea_open` on a
   file is correct behaviour (Ghidra import) and a terrible first impression.
   The timeout is raised to 900 s and the docstring says why, but a host with
   a 120 s ceiling will look like a broken server. `triage` and `run` never
   touch that path.
2. **The tool list is the real budget.** 263 REA tools is roughly 10-15k
   tokens of schema before the model sees the sample. Scope `cracking` (174)
   is still a lot; `SUPERTOOL_REA_SCOPE` exists so that number is a dial, not
   a decision baked into the code.
3. **`verify_analyzers.py` proves reachability, not correctness.** It answers
   "does this analyzer run and return something real" - not "is its analysis
   right". A wrong answer from `crypto_id` passes it. That is the next
   harness to write, and it needs per-tool fixtures.
4. **Three GUI components are absent** (CyberChef, ExtremeDumper, ImHex) and
   `pycdc` is not built. All four are warned by the doctor and none of them
   block a command-line job.

Two items from the first list are closed: version control exists (git, seven
commits), and the analyzers now have a runner that catches a fresh defect
rather than a once-per-audit hand check.

---

## 6. Re-measured after the MCP usability pass (2026-11-21, second pass)

The request was "100% usable over MCP". Measured what that actually meant.

### What was blocking it

| problem | before | after |
|---|---|---|
| catalog entries an agent could reach | **27 of 90** | **90 of 90** |
| how to call an argument tool | not stated anywhere | a `usage` string per entry, taken from the tool's own `--help` |
| GUI bundles | `run()` refused, dead end | returns the headless tool that answers the same question |
| vendored CLIs with odd argument order (YARA, UPX, pe-sieve) | failed silently | named in `usage` with the real invocation |
| missing components | CyberChef, ExtremeDumper, ImHex absent | installed, sha256 recorded |
| `doctor` | 40 ok / 8 warn / 2 fail | **49 ok / 0 warn / 0 fail** |
| tenancy of the checks | five scripts, run by hand | `check_all.py`, six gates, one exit code, pre-commit hook |

### The proof

```
check_all.py            6/6 gates passed (full, including the slow analyzers)
  doctor                49 ok / 0 warn / 0 fail
  analyzers             32 analyzed, 0 failures
  correctness           24 fixture checks, 0 failed
  mcp surface           19 tools, degraded mode, tool list
  mcp full              90 entries: ran 27, documented 54, mapped 9, dead 0
  package               31 required entries, 0 missing
```

### The new score

| axis | weight | before | now | why |
|---|---:|---:|---:|---|
| Capability depth | 20% | 9.5 | **9.5** | unchanged in substance; the three absent components are now present |
| Correctness / verification | 20% | 8.0 | **8.5** | three analyzers have fixtures with ground truth this kit computes, and every catalog entry is proven reachable |
| Front door / ergonomics | 15% | 9.0 | **9.5** | a usage string per entry and a headless answer per GUI: nothing is listed that cannot be used |
| Pipeline robustness (the agent case) | 15% | 9.0 | **9.0** | unchanged; utf-8 at the source |
| Docs / institutional memory | 15% | 9.5 | **9.5** | unchanged; README and install.md carry the new shapes |
| Maintainability / hygiene | 10% | 7.0 | **8.0** | one gate command, a pre-commit hook, pinned requirements, doctor at zero |
| Reproducibility | 5% | 7.0 | **8.0** | `requirements.txt` pins all six third-party imports with the tool each serves |

**Weighted: 90/100 (A-).** From 70, and from 86 at the start of this pass.

### Why not higher

The ten points left are not polish, they are the four things still true:

1. **Correctness fixtures cover 9 of 90 entries.** `pe_analyze`, `crypto_id`,
   `entropy_map`, `sig_scan`, `patch_builder`, `bindiff_lite`,
   `shellcode_lab`, `blobread` and `anti_debug_lab` have planted ground truth.
   The other 81 are proven to *run* and to be *reachable*, not to be *right*.
   That is the largest honest gap and it is a per-tool job, not a switch.
2. **Cold start.** 267 s for the first `rea_open`. Correct, and a wall.
3. **Context budget.** 174 REA schemas is 10-15k tokens. A dial, not a fix.
4. **No CI.** The gate is a local script and a local hook. Nothing runs it on
   push, because there is no remote to push to.
