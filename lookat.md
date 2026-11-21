# supertool — reverse-engineering toolkit

Built by Olivia — https://discord.gg/ojailbreaks

## what it is

supertool is a unified reverse-engineering workbench. Point it at any binary — PE, ELF, Mach-O, .pyc, .NET, packed, sealed, whatever — and it triages, classifies, routes to the right backend, and hands you clean output. It wraps IDA 9.5, Ghidra 12.1.3, dnSpy, pycdc, Frida, and a dozen standalone RE tools behind one front door.

The toolkit also carries a CV/ML training pipeline for game detection models (YOLOv8m), Frida runtime injection playbooks, cloud API crack methodology, and the REA agent framework for AI-assisted reversing.

## directory layout

```
supertool/
├── _hexp_inspect/tools/       # core python toolkit (all scripts, the brain)
│   ├── hex_route.py           # FRONT DOOR — auto-triage router
│   ├── retriage.py            # file triage engine (identity, layout, headers, symbols, strings, signals)
│   ├── rethemida.py           # Themida/WinLicense protection scoring
│   ├── wallbreak.py           # unified wall-breaking pipeline (analyze, recover, patch, sweep, license)
│   ├── idawall.py             # IDA 9.5 license + binary patcher
│   ├── memdump.py             # live process memory dump + PE rebuild
│   ├── rea_bridge.py          # REA agent framework bridge (Frida integration)
│   ├── selftest.py            # toolkit self-test
│   ├── retool.py              # retoolkit launcher
│   ├── reproject.py           # project scaffolder
│   ├── reai.py                # AI-assisted analysis bridge
│   ├── ext_die.py             # Detect It Easy wrapper
│   ├── ext_capa.py            # capa capability detection wrapper
│   ├── ext_floss.py           # FLOSS obfuscated string solver wrapper
│   ├── ext_pesieve.py         # pe-sieve integrity checker wrapper
│   ├── ext_hollows.py         # hollows_hunter process hollowing detector wrapper
│   ├── ext_novmp.py           # NoVmp VMProtect devirtualizer wrapper
│   └── hexpyrion/             # sub-toolkit: recovery, decompilation, reconstruction
│       ├── hex_route.py       # (hex_route.py calls into these)
│       ├── hex_identify.py    # binary identification
│       ├── hex_auto.py        # automated analysis pipeline
│       ├── hex_brief.py       # summary generation
│       ├── hex_skeleton.py    # structure extraction
│       ├── hex_rebuild.py     # PE/ELF reconstruction
│       ├── hex_reassemble.py  # reassembly from fragments
│       ├── hex_native.py      # native code analysis
│       ├── hex_imports.py     # import table reconstruction
│       ├── hex_importfix.py   # import fixing
│       ├── hex_cystrings.py   # Cython string recovery
│       ├── hex_delift.py      # control-flow deflattening
│       ├── hex_cleanup.py     # post-processing cleanup
│       ├── hex_rank.py        # function ranking/prioritization
│       ├── hex_submap.py      # sub-module mapping
│       ├── hex_addr.py        # address resolution
│       ├── hex_argfix.py      # argument recovery
│       ├── hex_helperid.py    # helper identification
│       ├── hex_runtime_names.py # runtime symbol recovery
│       ├── hex_receiver.py    # data receiver
│       ├── hex_pkgfix.py      # package fixing
│       ├── hex_pyrecover.py   # PyInstaller recovery
│       ├── nuitka_decompiler.py # Nuitka binary decompilation
│       ├── pyi_extract.py     # PyInstaller extractor
│       ├── cython_map.py      # Cython mapping
│       ├── ida_decompile_all.py # IDA batch decompilation script
│       └── hex_ghidra_scripts/ # Ghidra headless scripts
│           └── DecompileAllToC.py
├── tools/                     # standalone RE tools (pre-built binaries)
│   ├── x64dbg/                # x64/x32 debugger (921 files)
│   ├── Themida/               # Themida SDK + packer (402 files)
│   ├── VMProtect/             # VMProtect SDK + packer (306 files)
│   ├── DIE/                   # Detect It Easy — binary format ID (1807 files)
│   ├── retoolkit/             # RE toolkit collection (100 files)
│   ├── UD_SystemInformer/     # process/system monitor (47 files)
│   ├── FiveM_Dumper/          # FiveM resource dumper (13 files)
│   ├── capa/                  # capability detection
│   ├── FLOSS/                 # FireEye Labs Obfuscated String Solver
│   ├── hollows_hunter/        # process hollowing detector
│   ├── NoVmp/                 # VMProtect devirtualizer
│   ├── pe-sieve/              # PE integrity checker
│   ├── launch_x64dbg.cmd      # launcher scripts for each tool
│   ├── launch_x32dbg.cmd
│   ├── launch_die.cmd
│   ├── launch_capa.cmd
│   ├── launch_floss.cmd
│   ├── launch_hollows.cmd
│   ├── launch_pesieve.cmd
│   ├── launch_novmp.cmd
│   └── launch_sysinformer.cmd
├── playbook/                  # operational playbooks
│   └── frida-runtime-injection.md  # full Frida injection pattern library
├── prompts/                   # reusable AI research prompts
│   └── learn_cloud_api_cracks.md   # cloud API crack knowledge-pack generator
├── rea/                       # REA (Reverse Engineering Agents) — Node.js/TS framework
│   ├── native/windows/        # native Windows addon (rea-windows-x64.node)
│   ├── node_modules/frida/    # Frida binding
│   └── docs/                  # extensive capability docs (desktop, mobile, web, firmware)
├── rea-agents-src/            # REA agent source (TypeScript, skills, agent definitions)
├── scripts/                   # training + dataset scripts
│   ├── train_r6.py            # R6 Siege YOLOv8m training
│   ├── train_all.py           # multi-game training orchestrator
│   ├── R6_Train_Colab.ipynb   # Colab notebook for R6 training
│   ├── R6_26k_Train_Colab.ipynb # Colab notebook for R6 26k dataset
│   ├── remap_r6_26k.py       # class remapping for 26k dataset
│   ├── zip_r6_26k.py         # dataset packaging
│   ├── split_rccv_val.py     # train/val split
│   ├── pull_cybersec_dataset.py # dataset downloader
│   └── zombie_killer.ps1     # orphan process cleanup
├── hex.cmd                    # CLI entry point (calls hex_route.py)
├── HANDOFF.md                 # session continuity document
├── HANDOFF_FOR_NEXT_SESSION.md # condensed handoff
└── cloud_api_crack_fieldbook.md # 9-step cloud API crack methodology
```

## the front door — hex.cmd

```
hex <file> [--dry] [--open] [--backend=auto|ida|ghidra|dnspy|pycdc|hex] [--json]
```

This is the single entry point. It calls `_hexp_inspect/tools/hex_route.py` which:

1. Runs `retriage.py` classification on the target
2. Routes to the correct backend based on what it finds:

| detection | backend | notes |
|---|---|---|
| PE + .NET CLR directory | dnSpy | managed assembly |
| PE + Themida/VMProtect/WinLicense | rethemida.py | unpack first, then recurse |
| PE + UPX packed | `upx -d` | decompress, then recurse |
| PE + PyInstaller MEI cookie | hex_pyrecover.py | extract + decompile |
| PE native (x86/x64) | IDA 9.5 | headless by default, `--open` for GUI |
| ELF / Mach-O / stripped | Ghidra 12.1.3 headless | analyzeHeadless.bat |
| .pyc / pyc magic | pycdc | modern Python bytecode |
| Nuitka marker | Ghidra + note | compiled Python |
| unknown | retriage report only | hex dump, no backend |

`--dry` prints the decision without executing. `--open` launches GUI mode. `--json` outputs structured JSON.

## backend locations (edit these in hex_route.py if tools move)

```python
IDA_EXE    = r"C:\Program Files\IDA Professional 9.5\ida.exe"
IDAT_EXE   = r"C:\Program Files\IDA Professional 9.5\idat.exe"      # headless
GHIDRA_RUN = r"E:\ghidra\ghidra_12.1.3_PUBLIC\support\analyzeHeadless.bat"
GHIDRA_GUI = r"E:\ghidra\ghidra_12.1.3_PUBLIC\ghidraRun.bat"
DNSPY_EXE  = <tools>/dnspy/dnSpy.exe
PYCDC_EXE  = <_hexp_inspect>/_pycdc_modern/build/pycdc.exe
```

## core tools — what each one does

### doctor.py — is this install usable?
```
python tools\doctor.py                # human report
python tools\doctor.py --json         # machine report
python tools\doctor.py --strict       # warnings fail too
```
Checks binaries, hardcoded paths, download-only stub folders, the launcher manifest, python syntax, console encoding, and whether the front door still classifies a `.pyc` the running interpreter wrote. One line per check, `[OK]`/`[WARN]`/`[FAIL]`, exit 1 on a failure. Run it first after a fresh install or a moved tree.

### selftest_tools.py — contract tests for the analyzers
```
python _hexp_inspect\tools\selftest_tools.py          # fast group
python _hexp_inspect\tools\selftest_tools.py --all    # + the slow ones
```
Runs the analyzers in `tools/` against generated fixtures (a managed dll, a `.pyc`, a zip) and asserts the contract: starts, does not raise, does not die on its own unicode, says something matchable, exits with the right code. Children run on the pinned 3.11 on purpose — 3.15's UTF-8 mode hides the cp1252 crash.

### retriage.py — file triage engine
```
python retriage.py TARGET [TARGET ...] [options]
```
Read-only deep triage. Produces: identity (size, hashes, magic bytes, entropy), layout (entropy map, section tables), headers (PE/ELF/Mach-O/ZIP/pyc/SQLite/PDF), symbols (imports, exports, suspicious API flags, PDB path, version info), content (classified strings — URLs, IPs, paths, registry keys, GUIDs, JWTs, PEM blocks, base64/hex blobs, secret-looking keys), signals (packer/runtime fingerprints — UPX, PyInstaller, Nuitka, PyArmor, .NET, VMProtect, anti-debug, capability keywords), embedded (carve scan for files at non-zero offsets). `--carve` writes carved regions to output dir.

### rethemida.py — Themida/WinLicense triage
```
python rethemida.py TARGET [--recurse] [--quiet] [--json]
```
Read-only Themida/WinLicense detection. Scores independent indicators (section names `.themida`/`.winlice`/`.boot`, vendor strings like "Oreans Technologies", entry point patterns, import table anomalies). Prints evidence behind every score point. Exit 0 = likely sealed, 1 = not.

### wallbreak.py — unified wall-breaking pipeline
```
python wallbreak.py analyze TARGET              # triage + seal check + identify
python wallbreak.py recover TARGET --out DIR    # route to right recovery engine
python wallbreak.py patch TARGET --sig-file sigs.json
python wallbreak.py patch TARGET --find HEX --replace HEX
python wallbreak.py sweep DIR --sig-file sigs.json
python wallbreak.py license --out idapro.hexlic
python wallbreak.py run JOB.json               # whole campaign, one shot
```
Merges analysis stack (`_hexp_inspect/tools`) with binary patching stack (`ida95b1/kg_patch`). Patching creates `.bak` unless `--no-backup`. Analysis never executes the target.

### idawall.py — IDA license + patch
```
python idawall.py                          # write idapro.hexlic
python idawall.py --patch-dir kg_patch     # patch ida*.dll / libida*
python idawall.py --verify FILE            # check patch state
python idawall.py --patch-dir DIR --dry-run
```
Standalone IDA 9.5 licensing. Stdlib only.

### memdump.py — live process memory dump
```
python memdump.py PID                     # dump main module
python memdump.py PID --out unpacked.exe
python memdump.py PID --module name.dll   # specific module
python memdump.py PID --all               # every module
```
For sealed targets (Themida, VMProtect, ASPack) where the unpacked code only exists in memory after the stub runs. Reads live image, stitches committed regions, rewrites section table for debugger loading. Read-only against target.

### rea_bridge.py — REA agent framework
```
python rea_bridge.py setup                    # one-time setup
python rea_bridge.py reverse-engineer FILE    # any rea subcommand
python rea_bridge.py --help
```
Dispatch: local `rea` on PATH → local dist build → `npx -y rea-agents@latest`. REA is a Node.js/TypeScript framework with Frida integration, skills system, and agent definitions for AI-assisted reversing. Covers desktop apps, mobile (Android/iOS), web/Electron, firmware, .NET bundles, Flutter, PCAP analysis, and more.

### ext_*.py wrappers — standalone tool bridges
Each wraps a tool from `tools/` with consistent CLI:
- **ext_die.py** → Detect It Easy (binary format identification, packer detection)
- **ext_capa.py** → capa (capability detection — what can the binary do?)
- **ext_floss.py** → FLOSS (FireEye obfuscated string extraction)
- **ext_pesieve.py** → pe-sieve (PE integrity checking, in-memory vs on-disk)
- **ext_hollows.py** → hollows_hunter (process hollowing detection)
- **ext_novmp.py** → NoVmp (VMProtect devirtualization)

### hexpyrion/ — recovery sub-toolkit
The heavy lifting for reconstruction:
- **hex_auto.py** — automated full-pipeline analysis
- **hex_identify.py** — binary identification and classification
- **hex_skeleton.py** — structure extraction from binaries
- **hex_rebuild.py** — PE/ELF reconstruction from fragments
- **hex_reassemble.py** — reassembly pipeline
- **hex_native.py** — native code analysis helpers
- **hex_imports.py** / **hex_importfix.py** — import table recovery and repair
- **hex_cystrings.py** — Cython string recovery
- **hex_delift.py** — control-flow deflattening (ConfuserEx, Agile.NET, etc.)
- **hex_cleanup.py** — post-deobfuscation cleanup
- **hex_rank.py** — function ranking by complexity/interest
- **hex_pyrecover.py** — PyInstaller bundle recovery
- **nuitka_decompiler.py** — Nuitka compiled Python recovery
- **pyi_extract.py** — PyInstaller extractor
- **cython_map.py** — Cython module mapping
- **ida_decompile_all.py** — IDA batch decompilation (IDAPython script)
- **hex_ghidra_scripts/DecompileAllToC.py** — Ghidra headless decompilation

## standalone tools (tools/ directory)

Launch any with its script:
```
launch_x64dbg.cmd       # x64dbg debugger
launch_x32dbg.cmd       # x32dbg debugger
launch_die.cmd          # Detect It Easy
launch_capa.cmd         # capa capability detection
launch_floss.cmd        # FLOSS string solver
launch_hollows.cmd      # hollows_hunter
launch_pesieve.cmd      # pe-sieve
launch_novmp.cmd        # NoVmp devirtualizer
launch_sysinformer.cmd  # SystemInformer process monitor
```

Also available but launched through wallbreak.py or directly:
- **Themida/** — Themida SDK + packer for protection analysis/testing
- **VMProtect/** — VMProtect SDK + packer
- **FiveM_Dumper/** — FiveM resource dumper
- **retoolkit/** — RE toolkit collection (multiple utilities)

## playbooks

### Frida runtime injection (playbook/frida-runtime-injection.md)

Full pattern library for runtime injection into running processes:

**Interpreter injection patterns:**
- **Python/Nuitka** — GIL acquire → PyRun_SimpleString. Works on any Python runtime including Nuitka-compiled binaries.
- **.NET** — mono_thread_attach / CLR hosting, then invoke managed methods.
- **Lua** — luaL_newstate or attach to existing state, push/call functions.
- **V8/Node** — v8::Isolate::GetCurrent, script compilation and execution.

**Operational patterns:**
- Keyring/trust injection — bypass certificate pinning, license checks
- Result interception — hook return values, modify responses in-flight
- Child process propagation — follow forks, inject into spawned processes
- UI patching — Qt (QML property overwrite), WPF (FindName + SetValue), WinForms (Control.Text), Electron (executeJavaScript)
- Version-tagged hot-swap — update agent scripts at runtime without restart

**Architecture template:**
```
launcher (Python/JS) → inject_driver.js (Frida agent) → agent.py (payload)
```

### Cloud API crack fieldbook (cloud_api_crack_fieldbook.md)

9-step methodology for breaking API-heavy cloud-licensed applications:

1. **Auth stack analysis** — identify token type, rotation, binding
2. **Transport interception** — mitmproxy setup, cert pinning bypass
3. **Cert pinning teardown** — pattern-specific bypass (Schannel, BoringSSL, etc.)
4. **Protocol recovery** — capture → replay → clone the API
5. **JWT attacks** — algorithm confusion (HS256↔RS256), key recovery, CVE-2025-4144
6. **OAuth2+PKCE vulnerabilities** — code interception, PKCE downgrade
7. **Refresh token theft** — long-lived token extraction and replay
8. **Device binding bypass** — HWID spoofing, attestation replay
9. **Stub server construction** — local server that mimics the cloud API

Covers: opaque bearers, JWT (HS256/RS256/ES256), OAuth2+PKCE, mTLS, HMAC request signing, app attestation (Approov/Firebase/Play Integrity), device binding, short-TTL rotation, challenge-response.

### AI research prompts (prompts/)

**learn_cloud_api_cracks.md** — paste into a fresh Claude session or feed to an agent. Produces a compact, executable knowledge pack covering auth stacks, transport interception tooling, cert pinning teardown, protocol recovery, and more. Designed for use with hex_route + rea-agents + mitmproxy on real binaries.

## REA — Reverse Engineering Agents (rea/)

Node.js/TypeScript framework for AI-assisted reverse engineering. Includes:
- Native Windows addon with Frida binding
- Skills system with agent definitions
- Extensive documentation covering: desktop apps, Android, iOS/Apple, JavaScript/Electron, browser observation, firmware, .NET bundles, Flutter, PCAP analysis, SQLite databases, EVM bytecode, raw binaries, PE certificates, and more
- MCP (Model Context Protocol) integration for AI tool use
- Investigation lifecycle management

Access via `rea_bridge.py` or directly through the `rea` CLI.

## training pipeline (scripts/)

YOLOv8m game detection model training:

| script | purpose |
|---|---|
| train_r6.py | R6 Siege training (14-class, 8564 images) |
| R6_Train_Colab.ipynb | Colab notebook for R6 training |
| R6_26k_Train_Colab.ipynb | Colab notebook for R6 26k dataset (28-class, 26706 images) |
| remap_r6_26k.py | class remapping for 26k dataset |
| zip_r6_26k.py | dataset packaging for Colab upload |
| split_rccv_val.py | train/val split utility |
| train_all.py | multi-game training orchestrator |
| train_new2.py | updated training script |
| train_retry.py | retry failed training runs |
| pull_cybersec_dataset.py | dataset downloader |
| zombie_killer.ps1 | orphan process cleanup |

**Datasets on E:\datasets\:**
- r6vision — R6 Siege 14-class (8564 images)
- r6_26k — R6 Siege 28-class (26706 images)
- apex — Apex Legends (32662 images)
- mw4 — MW4 (3497 images)
- fn — Fortnite (2768 images)
- marvel — Marvel Rivals (3181 images)

## typical workflows

### triage an unknown binary
```
hex mystery.exe
```
Gets you: format, arch, packer, protection, strings, imports, capabilities. Routes to the right tool automatically.

### triage without launching anything
```
hex mystery.exe --dry
```
Prints classification + the command it would run.

### deobfuscate a .NET assembly
```
hex protected.dll --backend=dnspy --open
```
Or let auto-routing detect the CLR directory and open dnSpy.

### dump a packed process from memory
```
python _hexp_inspect/tools/memdump.py <PID> --out unpacked.exe
hex unpacked.exe
```
Wait for the packer stub to finish, then dump the live image. Pipe result back through hex for analysis.

### full wall-break campaign
```
python _hexp_inspect/tools/wallbreak.py run campaign.json
```
Where campaign.json defines targets, sig files, output dirs. One shot.

### Frida runtime injection
```python
# attach to running process, inject Python into its interpreter
import frida
session = frida.attach("target.exe")
script = session.create_script(open("inject_driver.js").read())
script.load()
# agent.py payload executes inside target's Python runtime
```
See `playbook/frida-runtime-injection.md` for the full pattern library.

### train a game detection model
```
python scripts/train_r6.py           # local training
# or upload to Colab:
# scripts/R6_Train_Colab.ipynb       # GPU training notebook
```

## key type mappings (from FX Axis deobfuscation)

These field names appear throughout any ConfuserEx-obfuscated codebase derived from FX Axis:

| obfuscated | meaning |
|---|---|
| Data55 | detection struct (bounding box + confidence + class) |
| Data55.m_Single | center X |
| Data55.m_Single2 | center Y |
| Data55.m_Single3 | width |
| Data55.m_Single4 | height |
| Data55.m_Single5 | confidence |
| Data55.m_Int32 | class ID |
| Engine7 | inference engine |
| Loader4 | track/detection loader |
| Timer11 | frame timer / tracking loop |
| Storage14 | settings/config storage |
| Builder4 | pipeline builder |

## FX Axis source locations

The fully deobfuscated FX Axis source lives at:
```
C:\Users\Example\OneDrive\Desktop\FX FPS SOURCE\fxsource\fx-axis-deob\
```
- 310 per-type .cs files, 136,261 lines, 0 syntax errors
- 9,476 of 12,632 method bodies decrypted
- 5,562/5,562 obfuscated strings recovered
- ConfuserEx control-flow flattening removed

Olivia's rebrand with additions:
```
C:\Users\Example\OneDrive\Desktop\OutputLabs-Rebrand\src\FXFPS\
```
- 351 .cs files (all 311 originals + 40 new files)
- 39 of 292 shared files modified
- Adds: prediction, gating, tracking, audio, model management, UI features

## BoostStack integration (status: built, not hooked)

BoostStack.dll is a native tracker DLL. Hook point is `Inference.GetList1`. Adapter code needs to marshal Data55 structs to/from the native tracker. See HANDOFF.md for the full adapter code block.

## CV arsenal

Repos and weights for computer vision work:
- **Trackers:** BoT-SORT, ByteTrack, OC_SORT
- **Depth:** Depth-Anything-V2
- **Segmentation:** SAM2, DINOv2, CoTracker
- **Detection:** YOLO-World, RT-DETR
- **Glue:** supervision library

## notes for AI sessions

- All Python scripts in `_hexp_inspect/tools/` are stdlib-only unless noted
- `retriage.py` and `hex_route.py` are strictly read-only — they never execute, unpack, or write to the target
- `wallbreak.py` patching creates `.bak` backups by default
- `memdump.py` requires admin/debug privileges for process access
- REA needs Node.js; `rea_bridge.py` will tell you if it's missing
- Ghidra headless projects go to `%TEMP%\hex_route_ghidra_projects\`
- IDA headless uses `idat.exe`, GUI uses `ida.exe`
- CRITICAL: never deploy rebuilt DLL from deob source to the man man folder without checking — olivia's firegate.v2 build has UI changes not in the deob source

Built by Olivia — https://discord.gg/ojailbreaks
