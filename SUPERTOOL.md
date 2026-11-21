# SUPERTOOL — Reverse Engineering Toolkit Playbook

Built by Olivia — https://discord.gg/ojailbreaks

> Hand this file to any AI agent. It describes every tool in supertool, where to find it, how to run it, and when to reach for each one. The toolkit lives at `C:\Users\Example\OneDrive\Desktop\supertool\`.

---

## DIRECTORY MAP

```
supertool/
├── tools/                          # standalone RE tools (native + GUI)
│   ├── DIE/                        # Detect It Easy — packer/compiler detector
│   ├── x64dbg/                     # x64/x32 debugger
│   ├── Themida/                    # Themida/WinLicense SDK + protector
│   ├── VMProtect/                  # VMProtect protector + console
│   ├── NoVmp/                      # VMProtect devirtualizer
│   ├── capa/                       # binary capability detector (MITRE ATT&CK)
│   ├── FLOSS/                      # advanced string extractor (obfuscated strings)
│   ├── pe-sieve/                   # process memory scanner (per-PID)
│   ├── hollows_hunter/             # system-wide hollowed process scanner
│   ├── UD_SystemInformer/          # process explorer (handles, DLLs, threads)
│   ├── retoolkit/                  # mentebinaria RE toolkit collection
│   ├── FiveM_Dumper/               # FiveM offset dumper
│   ├── blobread/                   # blob decoder — base64/hex/JWT/raw analysis
│   ├── UPX/                        # UPX packer/unpacker — upx -d to unpack
│   ├── CyberChef/                  # offline encoding/crypto/compression toolkit (HTML)
│   ├── ImHex/                      # pattern-based hex editor — struct parsing, diff, entropy
│   ├── YARA/                       # pattern matching — malware sigs, custom rules
│   ├── ExtremeDumper/              # .NET process memory dumper — dump decrypted assemblies
│   ├── ida_bridge/                 # IDA ↔ supertool bridge (plugin + import CLI)
│   ├── pe_analyze/                 # native PE analyzer — headers, sections, imports, entropy, mitigations
│   ├── dotnet_analyze/             # .NET assembly analyzer — CLI header, metadata, protector detection
│   ├── apk_analyze/                # Android APK analyzer — permissions, native libs, signing, protections
│   ├── auto_unpack/                # automated unpacking orchestrator — DIE → strategy → unpack → verify
│   ├── report_gen/                 # HTML report generator — combines PE + DIE + capa + FLOSS + IDA/Ghidra
│   ├── hash_lookup/                # hash lookup — VirusTotal + MalwareBazaar API queries
│   ├── bindiff/                    # binary diff — offset-level diffs with patch classification
│   ├── offset_db/                  # game offset database — version-tracked, exports C++/Rust headers
│   ├── syscall_map/                # Windows syscall number map — NT4 through Win11, reverse lookup
│   ├── frida_kit/                  # Frida script templates — SSL bypass, root bypass, anti-debug, tracing
│   ├── frida_bridge/               # Frida live CLI — attach, spawn, quick-ssl, quick-trace
│   ├── shellcode_lab/              # shellcode analyzer — disasm, emulation, IOC extraction, API hash resolve
│   ├── ghidra_bridge/              # Ghidra headless integration — batch analysis, export, decompile
│   ├── sig_scan/                   # byte pattern scanner — IDA-style wildcards, batch patterns
│   ├── c2_extract/                 # C2 config extractor — 15 families (v2)
│   ├── patch_builder/              # binary patch builder — diff → standalone patcher (Python or BAT)
│   ├── crypto_id/                  # crypto algorithm identifier — constants, S-boxes, key schedules
│   ├── yara_gen/                   # auto YARA rule generator — imports, strings, sections, opcodes
│   ├── string_decrypt/             # encrypted string decryptor — XOR, ADD, ROT, RC4, base64, stack strings
│   ├── elf_analyze/                # ELF binary analyzer — headers, segments, symbols, RELRO/PIE/NX
│   ├── macho_analyze/              # Mach-O binary analyzer — load commands, segments, codesign, entitlements
│   ├── vtable_dump/                # C++ vtable reconstructor — MSVC RTTI, C++ header export
│   ├── driver_analyze/             # Windows kernel driver analyzer — IOCTLs, callbacks, pool tags
│   ├── dll_loader/                 # DLL injection code generator — 6 techniques, C source output
│   ├── protocol_decode/            # network protocol decoder — pcap, TCP/UDP/DNS/HTTP/TLS
│   ├── anti_debug_lab/             # anti-debug technique profiler — 40+ checks, bypass instructions
│   ├── obfuscation_detect/         # obfuscation detector — CFF, opaque predicates, VM, .NET obfuscation
│   ├── entropy_map/                # entropy visualizer — heatmap, HTML report, region classification
│   ├── live_sync/                  # IDA/Ghidra bidirectional sync — HTTP server + file-based protocol
│   ├── doctor.py                   # readiness check — binaries, hardcoded paths, stubs, encoding, syntax
│   └── launch_*.cmd                # one-click launchers for each tool
│
├── _hexp_inspect/                  # Python-based RE + recovery tools
│   ├── tools/                      # custom Python RE scripts
│   │   ├── retool.py               # FRONT DOOR — routes to all commands below
│   │   ├── retriage.py             # static triage (no model, no network)
│   │   ├── reai.py                 # model-assisted analysis (claude/ollama/openai)
│   │   ├── reproject.py            # whole-program analysis (dep graph + summarise)
│   │   ├── rethemida.py            # Themida/WinLicense seal detector
│   │   ├── hex_route.py            # auto-routes binary to correct recovery pipeline
│   │   ├── memdump.py              # memory dumper
│   │   ├── wallbreak.py            # protection wall breaker
│   │   ├── idawall.py              # IDA integration
│   │   ├── rea_bridge.py           # REA MCP bridge
│   │   ├── selftest.py             # 46 deterministic self-tests
│   │   ├── selftest_tools.py       # contract tests for the 32 analyzers in tools/
│   │   ├── ext_*.py                # tool extension wrappers (capa, die, floss, etc.)
│   │   ├── hexpyrion/              # Nuitka source recovery engine (NDX)
│   │   └── de4dot/                 # .NET deobfuscator (ConfuserEx variant)
│   │       ├── cex-bin/            # pre-built de4dot-cex binaries
│   │       ├── de4dot-cex/         # de4dot-cex binaries (alternate)
│   │       └── cex/                # de4dot-cex source
│   │
│   ├── _pycdc_modern/              # modern pycdc — .pyc to Python decompiler
│   │   └── pycdc-modern-main/
│   └── tools/dnspy/                # dnSpy — .NET assembly debugger/decompiler
│       └── bin/dnSpy.exe
│
├── rea/                            # REA: Reverse Engineer Anything (MCP-based)
│   ├── README.md
│   ├── bridge/                     # analysis bridges (Hopper, Ghidra, IDA, Kuna)
│   ├── native/                     # native binary analysis
│   ├── docs/                       # guides per target type
│   └── dist/                       # built distribution
│
├── runtime/node/                   # bundled Node 24.22.3 - REA needs >= 24.22.1
│   │   └── node.exe
│   │
mcp_server/                     # supertool as MCP tools (any host)
│   ├── server.py                   # 19 tools: the analyzers + REA, over the CLIs — stdio or streamable http
│   ├── catalog.py                  # every analyser in the tree, discovered
│   │   ├── rea_bridge.py              # REA 6.10.1 held as a child, proxied
│   │   ├── rea_env.json               # GHIDRA_INSTALL_DIR, JAVA_HOME, provider pin
│   │   ├── mcp.json                   # the one host-config block
│   ├── test_client.py              # drives the server from a stock MCP client
│   ├── server.json                 # registry manifest
│   └── README.md                   # install config per host
│
├── __pycache__/                    # CPython bytecode from local runs; safe to delete
│   │
skill/supertool/                # the Agent Skill: SKILL.md + references/
│   ├── SKILL.md                    # what an agent reads first
│   └── references/                 # decision tree, workflows, tool map, install
│
├── pack.py                         # builds the shippable package (and verifies it)
├── install.ps1 / install.sh        # one command: fetch, verify, print the wiring
├── DISTRIBUTION.md                 # what a customer receives, and what is withheld
│
└── SUPERTOOL.md                    # THIS FILE
```

---

## PYTHON PATH

Bare `python` on this machine hits the Windows Store stub. Always use:

```bash
"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
```

Or set an alias:
```bash
set PY="C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
```

---

## TOOL REFERENCE

### 1. retool.py — THE FRONT DOOR

The single entry point for all Python-based RE commands. Run it bare for the full command list.

```bash
%PY% _hexp_inspect\tools\retool.py                       # list every command
%PY% _hexp_inspect\tools\retool.py identify TARGET        # auto-detect toolchain + route
%PY% _hexp_inspect\tools\retool.py themida TARGET         # Themida/WinLicense check
%PY% _hexp_inspect\tools\retool.py selftest               # run all 46 tests
```

**Always start here.** `identify` will tell you what the binary is and which pipeline to use next.

---

### 2. retriage.py — STATIC TRIAGE (no model, no network)

Point at any file. Get a full breakdown — fast.

```bash
%PY% _hexp_inspect\tools\retriage.py app.exe              # full report
%PY% _hexp_inspect\tools\retriage.py ./drop --quiet        # one line per file
%PY% _hexp_inspect\tools\retriage.py app.exe --json        # machine-readable output
%PY% _hexp_inspect\tools\retriage.py app.exe --carve --out r  # extract embedded files
%PY% _hexp_inspect\tools\retriage.py ./dir --recurse --ext .exe,.dll
```

**What you get:**

| Section | Output |
|---|---|
| identity | size, md5/sha1/sha256, magic-byte format, Shannon entropy |
| entropy map | 64-cell ASCII strip — packed regions visible at a glance |
| signals | UPX, PyInstaller, Nuitka, PyArmor, VMProtect, Themida, .NET, Go, Rust, Delphi, Electron |
| PE headers | sections + per-section entropy, data directories, overlay, PDB path, imports, exports |
| ELF | class/type/machine, sections, DT_NEEDED |
| strings | classified: URLs, IPs, paths, registry keys, GUIDs, JWTs, PEM, base64, secrets |
| keyword hits | crypto, auth/licensing, anti-analysis, network, persistence |
| embedded | carved files at non-zero offsets |

Flags: `--full`, `--strings-min N`, `--hexdump N`, `--out DIR` (writes report.txt + report.json + strings.txt).

---

### 3. reai.py — MODEL-ASSISTED ANALYSIS

Wraps retriage facts into a bounded evidence pack and asks a model to interpret.

```bash
%PY% _hexp_inspect\tools\reai.py app.exe --task triage          # what is it, what does it do
%PY% _hexp_inspect\tools\reai.py app.exe --task strings          # interpret string table
%PY% _hexp_inspect\tools\reai.py app.exe --task decompile        # disassembly → source
%PY% _hexp_inspect\tools\reai.py file.pyc --task pyc             # .pyc → Python
%PY% _hexp_inspect\tools\reai.py out.py --task refine --evidence-file raw.nbc   # improve existing recon
%PY% _hexp_inspect\tools\reai.py out.py --task repair            # fix only damaged regions
%PY% _hexp_inspect\tools\reai.py app.exe --task rename           # propose names for stripped symbols
%PY% _hexp_inspect\tools\reai.py app.exe --task ask              # free-form question
%PY% _hexp_inspect\tools\reai.py app.exe --dry-run > prompt.txt  # build prompt only, paste anywhere
```

**Backends (auto-detected in order):**

| Backend | Auth | Data leaves machine |
|---|---|---|
| `claude` | existing `claude` CLI login | yes |
| `ollama` | local daemon | **no** |
| `anthropic` | `ANTHROPIC_API_KEY` | yes |
| `openai` | `OPENAI_API_KEY` | yes |
| `none` | — | **no** (writes prompt only) |

**Flags:**
- `--local` — restrict to backends that keep data on-machine (ollama, none)
- `--fast` — shrink evidence pack for faster/cheaper runs
- `--parse-retries N` — syntax-check Python output, feed errors back (default 1)
- `--verify N` — audit/revise loop hunting fabrication (triples token cost, use on answers you rely on)
- `--budget N` — evidence pack size limit in chars

**NOTE:** The `claude` backend cannot auth from inside a Claude Code session (nested `claude -p` returns 401 with exit code 0). Run from a normal terminal. reai detects this failure.

---

### 4. reproject.py — WHOLE-PROGRAM ANALYSIS

For when one file at a time hits the context window wall. Handles the full dependency graph.

```bash
%PY% _hexp_inspect\tools\reproject.py package_dir --artifacts raw_dir --plan   # see dep order only
%PY% _hexp_inspect\tools\reproject.py package_dir --artifacts raw_dir --out report --local
```

**What it does:**
1. Builds dependency graph over the package's own modules
2. Topological sort (leaves first, cycles broken by least-entangled)
3. Summarises each module with its dependencies' summaries already in context
4. Shrinks oversized modules by adaptive chunking (100→80→60→40→20 lines)
5. Reduces all module summaries into one project report

**Flags:** `--refresh` (recompute), `--only SUBSTR`, `--limit N`, `--no-report`.

Module summaries cache to `modules/<name>.md` — interrupt and resume safe.

---

### 5. rethemida.py — THEMIDA/WINLICENSE SEAL DETECTOR

Scores independent static indicators. Read-only — does not unpack.

```bash
%PY% _hexp_inspect\tools\rethemida.py app.exe                # full evidence report
%PY% _hexp_inspect\tools\rethemida.py ./drop --recurse --quiet
```

**Scoring:** 60+ = "likely sealed", 35-59 = "possible". Exit 0 if any target likely, 1 if none, 2 if no input.

**Indicators scored:** `.themida`/`.winlice` section names (60pts), Oreans/SecureEngine/Themida strings (25-30pts), entry point in last section, large high-entropy body, runtime-filled sections, RWX sections, starved import table, VM ENTER/EXIT shape (12+ consecutive GPR pushes/pops).

---

### 6. HEXPYRION — NUITKA SOURCE RECOVERY

Located at `_hexp_inspect\tools\hexpyrion\`. Recovers original Python from Nuitka-compiled binaries by translating native code back to Python.

**NDX engine (primary interface):**
```bash
%PY% _hexp_inspect\tools\hexpyrion\nuitka_decompiler.py --ndx --dev-only main.exe -o OUT
%PY% _hexp_inspect\tools\hexpyrion\nuitka_decompiler.py --ndx --only "pkg.*,__main__" main.exe -o OUT
```

**Classic pipeline:**
```bash
%PY% _hexp_inspect\tools\hexpyrion\nuitka_decompiler.py --source app.dll --emit-all-source out/
%PY% _hexp_inspect\tools\hexpyrion\nuitka_decompiler.py --source app.exe --devirt --devirt-decompile
%PY% _hexp_inspect\tools\hexpyrion\nuitka_decompiler.py --source app.exe --trigger  # runtime blob capture
```

**NDX options:** `--dev-only` (first-party only), `--only MODS`, `-o DIR`, `--abi-only`, `--target-python X.Y`, `--strict`, `-v`.

**Post-recovery pipeline (in `_hexp_inspect\tools\hexpyrion\`):**

| Tool | What it does |
|---|---|
| `hex_delift.py` | Deterministic un-lifting — strips Nuitka preamble, rewrites lifter idioms |
| `hex_submap.py` | One helper identified once → resolved tree-wide across all modules |
| `hex_helperid.py` | Auto-infers what unnamed helpers are from call-site evidence |
| `hex_pyrecover.py` | .pyc / marshal-blob recovery + gap isolation |
| `hex_brief.py` | Compact reconstruction brief for huge modules |
| `hex_rank.py` | Import graph + in-degree ranking — which modules matter |
| `hex_cleanup.py` | Triage buckets: CLEAN / COSMETIC / PARTIAL / BROKEN |

**Typical Nuitka recovery workflow:**
```
binary → retool.py identify → (confirms Nuitka)
    → NDX engine (--ndx --dev-only)
    → hex_delift.py (strip lifter idioms)
    → hex_submap.py (resolve helpers tree-wide)
    → hex_brief.py + hex_rank.py (prioritise remaining gaps)
    → reai.py --task refine (model-assisted gap filling)
```

---

### 7. pycdc — .PYC DECOMPILER

Located at `_hexp_inspect\_pycdc_modern\pycdc-modern-main\`.

Modern fork of pycdc. Decompiles CPython `.pyc` bytecode back to Python source. For `.pyc` files and PyInstaller-extracted bytecode — NOT for Nuitka (use HEXPYRION for that).

---

### 8. de4dot-cex — .NET DEOBFUSCATOR (ConfuserEx)

Located at `_hexp_inspect\tools\de4dot\`.

Three variants available:
- `cex-bin/` — pre-built de4dot-cex binaries (ready to run)
- `de4dot-cex/` — alternate binaries
- `cex/de4dot-cex-master/` — source code

```bash
_hexp_inspect\tools\de4dot\cex-bin\de4dot.exe -f target.exe -o cleaned.exe
```

**What it strips:** ConfuserEx control-flow flattening, string encryption, proxy calls, anti-tamper, anti-debug. Feed the output to dnSpy or ILSpy for clean decompilation.

---

### 9. dnSpy — .NET DEBUGGER / DECOMPILER

Located at `_hexp_inspect\tools\dnspy\bin\dnSpy.exe`.

GUI application. Opens .NET assemblies (EXE/DLL), decompiles to C#/VB/IL, and lets you debug, edit, and recompile in-place.

```bash
_hexp_inspect\tools\dnspy\bin\dnSpy.exe target.dll
```

**Best for:** .NET assemblies after de4dot has cleaned them. Set breakpoints, step through, edit methods, save modified assemblies.

---

### 10. DIE (Detect It Easy) — PACKER / COMPILER DETECTOR

```bash
tools\launch_die.cmd target.exe
:: or directly:
tools\DIE\die.exe target.exe
:: CLI mode:
tools\DIE\diec.exe target.exe
```

**What it detects:** compiler (MSVC, GCC, Delphi, Go, Rust, .NET), packer (UPX, Themida, VMProtect, ASPack, PECompact), linker, installer, overlay data.

---

### 11. x64dbg — DEBUGGER

```bash
tools\launch_x64dbg.cmd target.exe
:: or directly:
tools\x64dbg\bin\x64\UD_64.exe target.exe
:: 32-bit:
tools\x64dbg\bin\x32\UD_32.exe target.exe
```

x64/x32 debugger with plugin ecosystem. Use for dynamic analysis — set breakpoints, trace execution, dump memory, patch instructions. The install includes plugins and scripts pre-configured.

---

### 12. capa — BINARY CAPABILITY DETECTOR

```bash
tools\launch_capa.cmd target.exe
:: or directly:
tools\capa\capa.exe target.exe
```

Maps binary capabilities to MITRE ATT&CK techniques. Tells you what a binary CAN DO (file ops, network, crypto, anti-analysis, persistence) without running it.

---

### 13. FLOSS — ADVANCED STRING EXTRACTOR

```bash
tools\launch_floss.cmd target.exe
:: or directly:
tools\FLOSS\floss.exe target.exe
```

Extracts strings that `strings.exe` misses — stack strings, decoded strings, tight loops that build strings char-by-char. Essential for packed/obfuscated binaries where regular string extraction returns garbage.

---

### 14. pe-sieve — PROCESS MEMORY SCANNER

```bash
tools\launch_pesieve.cmd /pid <PID>
:: or directly:
tools\pe-sieve\pe-sieve64.exe /pid <PID>
```

Scans a running process for hollowed/injected/patched modules. Feed it a PID, get a report of every modified PE in memory vs. its on-disk image.

---

### 15. hollows_hunter — SYSTEM-WIDE PROCESS SCANNER

```bash
tools\launch_hollows.cmd
:: or directly:
tools\hollows_hunter\hollows_hunter64.exe
```

Scans ALL running processes for hollowing, injection, and code modification. pe-sieve does one process; hollows_hunter does the whole system.

---

### 16. NoVmp — VMPROTECT DEVIRTUALIZER

```bash
tools\launch_novmp.cmd target.exe
:: or directly:
tools\NoVmp\NoVmp.exe target.exe
```

Devirtualizes VMProtect-protected functions. Converts VM bytecode back to native x86/x64 instructions. Feed the output to x64dbg or IDA for further analysis.

---

### 17. Themida SDK — PROTECTOR

Located at `tools\Themida\`. Includes the protector binary, SDK (C/C++/Delphi/ASM/PureBasic/D/Rust/Go/NativeAOT macros), custom VMs, and plugin examples. Use to protect your own builds or study protection techniques.

---

### 18. VMProtect — PROTECTOR

Located at `tools\VMProtect\`. Includes `VMProtect.exe` (GUI), `VMProtect_Con.exe` (CLI), SDK libs, and documentation. Use to protect your own builds.

---

### 19. SystemInformer (UD_SYSFO) — PROCESS EXPLORER

```bash
tools\UD_SystemInformer\UD_SYSFO.exe
```

Advanced process explorer. Shows handles, DLLs, threads, memory regions, network connections per process. Also includes `peview.exe` for quick PE header inspection.

---

### 20. REA (Reverse Engineer Anything) — MCP-BASED RE

Located at `rea\` (source at `rea-agents-src\`), version **6.10.1**. An MCP server that connects AI agents to RE tools (Ghidra, Hopper, IDA, Kuna). Handles native binaries, .NET assemblies, firmware, UEFI, Frida instrumentation and Android packages.

You do not register it separately: the supertool MCP server owns it as a child process and forwards to it, so one entry in the host config gets all 174 scoped REA tools plus the analyzers in this kit.

```bash
python scripts\mcp_wire.py --write      # register the one entry
python scripts\mcp_wire.py --verify     # spawn it and list tools
rea\runtime note: the kit ships runtime\node (24.22.3) because REA needs >=24.22.1
```

**Capabilities:** disassembly and pcode via Ghidra, .NET metadata, firmware and UEFI extraction, Frida sessions, APK signature and resources, evidence bundles, binary diffing, call graphs. `REA_MCP_TOOL_FAMILIES` selects the families advertised (`SUPERTOOL_REA_SCOPE=cracking|all|full`). See `rea\docs\` for per-target guides.

---

### 21. FiveM Dumper — NOT ADVERTISED

```bash
tools\FiveM_Dumper\fivem_offset_dumper.exe
```

Dumps FiveM offsets. Outputs `offsets.json` and `offsets.hpp`.

Deliberately left out of `catalog()`: it is a game-specific offset dumper and
`offset_db` plus the REA native path already answer that job. The files are
still on disk if you want them by hand.

---

### 22. blobread v2 — BLOB DECODER & ANALYZER

```bash
%PY% tools\blobread\blobread.py <blob>
:: or via batch:
tools\blobread\blobread.bat <blob>
```

Decodes and analyzes encoded blobs — base64, base64url, hex, JWT, URL-encoded, PEM, raw binary. Auto-detects format, computes hashes, maps entropy, peeks PE headers, classifies strings, brute-forces XOR, decompresses, compares blobs.

**Usage:**
```bash
%PY% tools\blobread\blobread.py SGVsbG8=                          # base64 string
%PY% tools\blobread\blobread.py -t jwt eyJhbGciOiJFZDI1NTE5...    # force JWT decode
%PY% tools\blobread\blobread.py "4d 5a 90 00 ff ff 00 00"         # hex bytes
%PY% tools\blobread\blobread.py -f encoded.bin                    # read blob from file
%PY% tools\blobread\blobread.py -f dump.b64 -o decoded.bin        # decode + write to file
%PY% tools\blobread\blobread.py --xor encrypted.bin               # XOR brute force (1-byte keys)
%PY% tools\blobread\blobread.py --decompress payload.gz           # auto zlib/gzip/deflate
%PY% tools\blobread\blobread.py --layers nested_b64               # multi-layer b64-in-b64
%PY% tools\blobread\blobread.py --compare blob_a blob_b           # diff two blobs
%PY% tools\blobread\blobread.py --json blob.bin                   # append machine-readable JSON
echo blob | %PY% tools\blobread\blobread.py --stdin               # pipe from stdin
```

**Flags:**
- `-t TYPE` — force type: `base64`, `base64url`, `hex`, `jwt`, `raw`, `url`, `pem`
- `-f FILE` — read blob from file instead of argument
- `-o FILE` — write decoded bytes to output file
- `--stdin` — read blob from stdin (pipe-friendly)
- `--xor` — single-byte XOR brute force (shows top 5 keys with ≥80% printable output)
- `--decompress` — try zlib/gzip/raw-deflate decompression (auto-triggers on compressed magic)
- `--layers` — detect multi-layer encoding (base64 wrapped in base64)
- `--compare A B` — binary diff two blobs (shows offsets, XOR key detection)
- `--hexdump-size N` — hexdump byte limit (default 512)
- `--strings-min N` — min string length (default 6)
- `--json` — append JSON report with all analysis data

**What you get:**

| Section | Output |
|---|---|
| blob analysis | size, MD5, SHA1, SHA256, CRC32, entropy, printable ratio, null count |
| entropy map | 64-cell visual bar — packed/encrypted regions visible at a glance |
| magic detection | 40+ formats: PE, ELF, ZIP, PNG, JPEG, PDF, Mach-O, DEX, GZIP, ZLIB, 7z, RAR, BZ2, XZ, LZ4, Zstd, RIFF, OLE2, SQLite, registry hive, PEM, JSON, XML |
| PE header peek | machine (x86/x64/ARM), sections, timestamp, characteristics, entry point, subsystem |
| hexdump | colored hex + ASCII (null=dim, printable=green) |
| UTF-8 text | decoded text preview (2000 chars) |
| JSON parse | auto-parsed if blob decodes to JSON |
| strings | extracted + classified: URLs, IPs, paths, registry, GUIDs, emails, sensitive keywords, licensing |
| JWT decode | header, payload, signature with algo hint (Ed25519/RSA/ECDSA by length), expiry check, issuer/audience/subject |
| XOR brute | top single-byte keys by printable ratio (--xor) |
| decompression | auto zlib/gzip/deflate with inner magic + entropy (--decompress) |
| compare | byte-level diff, offset table, single-XOR-key detection between two blobs (--compare) |

**Entropy guide:** >7.5 = encrypted/compressed, 6.5–7.5 = possibly compressed, <3.0 = structured/padded.

---

### 23. UPX — EXECUTABLE PACKER / UNPACKER

```bash
tools\launch_upx.cmd -d packed.exe
:: or directly:
tools\UPX\upx.exe -d packed.exe        # decompress (unpack)
tools\UPX\upx.exe target.exe           # compress (pack)
tools\UPX\upx.exe -t packed.exe        # test integrity
tools\UPX\upx.exe -l packed.exe        # list compressed info
```

Most common packer. One-command unpack. Always try `upx -d` before reaching for x64dbg manual unpacking.

---

### 24. CyberChef — ENCODING / CRYPTO / COMPRESSION SWISS ARMY KNIFE

```bash
tools\launch_cyberchef.cmd
:: opens CyberChef.html in default browser
```

Single offline HTML — 300+ operations: base64, hex, XOR, AES, DES, ROT13, URL, HTML entities, gzip, zlib, deflate, bzip2, protobuf decode, regex, timestamps, hashing, disassembly. Drag-and-drop recipe builder. No install, no network.

---

### 25. ImHex — PATTERN-BASED HEX EDITOR

```bash
tools\launch_imhex.cmd target.bin
:: or directly:
tools\ImHex\imhex.exe target.bin
```

Modern hex editor with binary pattern language. Write custom patterns to parse PE, ELF, ZIP, game formats, protocol packets — any structured binary. Built-in data processor, bookmarks, diff view, entropy visualization, hashing. Portable, no install.

**Key features:**
- Pattern language: define structs, parse binary formats automatically
- Data processor: visual node-based data transformation
- Entropy graph: per-region entropy visualization
- Diff view: compare two files byte-by-byte
- Bookmarks: annotate regions
- Hash view: live hash of selections

---

### 26. YARA — PATTERN MATCHING / MALWARE SIGNATURES

```bash
tools\launch_yara.cmd rules.yar target.exe
:: compile rules:
tools\launch_yara.cmd --compile rules.yar compiled.yarc
:: or directly:
tools\YARA\yara64.exe -s rules.yar target.exe       # show matching strings
tools\YARA\yara64.exe -r rules.yar target_dir/       # recursive scan
tools\YARA\yarac64.exe rules.yar compiled.yarc       # compile rules
```

Write custom pattern rules to detect malware families, packer signatures, crypto constants, string patterns. Scan single files or entire directories. Industry standard for malware classification.

**Example rule:**
```
rule DetectXOR_Loop {
    strings:
        $xor = { 30 ?? 4? E2 }  // xor [reg], key; inc; loop
    condition:
        $xor
}
```

---

### 27. ExtremeDumper — .NET PROCESS MEMORY DUMPER

```bash
tools\launch_extremedumper.cmd
:: or directly:
tools\ExtremeDumper\ExtremeDumper.exe
```

GUI application. Dumps .NET assemblies from running processes — decrypted method bodies, resolved tokens, reconstructed metadata. Essential for dumping ConfuserEx / .NET Reactor / custom-protected assemblies after the runtime decrypts them.

**Workflow:**
1. Run the protected .NET app (let it initialize / decrypt)
2. Open ExtremeDumper → select the process
3. Dump All → dumps every loaded module with decrypted method bodies
4. Feed dumps to de4dot-cex → then dnSpy for clean decompilation

This completes the .NET deobfuscation pipeline that was missing the dump step.

---

### 28. IDA-Supertool Bridge — BIDIRECTIONAL IDA INTEGRATION

Two-way bridge between IDA Pro and supertool. Run supertool tools from inside IDA, export IDA data back into supertool's pipeline.

**Setup (one time):**
```bash
:: edit IDA_DIR in install.cmd to match your IDA path, then:
tools\ida_bridge\install.cmd
:: restart IDA — Supertool menu appears under Edit → Plugins
```

**From inside IDA (hotkeys):**

| Hotkey | Action |
|---|---|
| `Ctrl+Alt+C` | Run capa on current binary → ATT&CK results in IDA output |
| `Ctrl+Alt+D` | Run DIE on current binary → packer/compiler in IDA output |
| `Ctrl+Alt+F` | Run FLOSS on current binary → decoded strings in IDA output |
| `Ctrl+Alt+T` | Run retriage on current binary → full triage in IDA output |
| `Ctrl+Alt+B` | Run blobread on selected bytes → decode selection in IDA output |
| (menu) | blobread clipboard → decode whatever's on clipboard |
| (menu) | Export functions → JSON function list to `exports/` |
| (menu) | Export strings → JSON string table to `exports/` |
| (menu) | Export imports → JSON import table to `exports/` |
| (menu) | Export decompile all → batch Hex-Rays decompile to `exports/` |

**From supertool CLI (import IDA exports):**
```bash
%PY% tools\ida_bridge\ida_import.py list                              # list exports
%PY% tools\ida_bridge\ida_import.py functions exports\app_functions.json           # analyze function list
%PY% tools\ida_bridge\ida_import.py functions exports\app_functions.json --reai    # feed to reai for naming
%PY% tools\ida_bridge\ida_import.py strings exports\app_strings.json --classify    # classify strings
%PY% tools\ida_bridge\ida_import.py imports exports\app_imports.json               # analyze imports (flags suspicious APIs)
%PY% tools\ida_bridge\ida_import.py decompiled exports\app_decompiled.c --reai     # feed decompilation to reai
```

**Import analysis features:**
- Functions: size distribution, namespace breakdown, unnamed ratio, thunk detection, largest functions
- Strings: classified by type (URLs, IPs, paths, registry, GUIDs, licensing, crypto, sensitive, errors)
- Imports: suspicious DLL flagging (ws2_32, wininet, ntdll), suspicious API detection (injection, anti-debug, C2)
- Decompiled: function count, failure rate, reai integration for refinement

**IDA → supertool workflow:**
```
Binary in IDA → Ctrl+Alt+C (capa) + Ctrl+Alt+D (DIE) + Ctrl+Alt+F (FLOSS)
  → Export functions + strings + imports
  → ida_import.py strings --classify (find licensing/crypto/C2 strings)
  → ida_import.py imports (flag injection/anti-debug APIs)
  → ida_import.py functions --reai (AI-assisted symbol naming)
  → Export decompile all → reai --task refine (AI-assisted source recovery)
```

**Environment:**
- `SUPERTOOL_ROOT` — set by install.cmd, or defaults to `C:\Users\Example\OneDrive\Desktop\supertool`
- `SUPERTOOL_PYTHON` — override Python path (defaults to Python 3.11)
- Exports land in `supertool\exports\` as JSON + C files

Also see: `_hexp_inspect\tools\idawall.py` (IDA 9.5 license + wall patcher), `_hexp_inspect\tools\hexpyrion\ida_decompile_all.py` (headless batch decompiler).

---

### 29. pe_analyze — NATIVE PE ANALYZER

```bash
tools\pe_analyze\pe_analyze.bat target.exe
:: or directly:
%PY% tools\pe_analyze\pe_analyze.py target.exe
%PY% tools\pe_analyze\pe_analyze.py target.exe --json
%PY% tools\pe_analyze\pe_analyze.py target.exe --hashes
%PY% tools\pe_analyze\pe_analyze.py target.exe --no-imports
```

Deep PE analysis without needing IDA or CFF Explorer open. Two code paths: full analysis via `pefile` library, or manual `struct`-based fallback if pefile isn't installed.

**What you get:**

| Section | Output |
|---|---|
| headers | machine type, timestamp, subsystem, characteristics, entry point |
| sections | name, virtual/raw sizes, entropy per section, permissions (RWX flagged) |
| imports | DLLs + APIs with ~40 suspicious APIs flagged (injection, anti-debug, network, crypto) |
| exports | exported function names + ordinals |
| resources | type, size, language for each resource entry |
| TLS | TLS callback addresses (anti-debug hiding spot) |
| rich header | compiler/linker version fingerprint |
| overlay | data past last section (packed payloads, configs) |
| digital signature | Authenticode present/absent |
| entropy map | visual bar — packed/encrypted regions visible |
| packer heuristics | UPX/VMProtect/Themida/ASPack/NSPack detection by section names + entropy |
| mitigations | ASLR, NX/DEP, CFG, SEH status |

**Install (optional, for full mode):** `pip install pefile`

---

### 30. dotnet_analyze — .NET ASSEMBLY ANALYZER

```bash
tools\dotnet_analyze\dotnet_analyze.bat target.exe
%PY% tools\dotnet_analyze\dotnet_analyze.py target.dll --json
%PY% tools\dotnet_analyze\dotnet_analyze.py target.exe --types
%PY% tools\dotnet_analyze\dotnet_analyze.py target.exe --strings
```

.NET-specific analysis: CLI header, metadata streams, type/method tables, protector detection. Two code paths: `dnfile` library or manual struct parsing.

**What you get:**

| Section | Output |
|---|---|
| CLI header | runtime version, IL-only flag, strong name, entry token |
| metadata | root signature, version string, streams (#~, #Strings, #US, #Blob, #GUID) |
| tables | TypeDef count + names, MethodDef count, AssemblyRef list |
| user strings | extracted from #US stream |
| protector detection | 16 known protectors: ConfuserEx, .NET Reactor, Babel, Agile.NET, CliSecure, Crypto Obfuscator, ILProtector, SmartAssembly, Dotfuscator, Eazfuscator, MaxtoCode, CodeVeil, Goliath, Spices, Xenocode, DeepSea |
| obfuscation heuristics | non-ASCII name ratio, zero-RVA method count (encrypted methods) |
| recommendation | suggested next tool (de4dot, ExtremeDumper, dnSpy) |

**Install (optional):** `pip install dnfile`

---

### 31. apk_analyze — ANDROID APK ANALYZER

```bash
tools\apk_analyze\apk_analyze.bat target.apk
%PY% tools\apk_analyze\apk_analyze.py target.apk --json
%PY% tools\apk_analyze\apk_analyze.py target.apk --permissions
%PY% tools\apk_analyze\apk_analyze.py target.apk --native
```

Android APK static analysis. No androguard dependency — parses binary XML directly.

**What you get:**

| Section | Output |
|---|---|
| package info | extracted from AndroidManifest.xml binary XML |
| DEX files | list of all classes*.dex with sizes |
| native libs | ABI breakdown (armeabi-v7a, arm64-v8a, x86, x86_64) |
| permissions | all permissions with ~20 dangerous ones flagged (SMS, camera, location, contacts) |
| signing | v1 JAR signing + v2/v3 APK Signing Block detection |
| protection indicators | root detection (Magisk, SuperSU), SSL pinning (CertificatePinner, X509TrustManager), debug/emulator detection |
| interesting files | .so, .dex, .dat, .bin, .db, .key, .cer, .json, .xml outside standard paths |

---

### 32. auto_unpack — AUTOMATED UNPACKING ORCHESTRATOR

```bash
tools\auto_unpack\auto_unpack.bat target.exe
%PY% tools\auto_unpack\auto_unpack.py target.exe --output unpacked.exe
%PY% tools\auto_unpack\auto_unpack.py target.exe --dry-run
%PY% tools\auto_unpack\auto_unpack.py target.exe --json
```

Identifies packer via DIE → selects strategy → auto-unpacks if possible → runs post-checks (capa + FLOSS + DIE verify).

**Supported packers:**

| Packer | Mode | Method |
|---|---|---|
| UPX | auto | `upx -d` |
| .NET Reactor | auto | de4dot |
| ConfuserEx | auto | de4dot |
| .NET (generic) | auto | de4dot |
| ASPack | manual | ESP trick guide |
| VMProtect | manual | NoVmp + x64dbg guide |
| Themida/WinLicense | manual | ScyllaHide + x64dbg guide |
| Enigma Protector | manual | x64dbg guide |
| FSG, PECompact, MPRESS, NSPack, Armadillo, Obsidium | manual | specific instructions per packer |

Auto mode runs the tool and verifies. Manual mode prints exact x64dbg steps.

---

### 33. report_gen — HTML REPORT GENERATOR

```bash
tools\report_gen\report_gen.bat target.exe
%PY% tools\report_gen\report_gen.py target.exe --output report.html
%PY% tools\report_gen\report_gen.py target.exe --capa capa_out.txt --die die_out.txt
%PY% tools\report_gen\report_gen.py target.exe --from-json extra_data.json
```

Generates a dark-themed HTML report combining all tool outputs. Auto-runs pe_analyze, DIE, capa, FLOSS on the target. Picks up IDA/Ghidra exports from the `exports/` directory.

**Sections:** file info, PE analysis, DIE identification, capa capabilities, FLOSS strings, IDA/Ghidra exports, extra JSON data. Table of contents, styled tables, pre-formatted output blocks.

---

### 34. hash_lookup — VIRUSTOTAL + MALWAREBAZAAR HASH LOOKUP

```bash
tools\hash_lookup\hash_lookup.bat <hash_or_file>
%PY% tools\hash_lookup\hash_lookup.py d41d8cd98f00b204e9800998ecf8427e
%PY% tools\hash_lookup\hash_lookup.py target.exe
%PY% tools\hash_lookup\hash_lookup.py --bulk hashes.txt --json
```

Queries VirusTotal API v3 and MalwareBazaar. Auto-detects hash type (MD5/SHA1/SHA256) or computes from file. Bulk mode processes a file of hashes.

**Verdict:** >50% detection = MALICIOUS, >10% = SUSPICIOUS, else LOW/UNKNOWN.

**Setup:** `set SUPERTOOL_VT_KEY=<your_api_key>` or pass `--vt-key KEY`. MalwareBazaar needs no key.

---

### 35. bindiff_lite — BINARY DIFF WITH PATCH CLASSIFICATION

```bash
tools\bindiff\bindiff_lite.bat original.exe patched.exe
%PY% tools\bindiff\bindiff_lite.py original.exe patched.exe --json
%PY% tools\bindiff\bindiff_lite.py original.exe patched.exe --context 16
```

Finds byte-level diffs between two binaries. Maps diffs to PE sections. Classifies common patch patterns.

**Recognized patterns:** JZ→patched, JNZ→patched, →JMP (unconditional), →NOP, →RET, →return 0 (xor eax,eax; ret), →return 1, CALL patched.

---

### 36. offset_db — GAME OFFSET DATABASE

```bash
tools\offset_db\offset_db.bat add cs2 1.0.5 dwEntityList 0x18C7AB8 dwLocalPlayer 0x17433D8
tools\offset_db\offset_db.bat list cs2
tools\offset_db\offset_db.bat export cs2 1.0.5 --format cpp --output offsets.hpp
tools\offset_db\offset_db.bat export cs2 1.0.5 --format rust
tools\offset_db\offset_db.bat diff cs2 1.0.4 1.0.5
tools\offset_db\offset_db.bat games
```

Version-tracked offset database for game RE. JSON-backed storage in `tools/offset_db/db/<game>.json`.

**Export formats:** C++ header (`constexpr uintptr_t`), Rust (`pub const`), JSON. Diff shows CHANGED/ADDED/REMOVED with hex deltas.

---

### 37. syscall_map — WINDOWS SYSCALL NUMBER MAP

```bash
tools\syscall_map\syscall_map.bat NtCreateFile
tools\syscall_map\syscall_map.bat --search "Nt*Query*"
tools\syscall_map\syscall_map.bat --number 0x55 --version Win10_22H2
tools\syscall_map\syscall_map.bat --list --version Win11
tools\syscall_map\syscall_map.bat --json NtAllocateVirtualMemory
```

~35 NT syscalls mapped across 9 Windows versions: NT4, Win2K, XP, Vista, Win7, Win8, Win10_1507, Win10_22H2, Win11. Lookup by name, wildcard search, reverse lookup (number → name).

---

### 38. frida_kit — FRIDA SCRIPT TEMPLATES

```bash
tools\frida_kit\frida_kit.bat list
tools\frida_kit\frida_kit.bat gen ssl_bypass_android
tools\frida_kit\frida_kit.bat gen ssl_bypass_android --package com.target.app --output bypass.js
tools\frida_kit\frida_kit.bat gen anti_debug_windows --pid 1234
```

Pre-built Frida JavaScript templates. Generate, customize, and deploy.

**Templates:**

| Template | Target | What it hooks |
|---|---|---|
| ssl_bypass_android | Android | TrustManager, OkHttp, WebView, global TM replace |
| ssl_bypass_ios | iOS | NSURLSession, SecTrustEvaluate, AFNetworking |
| root_bypass | Android | File.exists, Runtime.exec, Build.TAGS, PackageManager |
| trace_func | any | function entry/exit with args + backtrace |
| hook_func | any | function hook with return value override |
| enum_exports | any | enumerate all exports from a module |
| dump_class | Android | dump all methods/fields of a Java class |
| anti_debug_windows | Windows | IsDebuggerPresent, CheckRemoteDebuggerPresent, NtQueryInformationProcess, NtSetInformationThread |

---

### 39. frida_bridge — FRIDA LIVE CLI

```bash
tools\frida_bridge\frida_bridge.bat list
tools\frida_bridge\frida_bridge.bat apps
tools\frida_bridge\frida_bridge.bat attach 1234 --script hook.js
tools\frida_bridge\frida_bridge.bat spawn com.target.app --script bypass.js
tools\frida_bridge\frida_bridge.bat quick-ssl com.target.app
tools\frida_bridge\frida_bridge.bat quick-trace 1234 "recv*"
```

Live Frida interaction from supertool. Attach to processes, spawn with scripts, one-command SSL bypass.

**Install:** `pip install frida frida-tools`

---

### 40. shellcode_lab — SHELLCODE ANALYZER

```bash
tools\shellcode_lab\shellcode_lab.bat shellcode.bin
%PY% tools\shellcode_lab\shellcode_lab.py --hex "fc4883e4f0e8c0000000" --extract
%PY% tools\shellcode_lab\shellcode_lab.py shellcode.bin --emulate
%PY% tools\shellcode_lab\shellcode_lab.py shellcode.bin --arch x64 --json
```

Disassembly via capstone, emulation via unicorn (with built-in x86-32 mini-emulator fallback), IOC extraction.

**What you get:**

| Feature | Output |
|---|---|
| disassembly | full capstone disasm with hex bytes |
| IOC extraction | IPs, URLs, domains via regex |
| API hash resolution | ~18 common shellcode hashes (ExitProcess, LoadLibraryA, WSAStartup, connect, send, VirtualAlloc, CreateProcessA, etc.) |
| string extraction | embedded ASCII strings |
| emulation | unicorn trace with memory access logging, register dump |
| mini-emulator | pure-Python x86-32 fallback when unicorn not installed — 40+ opcode families, ModRM+SIB, flag tracking, API stubs |
| auto-detect | x86 vs x64 from first bytes (REX prefix) |

**Install (optional):** `pip install capstone unicorn` — if unicorn is missing, x86-32 shellcode still emulates via the built-in mini-emulator

---

### 41. ghidra_bridge — GHIDRA HEADLESS INTEGRATION

```bash
tools\ghidra_bridge\ghidra_bridge.bat analyze target.exe
tools\ghidra_bridge\ghidra_bridge.bat analyze target.exe --export functions strings imports
tools\ghidra_bridge\ghidra_bridge.bat analyze target.exe --export decompile
tools\ghidra_bridge\ghidra_bridge.bat analyze target.exe --export all
tools\ghidra_bridge\ghidra_bridge.bat import exports\target_functions.json
tools\ghidra_bridge\ghidra_bridge.bat list
```

Runs Ghidra's analyzeHeadless for batch analysis. Generates Jython export scripts on-the-fly. Same JSON format as IDA bridge exports — tools are interchangeable.

**Exports:** functions (address, name, size, signature), strings (address, value, length), imports (module, entries), decompile (full C output).

**Setup:** `set GHIDRA_DIR=C:\path\to\ghidra_X.X` or install to a common path.

---

### 42. sig_scan — BYTE PATTERN SCANNER

```bash
tools\sig_scan\sig_scan.bat target.exe "48 8B 05 ?? ?? ?? ?? 48 85 C0"
tools\sig_scan\sig_scan.bat target.exe "E8????????85C074" --all
tools\sig_scan\sig_scan.bat target.exe -f signatures.txt --context --json
```

IDA-style byte pattern scanning with `??` wildcards. Supports space-separated and compact hex formats. Batch mode via pattern file.

**Wildcard formats:** `??`, `?`, `xx`, `XX`, `..` — all treated as any-byte.

---

### 43. c2_extract — C2 CONFIG EXTRACTOR

```bash
tools\c2_extract\c2_extract.bat sample.exe
%PY% tools\c2_extract\c2_extract.py sample.exe --family cobalt-strike
%PY% tools\c2_extract\c2_extract.py sample.exe --all --json
```

Extracts C2 configs, IPs, URLs, encryption keys, campaign IDs from malware samples.

**Family extractors:**

| Family | What it finds |
|---|---|
| Cobalt Strike | beacon markers, C2 URLs, user agent, ports, watermark/license, XOR-decoded configs |
| AsyncRAT | Base64-encoded settings, C2 IP/URL, port, mutex, version |
| njRAT | pipe-delimited config, C2 IP, port, variant ID |
| Remcos | version, C2 host:port pairs, mutex |
| Generic | IPs, URLs, domains, emails, bitcoin addresses, registry paths, drop paths |

---

### 44. patch_builder — BINARY PATCH BUILDER

```bash
tools\patch_builder\patch_builder.bat original.exe patched.exe
%PY% tools\patch_builder\patch_builder.py original.exe patched.exe --output my_patcher.py
%PY% tools\patch_builder\patch_builder.py original.exe patched.exe --format bat
%PY% tools\patch_builder\patch_builder.py original.exe patched.exe --json
```

Compare original vs patched binary → generates a standalone patcher script. The patcher embeds all diffs, verifies SHA256 hash, creates backup, applies patches.

**Output formats:** Python patcher (default) or BAT patcher (PowerShell-based).

**Patch classification in output:** JZ→JMP, JNZ→JMP, JZ↔JNZ, →NOP, →RET, XOR EAX,EAX (return 0), MOV EAX,1 (return 1), CALL patched, APPEND.

---

### 45. crypto_id — CRYPTO ALGORITHM IDENTIFIER

```bash
tools\crypto_id\crypto_id.bat target.exe
%PY% tools\crypto_id\crypto_id.py target.exe --json
```

Scans binaries for cryptographic algorithm signatures — S-boxes, constants, key schedules, init vectors. Identifies AES, DES/3DES, Blowfish, Twofish, Camellia, CAST5, Serpent, RC4, ChaCha20, Salsa20, MD5, SHA-1, SHA-256, SHA-512, RIPEMD-160, Whirlpool, CRC32, RSA, secp256k1, ed25519, Base64, zlib, LZMA, TEA/XTEA.

**Output:** Algorithm name, offset, matched constant, confidence score. `--json` for machine-readable.

---

### 46. yara_gen — AUTO YARA RULE GENERATOR

```bash
tools\yara_gen\yara_gen.bat target.exe
%PY% tools\yara_gen\yara_gen.py target.exe --output rule.yar
%PY% tools\yara_gen\yara_gen.py target.exe --strict --json
```

Generates YARA rules from a binary — unique imports, interesting strings (URLs, IPs, paths, registry keys, crypto constants), high-entropy sections, suspicious PE characteristics, unique opcode sequences.

**Flags:** `--strict` (raises required match count for fewer FPs), `--min-strings N`, `--output FILE`.

---

### 47. string_decrypt — ENCRYPTED STRING DECRYPTOR

```bash
tools\string_decrypt\string_decrypt.bat target.exe
%PY% tools\string_decrypt\string_decrypt.py target.exe --json
%PY% tools\string_decrypt\string_decrypt.py target.exe --key 0x5A --algo xor
```

Brute-forces encrypted strings in binaries. Tries single-byte XOR (0x01-0xFF), multi-byte XOR (2-8 byte keys via frequency analysis), ADD/SUB cipher, ROT-N, RC4 (extracts key candidates from binary), base64 variants, and stack string reconstruction.

**Scoring:** Printable ratio, English dictionary hits, structure recognition (paths, URLs, extensions). Only reports high-confidence decryptions.

**Flags:** `--key HEX` (force key), `--algo NAME` (force algorithm), `--min-score N`, `--min-length N`.

---

### 48. elf_analyze — ELF BINARY ANALYZER

```bash
tools\elf_analyze\elf_analyze.bat target
%PY% tools\elf_analyze\elf_analyze.py target --json
%PY% tools\elf_analyze\elf_analyze.py target --strings
```

Full ELF analysis — class (32/64), type, machine arch, entry point, program headers (LOAD/DYNAMIC/INTERP/NOTE/GNU_RELRO/GNU_STACK), section headers with entropy, dynamic section (NEEDED libs, SONAME, RPATH, RUNPATH, FLAGS, BIND_NOW), symbol tables (.dynsym/.symtab), security checks (RELRO, stack canary, NX, PIE, FORTIFY).

**Flags:** `--strings` (extract ASCII/wide strings from sections), `--json`.

---

### 49. macho_analyze — MACH-O BINARY ANALYZER

```bash
tools\macho_analyze\macho_analyze.bat target
%PY% tools\macho_analyze\macho_analyze.py target --json
%PY% tools\macho_analyze\macho_analyze.py target --entitlements
```

Full Mach-O analysis — magic (32/64/FAT), CPU type/subtype, file type, load commands (LC_SEGMENT, LC_LOAD_DYLIB, LC_RPATH, LC_ID_DYLIB, LC_UUID, LC_VERSION_MIN_*, LC_BUILD_VERSION, LC_SOURCE_VERSION, LC_CODE_SIGNATURE, LC_ENCRYPTION_INFO), segments with sections and entropy, imported dylibs, code signature detection, entitlements extraction (XML plist from embedded signature).

**Flags:** `--entitlements` (show only entitlements), `--json`.

---

### 50. vtable_dump — C++ VTABLE RECONSTRUCTOR

```bash
tools\vtable_dump\vtable_dump.bat target.exe
%PY% tools\vtable_dump\vtable_dump.py target.exe --json
%PY% tools\vtable_dump\vtable_dump.py target.exe --export offsets.h
%PY% tools\vtable_dump\vtable_dump.py target.exe --min-entries 5 --max-vtables 50
```

Scans PE and **ELF** binaries for vtables. Supports both **MSVC** (PE) and **Itanium ABI** (GCC/Clang ELF) layouts.

**PE (MSVC):** Scans .rdata/.data sections for arrays of consecutive code pointers. Resolves RTTI class names from vtable[-1] → Complete Object Locator → Type Descriptor → mangled name (.?AVClassName@@).

**ELF (Itanium ABI / GCC / Clang):** Scans .rodata, .data.rel.ro, .data sections for Itanium-layout vtables (offset_to_top + typeinfo_ptr + vfunc array). Resolves class names via typeinfo → __name pointer → Itanium mangled name demangling.

Exports C++ header with namespace per vtable and constexpr offsets per vfunc.

**Flags:** `--min-entries N` (minimum vfunc count, default 3), `--max-vtables N`, `--export FILE` (C++ header), `--json`.

---

### 51. driver_analyze — WINDOWS KERNEL DRIVER ANALYZER

```bash
tools\driver_analyze\driver_analyze.bat target.sys
%PY% tools\driver_analyze\driver_analyze.py target.sys --json
%PY% tools\driver_analyze\driver_analyze.py target.sys --ioctls
```

Analyzes Windows kernel drivers. Detects 40+ suspicious driver imports (MmCopyVirtualMemory, KeStackAttachProcess, ObRegisterCallbacks, etc.), 14 kernel callback patterns, IRP dispatch table, device names (\\Device\\*, \\DosDevices\\*), pool tags (near ExAllocatePoolWithTag), IOCTL codes (decoded to DeviceType/Function/Method/Access).

**Auto-classification:** Callback-based monitor, filesystem minifilter, device driver, hardware access, process manipulation, handle filtering.

**Flags:** `--ioctls` (IOCTL-focused output), `--json`.

---

### 52. dll_loader — DLL INJECTION CODE GENERATOR

```bash
tools\dll_loader\dll_loader.bat
%PY% tools\dll_loader\dll_loader.py --technique crt --dll payload.dll --arch x64 --output inject.c
%PY% tools\dll_loader\dll_loader.py --list
%PY% tools\dll_loader\dll_loader.py --technique manual_map --dll payload.dll --json
```

Generates complete C source code for 6 DLL injection techniques:

| Technique | Stealth | Description |
|---|---|---|
| `crt` | Low | CreateRemoteThread + LoadLibrary — classic |
| `ntcreate` | Medium | NtCreateThreadEx — direct NT API |
| `apc` | Medium | QueueUserAPC to all threads |
| `hijack` | High | SuspendThread + SetThreadContext |
| `manual_map` | High | Manual PE mapping — relocations, imports, TLS, DllMain |
| `reflective` | High | ReflectiveLoader — find export, raw DLL write, execute |

**Flags:** `--technique NAME`, `--dll PATH`, `--arch x86|x64`, `--output FILE`, `--list`, `--json`.

---

### 53. protocol_decode — NETWORK PROTOCOL DECODER

```bash
tools\protocol_decode\protocol_decode.bat capture.pcap
%PY% tools\protocol_decode\protocol_decode.py capture.pcap --json
%PY% tools\protocol_decode\protocol_decode.py capture.pcap --max-packets 50
%PY% tools\protocol_decode\protocol_decode.py --hex "4500..." --json
```

Decodes network protocols from pcap files, raw hex, or **live capture**. Full protocol stack: Ethernet (MAC, ethertype) → IPv4/IPv6 → TCP (flags, seq/ack) / UDP / ICMP (type names, echo ID/seq) → DNS (full header + question + name decompression) / HTTP (request/response + headers) / TLS ClientHello (version, cipher suites, SNI extraction).

**Live capture mode (Windows, requires admin):**
```bash
%PY% tools\protocol_decode\protocol_decode.py --live
%PY% tools\protocol_decode\protocol_decode.py --live --count 100 --filter-ip 10.0.0.1
%PY% tools\protocol_decode\protocol_decode.py --live --filter-port 443 --iface 192.168.1.5
```

Captures raw packets via Windows promiscuous socket (SIO_RCVALL). Prints one-line summaries live, then protocol breakdown + top talkers on Ctrl+C.

**Pcap support:** Both big/little endian magic, nanosecond timestamps, packet iteration.

**Flags:** `--hex STRING` (raw hex input), `--offset N`, `--max-packets N`, `--json`, `--live` (live capture), `--count N` (packets to capture, default 50), `--iface IP` (interface), `--filter-ip IP`, `--filter-port PORT`.

---

### 54. anti_debug_lab — ANTI-DEBUG TECHNIQUE PROFILER

```bash
tools\anti_debug_lab\anti_debug_lab.bat target.exe
%PY% tools\anti_debug_lab\anti_debug_lab.py target.exe --json
%PY% tools\anti_debug_lab\anti_debug_lab.py target.exe --deep
```

Scans for 40+ anti-debug techniques across 9 categories:

| Category | Checks |
|---|---|
| API | IsDebuggerPresent, NtQueryInformationProcess (DebugPort/DebugFlags/DebugObject), NtSetInformationThread, NtClose, OutputDebugString, FindWindow, NtQueryObject |
| PEB | BeingDebugged, NtGlobalFlag, Heap Flags |
| Timing | RDTSC, QueryPerformanceCounter, GetTickCount, timeGetTime |
| Hardware | GetThreadContext DR regs, SetThreadContext |
| Exception | INT 2D, INT 3, ICE breakpoint, TRAP flag |
| Anti-dump | VirtualProtect header erase, SizeOfImage |
| Anti-VM | CPUID, VMware backdoor, VirtualBox/Hyper-V artifacts, SMBIOS, registry, MAC |
| Anti-sandbox | Sleep, memory/CPU/disk checks, username, process enum, mouse, recent files |
| Integrity | CRC, code self-check |

Each check includes severity, byte pattern, and exact bypass instructions. `--deep` adds pushfd/popfd manipulation and NtQIP class constant scanning.

**Classification:** None → Light → Moderate → Heavy, with recommended tools (ScyllaHide, TitanHide, manual PEB patches).

---

### 55. obfuscation_detect — CROSS-PLATFORM OBFUSCATION DETECTOR

```bash
tools\obfuscation_detect\obfuscation_detect.bat target.exe
%PY% tools\obfuscation_detect\obfuscation_detect.py target.exe --json
%PY% tools\obfuscation_detect\obfuscation_detect.py target.exe --deep
```

Detects 8 obfuscation categories with confidence scoring:

| Category | What it finds |
|---|---|
| Control Flow Flattening | Indirect jump tables, compare-branch chains, state-variable patterns |
| Opaque Predicates | XOR-test-JNZ always-false, push-pop-CMP known values |
| Dead Code | NOP sleds, multi-byte NOPs, code after RET |
| String Encryption | Low printable ratio, XOR loops, stack string construction |
| Import Obfuscation | GetProcAddress/LoadLibrary counts, ROR13+ADD API hashing |
| Virtualization | VMProtect/Themida/Obsidium/CodeVirtualizer markers, VM dispatch, high-entropy code |
| .NET Obfuscation | ConfuserEx, .NET Reactor, Dotfuscator, Babel, CryptoObfuscator, SmartAssembly, Agile.NET, ILProtector |
| Metamorphism | RWX sections, register shuffling, LEA-as-NOP substitution |

**Classification:** None → Minimal → Moderate → Heavy → Extreme.

---

### 56. entropy_map — DEEP ENTROPY VISUALIZER

```bash
tools\entropy_map\entropy_map.bat target.exe
%PY% tools\entropy_map\entropy_map.py target.exe --html report.html
%PY% tools\entropy_map\entropy_map.py target.exe --json
%PY% tools\entropy_map\entropy_map.py target.exe --window 512 --step 128
```

Sliding-window entropy analysis with interactive HTML report. Region classification:

| Entropy Range | Classification | Color |
|---|---|---|
| > 7.9 | Encrypted/random | Red |
| 7.0 - 7.9 | Compressed/packed | Orange |
| 5.5 - 7.0 | Mixed/obfuscated | Yellow |
| 3.5 - 5.5 | Native code | Green |
| 1.5 - 3.5 | Structured data | Cyan |
| < 1.5 | Sparse/padding | Blue |

**HTML report:** Canvas heatmap, line chart with PE section overlay, tooltips, region table, byte histogram, dark theme.

**Flags:** `--window N` (default 256), `--step N` (default 64), `--html FILE`, `--json`.

---

### 57. live_sync — IDA/GHIDRA BIDIRECTIONAL SYNC

```bash
%PY% tools\live_sync\live_sync.py server                          # start sync server on :7723
%PY% tools\live_sync\live_sync.py push rename 0x401000 main       # push rename to IDA + Ghidra
%PY% tools\live_sync\live_sync.py push comment 0x401050 "decrypt" # push comment
%PY% tools\live_sync\live_sync.py push type 0x401000 "int __cdecl main(int, char**)"
%PY% tools\live_sync\live_sync.py pull --apply                    # pull + apply changes from IDA/Ghidra
%PY% tools\live_sync\live_sync.py status                          # show sync state
%PY% tools\live_sync\live_sync.py export-script ida               # generate IDAPython sync plugin
%PY% tools\live_sync\live_sync.py export-script ghidra            # generate Ghidra sync script
```

Bidirectional sync between supertool, IDA Pro, and Ghidra. Push renames, comments, and type annotations from CLI or HTTP API — changes queue for both IDA and Ghidra. Pull changes back from either tool.

**Two modes:**
- **File-based:** sync state in `supertool/sync/sync_state.json` — IDAPython/Ghidra scripts poll this file
- **HTTP server:** REST API on `http://127.0.0.1:7723` — IDA/Ghidra scripts can POST/GET changes

**HTTP endpoints:**

| Method | Endpoint | What it does |
|---|---|---|
| GET | `/pull/ida` | Pending changes for IDA |
| GET | `/pull/ghidra` | Pending changes for Ghidra |
| GET | `/status` | Sync queue sizes |
| POST | `/push/ida` | Push changes from IDA |
| POST | `/push/ghidra` | Push changes from Ghidra |
| POST | `/ack/ida` | Acknowledge IDA received |
| POST | `/ack/ghidra` | Acknowledge Ghidra received |
| POST | `/rename` | Push rename to both |
| POST | `/comment` | Push comment to both |

**Sync script generation:** `export-script ida` and `export-script ghidra` generate ready-to-load scripts with the sync file path baked in. IDA script provides `start_sync()` / `stop_sync()` (2-second polling), `push_renames()`, `apply_changes()`. Ghidra script auto-applies on run + provides `push_functions()`.

---

### 58. doctor — READINESS CHECK FOR THE WHOLE KIT

```bash
%PY% tools\doctor.py                 # human report
%PY% tools\doctor.py --json          # machine report (for agents)
%PY% tools\doctor.py --strict        # a warning is a failure
%PY% retool.py doctor                # same thing through the front door
```

Answers the one question that is always asked after a fresh install or a
moved tree: **is this machine actually able to run the kit?** It checks the
things that break silently.

| check | what it proves |
|---|---|
| python syntax | every first-party source compiles |
| console encoding | no tool dies when its output is a pipe (cp1252 consoles) |
| python modules | every third-party import is installed |
| hardcoded paths | the absolute paths in `hex_route.py` still point at real files |
| binaries | capa, FLOSS, DIE, x64dbg (+ headless), pe-sieve, hollows_hunter, NoVmp, UD, Themida, VMProtect, FiveM, dnSpy, pycdc, IDA |
| stubs | folders that hold only a `GET.txt` and a download URL |
| launcher manifest | all 19 items of `launcher/src/config/items.json` resolve |
| pyc route | a `.pyc` written by the running interpreter is classified and routed (not "unknown") |
| doc coverage | every tool folder is mentioned in this file |

Exit code is 1 when a check fails. The output is one line per check with
`[OK]`, `[WARN]` or `[FAIL]`.

---

### 59. selftest_tools — CONTRACT TESTS FOR THE 32 ANALYZERS

```bash
%PY% _hexp_inspect\tools\selftest_tools.py           # fast group
%PY% _hexp_inspect\tools\selftest_tools.py --all     # + the slow ones
%PY% _hexp_inspect\tools\selftest_tools.py --json    # machine readable
%PY% retool.py selftest-tools                        # same thing
```

`selftest.py` covers the rules of the core. This covers the analyzers in
`tools/`, which had no coverage at all — a broken analyzer looked exactly
like a working one until a sample hit it.

The contract per analyzer: it starts, it does not raise, it does not die on
its own unicode, it says something the caller can match on, and it exits
with the code its contract says. Fixtures are generated at run time (a
managed dll via `csc`, a `.pyc` via `py_compile`, a zip via `zipfile`) or
taken from the kit (a native PE, a driver). Nothing is written into the
source tree.

The children run on the **pinned 3.11** on purpose: Python 3.15 turns UTF-8
mode on by default (PEP 686) and hides the cp1252 crash that the 3.11 the
kit pins still has. Testing on 3.15 passes a broken tree.

---

### 60. MCP SERVER — SUPERTOOL AS TOOLS FOR ANY MCP HOST

```bash
%PY% mcp_server\server.py                # stdio, for local hosts
%PY% mcp_server\server.py --http 8737    # streamable http, for a hosted one
%PY% mcp_server\test_client.py           # drive it from a stock MCP client
```

One server, every MCP host: Claude Code, Claude Desktop, Cursor, Codex CLI,
VS Code, Windsurf, Cline/Roo, Zed, Continue, Goose, Gemini CLI, LM Studio,
OpenWebUI, LibreChat.

**Ten tools, not fifty.** The tool list is context the model reads before it
reads your sample, so the analyzers are dispatched behind a small surface:

| tool | what it does |
|---|---|
| `ping` | self test — the server can spawn a child and the tree is in place |
| `doctor` | the readiness check from #59 |
| `triage` | static triage of any file (identity, hashes, format, layout, symbols, strings, packer fingerprints) |
| `route` | classify the file and name the pipeline plus the exact command to run next |
| `analyze` | deep analysis — `kind=auto\|pe\|dotnet\|crypto\|entropy\|driver\|vtable` |
| `packers` | Themida/WinLicense score plus the other protectors; `unpack=true` adds the dry run |
| `strings` | FLOSS for obfuscated and stack strings; `decrypt=true` adds the decoder pass |
| `guide` | the written playbook by topic (this file, PLAYBOOK.md, lookat.md) |
| `report` | starts the full HTML/text report (~45 s) and returns a job id |
| `report_status` | polls a report job |

**And the whole surface, on demand.** Four more tools cover all **74**
analyzers in the kit (32 analyzers, 17 core scripts, 25 HEXPYRION modules):

| tool | what it does |
|---|---|
| `catalog` | every analyzer with its description, whether it takes a path, and whether it is slow |
| `run` | run any analyzer by name with any arguments |
| `enable` | promote analyzers to **first-class MCP tools** — `enable("entropy_map,crypto_id")` or `enable("all")`; the server sends `notifications/tools/list_changed` so the client refreshes |
| `disable` | remove them again to keep the list small |

The tool list is not fixed by the protocol: `tools/list` supports pagination
and caching, and a server may declare `listChanged` and change the set at
run time. Measured with a stock client — 14 tools, `enable` adds three and
notifies, the list goes to 17, the promoted tools answer with their own
schemas, `disable` brings it back to 14.

**Three rules the server obeys** (see `MCP-DESIGN.md` for the reasoning):

1. **stdout belongs to the protocol.** Every child is captured; logging goes
   to stderr. One stray `print()` corrupts the JSON-RPC stream.
2. **stdin belongs to the protocol too.** Children are spawned with
   `stdin=DEVNULL`. A child that inherits the protocol stdin blocks on
   startup and every tool times out with no output — measured here, and
   the reason it looks like a broken server instead of a broken handle.
3. **No client features required.** No sampling, no roots, no elicitation.

Every tool returns a dict, so the payload lands in `structuredContent` for
hosts that understand it and as JSON text for hosts that do not.

---

## V2 UPGRADE NOTES

The following existing tools received major upgrades in this session:

| Tool | What's new in v2 |
|---|---|
| **pe_analyze** (#29) | Version info, debug directory (PDB path, GUID), .NET CLR detection, manifest extraction (UAC level), delay imports, bound imports |
| **c2_extract** (#43) | 10 new families: AgentTesla, Emotet, QakBot, RedLine, Raccoon, LokiBot, FormBook, DarkComet, TrickBot, IcedID (15 total) |
| **sig_scan** (#42) | mmap for >50MB files, `--dir` batch scanning, `--named` built-in pattern library (anti-debug, crypto, shellcode, injection, packer), `name = pattern` format |
| **auto_unpack** (#32) | MPRESS + PECompact now auto-unpack via upx -d (UPX-compatible formats) |
| **shellcode_lab** (#40) | 200+ API hashes (kernel32, ntdll, ws2_32, wininet, winhttp, urlmon, user32, advapi32, ole32, shell32, gdi32, msvcrt), `--simulate` flag for Windows API emulation with fake returns |
| **report_gen** (#33) | Auto-integrates YARA, hash_lookup, c2_extract, entropy_map, anti_debug_lab, obfuscation_detect results. `--text` export mode |
| **frida_kit** (#38) | 5 new templates: memory-dump, jni-hooks, crypto-hooks, native-scan, keylogger |
| **offset_db** (#36) | Auto-import from IDA/Ghidra exports and hazedumper format, `search` command, `--format ida\|ghidra\|hazedumper` |
| **bindiff_lite** (#35) | Function-level matching (prologue scan + MD5 hash), import diff, string diff, `--functions` and `--strings` flags |

### S+ Upgrades (latest session)

| Tool | What's new |
|---|---|
| **shellcode_lab** (#40) | Built-in pure-Python x86-32 mini-emulator — works without unicorn. 40+ opcode families, ModRM+SIB decode, flag tracking, API stubs |
| **protocol_decode** (#53) | Live network capture via Windows raw sockets (SIO_RCVALL). IP/port filtering, live summaries, post-capture stats |
| **vtable_dump** (#50) | ELF binary support — GCC/Clang Itanium ABI vtable scanning + RTTI class name resolution. PE (MSVC) + ELF (Itanium) |
| **live_sync** (#57) | NEW — bidirectional IDA/Ghidra sync. HTTP server + file-based protocol. Push/pull renames, comments, types. Auto-generates IDAPython + Ghidra scripts |

---

## DECISION TREE — WHICH TOOL FOR WHAT

```
What do you have?
│
├─ Unknown binary
│   └─ retool.py identify → routes you
│       ├─ if UPX packed → auto_unpack (or upx -d directly)
│       ├─ if .NET → dotnet_analyze → ExtremeDumper → de4dot-cex → dnSpy
│       ├─ if Nuitka → HEXPYRION (NDX engine)
│       ├─ if PyInstaller/.pyc → pycdc + hex_pyrecover
│       ├─ if Themida-sealed → rethemida.py → auto_unpack (manual guide) → x64dbg
│       ├─ if VMProtect → auto_unpack (manual guide) → NoVmp → x64dbg
│       ├─ if native C/C++ → pe_analyze + capa + FLOSS + YARA + x64dbg (or IDA/Ghidra)
│       └─ if Android APK → apk_analyze → jadx → Frida (frida_kit + frida_bridge)
│
├─ .NET assembly (EXE/DLL)
│   ├─ dotnet_analyze first — protector detection + obfuscation heuristics
│   ├─ Runtime-encrypted → ExtremeDumper (dump after init) → de4dot-cex → dnSpy
│   ├─ ConfuserEx obfuscated → de4dot-cex → dnSpy
│   ├─ Clean → dnSpy directly
│   └─ Need model help → reai.py --task triage
│
├─ Native PE (C/C++/Rust/Go)
│   ├─ First pass: pe_analyze (v2: headers, sections, imports, version info, debug dir, .NET detect, manifest)
│   ├─ Quick: DIE (compiler) + capa (capabilities) + FLOSS (strings) + YARA + crypto_id + entropy_map
│   ├─ Deep: x64dbg (dynamic) or ghidra_bridge/IDA bridge (static decompile)
│   ├─ Obfuscated: obfuscation_detect (8 categories) → anti_debug_lab (40+ checks with bypass)
│   ├─ C++ vtables: vtable_dump (RTTI resolution, C++ header export)
│   ├─ Encrypted strings: string_decrypt (XOR/ADD/RC4/base64/stack strings)
│   ├─ Hex edit: ImHex (pattern-based, struct parsing, diff view)
│   ├─ Packed: auto_unpack (auto for UPX/MPRESS/PECompact/.NET, manual guide for VMProtect/Themida)
│   ├─ Find pattern: sig_scan v2 (IDA-style wildcards, --named anti-debug/crypto/shellcode, --dir batch)
│   └─ Full report: report_gen v2 (auto-integrates all tools into HTML or --text)
│
├─ Android APK
│   ├─ apk_analyze (permissions, native libs, signing, protections)
│   ├─ apktool d target.apk → jadx target.apk (decompile)
│   ├─ SSL bypass: frida_kit gen ssl_bypass_android → frida_bridge quick-ssl
│   └─ Root bypass: frida_kit gen root_bypass → frida_bridge spawn
│
├─ Malware sample
│   ├─ hash_lookup (VirusTotal + MalwareBazaar — check before touching it)
│   ├─ pe_analyze v2 + capa + FLOSS + crypto_id + entropy_map (static triage)
│   ├─ c2_extract v2 (15 families: CobaltStrike, AsyncRAT, AgentTesla, Emotet, QakBot, RedLine...)
│   ├─ anti_debug_lab (profile protection level, get bypass instructions)
│   ├─ obfuscation_detect (identify obfuscation layers before unpacking)
│   ├─ yara_gen (auto-generate YARA rule for this sample)
│   ├─ report_gen v2 (full HTML/text report, auto-integrates all results)
│   └─ string_decrypt (recover encrypted strings)
│
├─ Shellcode blob
│   └─ shellcode_lab v2 (disasm + emulation + --simulate API hooks + 200+ hash resolve + IOCs)
│
├─ Two versions of a binary (patch analysis)
│   ├─ bindiff_lite v2 (byte diffs + --functions matching + import diff + --strings diff)
│   └─ patch_builder (generate standalone patcher script from diff)
│
├─ Game RE / modding
│   ├─ offset_db v2 (version-tracked, import from IDA/Ghidra/hazedumper, search, C++/Rust export)
│   ├─ vtable_dump (reconstruct C++ class vtables with RTTI names)
│   ├─ sig_scan v2 (find patterns, --named sets, --dir batch)
│   ├─ FiveM → FiveM_Dumper + offset_db
│   ├─ Unity → dnSpy on Assembly-CSharp.dll + dotnet_analyze
│   └─ Cheat Engine for runtime value scanning
│
├─ Syscall / direct syscall analysis
│   └─ syscall_map (NT4–Win11, lookup by name/number, wildcard search)
│
├─ Mobile RE (runtime hooking)
│   ├─ frida_kit v2 (ssl-bypass, root-bypass, jni-hooks, crypto-hooks, memory-dump, native-scan, keylogger)
│   └─ frida_bridge (live attach/spawn, quick-ssl, quick-trace)
│
├─ Nuitka binary
│   └─ HEXPYRION --ndx --dev-only → hex_delift → hex_submap → reai.py --task refine
│
├─ PyInstaller / .pyc
│   └─ hex_pyrecover.py → pycdc → reai.py --task repair (for gaps)
│
├─ Ad-hoc encoding / crypto / transforms
│   └─ CyberChef (300+ ops, drag-drop recipes, offline HTML)
│
├─ Running process (live)
│   ├─ Single process → pe-sieve /pid <PID>
│   ├─ System scan → hollows_hunter
│   └─ Process inspection → SystemInformer
│
├─ JavaScript / Electron app
│   └─ REA (rea/) — has dedicated JS/Electron analysis
│
├─ ELF binary (Linux / embedded)
│   ├─ elf_analyze (headers, segments, symbols, RELRO/PIE/NX, dynamic libs, FORTIFY)
│   └─ vtable_dump (Itanium ABI vtable scanning for GCC/Clang ELF binaries)
│
├─ Mach-O binary (macOS / iOS)
│   └─ macho_analyze (load commands, segments, codesign, entitlements)
│
├─ Windows kernel driver (.sys)
│   └─ driver_analyze (IOCTLs, callbacks, pool tags, device names, suspicious imports, classification)
│
├─ Network capture / protocol analysis
│   ├─ protocol_decode (pcap → Ethernet/IP/TCP/UDP/DNS/HTTP/TLS, or --hex for raw bytes)
│   └─ protocol_decode --live (live capture with IP/port filtering, requires admin)
│
├─ DLL injection (building injection code)
│   └─ dll_loader --list (6 techniques: CRT, NtCreateThreadEx, APC, hijack, manual_map, reflective)
│
├─ Encoded blob (base64 / hex / JWT / unknown bytes)
│   └─ blobread.py <blob> (auto-detects, decodes, hexdumps, checks magic)
│       ├─ if JWT → shows header + payload + expiry
│       ├─ if decodes to PE/ELF/ZIP → save with -o, route to identify
│       └─ if JSON inside → auto-parses and prints
│
├─ IDA/Ghidra annotation sync
│   └─ live_sync (push/pull renames, comments, types between supertool + IDA + Ghidra)
│
└─ Whole program (many modules)
    └─ reproject.py --plan → reproject.py --local
```

---

## .NET DEOBFUSCATION PIPELINE (PROVEN ON FX AXIS)

This exact pipeline produced 136,261 lines of clean C# with 0 syntax errors from a ConfuserEx-protected .NET 8 assembly:

```
1. Load packed assembly → run module initializer (decrypts method bodies in memory)
2. Dump decrypted image from memory:
   tools\launch_extremedumper.cmd → select process → Dump All
3. de4dot-cex: strip control-flow flattening + proxy calls
   _hexp_inspect\tools\de4dot\cex-bin\de4dot.exe -f dumped.dll -o cleaned.dll
4. dnSpy: decompile to C# projects
   _hexp_inspect\tools\dnspy\bin\dnSpy.exe cleaned.dll → File → Export to Project
5. de4dot string inlining (for encrypted strings):
   de4dot.exe -f cleaned.dll --strtyp delegate --strtok <token> -o final.dll
6. Manual cleanup: rename obfuscated symbols, verify build
```

**Results on FX Axis:** 9,476 of 12,632 method bodies decrypted, 5,562/5,562 obfuscated strings recovered, 3,509 dispatch sites deobfuscated → 5 ordinary range-checks remaining.

---

## SELF-TEST

```bash
%PY% _hexp_inspect\tools\selftest.py              # 46 checks on the core
%PY% _hexp_inspect\tools\selftest_tools.py        # contract tests for tools/
%PY% tools\doctor.py                              # is this install usable
```

46 deterministic checks — format detection, entropy, gap-region merging, ast.parse gate, dependency ordering, budget rules, exit-code-0 auth-failure detection. No model, no network.

`selftest_tools.py` runs the analyzers in `tools/` against generated fixtures
and asserts the contract (starts, does not raise, does not die on its own
unicode, says something matchable, exits with the right code). `doctor.py`
checks that the install can run at all: binaries, hardcoded paths, stubs,
launcher manifest, console encoding, and whether the front door still
classifies a `.pyc` the running interpreter wrote.

---

## MALWARE TRIAGE WORKFLOW

```
1. hash_lookup <hash_or_file>          # check VT + MalwareBazaar first
2. pe_analyze target.exe               # headers, imports, sections, packer heuristics
3. DIE target.exe                      # compiler, packer identification
4. capa target.exe                     # ATT&CK capability mapping
5. FLOSS target.exe                    # obfuscated string extraction
6. c2_extract target.exe --all         # pull C2 configs (all families)
7. auto_unpack target.exe              # unpack if packed
8. report_gen target.exe               # full HTML report combining everything
```

---

## GAME RE WORKFLOW

```
1. offset_db games                     # list tracked games
2. sig_scan game.exe "48 8B 0D ?? ?? ?? ?? E8"   # find patterns
3. offset_db add cs2 1.0.5 dwEntityList 0x18C7AB8 dwLocalPlayer 0x17433D8
4. offset_db export cs2 1.0.5 --format cpp --output offsets.hpp
5. offset_db diff cs2 1.0.4 1.0.5     # what changed between versions
```

---

## MOBILE RE WORKFLOW

```
# Android
1. apk_analyze target.apk             # static analysis — permissions, native, protections
2. apktool d target.apk               # decompile resources + smali
3. jadx target.apk                    # DEX → Java source
4. frida_kit gen ssl_bypass_android --package com.target.app -o bypass.js
5. frida_bridge quick-ssl com.target.app   # one-command SSL bypass

# iOS
1. frida_kit gen ssl_bypass_ios -o bypass.js
2. frida_bridge attach <pid> --script bypass.js
```

---

## BINARY PATCHING WORKFLOW

```
1. bindiff_lite original.exe patched.exe    # find all diffs with pattern classification
2. patch_builder original.exe patched.exe   # generate standalone patcher
3. python patch_target.py target.exe        # apply patcher (creates .bak backup)
```

---

## MACHINE NOTES

- **Python:** `C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe` (3.11.0). Bare `python` is the Windows Store stub.
- **Ollama:** has `gpt-oss:20b`, runs 100% CPU (no CUDA). Slow — use `--fast` flag, or prefer the `claude` backend.
- **Claude backend:** cannot auth from inside Claude Code sessions (nested `claude -p` returns 401 with exit 0). Run reai.py from a normal terminal.
- **All tools are read-only by default.** Nothing here writes to, executes, or unpacks the file it is analysing (except x64dbg which runs the target, and HEXPYRION's `--trigger` mode which runs under gdb).

---

Built by Olivia — https://discord.gg/ojailbreaks
