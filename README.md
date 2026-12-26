# supertool

A reverse engineering workstation for AI agents.

**Built by Olivia** — [discord.gg/ojailbreaks](https://discord.gg/ojailbreaks)

Free to use, free to modify, free to share.

---

## What it does

Point it at any binary — PE, ELF, Mach-O, .pyc, .NET, packed, sealed — and it triages, classifies, routes to the right backend, and hands you clean output. One front door for 90+ RE tools.

Works three ways:

| Mode | What happens |
|------|-------------|
| **CLAUDE.md** | Drop the companion [CLAUDE.md](https://github.com/swagworld/supertool-claude) in any project. Your AI session becomes an RE workstation with the full toolkit reference. |
| **MCP server** | `python mcp_server/server.py` — 19 tools over stdio or HTTP. Plug into Claude Code, Cursor, Codex CLI, or any MCP host. |
| **CLI** | `python _hexp_inspect/tools/retool.py target.exe` — the front door. Identifies, routes, and runs the right pipeline. |

---

## Install

```powershell
git clone https://github.com/swagworld/supertool.git
cd supertool
./install.ps1    # fetches vendored tools, verifies, prints wiring config
```

A fresh clone is **source only** — no binaries. `install.ps1` (or `install.sh`) fetches the third-party tools pinned in `VENDOR.md` and makes the kit runnable.

### MCP server wiring

Add to your MCP host config:

```json
{
  "mcpServers": {
    "supertool": {
      "command": "python",
      "args": ["<path-to-supertool>/mcp_server/server.py"],
      "env": {
        "SUPERTOOL_REA_NODE": "<path-to-supertool>/runtime/node/node.exe",
        "SUPERTOOL_REA_SCOPE": "cracking",
        "PYTHONIOENCODING": "utf-8"
      }
    }
  }
}
```

---

## What's inside

### Core toolkit (`_hexp_inspect/tools/`)

| Script | What it does |
|--------|-------------|
| `retool.py` | **Front door** — routes to every command below |
| `retriage.py` | Static triage — identity, entropy, headers, signals, strings. No model, no network. |
| `reai.py` | Model-assisted analysis (Claude/Ollama/OpenAI backends) |
| `reproject.py` | Whole-program analysis — dependency graph + summarize |
| `rethemida.py` | Themida/WinLicense seal detection and scoring |
| `hex_route.py` | Auto-routes any binary to the correct recovery pipeline |
| `wallbreak.py` | Unified wall-breaking — analyze, recover, patch, sweep, license |
| `memdump.py` | Live process memory dump + PE rebuild |
| `idawall.py` | IDA integration bridge |
| `selftest.py` | 46 deterministic self-tests |
| `selftest_tools.py` | Contract tests for all 32 analyzers |

### Hexpyrion — Nuitka source recovery engine

25 modules for recovering source from Nuitka-compiled binaries: decompiler, skeleton builder, import fixer, cleanup, Cython mapping, .pyd introspection, PyInstaller extraction.

### Analyzers (`tools/`)

32 standalone analyzers — each one wraps a specific RE task:

| Analyzer | Job |
|----------|-----|
| `pe_analyze` | PE headers, sections, imports, entropy, mitigations |
| `dotnet_analyze` | .NET CLI header, metadata, protector detection |
| `apk_analyze` | Android APK — permissions, native libs, signing, protections |
| `auto_unpack` | Automated unpacking orchestrator — DIE → strategy → unpack → verify |
| `report_gen` | HTML report — combines PE + DIE + capa + FLOSS + IDA/Ghidra output |
| `hash_lookup` | VirusTotal + MalwareBazaar API queries |
| `bindiff` | Offset-level binary diff with patch classification |
| `offset_db` | Game offset database — version-tracked, exports C++/Rust headers |
| `syscall_map` | Windows syscall numbers NT4–Win11, reverse lookup |
| `frida_kit` | Frida script templates — SSL bypass, root bypass, anti-debug, tracing |
| `frida_bridge` | Frida live CLI — attach, spawn, quick-ssl, quick-trace |
| `shellcode_lab` | Shellcode analyzer — disasm, emulation, IOC extraction, API hash resolve |
| `ghidra_bridge` | Ghidra headless — batch analysis, export, decompile |
| `sig_scan` | Byte pattern scanner — IDA-style wildcards, batch patterns |
| `c2_extract` | C2 config extractor — 15 malware families |
| `patch_builder` | Binary patch builder — diff → standalone patcher |
| `crypto_id` | Crypto algorithm identifier — constants, S-boxes, key schedules |
| `yara_gen` | Auto YARA rule generator — imports, strings, sections, opcodes |
| `string_decrypt` | Encrypted string decryptor — XOR, ADD, ROT, RC4, base64, stack strings |
| `elf_analyze` | ELF binary analyzer — headers, segments, symbols, RELRO/PIE/NX |
| `macho_analyze` | Mach-O analyzer — load commands, segments, codesign, entitlements |
| `vtable_dump` | C++ vtable reconstructor — MSVC RTTI, header export |
| `driver_analyze` | Windows kernel driver analyzer — IOCTLs, callbacks, pool tags |
| `dll_loader` | DLL injection code generator — 6 techniques, C source output |
| `protocol_decode` | Network protocol decoder — pcap, TCP/UDP/DNS/HTTP/TLS |
| `anti_debug_lab` | Anti-debug technique profiler — 40+ checks with bypass instructions |
| `obfuscation_detect` | Obfuscation detector — CFF, opaque predicates, VM, .NET obfuscation |
| `entropy_map` | Entropy visualizer — heatmap, HTML report, region classification |
| `ida_bridge` | IDA ↔ supertool bidirectional bridge |
| `live_sync` | IDA/Ghidra bidirectional sync — HTTP + file-based protocol |

### REA engine

REA 6.10.1 (Reverse Engineer Anything) — a child-process MCP engine with 174 tools for disassembly, pcode analysis, managed metadata, firmware, and Frida work. Backed by Ghidra 12.2.

### MCP server (`mcp_server/`)

19 tools exposed over stdio or streamable HTTP. The model sees a small surface (8 primary tools) that dispatches to the 32+ analyzers underneath.

### Launcher

Electron-based GUI launcher with search, settings, AI integration, and one-click tool access.

### Skill (`skill/supertool/`)

Agent skill for Claude Code and compatible hosts — `SKILL.md` + reference files (decision tree, workflows, tool map, install guide).

---

## Vendored tools (fetched by installer)

These are **not** in the repo — they're downloaded by `install.ps1` from their upstream sources:

capa, Detect It Easy, FLOSS, YARA, UPX, x64dbg, ImHex, NoVmp, Themida, VMProtect, pe-sieve, hollows_hunter, System Informer, CyberChef, ExtremeDumper, dnSpy, de4dot, retoolkit

Each one is pinned by version and sha256 in `VENDOR.md`.

---

## Requirements

- Python 3.11+
- Windows 10/11 (primary), Linux/macOS (partial — PE-specific tools are Windows-only)
- Node.js 24+ (bundled in `runtime/node/` for REA)
- Ghidra 12.2 (external, path set in `mcp_server/rea_env.json`)
- IDA Pro 9.5 (optional — for IDA bridge features)

---

## Doctor

```powershell
python _hexp_inspect/tools/retool.py selftest    # 46 tests
python tools/doctor.py                            # readiness check
```

---

## License

MIT — see [LICENSE](LICENSE).

---

## Community

Bugs, tools to add, questions, or just want to talk RE:

**Discord**: [discord.gg/ojailbreaks](https://discord.gg/ojailbreaks)

---

**Built by Olivia** — [discord.gg/ojailbreaks](https://discord.gg/ojailbreaks)
