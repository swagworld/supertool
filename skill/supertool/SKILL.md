---
name: supertool
description: Reverse engineering toolkit for Windows binaries and applications. Use when asked to triage an unknown file, classify a binary, check for packers or protectors (Themida, VMProtect, UPX, ASPack, Enigma, .NET obfuscators), extract obfuscated or encrypted strings, analyse PE headers, sections, imports, mitigations or entropy, deobfuscate a .NET assembly, recover a Nuitka or PyInstaller or .pyc program, dump a running process, scan for injected or hollowed modules, diff two binaries, generate a YARA rule, pull C2 configuration, or produce a full triage report. Triggers on "triage", "reverse engineer", "unpack", "deobfuscate", "packer", "what is this binary", "strings", "malware triage", "PE analysis", "dump process".
license: MIT
compatibility: Windows 10/11. Python 3.11 at the pinned path, or any Python 3.9+ on PATH. IDA 9.5, Ghidra, x64dbg, DIE, capa and FLOSS are optional and detected at run time.
metadata:
  version: "1.0.0"
  author: Olivia
  homepage: https://discord.gg/ojailbreaks
  support: https://discord.gg/ojailbreaks
---

# supertool

A reverse engineering workstation: 90 catalogued analysers and vendored
tools, one front door, REA 6.10.1 behind it, and the written playbook that
says which one to use and in what order.

**Free. Free to use, free to modify, free to share.** Built by
[Olivia](https://discord.gg/ojailbreaks) — that Discord is where the fixes,
the new tools and the answers are. If this saves you a day, say so; if it
breaks, tell me how to fix it. That is the whole loop.

## Three ways in

**1. The CLI** — always available, no protocol, works with any agent that
can run a command:

```powershell
& "<root>\tools\doctor.py"                       # is this install usable
& "<root>\_hexp_inspect\tools\hex_route.py" FILE --dry --json   # classify + route
& "<root>\_hexp_inspect\tools\retriage.py" FILE --json          # full static triage
& "<root>\tools\pe_analyze\pe_analyze.py" FILE --json           # PE deep dive
```

**2. The MCP server** — for agents that speak MCP. Nineteen tools:
`triage`, `route`, `analyze`, `packers`, `strings`, `doctor`, `guide`,
`report`, `report_status`, `ping`, plus `catalog`, `run`, `enable` and
`disable` to reach all 90 — and `rea`, `rea_call`, `rea_open`, `rea_health`,
which reach REA's own 174 tools through the same server. Register once with
`python scripts\mcp_wire.py --write`. See `references/install.md`.

**3. Direct calls** — every analyser is a python script with `--json`.
Call it, read the JSON, do not scrape the prose.

## The rule that matters

**One file, one path.** Do not run five analysers on the same sample
because you can. Triage first, then follow what it says. The analysers are
read-only, but they are not free: `string_decrypt` takes 25 seconds,
`report_gen` 45, `auto_unpack` 12.

## Start here

```
references/decision-tree.md   what to run for what
references/workflows.md       six complete jobs, start to finish
references/tool-map.md        all 74 analysers, their arguments, their cost
references/install.md         one line per agent
```

## Rules

- **Read-only by default.** Nothing here writes to, executes or unpacks the
  file being analysed. `x64dbg` runs the target; HEXPYRION's `--trigger`
  mode runs under gdb. Ask before either.
- **Use absolute paths.** Every tool takes a path, and a path relative to
  the agent's working directory is a path to the wrong file.
- **`--json` first.** If an analyser supports it, use it. The JSON is the
  contract; the prose is for humans.
- **Report what the tool said.** Quote the exit code and the evidence lines.
  A protection score with its evidence beats a verdict without one.
- **Do not invent offsets.** If a tool did not report a value, it does not
  know it. Read it out of the running process instead.

## If something looks broken

Run the doctor first — it names the broken thing:

```powershell
& "<root>\tools\doctor.py"
```

| symptom | cause |
|---|---|
| `UnicodeEncodeError: 'charmap'` | output is being piped and the console is cp1252. Set `PYTHONIOENCODING=utf-8`, or use `--json` and parse it |
| a tool is "missing" | its folder holds a `GET.txt`: the binary is not installed. `fetch_third_party.py` pulls it from the official release |
| `no deeper backend fits` on a .pyc | the .pyc magic table is stale for your Python. `doctor` names it; the fix is one table entry |
| the MCP server times out on every tool | the server handed its protocol stdin to a child. Children must be spawned with `stdin=DEVNULL` |
| `python` is not found | use the pinned interpreter: `C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe` |

## The map

```
tools/<name>/<name>.py          33 analyzers (pe, dotnet, crypto, entropy, ...)
tools/<vendor>/                16 vendored tools (DIE, capa, FLOSS, YARA, UPX,
                               x64dbg, ImHex, pe-sieve, ...) - console ones run
                               from `run`, GUI ones are listed with their path
_hexp_inspect/tools/            the core: retriage, hex_route, rethemida, memdump,
                                wallbreak, idawall, rea_bridge, reproject
_hexp_inspect/tools/hexpyrion/  25 modules, the Nuitka/Python recovery engine
mcp_server/                     the MCP server, the REA bridge, its test client
runtime/node/                   bundled Node 24.22.3, for REA
rea/                            REA 6.10.1 (built: dist + node_modules)
rea-agents-src/                 REA 6.10.1 source, for reference
docs/                           SUPERTOOL.md, PLAYBOOK.md, lookat.md
```

## Keeping it current

- **Version:** `VERSION` in the package root.
- **Update:** run `install.ps1` again, or pull the repository. The installer
  checks the release channel in `update.json` and tells you when there is
  something newer.
- **Report a problem or ask for a tool:** [Olivia's Discord](https://discord.gg/ojailbreaks).
  Patches, ideas and "this analyser is wrong about X" are all welcome —
  the kit gets better because someone hits the hole.
