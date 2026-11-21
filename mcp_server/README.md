# supertool MCP server

The toolkit as tools for any MCP host: Claude Code, Claude Desktop, Cursor,
Codex CLI, VS Code, Windsurf, Cline/Roo, Zed, Continue, Goose, Gemini CLI,
LM Studio, OpenWebUI, LibreChat - anything that speaks MCP.

**Free. Free to use, free to modify, free to share.**
Built by [Olivia](https://discord.gg/ojailbreaks) - fixes, new tools and
answers come from there.

```
python mcp_server\server.py                # stdio, for local hosts
python mcp_server\server.py --http 8737    # streamable http, for a hosted one
python mcp_server\test_client.py           # drive it from a stock MCP client
python scripts\mcp_wire.py --verify        # build the config, then prove it
```

## One entry, two engines

The server owns REA as a child process. The host sees a single MCP server and
gets both kits:

```
host  ->  supertool MCP server  ->  90 analyzers in the tree (python + vendored CLIs)
                               \->  REA 6.10.1 (child, stdio JSON-RPC, 174 tools)
```

Both run under the one entry in the host config, so nothing has to be
registered twice. REA is started on the first REA call, not at boot, so the
analyzer side answers instantly.

REA is **6.10.1** and the kit ships **its own Node runtime** (`runtime/node`,
24.22.3) because REA refuses to start below 22.23.4 / 24.22.1 / 26.12.1 and the
host's PATH is not something this kit should depend on.

## What it exposes

Nineteen core tools:

| tool | what it does |
|---|---|
| `ping` | self test: the server can spawn a child and the tree is where it should be |
| `doctor` | readiness check - binaries, hardcoded paths, stubs, launcher manifest, console encoding, the .pyc route |
| `triage` | static triage of any file: identity, hashes, format, layout, symbols, classified strings, packer fingerprints |
| `route` | classify the file and name the pipeline: native PE, .NET, ELF, Mach-O, DEX, pyc, PyInstaller, Nuitka, UPX, VMProtect, Themida - with the exact command to run next |
| `analyze` | deep analysis: `kind=auto\|pe\|dotnet\|crypto\|entropy\|driver\|vtable` |
| `packers` | Themida/WinLicense score plus the other protectors; `unpack=true` adds the unpacking dry run |
| `strings` | FLOSS for obfuscated and stack strings; `decrypt=true` adds the XOR/RC4 decoder pass |
| `guide` | the written playbook by topic - which tool for which job, anti-debug cookbook, unpacking walkthroughs |
| `catalog` | every analyzer in the kit - **90 entries** (74 python, 7 vendored console tools, 9 GUI bundles) with job tags |
| `run` | run any analyzer from the catalog by name, with any arguments |
| `enable` | promote chosen analyzers to **first-class MCP tools** - `enable("entropy_map,crypto_id")` or `enable("all")` |
| `disable` | remove them again to keep the tool list small |
| `rea` | search REA's own surface: `rea("decompile")`, `rea("managed")`, `rea("frida")`, `rea("firmware")` |
| `rea_call` | call any REA tool: `rea_call("list_strings", '{"detail":"summary"}')` |
| `rea_open` | open a file in REA and get its overview - the way into a session |
| `rea_health` | is the REA half usable: node, entry, family scope, child state |
| `report` | starts the full HTML/text report (about 45 s), returns a job id |
| `report_status` | polls a report job |

### The catalog knows what kind of thing it is holding

`catalog()` tags every entry, so the agent filters by job rather than by folder
name:

| kind | what | called as |
|---|---|---|
| `python` | first-party analyzer | `python <script> [path] [args]` |
| `vendor` | vendored console tool (DIE, capa, FLOSS, YARA, UPX, pe-sieve, hollows_hunter) | `<tool.exe> [path] [args]` |
| `gui` | a bundle that needs a hand to launch (x64dbg, ImHex, NoVmp, Themida, VMProtect, System Informer, retoolkit, CyberChef, ExtremeDumper) | listed, refused with the path to the binary |

Every entry also carries a **`usage`** string — a copy-pasteable invocation
taken from the tool's own `--help`. Without it the catalog tells an agent that
something exists and leaves it no way to call it, which is the difference
between a listing and a tool.

A GUI cannot be driven over the protocol, so `run()` on one returns a
**`headless`** field naming the tool that answers the same question:

| GUI | what to call instead |
|---|---|
| x64dbg | `run("anti_debug_lab", path)`, or `rea_open(path)` for disassembly |
| ImHex | `run("sig_scan", path, "--pattern <bytes>")`, or `triage(path)` |
| Themida / VMProtect / NoVmp | `packers(path)` then `packers(path, unpack=True)` |
| ExtremeDumper | `run("memdump", path)`, or `analyze(kind="dotnet")` |
| System Informer | `rea_call("capture_process_scenario", ...)` or `run("hollows_hunter")` |
| CyberChef | `run("blobread", ...)`, or REA's `extract_artifact` |
| retoolkit | the individual tools — `catalog("pe")` lists them |

`scripts/verify_mcp_full.py` drives all 90 through `run()` and classifies each
as `ran`, `documented`, `mapped` or `dead`. `dead` is the failure it exists to
prevent. Current result: **ran 27, documented 54, mapped 9, dead 0**.

Job tags: `pe`, `dotnet`, `unpack`, `debug`, `dump`, `yara`, `crypto`,
`frida`, `game`, `kernel`, `shellcode`, `obfuscation`, `strings`, `report`.

`catalog("unpack")` returns the eight things that answer an unpacking
question; `catalog("dotnet")` returns the .NET set.

**One exclusion, on the record.** `FiveM_Dumper` is not advertised - it is a
game-specific offset dumper and `offset_db` plus the REA native path already
answer that job. `catalog()` reports it under `excluded` so the omission is a
decision, not a gap.

### REA scope

REA publishes 19 tool families and 263 tools. This server asks for the ones
that are reverse-engineering work and drops the device/capture/web-app ones
that cost schemas without earning them:

```
cracking (default)  direct enhanced native artifact managed session
                    android frida firmware uefi           -> 174 tools
all                 every family                        -> 263 tools
full                REA's own default (no family filter)
<csv>               hand-picked family ids
```

Set it with `SUPERTOOL_REA_SCOPE`. The family ids are REA's own, so a scope
cannot drift out of sync with the vendor.

## Wiring it into a host

Two commands:

```powershell
python scripts\mcp_wire.py --verify        # prints the config, spawns the server, lists tools
python scripts\mcp_wire.py --write         # registers it in every JSON host it finds
```

`--write` touches only the `mcpServers.supertool` key, takes a
`.supertool-backup` copy first, and skips any file it cannot parse instead of
rewriting it. Codex (TOML) gets a ready-to-paste snippet - guessing at a
commented config is how a working editor gets broken.

OpenCode is handled properly rather than by snippet: V2 keeps servers under
`mcp.servers` (not `mcp.<name>`), a local server is one `command` array with
`environment` instead of `command`/`args`/`env`, and the file is `.jsonc`. The
writer strips `//`, `/* */` and trailing commas before parsing, so a commented
`opencode.jsonc` keeps its comments in the parts it does not touch and still
gets a correct entry. OpenCode reloads config on save, so no restart.

By hand, the block is:

```json
{
  "mcpServers": {
    "supertool": {
      "command": "C:\\Users\\Example\\AppData\\Local\\Programs\\Python\\Python311\\python.exe",
      "args": ["C:\\Users\\Example\\OneDrive\\Desktop\\supertool\\mcp_server\\server.py"],
      "env": {
        "SUPERTOOL_REA_NODE": "C:\\Users\\Example\\OneDrive\\Desktop\\supertool\\runtime\\node\\node.exe",
        "SUPERTOOL_REA_SCOPE": "cracking"
      }
    }
  }
}
```

## The rules this server obeys

1. **stdout belongs to the protocol.** A stdio server that prints anything
   to stdout corrupts the JSON-RPC stream. Every child process - analyzers and
   REA alike - is captured and its output returned as tool content; all
   logging goes to stderr.
2. **stdin belongs to the protocol too.** Analyzers are spawned with
   `stdin=DEVNULL`. A child that inherits the protocol stdin blocks on
   startup waiting for input that never comes - measured here: the same child
   hung for the full timeout with no output at all, and returned in
   50 ms with DEVNULL. REA gets real pipes because it is a protocol peer, and
   its stderr is drained on its own thread so a full pipe cannot wedge it.
3. **No client features required.** No sampling, no roots, no elicitation.
   Hosts that do not implement them still work.
4. **A dead child is restarted once, per call.** If REA dies mid-session the
   next call respawns it and re-fetches the tool list, so the agent sees a
   working server instead of three failures in a row.

## Results and structure

Every tool returns a dict, so the payload arrives as `structuredContent`
for hosts that understand it and as JSON text for hosts that do not. The
slow tool (the full report) uses the job pattern: `report` returns a job
id, `report_status` returns the result.

## When REA says the provider is unavailable

REA delegates real disassembly to Ghidra (or Hopper / IDA / Kuna) and needs a
JDK for it. Two things normally go wrong and both are pinned in
`mcp_server/rea_env.json`, because several hosts hand the server a filtered
environment:

* `GHIDRA_INSTALL_DIR` - REA 6.10.1 accepts Ghidra **12.x >= 12.2**. A 12.1.x
  install is found, version-checked and rejected, and the error surfaces as
  `provider_unavailable` rather than as a version complaint.
* `JAVA_HOME` - if it points at a JDK that has been uninstalled, Ghidra fails
  with `ENOENT ... cannot find the path specified`. The bridge checks that
  `%JAVA_HOME%\bin\java.exe` exists and falls back to the newest JDK under
  `C:\Program Files\Eclipse Adoptium` before it gives up.

`rea_health` reports both, plus the scope, the tool count and the child state.
The analyzer half of the kit is unaffected by any of this - `triage`,
`analyze`, `run` and `enable` never touch REA.

Everything that does not need a decompiler works with no provider at all:
`inspect_pe_imports`, `inspect_pe_resources`, `inspect_binary_layout`,
`inspect_byte_entropy`, `inspect_managed_members`, `extract_artifact`,
`inspect_apk_signature`, `inspect_python_pyc` and the firmware/UEFI tools are
all in the `artifact` family and run on their own.

## Hosting it

`--http 8737` serves streamable HTTP. For a hosted deployment add OAuth
2.0 (the spec's authorization flow) and put the licence key server in
front of it - the kit itself stays open, the paid tier is the service.

## Packaging for sale

`server.json` next to this file is the registry manifest (the format the
MCP registry uses: name, description, version, repository, packages,
remotes). Publish it with DNS-verified namespace and the server shows up
in the client catalogs.

For a buyer who has no Python: **MCPB** (`.mcpb`) packages the server
with its runtime as one archive, so it installs without Node or Python.
That is the packaging for the paid tier.
