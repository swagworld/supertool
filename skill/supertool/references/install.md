# Install — one line per agent

The kit ships three ways in. Pick the one the agent supports; all of them
read the same files.

**supertool is free.** Free to use, free to modify, free to share. Built by
[Olivia](https://discord.gg/ojailbreaks) — that is where fixes, new tools
and answers come from.

---

## The skill (any agent that supports Agent Skills)

The skill is the folder `supertool/` with `SKILL.md` in it. Copy it into
the agent's skills directory:

| agent | where the folder goes |
|---|---|
| Claude Code | `.claude/skills/supertool/` in the project, or `~/.claude/skills/supertool/` |
| Claude Desktop | `~/.claude/skills/supertool/` |
| Codex CLI | `~/.codex/skills/supertool/` |
| Cursor | `.cursor/skills/supertool/` in the project |
| VS Code | `.github/skills/supertool/` in the project |
| Windsurf, Cline, Roo, Continue, Zed, Goose, Amp, Gemini CLI, OpenCode, openwebui | their documented skills directory — the format is the same everywhere |

The format is an open standard: a folder with `SKILL.md` (metadata plus
instructions) and optional `references/`, `scripts/`, `assets/`. The agent
loads the name and description at start up, reads the full `SKILL.md` when a
task matches, and pulls the references only when it needs them. That is why
this works in an agent that has never heard of MCP.

**No install at all**: paste the body of `SKILL.md` into the agent and hand
it `references/`.

---

## The MCP server (any agent that speaks MCP)

One entry gets both engines: the analyzers in this kit and REA 6.10.1, which
the server owns as a child process.

```powershell
& $PY "<root>\scripts\mcp_wire.py" --verify    # build the config and prove it
& $PY "<root>\scripts\mcp_wire.py" --write     # register in every JSON host found
```

By hand:

```json
{
  "mcpServers": {
    "supertool": {
      "command": "C:\\Users\\Example\\AppData\\Local\\Programs\\Python\\Python311\\python.exe",
      "args": ["C:\\path\\to\\supertool\\mcp_server\\server.py"],
      "env": {
        "SUPERTOOL_REA_NODE": "C:\\path\\to\\supertool\\runtime\\node\\node.exe",
        "SUPERTOOL_REA_SCOPE": "cracking"
      }
    }
  }
}
```

| agent | config file |
|---|---|
| Claude Desktop | `claude_desktop_config.json` |
| Claude Code | `claude mcp add supertool -- <python> <path>\mcp_server\server.py` |
| Cursor | `.cursor/mcp.json` |
| VS Code | `.vscode/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Cline / Roo | the MCP section of the settings panel |
| Codex CLI | the `mcp_servers` block in `~/.codex/config.toml` |
| LM Studio | `~/.lmstudio/mcp.json` |

`mcp_wire.py --write` handles every JSON host, including OpenCode (V2 shape
under `mcp.servers`, comment-tolerant) and prints a paste-in block for Codex,
which is TOML.

Remote use: `server.py --http 8737` serves streamable HTTP. Add OAuth in
front of it for anything that is not localhost.

### REA, inside that one entry

| what | where |
|---|---|
| engine | `rea/` 6.10.1 (built `dist/` + `node_modules/`) |
| source | `rea-agents-src/` 6.10.1 |
| runtime | `runtime/node/node.exe` 24.22.3 — bundled, because REA needs Node >= 24.22.1 and the host PATH is not reliable |
| provider paths | `mcp_server/rea_env.json` — `GHIDRA_INSTALL_DIR`, `JAVA_HOME` |
| scope | `SUPERTOOL_REA_SCOPE` = `cracking` (174 tools) \| `all` (263) \| `full` \| csv of family ids |
| health | `rea_health()` in the server, or `python _hexp_inspect\tools\rea_bridge.py doctor` |

REA needs Ghidra **12.x >= 12.2** for disassembly and a real JDK 21+ for
Ghidra. Both are checked at call time and reported by `rea_health`. Everything
outside the decompiler — PE/ELF metadata, .NET metadata, firmware, UEFI, APK
signature, pyc, evidence bundles — works with no provider installed.

---

## The CLI (any agent with a shell)

Nothing to install. Every analyser is a script:

```powershell
$PY = "C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
& $PY "<root>\_hexp_inspect\tools\hex_route.py" sample.exe --dry --json
```

---

## Third-party binaries

The package ships **no vendored binaries** — the licences do not allow it
for most of them. The installer fetches them from the official release and
verifies the digest:

```powershell
& $PY "<root>\tools\fetch_third_party.py" --download
```

Which components are fetched, from where and under what licence:
`LICENSE-INVENTORY.md`. The digest of every download is in
`third_party/manifest.json`.

Optional and not fetched: IDA 9.5 (yours, licensed to you), Ghidra
(Apache-2.0, install it yourself if you want the headless bridge).

---

## What the agent needs

- Python 3.9+ (3.11 is the pinned one, and the one the kit is tested on).
- Windows 10/11. The scripts are Windows-first: paths, the guard exports,
  the memory dumper, the .NET startup hook.
- Optional: IDA 9.5, Ghidra, x64dbg, Ghidra's headless analyzer. Detected
  at run time — `doctor.py` names what is missing.
- Network: only for `hash_lookup` (VirusTotal / MalwareBazaar) and the
  third-party fetch. Everything else is offline.

---

## Check it

```powershell
& $PY "<root>\tools\doctor.py"          # the install is usable
& $PY "<root>\_hexp_inspect\tools\selftest.py"      # 46 checks on the core
& $PY "<root>\_hexp_inspect\tools\selftest_tools.py" # contract tests for the analysers
```

If the doctor reports FAIL on `console encoding`, set
`PYTHONIOENCODING=utf-8` or use the packaged build — the packaged build has
the fix in every file.

## Updates and feedback

- The version is in `VERSION` at the package root.
- Run `install.ps1` again to update: it checks the release channel in
  `update.json` and tells you when something newer is out.
- **Found a hole, want a tool, or have a fix?** [Olivia's Discord](https://discord.gg/ojailbreaks).
  Pull requests, ideas and "this analyser is wrong about X" are all
  welcome — the kit gets better because someone hits the hole and says so.
