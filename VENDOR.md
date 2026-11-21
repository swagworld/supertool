# VENDOR.md — what is not in the repository, and the exact version to restore

The repo tracks supertool's own code: the analyzers, the core, the MCP server,
the skill, the docs and the configuration. Everything below is somebody
else's release. It is pinned here so a checkout can be made runnable again,
and so an upgrade is a decision rather than a surprise.

`git status` will not show these; `.gitignore` excludes them.

## Engines

| what | version | where it lives | restore |
|---|---|---|---|
| REA (morluto/rea) — built | **6.10.1** | `rea/` | `npm pack rea-agents@6.10.1`, extract, copy to `rea/` |
| REA — source | **6.10.1** | `rea-agents-src/` | GitHub release zip for `rea-agents-6.10.1` |
| Node runtime | **24.22.3** (win-x64) | `runtime/node/` | `https://nodejs.org/dist/v24.22.3/node-v24.22.3-win-x64.zip`, extract, rename to `runtime/node` |
| Ghidra (external) | **12.2** | whatever `GHIDRA_INSTALL_DIR` points at | `https://github.com/NationalSecurityAgency/ghidra/releases` → `Ghidra_12.2_build` |
| JDK (external) | **25** (Temurin) | whatever `JAVA_HOME` points at | `winget install EclipseAdoptium.Temurin.25.JDK` |

REA 6.10.1 accepts Ghidra **12.x >= 12.2** and needs a **JDK 25+** for the
Ghidra provider. Both are checked at call time; `rea_health` reports them.
The three paths are pinned in `mcp_server/rea_env.json` — that file **is**
tracked, because it is the wiring, not the binary.

Node is bundled rather than assumed: REA refuses to start below 24.22.1, and
`npx -y rea-agents@latest` would silently upgrade a pinned engine. Do not
reintroduce either.

## Console tools and GUI bundles (`tools/`)

Fetched by `python tools/fetch_third_party.py --download` and verified against
the digests in `third_party/manifest.json`.

| folder | what | licence |
|---|---|---|
| `DIE/` | Detect It Easy | Apache-2.0 / MIT mix, check upstream |
| `capa/` | capa | Apache-2.0 |
| `FLOSS/` | FLOSS | Apache-2.0 |
| `YARA/` | YARA | BSD-3-Clause |
| `UPX/` | UPX | GPL-2.0+ |
| `x64dbg/` | x64dbg | GPL-3.0 |
| `ImHex/` | ImHex | GPL-2.0 |
| `NoVmp/` | NoVmp | check upstream |
| `Themida/` | Oreans SDK | proprietary, redistributable SDK only |
| `VMProtect/` | VMProtect tooling | proprietary |
| `pe-sieve/`, `hollows_hunter/` | hasherezade | BSD-2-Clause |
| `UD_SystemInformer/` | System Informer | MIT |
| `CyberChef/`, `ExtremeDumper/`, `retoolkit/` | misc | see each release |
| `dnspy/`, `de4dot/` | .NET | GPL-3.0 / MIT |

None of these are redistributed with the kit; `DISTRIBUTION.md` says why.

## Deliberately not advertised

`tools/FiveM_Dumper/` is on disk but excluded from `catalog()` — see
`mcp_server/catalog.py:EXCLUDE` for the reason on the record.

## What "runnable" means after a clone

```
python tools/fetch_third_party.py --download     # the vendored tools
npm pack rea-agents@6.10.1                       # the engine  (see table)
powershell -File install.ps1                     # doctor + wiring
python scripts\mcp_wire.py --write               # register with the hosts
```

Without the engine the analyzer half is fully usable — `triage`, `analyze`,
`catalog`, `run`, `enable` never touch REA. Without Node, REA tools return a
clear error instead of hanging.
