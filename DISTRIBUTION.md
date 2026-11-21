# Distribution — what a customer receives

## The thing you hand over

```
supertool-1.0.0.zip      0.5 MB, 161 files, pure code, no binaries
```

sha256, the file list and the per-file digests are inside the package
(`manifest.json`, `SHA256SUMS`). Rebuild it with:

```powershell
python pack.py --verify
```

`--verify` extracts the package and smoke-tests it: the skill front matter
parses, the MCP server compiles, the doctor runs, `hex_route` and `retriage`
run, and every required entry is present.

## What is inside

| path | what | for the customer |
|---|---|---|
| `skill/supertool/SKILL.md` | the entry point the agent reads | the knowledge |
| `skill/supertool/references/` | decision tree, six workflows, the tool map of all 74 analysers, the install guide | loaded on demand |
| `mcp_server/` | the MCP server, its catalog, the registry manifest, the test client | tool calls |
| `tools/*/*.py` | the 32 analysers | the CLI |
| `_hexp_inspect/tools/` | the core (retriage, hex_route, rethemida, memdump, wallbreak) and the 25 HEXPYRION modules | the CLI |
| `docs/` | SUPERTOOL.md, PLAYBOOK.md, lookat.md, MCP-DESIGN.md | the manual |
| `third_party/manifest.json` | what gets fetched, from where, and the sha256 | the installer |
| `tools/fetch_third_party.py` | the fetcher | the installer |
| `install.ps1` / `install.sh` | one command | the installer |
| `LICENSE`, `THIRD_PARTY_NOTICES.md`, `LICENSE-INVENTORY.md` | the licences | the law |
| `SHA256SUMS`, `manifest.json` | the digests | the trust |

**The tree is patched.** The known defects D1-D4 from `RATING.md` have been
applied in place (`_fix_known_defects.py --apply`, 104 files), so the tree and
the shipped copy now agree: the tools survive being piped, the report
generator works, and the router accepts the whole CPython 3.7+ pyc magic
family. The tree doctor reports **44 ok / 4 warn / 0 fail**; the remaining
warns are three GUI components that were never downloaded and one unbuilt
pycdc fork.

## What is withheld, and why

| withheld | why |
|---|---|
| every vendored binary (x64dbg, DIE, capa, FLOSS, VMProtect, Themida, NoVmp, pe-sieve, hollows_hunter, System Informer, UPX, YARA, ImHex, CyberChef, ExtremeDumper, dnSpy) | their licences do not allow it inside a product, and the customer should fetch the official release on their own machine — verified against a sha256 |
| `rea/`, `rea-agents-src/`, `_hexp_inspect/opencode_src/`, the pycdc fork | vendored checkouts of other people's products, 1.4 GB of it |
| `launcher/` | 1 GB of Electron, and it is for you, not for the buyer |
| `prompts/fx_axis_bypass.md`, `prompts/learn_cloud_api_cracks.md` | they document defeating the licensing of commercial software — a different legal category from RE tooling |
| PLAYBOOK.md sections 1, 4, 5, 6 | licence check patching, integrity and CRC bypass, online check bypass, and the protection patterns used against commercial licensing |

The packer prints every exclusion. Nothing disappears quietly.

## What the customer's AI gets

**A skill** (works in every agent that implements the standard — Claude Code,
Codex CLI, Cursor, VS Code, Windsurf, Cline, Roo, Zed, Continue, Goose, Amp,
Gemini CLI, OpenCode, openwebui):

```
copy  <package>/skill/supertool  →  .claude/skills/   (or ~/.codex/skills/, .cursor/skills/, ...)
```

**An MCP server** (every agent that speaks MCP — Claude, ChatGPT, Cursor, VS
Code, Codex CLI, Windsurf, Cline, Gemini CLI, LM Studio, openwebui, ...):

```json
{ "mcpServers": { "supertool": {
    "command": "C:\\...\\Python311\\python.exe",
    "args": ["<package>\\mcp_server\\server.py"] } } }
```

**A CLI** (any agent with a shell, no protocol at all):

```powershell
& $PY "<package>\_hexp_inspect\tools\hex_route.py" sample.exe --dry --json
```

One zip, one line per agent. That is the whole hand-off.

## Installing on the customer's machine

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

It fetches the third-party components (verified against the manifest),
runs the doctor, and prints the three ways to wire the kit in.

**Measured on the packaged copy, on this machine:**

| | |
|---|---|
| fetched and installed | 14 components — CyberChef 83 MB, dnSpy 99.6 MB, ImHex 66.6 MB, capa 36 MB, FLOSS 33 MB, x64dbg 31.5 MB, System Informer 22 MB, NoVmp 14 MB, ExtremeDumper 2.4 MB, YARA 2.2 MB, pe-sieve 1.3 MB, hollows_hunter 1.3 MB, UPX 0.7 MB |
| sha256 verified | every one, the digest recorded in `third_party/manifest.json` |
| manual (commercial pages) | Detect It Easy, Themida, VMProtect — a download page, not an API |
| not shipped | the pycdc fork (licence unverified) and the REA checkout (someone else's product) |
| doctor after the install | **27 ok, 17 warn, 0 fail** |
| doctor before the install | 12 ok, 22 warn, 0 fail — the warnings are the components not fetched yet |

## The kill switch — what you can pull back and what you cannot

Free does not mean "no control". It means the control sits somewhere other
than the copy.

**You cannot pull back a copy of the code.** 490 KB of source on a
customer's disk is theirs. MIT or Apache, they can keep it, fork it,
mirror it, and resell the fork. There is no takedown for that, and there
should not be — it is the price of the distribution reaching people.

**You can pull back everything that stays connected to you:**

| thing | can you kill it | what happens |
|---|---|---|
| the hosted report service | **yes** | the endpoint goes away; the licence key stops working |
| the update channel | **yes** | `install.ps1` starts telling people "this version is retired"; old copies keep working, new installs get the new one |
| the MCP registry entry | **yes** | the server drops out of the client catalogs |
| the Discord, the private channel | **yes** | access ends |
| the GitHub release / the repo | **for new downloads** | existing copies are unaffected |
| the code itself | **no** | and it should not need it |

**The one thing you might want to pull is the anti-circumvention material** —
the FX Axis prompt, the KeyAuth and licence-check sections, the
cloud-cracking prompt. That is exactly why the packer keeps them out of the
package in the first place. A kill switch cannot recall what was already
downloaded; the only safe place for that material is your own tree.

**So structure the product so there is something to kill.** If the free kit
is the only thing you ship, there is no switch, and the business is the
services with no recurring revenue. If the hosted tier ships with it — a
report service, a licence key server, a live index of your own findings —
then the switch exists, and it is on the part that costs you money to run.

**Licence choice:**

- **MIT** for the kit. It spreads furthest, it gets adopted, and adoption is
  what produces service leads. Trademark the name; keep the hosted tier out
  of the package.
- **BSL 1.1** if you want the commercial angle protected for a while — the
  licence converts to MIT on a date you set, so it is a delay, not a
  takedown.
- **AGPL** if you want every modification served over a network to be
  published. That buys you visibility, not control.

For a free kit whose revenue is services and a hosted tier: MIT, a
trademark, and the hosted tier kept proprietary. The switch is the hosted
tier.

## Selling it

| tier | what | price |
|---|---|---|
| free | the skill + the CLI + triage and the decision tree, public repo, GitHub Sponsors | $0 |
| pro | the whole kit, the MCP server, updates, signed releases, the SHA256SUMS | $49–79 one-off, $19/mo with updates |
| team | the installers, the training pipeline, support, private channel | $2–5k/yr |
| service | unpack a protected binary, recover a model, teach the team the workflow | $500–2.5k per job |

The scripts are the lead magnet; the money is in the outcome and in the
hosted tier. If the hosted tier is the plan, your own code should be BSL
rather than MIT — a hosted copy of the kit is what you are actually selling.

## One note on the product boundary

The package teaches reverse engineering: triage, unpacking, deobfuscation,
memory forensics, protocol analysis, model training. It does not teach how
to defeat the licensing of commercial software. That boundary is not a
technical one — it is the difference between a product you can sell and a
liability you cannot, and it costs the customer nothing: the tooling is the
same.
