# Changelog

All notable changes to supertool. Free forever — MIT. Built by
[Olivia](https://discord.gg/ojailbreaks).

## 1.1.0 — 2026-11-21

REA replaced and wired in; the known defects patched in the tree.

**REA 6.10.1**
- `rea/` 6.8.0 → **6.10.1**, and `rea-agents-src/` to match (both 6.10.1).
- The kit now ships **its own Node** (`runtime/node`, 24.22.3). REA refuses to
  start below 24.22.1 and the host's PATH is not something a kit can rely on.
- `GHIDRA_INSTALL_DIR`, `JAVA_HOME` and `REA_ANALYSIS_PROVIDER` are pinned in
  `mcp_server/rea_env.json` and override a stale ambient value, logging every
  override. A machine-wide `GHIDRA_INSTALL_DIR` pointing at 12.1.3 and a
  `JAVA_HOME` pointing at an uninstalled JDK were both silently breaking
  every decompile.
- `_hexp_inspect/tools/rea_bridge.py` rewritten: bundled runtime first, no
  `npx -y rea-agents@latest` (a pinned engine must not self-upgrade), provider
  paths from the same file the MCP bridge uses.

**One MCP server, two engines**
- The server owns REA as a supervised child (stdio JSON-RPC, restart-once
  policy, drained stderr). One host entry gets all of it.
- New tools: `rea` (search 174 scoped tools), `rea_call`, `rea_open`,
  `rea_health`. Tool count 12 → **19**.
- `SUPERTOOL_REA_SCOPE` = `cracking` (174 tools) | `all` (263) | `full` | csv
  of REA's own family ids.
- `scripts/mcp_wire.py`: builds the config, `--write` registers it in every
  JSON host with a backup, `--verify` spawns the server and lists its tools.
  Codex (TOML) and OpenCode (JSONC) get snippets instead of a rewrite.
- `server.json` and the registry manifest updated for the new surface.
- `--http` actually binds the port it is given. It logged 8737 and served on
  uvicorn's default 8000, because the flag was never applied to the server
  settings; `--host` added alongside it.
- `test_client.py` exercises the new surface (catalog kinds, tag filter, a
  vendored console tool, `rea_health`, REA search) and picks a target file
  that exists instead of assuming x64dbg is installed.

**Catalog**
- 74 → **90** entries: 74 python, 7 vendored console tools that actually run
  (`DIE`, `capa`, `FLOSS`, `YARA`, `UPX`, `pe-sieve`, `hollows_hunter`), 9 GUI
  bundles listed with the path to their binary.
- `kind` and job `tags` on every entry; `catalog(topic)` filters on tags, so
  `catalog("unpack")` and `catalog("dotnet")` answer the job, not the folder.
- `FiveM_Dumper` excluded and **reported** as excluded — a decision on the
  record, not a silent gap.

**Defects patched in the tree** (`_fix_known_defects.py --apply`, 104 files)
- D1: every first-party tool reconfigures stdout/stderr to utf-8. 32/32
  analyzers now run clean through a pipe with no `PYTHONIOENCODING`. This was
  the one that silently killed a run inside an agent.
- D2: the router accepts the whole CPython 3.7+ pyc magic family, and
  `PYCDC_EXE` points at the binary that exists. The magic table is **not**
  extended with a guessed number — a wrong magic mislabels a `.pyc`.
- D3: `report_gen._run_tool` coerces `None` stdout/stderr instead of raising
  in the reader thread.
- D4: launchers set `PYTHONIOENCODING=utf-8`.
- `doctor.py`: the pyc check compares against interpreters that exist on this
  machine instead of failing over an unreleased version, stale `GET.txt`
  notes no longer report a fetched component as a stub, and the third-party
  scan looks inside a vendored source tree.
- `tools/doctor.py`: **44 ok / 4 warn / 0 fail** (was 40/8/2).
- `ext_hollows.py`, `ext_pesieve.py`: `\h` / `\d` escapes in the usage
  docstrings were invalid escapes and a future-Python error.

**Found by running them, not reading them**
- `report_gen` was still broken in two ways the patch file did not cover:
  `subprocess.run(..., text=True)` with no encoding decoded child output with
  the console code page, so one non-ASCII byte from any analyzer raised
  `UnicodeDecodeError` in the reader thread and lost the whole tool's output;
  and it wrote the report next to the sample, which dies on `PermissionError`
  in `C:\Windows\System32` after all the analysis work was already done.
  Now utf-8 with `errors="replace"`, and a fallback to the working directory.
- `scripts/verify_analyzers.py`: runs all 32 first-party analyzers and
  classifies why one cannot be run unattended (`args`, `live`, `query`,
  `plugin`) instead of counting it as a pass. 12 produce valid JSON on a real
  PE, 1 text report, 1 plugin compiles, 18 correctly scoped out, 0 failures.
- `scripts/verify_correctness.py`: fixture-based checks with ground truth the
  analyzer did not produce. **38 assertions across 9 tools**: a PE32+ built
  byte by byte, a blob of published crypto constants, a byte histogram whose
  Shannon entropy this script computes itself, a byte pattern planted at a
  known offset for `sig_scan` (exact, wildcard, and a pattern that must not
  match), a two-file diff with a known changed byte for `patch_builder`
  (including the identical-inputs case, which must produce no patcher), plus
  `bindiff_lite`, `shellcode_lab`, `blobread` and `anti_debug_lab`. It found
  two real defects:
  - `crypto_id`'s CRC-32 signature skipped `0x990951BA`, so it described a
    table that does not exist and never matched a real one.
  - `crypto_id` required all 256 bytes of the AES S-box, so a 32-byte head -
    what actually survives in optimised and obfuscated builds - went
    unreported. A partial signature at MEDIUM confidence now catches it.
  Also caught a wrong PE32+ optional-header offset in the fixture itself,
  which is the point of owning the ground truth.
- `scripts/verify_mcp_full.py`: drives every catalog entry through the MCP
  `run()` tool and classifies it `ran` / `documented` / `mapped` / `dead`.
  Only `dead` fails. Result: **ran 27, documented 54, mapped 9, dead 0** —
  every one of the 90 entries is reachable by an agent.
- `scripts/check_all.py`: one command, six gates, one exit code —
  doctor, analyzers, correctness, MCP surface, MCP full, package.
- Every catalog entry now carries a copy-pasteable `usage` string, taken from
  the tool's own `--help`, and the 9 GUI bundles return the headless tool
  that answers the same question instead of a dead-end refusal.
- `requirements.txt` pins the six third-party imports with the tool each is
  for. The three missing vendored components are installed: CyberChef 11.6.0,
  ExtremeDumper 4.0.0.1, ImHex 1.38.1.
- doctor fixes: `_has_installed_files` pruned a directory before scanning its
  files (a fully installed x64dbg read as missing), and the manifest
  destinations for dnSpy and pycdc pointed at `tools/` when both live under
  `_hexp_inspect/tools/`.
- `tools/doctor.py`: **49 ok / 0 warn / 0 fail** (was 40/8/2).

**Measured:** `RATING.md` §5 — 70/100 → **84/100 (B+)**.

## 1.0.0 — 2026-11-16

The first public release.

**The kit**
- 74 analysers discovered from the tree: 32 in `tools/`, 17 in the core
  (`retriage`, `hex_route`, `rethemida`, `memdump`, `wallbreak`, `idawall`,
  `rea_bridge`, `reproject`), 25 in HEXPYRION (the Nuitka and Python
  recovery engine).
- `hex.cmd` / `hex_route.py`: classify a file and name the pipeline with the
  exact command to run next.
- `tools/doctor.py`: readiness check — binaries, hardcoded paths, stubs, the
  launcher manifest, console encoding, the `.pyc` route.
- `tools/license_audit.py` + `tools/fetch_third_party.py`: the third-party
  inventory and the digest-verified installer.
- `_hexp_inspect/tools/selftest_tools.py`: contract tests for the analysers
  (46 checks on the core as well).

**The agent surfaces**
- `skill/supertool/SKILL.md` + four references: the Agent Skill, for every
  agent that implements the open format.
- `mcp_server/`: 15 MCP tools over the analysers, plus `catalog`, `run`,
  `enable` and `disable` for the whole surface, and a test client that
  drives it from a stock MCP client.
- The server spawns every child with `stdin=DEVNULL` — a stdio server owns
  its protocol stdin, and a child that inherits it blocks on startup.

**Fixed in this release**
- Console encoding: 59 files died with `UnicodeEncodeError` when their
  output was piped. They keep utf-8 output alive now.
- `report_gen` crashed on a child tool that printed nothing.
- The `.pyc` route: the magic table stopped at 3.14 and the router pointed
  at a pycdc binary that was not there.

**Not in the package, on purpose**
- The anti-circumvention material (the FX Axis prompt, the licence-check
  sections of the playbook, the cloud-cracking prompt). It stays in the
  internal tree and never ships.
- Every vendored binary — fetched from the official release at install time
  and verified against a sha256.
