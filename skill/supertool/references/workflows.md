# Workflows — six complete jobs

Each one is a path from a file to an answer. Commands are relative to the
skill root; `<root>` is the supertool directory.

---

## 1. Triage an unknown binary

```powershell
$PY = "C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"

# 1. what is it and what do I do with it
& $PY "<root>\_hexp_inspect\tools\hex_route.py" sample.exe --dry --json

# 2. the full static picture
& $PY "<root>\_hexp_inspect\tools\retriage.py" sample.exe --json > triage.json

# 3. the PE details
& $PY "<root>\tools\pe_analyze\pe_analyze.py" sample.exe --json > pe.json
```

Read out of `triage.json`: `types`, `entropy`, `pe.sections`, `pe.imports`,
`signals` (the packer and runtime fingerprints), `strings` (the classified
ones: URLs, IPs, paths, registry keys, GUIDs, PEM blocks, base64 blobs).

**Say**: what it is, whether it is packed, what it imports that matters, and
the one next step.

---

## 2. Deobfuscate a .NET assembly

```powershell
# 1. what protection is on it
& $PY "<root>\tools\dotnet_analyze\dotnet_analyze.py" app.dll --json

# 2. runtime-encrypted IL cannot be read from disk — dump the process
#    start the app, wait for it to decrypt, then:
& $PY "<root>\_hexp_inspect\tools\memdump.py" <pid> --module "app.dll" --out app.dump.dll

# 3. deobfuscate the dump
& "<root>\_hexp_inspect\tools\de4dot\cex-bin\de4dot-cex.exe" -f app.dump.dll -o app.clean.dll

# 4. read the real IL
& "<root>\_hexp_inspect\tools\dnspy\dnSpy.exe" app.clean.dll
```

**Say**: the protection, whether the IL was encrypted on disk, and the
method names that matter.

---

## 3. Recover a Nuitka or PyInstaller program

```powershell
# 1. classify
& $PY "<root>\_hexp_inspect\tools\hex_route.py" app.exe --dry --json

# 2. the recovery pipeline
& $PY "<root>\_hexp_inspect\tools\hexpyrion\hex_auto.py" app.exe

# 3. what is left to reconstruct
& $PY "<root>\_hexp_inspect\tools\hexpyrion\hex_brief.py" app.exe

# 4. rebuild the imports and write the source out
& $PY "<root>\_hexp_inspect\tools\hexpyrion\hex_importfix.py" app.exe
& $PY "<root>\_hexp_inspect\tools\hexpyrion\hex_rebuild.py" app.exe
```

**Say**: how much came back, which modules are CLEAN / COSMETIC / PARTIAL /
BROKEN, and where the gaps are.

---

## 4. Unpack a protected binary

```powershell
# 1. score it
& $PY "<root>\_hexp_inspect\tools\rethemida.py" app.exe

# 2. what the orchestrator would do (read only)
& $PY "<root>\tools\auto_unpack\auto_unpack.py" app.exe --dry-run

# 3. for VMProtect, devirtualise statically
& "<root>\tools\NoVmp\NoVmp.exe" app.exe

# 4. for anything else: dump it from memory at the OEP
& $PY "<root>\_hexp_inspect\tools\memdump.py" <pid> --all --out dumps\
```

**Say**: which protector, the score with its evidence, and whether the
recovery is static, dynamic or needs a debugger.

---

## 5. Hunt for C2 configuration

```powershell
& $PY "<root>\tools\c2_extract\c2_extract.py" sample.exe --all
& $PY "<root>\tools\crypto_id\crypto_id.py" sample.exe --json
& $PY "<root>\tools\strings_decrypt\string_decrypt.py" sample.exe
& $PY "<root>\tools\yara_gen\yara_gen.py" sample.exe --output sample.yar
```

**Say**: the C2 family and its config, or say the config is not present.
Never guess an IOC that no tool reported.

---

## 6. Produce the full report

```powershell
& $PY "<root>\tools\report_gen\report_gen.py" sample.exe --text
```

45 seconds, one file, everything above in one document.

---

## When the sample is a process, not a file

```powershell
& "<root>\tools\pe-sieve\pe-sieve64.exe" /pid <pid> /save-memory dumps
& "<root>\tools\hollows_hunter\hollows_hunter64.exe" /all
& $PY "<root>\_hexp_inspect\tools\memdump.py" <pid> --all --out dumps\
```

**Say**: which modules were injected, which processes are hollowed, and
what was dumped.

---

## Rules for the write-up

- Lead with the answer, then the evidence.
- Quote the tool's own numbers: the score, the section name, the offset,
  the exit code.
- One caveat per finding, not per paragraph.
- If two tools disagree, say so and say which one you trust and why.
