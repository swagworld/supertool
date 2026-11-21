# Decision tree — what to run for what

One file in, one path out. Read the top section that matches the question.

## "What is this file?"

```
hex_route.py FILE --dry --json      classify + name the pipeline
retriage.py FILE --json              full static triage (identity, layout,
                                     symbols, strings, signals, embedded)
```

`hex_route` answers *what kind of file and what do I do with it*.
`retriage` answers *what is in it*.

## "Is it packed or protected?"

```
rethemida.py FILE                   Themida / WinLicense score with evidence
auto_unpack.py FILE --dry-run       what the unpacker would do (and does not do it)
```

Other protectors are picked up by fingerprint: UPX (`.upx`/`UPX!` magic),
VMProtect (`.vmp0`), ASPack, Enigma, ConfuserEx and .NET obfuscators
(`dotnet_analyze.py FILE`).

## "What can this binary do?"

```
pe_analyze.py FILE --json           headers, sections, imports, exports, mitigations,
                                    version info, debug directory, manifest
capa.exe FILE                      MITRE ATT&CK capability map
floss.exe FILE                     obfuscated, stack and tight strings
anti_debug_lab.py FILE             40+ anti-debug checks, each with the bypass
obfuscation_detect.py FILE         CFF, opaque predicates, VM, .NET obfuscation
```

## "What strings are in it, really?"

```
strings_decrypt.py FILE            XOR / ADD / ROT / RC4 / base64 / stack strings
blobread.py -f FILE -t raw         decode a blob, a JWT, a PEM, base64
ext_floss.py FILE                  FLOSS, when the strings are in the data
```

## "It is a .NET assembly"

```
dotnet_analyze.py FILE --json      header, metadata, protector detection
ExtremeDumper                      dump the decrypted assembly from a running app
de4dot-cex                         ConfuserEx and friends
dnSpy                              the debugger and the real IL
```

Runtime-encrypted IL cannot be read from disk — dump it from the running
process, that is the whole trick.

## "It is Python — pyc, PyInstaller or Nuitka"

```
hex_route.py FILE --dry --json      classifies it and names the right engine
pycdc.exe FILE                     .pyc to python
hexpyrion/hex_pyrecover.py FILE    .pyc / marshal blob recovery with gap isolation
hexpyrion/hex_auto.py FILE         the whole Nuitka pipeline
hexpyrion/hex_importfix.py FILE    rebuild the import table
hexpyrion/hex_rebuild.py FILE      write the recovered source out
```

## "It is running and I want its memory"

```
memdump.py PID --out dump.exe      dump the main module (or --all)
pe-sieve64.exe /pid PID            what was injected into it
hollows_hunter64.exe               sweep every process for hollowing
```

## "Two binaries, what changed?"

```
bindiff_lite.py A B                offset level diff with patch classification
patch_builder.py A B               turn the diff into a standalone patcher
sig_scan.py FILE "48 8B ?? ?? ??"  find a pattern, IDA style wildcards
```

## "Write a rule for it"

```
yara_gen.py FILE                   imports, strings, sections, opcodes into a rule
c2_extract.py FILE                 15 C2 families
crypto_id.py FILE                  which crypto is in there (constants, S-boxes)
```

## "Give me everything"

```
report_gen.py FILE                 triage + PE + DIE + capa + FLOSS + yara + c2 +
                                    entropy + anti-debug + obfuscation, one HTML file
```

45 seconds. If it is too slow for the context, run the pieces instead.

## "Is the kit itself working?"

```
doctor.py                          binaries, paths, stubs, encoding, the .pyc route
selftest.py                        46 checks on the core rules
selftest_tools.py                  contract tests for the analysers
```
