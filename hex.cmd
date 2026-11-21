@echo off
rem supertool entry point: classify + route + launch backend
rem usage:  hex <file> [--dry] [--open] [--backend=auto|ida|ghidra|dnspy|pycdc|hex] [--json]
python "%~dp0_hexp_inspect\tools\hex_route.py" %*
