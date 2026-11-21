@echo off
set PYTHONIOENCODING=utf-8
:: YARA launcher — Built by Olivia — https://discord.gg/ojailbreaks
if "%~1"=="" (
    echo Usage: launch_yara.cmd rules.yar target.exe
    echo   Compile: launch_yara.cmd --compile rules.yar compiled.yarc
    echo   Scan:    launch_yara.cmd rules.yar target.exe
    exit /b 1
)
if "%~1"=="--compile" (
    "%~dp0YARA\yarac64.exe" %2 %3
) else (
    "%~dp0YARA\yara64.exe" %*
)
