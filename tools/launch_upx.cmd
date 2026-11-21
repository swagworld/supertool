@echo off
set PYTHONIOENCODING=utf-8
:: UPX launcher — Built by Olivia — https://discord.gg/ojailbreaks
if "%~1"=="" (
    echo Usage: launch_upx.cmd [options] target.exe
    echo   -d    decompress (unpack)
    echo   -t    test compressed file
    echo   -l    list compressed file
    echo Example: launch_upx.cmd -d packed.exe
    exit /b 1
)
"%~dp0UPX\upx.exe" %*
