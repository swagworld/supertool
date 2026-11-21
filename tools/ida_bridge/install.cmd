@echo off
:: IDA-Supertool bridge installer
:: Built by Olivia — https://discord.gg/ojailbreaks
::
:: Copies ida_supertool.py into IDA's plugins folder.
:: Run this ONCE after setting IDA_DIR below.

set IDA_DIR=C:\Program Files\IDA Pro 9.5

if not exist "%IDA_DIR%\ida64.exe" (
    echo [!] IDA not found at %IDA_DIR%
    echo     Edit IDA_DIR in this script to point to your IDA install.
    exit /b 1
)

set PLUGIN_DIR=%IDA_DIR%\plugins
if not exist "%PLUGIN_DIR%" mkdir "%PLUGIN_DIR%"

copy /Y "%~dp0ida_supertool.py" "%PLUGIN_DIR%\ida_supertool.py"
echo [+] copied ida_supertool.py to %PLUGIN_DIR%

:: set env var so the plugin finds supertool
setx SUPERTOOL_ROOT "%~dp0..\.."
echo [+] set SUPERTOOL_ROOT environment variable

echo.
echo Done. Restart IDA — Supertool menu appears under Edit ^> Plugins.
echo.
echo Hotkeys:
echo   Ctrl+Alt+C  = Run capa
echo   Ctrl+Alt+D  = Run DIE
echo   Ctrl+Alt+F  = Run FLOSS
echo   Ctrl+Alt+T  = Run retriage
echo   Ctrl+Alt+B  = blobread on selection
