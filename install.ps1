# supertool installer (Windows)
#
#   powershell -ExecutionPolicy Bypass -File install.ps1
#
# What it does:
#   1. checks the interpreter
#   2. fetches the third-party components that may not be bundled, verified
#      against the sha256 in third_party/manifest.json
#   3. runs the doctor
#   4. prints the three ways to wire it into an agent

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

$PY = "C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
if (-not (Test-Path $PY)) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { $PY = $cmd.Source } else {
        Write-Host "no python found - install 3.9+ and run this again" -ForegroundColor Red
        exit 1
    }
}
Write-Host "python: $PY"

# --- version and update check --------------------------------------------
$Version = "unknown"
if (Test-Path "$Root\VERSION") { $Version = (Get-Content "$Root\VERSION" -TotalCount 1).Trim() }
Write-Host "supertool $Version  -  free, built by Olivia: https://discord.gg/ojailbreaks"

if (Test-Path "$Root\update.json") {
    try {
        $U = Get-Content "$Root\update.json" -Raw | ConvertFrom-Json
        if ($U.release_api) {
            $Latest = (Invoke-RestMethod -Uri $U.release_api -TimeoutSec 20).tag_name
            if ($Latest -and $Latest -ne $Version) {
                Write-Host ""
                Write-Host "a newer supertool is out: $Latest (you have $Version)" -ForegroundColor Yellow
                Write-Host "https://discord.gg/ojailbreaks" -ForegroundColor Yellow
            }
        }
    } catch {
        # the update check is a courtesy, never a failure
    }
}

Write-Host ""
Write-Host "==> fetching the third-party components (verified against the manifest)"
& $PY "$Root\tools\fetch_third_party.py" --download
if ($LASTEXITCODE -ne 0) {
    Write-Host "some components could not be fetched - the kit still runs without them" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "==> doctor"
& $PY "$Root\tools\doctor.py"

Write-Host ""
Write-Host "==> bundled runtime"
$Node = Join-Path $Root "runtime\node\node.exe"
$Rea  = Join-Path $Root "rea\scripts\rea.mjs"
if (Test-Path $Node) { Write-Host "  node: $( & $Node -v )  ($Node)" }
else { Write-Host "  node: MISSING at $Node - REA will not start" -ForegroundColor Yellow }
if (Test-Path $Rea) {
    $ReaVer = (Get-Content (Join-Path $Root "rea\package.json") -Raw | ConvertFrom-Json).version
    Write-Host "  rea:  $ReaVer"
} else { Write-Host "  rea:  MISSING at $Rea" -ForegroundColor Yellow }
$EnvFile = Join-Path $Root "mcp_server\rea_env.json"
if (Test-Path $EnvFile) {
    Write-Host "  provider paths pinned in mcp_server\rea_env.json (GHIDRA_INSTALL_DIR, JAVA_HOME)"
}

Write-Host ""
Write-Host "Wiring it into an agent:"
Write-Host ""
Write-Host "  mcp    (every agent that speaks MCP - one entry, both engines)"
Write-Host("         & `"$PY`" `"$Root\scripts\mcp_wire.py`" --write")
Write-Host("         & `"$PY`" `"$Root\scripts\mcp_wire.py`" --verify")
Write-Host ""
Write-Host "  skill  (works with every agent that speaks the skill format)"
Write-Host "         copy  '$Root\skill\supertool'  into the agent's skills folder"
Write-Host "         .claude/skills  .cursor/skills  .github/skills  ~/.codex/skills"
Write-Host ""
Write-Host "  cli    (any agent with a shell - nothing to install)"
Write-Host("         & `"$PY`" `"$Root\_hexp_inspect\tools\hex_route.py`" <file> --dry --json")
Write-Host ""
Write-Host "Full instructions: mcp_server\README.md and skill\supertool\references\install.md"
Write-Host "Fixes, new tools, questions: https://discord.gg/ojailbreaks"
