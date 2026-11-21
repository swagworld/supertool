# supertool bootstrap (Windows)
#
#   powershell -ExecutionPolicy Bypass -File bootstrap.ps1
#   powershell -ExecutionPolicy Bypass -File bootstrap.ps1 -Channel .\channel.json
#   powershell -ExecutionPolicy Bypass -File bootstrap.ps1 -Update
#
# What it does:
#   1. reads the channel file (one URL, hosted by the author)
#   2. stops if the channel is withdrawn
#   3. downloads the package and verifies it against the sha256 in the channel
#   4. unpacks it and runs the installer inside it
#
# The channel is the revocable part.  The author can withdraw the kit, move
# a broken version or pull a component by editing one file on their side -
# every new install picks that up.  Copies that were already downloaded
# keep working, which is the nature of a copy; what stays under the
# author's control is the download channel and the hosted tier.

param(
    [string]$Channel = "https://raw.githubusercontent.com/olivia/supertool/main/channel.json",
    [switch]$Update,
    [string]$Dest = "$PWD\supertool"
)

$ErrorActionPreference = "Stop"
$tmp = Join-Path $env:TEMP ("supertool-bootstrap-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

function Fail($msg) { Write-Host $msg -ForegroundColor Red; exit 1 }

Write-Host "==> channel: $Channel"
try {
    if ($Channel -match '^\w+://') {
        $ch = Invoke-RestMethod -Uri $Channel -TimeoutSec 60
    } else {
        $ch = Get-Content -Raw -LiteralPath $Channel | ConvertFrom-Json
    }
} catch {
    Fail "could not read the channel file: $($_.Exception.Message)"
}

if ($ch.withdrawn) {
    $note = $ch.withdrawn_note
    if (-not $note) { $note = "This release has been withdrawn by its author." }
    Write-Host ""
    Write-Host "WITHDRAWN" -ForegroundColor Yellow
    Write-Host $note
    Write-Host ""
    Write-Host "Nothing was installed."
    exit 1
}

$version = $ch.version
if ($Update -and (Test-Path (Join-Path $Dest "channel.json"))) {
    $old = Get-Content -Raw -LiteralPath (Join-Path $Dest "channel.json") | ConvertFrom-Json
    if ($old.version -eq $version) {
        Write-Host "already at $version - nothing to do"
        exit 0
    }
    Write-Host "updating $($old.version) -> $version"
} else {
    Write-Host "version: $version"
}

$zip = Join-Path $tmp ("supertool-" + $version + ".zip")
Write-Host "==> downloading the package"
try {
    Invoke-WebRequest -Uri $ch.package.url -OutFile $zip -TimeoutSec 600
} catch {
    Fail "download failed: $($_.Exception.Message)"
}

if ($ch.package.sha256) {
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLower()
    if ($got -ne $ch.package.sha256.ToLower()) {
        Fail "sha256 mismatch - expected $($ch.package.sha256), got $got"
    }
    Write-Host "    sha256 ok"
} else {
    Write-Host "    (no digest in the channel - check it yourself)"
}

Write-Host "==> unpacking"
$stage = Join-Path $tmp "stage"
Expand-Archive -LiteralPath $zip -DestinationPath $stage -Force
$root = Join-Path $stage "supertool"
if (-not (Test-Path $root)) { Fail "the package has no supertool/ directory" }

Write-Host "==> installing to $Dest"
if (Test-Path $Dest) { Remove-Item $Dest -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
Copy-Item -Path (Join-Path $root "*") -Destination $Dest -Recurse -Force
Copy-Item -LiteralPath (Join-Path $tmp "channel.json") -Destination (Join-Path $Dest "channel.json") -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "==> fetching the third-party components (verified against the manifest)"
& $Dest\install.ps1

Write-Host ""
Write-Host "Installed supertool $version into $Dest"
