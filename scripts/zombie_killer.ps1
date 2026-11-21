# zombie_killer.ps1 — auto-kill conhost/taskhostw over 500 MB every 3 minutes
# Built by Olivia — https://discord.gg/ojailbreaks
# Run: powershell -ExecutionPolicy Bypass -File zombie_killer.ps1

$threshold = 500MB
$interval = 180  # seconds

Write-Host "[zombie_killer] watching conhost/taskhostw > $([math]::Round($threshold/1MB)) MB — every ${interval}s"
Write-Host "[zombie_killer] ctrl+c to stop"

while ($true) {
    $targets = Get-Process -Name "conhost","taskhostw" -ErrorAction SilentlyContinue |
        Where-Object { $_.WorkingSet64 -gt $threshold }
    foreach ($p in $targets) {
        $mb = [math]::Round($p.WorkingSet64 / 1MB)
        Write-Host "[zombie_killer] $(Get-Date -Format 'HH:mm:ss') killing $($p.Name) PID $($p.Id) — ${mb} MB"
        try { $p.Kill() } catch {}
    }
    Start-Sleep -Seconds $interval
}
