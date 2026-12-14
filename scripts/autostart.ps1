# Keep Wardmoth running on a Windows machine: start the testnet services inside WSL, and publish
# a snapshot of the dashboard to GitHub Pages every hour. Safe to run again: a second copy exits.
# Run it from the machine's logon startup script:
#   Start-Process -WindowStyle Hidden powershell.exe -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','"<repo>\scripts\autostart.ps1"'
$ErrorActionPreference = 'Continue'
$repo = Split-Path -Parent $PSScriptRoot
$wsl = { param($p) '/mnt/' + $p.Substring(0, 1).ToLower() + $p.Substring(2).Replace('\', '/') }
$home_ = Join-Path $env:USERPROFILE '.wardmoth'
$pages = Join-Path $home_ 'pages'
$log = Join-Path $home_ 'autostart.log'
New-Item -ItemType Directory -Force $home_ | Out-Null
function Write-Log($m) { "$(Get-Date -Format s)  $m" | Out-File -FilePath $log -Append -Encoding utf8 }

$mutex = New-Object System.Threading.Mutex($false, 'Local\wardmoth-autostart')
if (-not $mutex.WaitOne(0)) { exit 0 }
Write-Log 'autostart running'
# Holds off idle sleep while the supervisor runs, and logs sleep and wake. A second copy exits at once.
Start-Process -WindowStyle Hidden powershell.exe -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',('"{0}"' -f (Join-Path $PSScriptRoot 'keepawake.ps1'))

if (-not (Test-Path (Join-Path $pages '.git'))) {
  & git -C $repo fetch origin gh-pages 2>$null
  & git -C $repo show-ref --verify --quiet refs/heads/gh-pages
  if ($LASTEXITCODE -eq 0) { & git -C $repo worktree add $pages gh-pages 2>&1 | ForEach-Object { Write-Log $_ } }
  else { & git -C $repo worktree add --orphan -b gh-pages $pages 2>&1 | ForEach-Object { Write-Log $_ } }
}

$last = [datetime]::MinValue
while ($true) {
  # a no-op while the supervisor is up; brings everything back if the WSL machine was restarted
  & wsl.exe -e bash -c "bash '$(& $wsl $repo)/scripts/testnet.sh' start" 2>&1 | ForEach-Object { Write-Log $_ }
  # just after a boot, a supervisor started while WSL is still coming up can die at once: check, and retry
  foreach ($try in 1..3) {
    Start-Sleep -Seconds 30
    $status = & wsl.exe -e bash -c "bash '$(& $wsl $repo)/scripts/testnet.sh' status" 2>&1
    if ($status | Select-String -Quiet 'supervisor running') { break }
    Write-Log "supervisor not running 30 s after starting it (try $try)"
    & wsl.exe -e bash -c "bash '$(& $wsl $repo)/scripts/testnet.sh' start" 2>&1 | ForEach-Object { Write-Log $_ }
  }
  if (((Get-Date) - $last).TotalMinutes -ge 60) {
    $out = & wsl.exe -e bash -c "cd '$(& $wsl $repo)' && ~/.venvs/wardmoth/bin/python scripts/export_snapshot.py --out '$(& $wsl $pages)' 2>&1"
    $code = $LASTEXITCODE
    Write-Log ($out | Select-Object -Last 1)
    if ($code -eq 0) {
      & git -C $pages add -A 2>$null
      & git -C $pages commit -q -m "Snapshot $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC" 2>$null
      & git -C $pages push -q origin gh-pages 2>&1 | ForEach-Object { Write-Log $_ }
      if ($LASTEXITCODE -eq 0) { $last = Get-Date; Write-Log 'published' }
    }
  }
  Start-Sleep -Seconds 300
}
