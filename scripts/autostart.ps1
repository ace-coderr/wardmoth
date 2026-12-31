# Keep Wardmoth running on a Windows machine: the testnet services inside WSL, and a snapshot of the
# dashboard published to GitHub Pages every hour.
#
# Two modes, one file.
#   (default)  the launcher: if the loop is running and its beat is fresh, do nothing. Otherwise start the
#              loop, check within 60 seconds that it is running and beating, and start it again if it is not
#              (three tries), logging what happened. scripts\install_autostart.ps1 runs this at logon,
#              60 seconds after a wake and every minute, so a crash or a hung loop is repaired within two minutes.
#   -Loop      the loop itself: beats at least every 30 seconds, also while a long call is under way, makes
#              sure every minute that the supervisor and the three services run (scripts/testnet.sh ensure),
#              and publishes once an hour.
#
# Every gap is written to the uptime log (power.jsonl, read by the API): what was not running, for how long,
# and why (a restart, or a loop that stopped), with how it was started again.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\autostart.ps1 [-Trigger logon|task|manual]
param([switch]$Loop, [ValidateSet('logon', 'task', 'manual')][string]$Trigger = 'manual')
$ErrorActionPreference = 'Continue'
$repo = Split-Path -Parent $PSScriptRoot
$wsl = { param($p) '/mnt/' + $p.Substring(0, 1).ToLower() + $p.Substring(2).Replace('\', '/') }
$home_ = Join-Path $env:USERPROFILE '.wardmoth'
$pages = Join-Path $home_ 'pages'
$log = Join-Path $home_ 'autostart.log'
$beatFile = Join-Path $home_ 'autostart-beat.txt'
$pidFile = Join-Path $home_ 'autostart.pid'
$publishedFile = Join-Path $home_ 'last-published.txt'
New-Item -ItemType Directory -Force $home_ | Out-Null
function Write-Log($m) { "$(Get-Date -Format s)  $m" | Out-File -FilePath $log -Append -Encoding utf8 }
function Get-Beat { try { [datetime]::Parse((Get-Content $beatFile -Raw -ErrorAction Stop).Trim(), $null, 'RoundtripKind') } catch { $null } }
function Set-Beat { (Get-Date).ToUniversalTime().ToString('o') | Out-File -FilePath $beatFile -Encoding ascii }
function Get-LoopPid {               # the recorded loop, only if that process is still a loop (pids are reused)
  try {
    $p = [int](Get-Content $pidFile -Raw -ErrorAction Stop).Trim()
    $c = (Get-CimInstance Win32_Process -Filter "ProcessId=$p" -ErrorAction Stop).CommandLine
    if ($c -like '*autostart.ps1*-Loop*') { $p }
  } catch { }
}
function Test-BeatFresh { $b = Get-Beat; [bool]($b -and ((Get-Date).ToUniversalTime() - $b.ToUniversalTime()).TotalSeconds -le 90) }
function Test-LoopAlive { [bool]((Test-BeatFresh) -and (Get-LoopPid)) }   # a loop process with a beat under 90 seconds old

# Run a program to its end, beating meanwhile so that a long export is not taken for a hung loop.
# Returns the exit code (-1 if it was ended after $limit seconds) and its last line of output.
function Invoke-Beating([string]$exe, [string]$arguments, [int]$limit) {
  $psi = New-Object System.Diagnostics.ProcessStartInfo($exe, $arguments)
  $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
  try { $p = [System.Diagnostics.Process]::Start($psi) } catch { return @{ code = -1; last = "could not start ${exe}: $_" } }
  $out = $p.StandardOutput.ReadToEndAsync(); $err = $p.StandardError.ReadToEndAsync()
  $began = Get-Date; $code = $null
  while (-not $p.WaitForExit(10000)) {
    Set-Beat
    if (((Get-Date) - $began).TotalSeconds -gt $limit) { try { $p.Kill() } catch { }; $code = -1; break }
  }
  Set-Beat
  if ($null -eq $code) { $p.WaitForExit(); $code = $p.ExitCode }
  $text = if ($out.Wait(10000) -and $err.Wait(10000)) { "$($out.Result)`n$($err.Result)" } else { '' }
  @{ code = $code; last = [string](@($text -split "`r?`n" | Where-Object { $_.Trim() }) | Select-Object -Last 1) }
}

if (-not $Loop) {
  if (Test-LoopAlive) { exit 0 }
  # just after a wake the beat is old although the loop is well: give a loop that exists a minute to beat
  if (Get-LoopPid) {
    foreach ($i in 1..12) { Start-Sleep -Seconds 5; if (Test-LoopAlive) { exit 0 } }
  }
  # a loop that holds the lock but has stopped beating is hung: end it so the new one can take over
  $old = Get-LoopPid
  if ($old) { try { Stop-Process -Id $old -Force -ErrorAction Stop; Write-Log "ended a hung loop (pid $old)" } catch { } }
  $ok = $false
  foreach ($try in 1..3) {
    $started = Get-Date
    Start-Process -WindowStyle Hidden powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath), '-Loop', '-Trigger', $Trigger
    foreach ($i in 1..12) {            # up to 60 seconds, looking every 5
      Start-Sleep -Seconds 5
      $b = Get-Beat
      if ((Test-LoopAlive) -and $b -and $b.ToUniversalTime() -gt $started.ToUniversalTime()) { $ok = $true; break }
    }
    if ($ok) { Write-Log "launcher: the loop is running and beating $([int]((Get-Date) - $started).TotalSeconds) s after it was started (try $try, $Trigger)"; break }
    Write-Log "launcher: the loop was not beating 60 s after it was started (try $try of 3)"
    $p = Get-LoopPid
    if ($p) { Stop-Process -Id $p -Force -ErrorAction SilentlyContinue }
  }
  if (-not $ok) { Write-Log 'launcher: FAILED to start the loop three times; the next scheduled check tries again' }
  exit $(if ($ok) { 0 } else { 1 })
}

# ---- the loop ----
$mutex = New-Object System.Threading.Mutex($false, 'Local\wardmoth-autostart')
if (-not $mutex.WaitOne(10000)) { exit 0 }
$PID | Out-File -FilePath $pidFile -Encoding ascii
$now = (Get-Date).ToUniversalTime()
Write-Log "autostart running ($Trigger)"

# why was nothing running between the last beat and now?
$previous = Get-Beat
Set-Beat
if ($previous) {
  $boots = @(Get-WinEvent -ErrorAction SilentlyContinue -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 12; StartTime = $previous.ToLocalTime().AddMinutes(-2) } |
    ForEach-Object { $_.TimeCreated.ToUniversalTime().ToString('o') })
  $args_ = @{ previous_beat = $previous.ToUniversalTime().ToString('o'); now = $now.ToString('o'); boots = $boots; trigger = $Trigger } | ConvertTo-Json -Compress
  $note = $args_ | & wsl.exe -e bash -c "cd '$(& $wsl $repo)' && ~/.venvs/wardmoth/bin/python -m scripts.uptime_gaps"
  if ($note) {
    $note | & wsl.exe -e bash -c 'mkdir -p ~/.wardmoth/testnet/validator && cat >> ~/.wardmoth/testnet/validator/power.jsonl'
    Write-Log "gap: $(($note | ConvertFrom-Json).cause)"
  }
}
Set-Beat
Start-Process -WindowStyle Hidden powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f (Join-Path $PSScriptRoot 'keepawake.ps1'))

if (-not (Test-Path (Join-Path $pages '.git'))) {
  & git -C $repo fetch origin gh-pages 2>$null
  & git -C $repo show-ref --verify --quiet refs/heads/gh-pages
  if ($LASTEXITCODE -eq 0) { & git -C $repo worktree add $pages gh-pages 2>&1 | ForEach-Object { Write-Log $_ } }
  else { & git -C $repo worktree add --orphan -b gh-pages $pages 2>&1 | ForEach-Object { Write-Log $_ } }
}

$last = [datetime]::MinValue
try { $last = [datetime]::Parse((Get-Content $publishedFile -Raw -ErrorAction Stop).Trim()) } catch { }
$checked = [datetime]::MinValue
while ($true) {
  Set-Beat
  if (((Get-Date) - $checked).TotalSeconds -ge 60) {
    $checked = Get-Date
    # the supervisor and the three services, up within 60 seconds; a second try if not. Only news is logged.
    foreach ($try in 1..2) {
      $r = Invoke-Beating 'wsl.exe' ('-e bash -c "bash ''{0}/scripts/testnet.sh'' ensure 60"' -f (& $wsl $repo)) 120
      $up = $r.last -match '^up after'
      if (-not ($up -and $r.last -match 'started 0 times')) { Write-Log "supervisor: $($r.last)" }
      if ($up) { break }
    }
  }
  if (((Get-Date) - $last).TotalMinutes -ge 60) {
    $r = Invoke-Beating 'wsl.exe' ('-e bash -c "cd ''{0}'' && ~/.venvs/wardmoth/bin/python scripts/export_snapshot.py --out ''{1}'' 2>&1"' -f (& $wsl $repo), (& $wsl $pages)) 600
    Write-Log $r.last
    if ($r.code -eq 0) {
      & git -C $pages add -A 2>$null
      & git -C $pages commit -q -m "Snapshot $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC" 2>$null
      $push = Invoke-Beating 'git.exe' ('-C "{0}" push -q origin gh-pages' -f $pages) 180
      if ($push.last) { Write-Log $push.last }
      if ($push.code -eq 0) { $last = Get-Date; (Get-Date).ToString('o') | Out-File -FilePath $publishedFile -Encoding ascii; Write-Log 'published' }
    } elseif (((Get-Date) - $last).TotalMinutes -ge 70) {
      Write-Log 'publisher: nothing published for over 70 minutes (the export refused or failed); trying again in 5 minutes'
    }
  }
  Start-Sleep -Seconds 30
}
