# For a Windows machine that hosts the testnet through WSL. While the supervisor runs, hold a
# "system required" execution-state request so the machine does not idle-sleep, and copy every sleep,
# wake and restart from the Windows event log, with its cause, into the uptime log that the API serves.
# It also counts open sockets every five minutes, so that the next time Windows runs out of ports the
# holder is on record.
# One copy per user: starting it again does nothing. scripts/testnet.sh and scripts/autostart.ps1 start it.
#
# The request stops idle sleep only. Choosing Sleep, closing the lid, pressing the power button, a flat
# battery and a Windows Update restart are not affected by it.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\keepawake.ps1 -Show -Since "2026-12-13"
#       print what would be recorded since then, and change nothing
param([switch]$Show, [datetime]$Since)
$ErrorActionPreference = 'Continue'
$repo = Split-Path -Parent $PSScriptRoot
$wslRepo = '/mnt/' + $repo.Substring(0, 1).ToLower() + $repo.Substring(2).Replace('\', '/')
$home_ = Join-Path $env:USERPROFILE '.wardmoth'
$log = Join-Path $home_ 'autostart.log'
$mark = Join-Path $home_ 'power-recorded-until.txt'
New-Item -ItemType Directory -Force $home_ | Out-Null
function Write-Log($m) { "$(Get-Date -Format s)  keepawake: $m" | Out-File -FilePath $log -Append -Encoding utf8 }

function Get-Name($path) { if ($path) { ($path -split '\\')[-1] } else { 'an unnamed program' } }
# The uptime log is public: it names Windows' own programs only. Others are named in the local log.
function Get-PublicName($who) { if ($who -match '^(MoNotificationUx|MoUsoCoreWorker|TrustedInstaller|svchost|winlogon|SystemSettings|StartMenuExperienceHost)\.exe$') { $who } else { 'another program' } }

# Events newer than $after, as @{when; kind; cause; program}. No user names or folders.
function Get-PowerNotes([datetime]$after) {
  $events = Get-WinEvent -ErrorAction SilentlyContinue -FilterHashtable @{
    LogName = 'System'; StartTime = $after.AddMinutes(-15); Id = 1, 41, 42, 109, 187, 1074, 4231, 4266, 6008, 7045
    ProviderName = 'Microsoft-Windows-Kernel-Power', 'Microsoft-Windows-Power-Troubleshooter', 'User32', 'EventLog', 'Tcpip', 'Service Control Manager'
  } | Sort-Object TimeCreated
  $asked = $null                       # the last program that asked Windows to sleep, and when
  $requested = [datetime]::MinValue    # when a program last asked for a restart or shutdown
  $installed = [datetime]::MinValue    # when a service or driver was last installed
  foreach ($e in $events) {
    $msg = ($e.Message -replace '\s+', ' ')
    $cause = $null
    $program = $null
    if ($e.Id -eq 7045) { $installed = $e.TimeCreated }
    elseif ($e.Id -eq 187) {
      $data = ([xml]$e.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq 'ApiCallerName' }
      $asked = @{ who = (Get-Name $data.'#text'); when = $e.TimeCreated }
    }
    elseif ($e.Id -eq 42) {
      $reason = if ($msg -match 'Sleep Reason: (.+?)\s*$') { $Matches[1] } else { 'not given' }
      $why = switch -Wildcard ($reason) {
        'Button or Lid' { 'the lid was closed or a power or sleep button pressed' }
        'System Idle' { 'it had been idle for the time set in the power plan' }
        'Hibernate from Sleep*' { 'it moved from sleep to hibernation after the time set in the power plan' }
        'Application API' {
          if ($asked -and ($e.TimeCreated - $asked.when).TotalSeconds -lt 60) {
            $program = $asked.who
            if ($asked.who -eq 'StartMenuExperienceHost.exe') { 'Sleep was chosen in the Start menu' } else { "$(Get-PublicName $asked.who) asked for it" }
          } else { 'a program asked for it' }
        }
        'Battery' { 'the battery ran low' }
        default { 'Windows gave another reason' }
      }
      $kind = 'sleep'; $cause = "The laptop went to sleep: $why (Windows sleep reason: $reason)."
    }
    elseif ($e.Id -eq 1 -and $e.ProviderName -eq 'Microsoft-Windows-Power-Troubleshooter') {
      $source = if ($msg -match 'Wake Source: (.+?)\s*$') { $Matches[1] } else { 'not given' }
      $kind = 'wake'; $cause = "The laptop woke (Windows wake source: $source)."
    }
    elseif ($e.Id -eq 1074 -and $msg -match '^The process (.+?) \(.*?has initiated the (restart|shutdown|power off)') {
      $who = Get-Name $Matches[1]; $what = $Matches[2]; $program = $who
      $reason = if ($msg -match 'for the following reason: (.+?) Reason Code') { $Matches[1] } else { 'not given' }
      $by = switch -Regex ($who) {
        '^(MoNotificationUx|MoUsoCoreWorker|TrustedInstaller|svchost)\.exe$' { "Windows Update or the system ($who)" }
        '^StartMenuExperienceHost\.exe$' { 'someone, from the Start menu' }
        default { Get-PublicName $who }
      }
      $kind = 'restart'; $cause = "A $what was started by $by (reason: $reason)."
      $requested = $e.TimeCreated
    }
    elseif ($e.Id -eq 109 -and $msg -match 'Action: Power Action (Reboot|Shutdown)' -and ($e.TimeCreated - $requested).TotalSeconds -gt 120) {
      # Windows restarted with no program having asked through the usual call (the kernel itself did)
      $kind = 'restart'
      $cause = 'The laptop restarted without a request from a program that Windows logged (reason: Kernel API)' + $(if (($e.TimeCreated - $installed).TotalMinutes -lt 15) { '; a service or driver had been installed minutes before.' } else { '.' })
    }
    elseif ($e.Id -eq 41 -or $e.Id -eq 6008) { $kind = 'restart'; $cause = 'The laptop had lost power or crashed, and has started again.' }
    elseif ($e.ProviderName -eq 'Tcpip') {
      $kind = 'ports'; $cause = "Windows ran out of outgoing $(if ($e.Id -eq 4231) { 'TCP' } else { 'UDP' }) ports."
    }
    if ($cause -and $e.TimeCreated -gt $after) { @{ when = $e.TimeCreated; kind = $kind; cause = $cause; program = $program } }
  }
}

function ConvertTo-Line($n) { '{"at": "' + $n.when.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') + '", "kind": "' + $n.kind + '", "cause": ' + (ConvertTo-Json ([string]$n.cause)) + '}' }

# Which programs hold the most TCP connections and UDP ports, for the local log only.
function Get-Holders($tcp, $udp) {
  $names = @{}; Get-Process | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName }
  (@($tcp) + @($udp) | Where-Object { $_.OwningProcess } | Group-Object OwningProcess | Sort-Object Count -Descending | Select-Object -First 4 |
    ForEach-Object { "$($names[[int]$_.Name]) $($_.Count)" }) -join ', '
}

# One line for sockets.jsonl: the host's totals, and each service's own count inside WSL.
function Get-SocketSample {
  $tcp = @(Get-NetTCPConnection -ErrorAction SilentlyContinue)
  $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue)
  $services = "$(& wsl.exe -e bash -c "bash '$wslRepo/scripts/testnet.sh' sockets")".Trim()
  if ($services -notmatch '^\{.*\}$') { $services = '{}' }
  $mine = 0; [regex]::Matches($services, ':\s*(\d+)') | ForEach-Object { $mine += [int]$_.Groups[1].Value }
  if ($tcp.Count + $udp.Count -gt 4000 -or $mine -gt 1000) { Write-Log "many sockets open: $(Get-Holders $tcp $udp); wardmoth $services" }
  '{"at": "' + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') + '", "host_tcp": ' + $tcp.Count + ', "host_udp": ' + $udp.Count + ', "services": ' + $services + '}'
}

if ($Show) {
  if (-not $Since) { $Since = (Get-Date).Date }
  Get-PowerNotes $Since | ForEach-Object { ConvertTo-Line $_ }
  exit 0
}

$mutex = New-Object System.Threading.Mutex($false, 'Local\wardmoth-keepawake')
if (-not $mutex.WaitOne(0)) { exit 0 }

Add-Type -Namespace Wm -Name Power -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);'
$continuous = [uint32]2147483648                  # ES_CONTINUOUS
$required = [uint32]2147483649                    # ES_CONTINUOUS | ES_SYSTEM_REQUIRED
$holding = $false
$pass = 0
Write-Log 'running'

while ($true) {
  $status = & wsl.exe -e bash -c "bash '$wslRepo/scripts/testnet.sh' status" 2>&1
  $up = [bool]($status | Select-String -Quiet 'supervisor running')
  if ($up -ne $holding) {
    # the request belongs to this thread and lasts until it is withdrawn or the process ends
    $null = [Wm.Power]::SetThreadExecutionState($(if ($up) { $required } else { $continuous }))
    $holding = $up
    Write-Log $(if ($up) { 'holding the system awake: the supervisor is running' } else { 'released: the supervisor is not running' })
  }

  $after = (Get-Date).Date
  if (Test-Path $mark) { try { $after = [datetime]::Parse((Get-Content $mark -Raw).Trim()) } catch { } }
  $notes = @(Get-PowerNotes $after)
  if ($notes.Count) {
    ($notes | ForEach-Object { ConvertTo-Line $_ }) | & wsl.exe -e bash -c 'mkdir -p ~/.wardmoth/testnet/validator && cat >> ~/.wardmoth/testnet/validator/power.jsonl'
    if ($LASTEXITCODE -eq 0) {                    # otherwise they are tried again on the next pass
      $notes[-1].when.ToString('o') | Out-File -FilePath $mark -Encoding ascii
      $notes | ForEach-Object { Write-Log "recorded: $($_.cause)$(if ($_.program) { " [$($_.program)]" })" }
    }
    if ($notes | Where-Object { $_.kind -eq 'ports' -and $_.when -gt (Get-Date).AddMinutes(-10) }) {   # not an old one
      Write-Log "ports ran out; holding them now: $(Get-Holders (Get-NetTCPConnection) (Get-NetUDPEndpoint))"
    }
  }

  if ($pass++ % 5 -eq 0) {
    Get-SocketSample | & wsl.exe -e bash -c 'mkdir -p ~/.wardmoth/testnet/validator && cat >> ~/.wardmoth/testnet/validator/sockets.jsonl'
  }
  Start-Sleep -Seconds 60
}
