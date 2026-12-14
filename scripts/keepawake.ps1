# For a Windows machine that hosts the testnet through WSL. While the supervisor runs, hold a
# "system required" execution-state request so the machine does not idle-sleep, and copy every sleep,
# wake and restart from the Windows event log, with its cause, into the uptime log that the API serves.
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

# Events newer than $after, as @{when; cause; program}. No user names or folders.
function Get-PowerNotes([datetime]$after) {
  $events = Get-WinEvent -ErrorAction SilentlyContinue -FilterHashtable @{
    LogName = 'System'; StartTime = $after.AddMinutes(-5); Id = 1, 41, 42, 187, 1074, 6008
    ProviderName = 'Microsoft-Windows-Kernel-Power', 'Microsoft-Windows-Power-Troubleshooter', 'User32', 'EventLog'
  } | Sort-Object TimeCreated
  $asked = $null                       # the last program that asked Windows to sleep, and when
  foreach ($e in $events) {
    $msg = ($e.Message -replace '\s+', ' ')
    $cause = $null
    $program = $null
    if ($e.Id -eq 187) {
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
        default { 'see the reason' }
      }
      $cause = "The laptop went to sleep: $why (Windows sleep reason: $reason)."
    }
    elseif ($e.Id -eq 1 -and $e.ProviderName -eq 'Microsoft-Windows-Power-Troubleshooter') {
      $source = if ($msg -match 'Wake Source: (.+?)\s*$') { $Matches[1] } else { 'not given' }
      $cause = "The laptop woke (Windows wake source: $source)."
    }
    elseif ($e.Id -eq 1074 -and $msg -match '^The process (.+?) \(.*?has initiated the (restart|shutdown|power off)') {
      $who = Get-Name $Matches[1]; $what = $Matches[2]; $program = $who
      $reason = if ($msg -match 'for the following reason: (.+?) Reason Code') { $Matches[1] } else { 'not given' }
      $by = switch -Regex ($who) {
        '^(MoNotificationUx|MoUsoCoreWorker|TrustedInstaller|svchost)\.exe$' { "Windows Update or the system ($who)" }
        '^StartMenuExperienceHost\.exe$' { 'someone, from the Start menu' }
        default { Get-PublicName $who }
      }
      $cause = "A $what was started by $by (reason: $reason)."
    }
    elseif ($e.Id -eq 41 -or $e.Id -eq 6008) { $cause = 'The laptop had lost power or crashed, and has started again.' }
    if ($cause -and $e.TimeCreated -gt $after) { @{ when = $e.TimeCreated; cause = $cause; program = $program } }
  }
}

function ConvertTo-Line($n) { '{"at": "' + $n.when.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') + '", "cause": ' + (ConvertTo-Json ([string]$n.cause)) + '}' }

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
  }
  Start-Sleep -Seconds 60
}
