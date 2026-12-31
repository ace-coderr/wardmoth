# Register the one task that keeps Wardmoth coming back after a restart, a sleep or a crash.
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install_autostart.ps1          install (or replace)
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install_autostart.ps1 -Remove  take it away again
# The task runs scripts\autostart-hidden.vbs for this user, while logged on: at logon, 60 seconds after a wake
# from sleep, and every minute. It needs no administrator rights and no password; it exits at once when the loop
# is already beating, so running it twice never starts a second copy.
param([switch]$Remove)
$name = 'Wardmoth autostart'
if ($Remove) { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue; "removed: $name"; exit 0 }
$vbs = Join-Path $PSScriptRoot 'autostart-hidden.vbs'
$action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument ('"{0}" task' -f $vbs)
$logon = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$logon.Delay = 'PT30S'
$every = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
# wake from sleep or hibernation is an event in the System log, not a trigger kind of its own
$wake = New-CimInstance -ClientOnly -CimClass (Get-CimClass -Namespace Root/Microsoft/Windows/TaskScheduler -ClassName MSFT_TaskEventTrigger)
$wake.Subscription = "<QueryList><Query Id='0' Path='System'><Select Path='System'>*[System[Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1]]</Select></Query></QueryList>"
$wake.Delay = 'PT60S'
$wake.Enabled = $true
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DontStopOnIdleEnd `
  -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -Hidden
$me = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName $name -Action $action -Trigger @($logon, $wake, $every) -Settings $settings -Principal $me `
  -Description 'Keeps the Wardmoth testnet services and the hourly snapshot publisher running.' -Force | Out-Null
Get-ScheduledTask -TaskName $name | Select-Object TaskName, State | Format-Table -AutoSize | Out-String
