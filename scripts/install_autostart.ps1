# Register the logon task that keeps Wardmoth coming back after a restart, a sleep or a crash.
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install_autostart.ps1          install (or replace)
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install_autostart.ps1 -Remove  take it away again
# The task runs scripts\autostart-hidden.vbs for this user, at logon and then every five minutes. It needs no
# administrator rights and no password; it exits at once when the loop is already beating.
param([switch]$Remove)
$name = 'Wardmoth autostart'
if ($Remove) { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue; "removed: $name"; exit 0 }
$vbs = Join-Path $PSScriptRoot 'autostart-hidden.vbs'
$action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument ('"{0}" task' -f $vbs)
$logon = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$logon.Delay = 'PT30S'
$every = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
  -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -Hidden
Register-ScheduledTask -TaskName $name -Action $action -Trigger @($logon, $every) -Settings $settings `
  -Description 'Keeps the Wardmoth testnet services and the hourly snapshot publisher running.' -Force | Out-Null
Get-ScheduledTask -TaskName $name | Select-Object TaskName, State | Format-Table -AutoSize | Out-String
