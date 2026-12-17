' Starts scripts\autostart.ps1 with no window, for the scheduled task (a console would flash every five minutes).
' wscript scripts\autostart-hidden.vbs [logon|task|manual]
Set fso = CreateObject("Scripting.FileSystemObject")
here = fso.GetParentFolderName(WScript.ScriptFullName)
trigger = "task"
If WScript.Arguments.Count > 0 Then trigger = WScript.Arguments(0)
cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File """ & here & "\autostart.ps1"" -Trigger " & trigger
CreateObject("WScript.Shell").Run cmd, 0, False
