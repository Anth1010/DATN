Option Explicit
Dim shell, command, result
Set shell = CreateObject("WScript.Shell")
command = """C:\DATN-Backup\datn_privacy_backup_gate_v2.exe"""
If WScript.Arguments.Count = 1 Then
    If LCase(WScript.Arguments(0)) = "--probe" Then
        command = command & " --probe"
    End If
End If
result = shell.Run(command, 0, True)
WScript.Quit result