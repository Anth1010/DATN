Option Explicit

Dim sh, fs, mode, target, ps, cmd, result

If WScript.Arguments.Count <> 1 Then
    WScript.Quit 3
End If

mode = UCase(WScript.Arguments(0))

Set sh = CreateObject("WScript.Shell")
Set fs = CreateObject("Scripting.FileSystemObject")

ps = sh.ExpandEnvironmentStrings("%SystemRoot%") & "\System32\WindowsPowerShell\v1.0\powershell.exe"

Select Case mode

    Case "VERIFY"
        target = "C:\Users\Thuy\Documents\DATN-Evidence-Anchors\datn-anchor-v2-verifier.ps1"

    Case "MONITOR"
        target = "C:\Users\Thuy\Documents\DATN-Evidence-Anchors\datn-anchor-v2-alert-monitor.ps1"

    Case "SELFTEST"
        cmd = Chr(34) & ps & Chr(34) & " -NoProfile -NonInteractive -Command " & Chr(34) & "exit 0" & Chr(34)
        result = sh.Run(cmd, 0, True)
        WScript.Quit result

    Case Else
        WScript.Quit 3

End Select

If Not fs.FileExists(target) Then
    WScript.Quit 3
End If

cmd = Chr(34) & ps & Chr(34) & " -NoProfile -NonInteractive -Sta -ExecutionPolicy Bypass -File " & Chr(34) & target & Chr(34)

result = sh.Run(cmd, 0, True)

WScript.Quit result