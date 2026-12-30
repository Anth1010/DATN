@echo off
setlocal DisableDelayedExpansion
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\DATN-YARA-Lab\bin\datn_w12_yara_scanner_v2.ps1" -Mode Scan
exit /b %ERRORLEVEL%
