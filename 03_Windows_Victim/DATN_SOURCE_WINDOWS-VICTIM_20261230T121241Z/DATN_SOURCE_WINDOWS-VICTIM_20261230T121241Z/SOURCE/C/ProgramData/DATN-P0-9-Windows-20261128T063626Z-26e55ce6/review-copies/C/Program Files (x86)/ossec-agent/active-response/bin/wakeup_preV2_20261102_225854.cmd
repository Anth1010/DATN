@echo off
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\DATN-Backup\datn_privacy_backup_wakeup_v1.ps1"
exit /b %ERRORLEVEL%
