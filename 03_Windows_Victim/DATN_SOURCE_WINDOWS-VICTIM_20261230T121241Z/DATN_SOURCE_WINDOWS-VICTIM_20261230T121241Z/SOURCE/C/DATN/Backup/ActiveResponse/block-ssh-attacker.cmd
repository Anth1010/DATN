@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files (x86)\ossec-agent\active-response\bin\block-ssh-attacker.ps1"
exit /b %ERRORLEVEL%