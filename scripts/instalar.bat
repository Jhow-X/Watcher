@echo off
rem Instala (ou atualiza) o Vigia. Use "instalar.bat -Desinstalar" pra remover.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0instalar.ps1" %*
if errorlevel 1 pause
