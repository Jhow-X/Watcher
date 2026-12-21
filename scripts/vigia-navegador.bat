@echo off
rem Abre o Vigia sem o app de Windows, pelo navegador (Edge em modo app).
rem Pede permissao de administrador (UAC) pra poder mexer no firewall.
cd /d "%~dp0..\motor"
where py >nul 2>&1
if %errorlevel%==0 (
  py -3 main.py %*
) else (
  python main.py %*
)
if errorlevel 1 pause
