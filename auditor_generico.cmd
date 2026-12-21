@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "ERRORLEVEL="
set "python=%~dp0runtime\python\python.exe"
set "cli=%~dp0core\cli_auditor.py"
set "facade=%~dp0auditor_generico.ps1"
set "powershell=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%python%" goto missing
if not exist "%powershell%" goto direct
if not exist "%facade%" goto direct

rem Probe before passing any user arguments. Never replay a command based on its rc.
set "GENERIC_AUDITOR_FACADE_PROBE=1"
"%powershell%" -NoProfile -File "%facade%" >nul 2>&1
if errorlevel 74 goto direct
if not errorlevel 73 goto direct
set "GENERIC_AUDITOR_FACADE_PROBE="
"%powershell%" -NoProfile -File "%facade%" %*
exit /b %ERRORLEVEL%
:direct
set "GENERIC_AUDITOR_FACADE_PROBE="
"%python%" -X utf8 "%cli%" %*
exit /b %ERRORLEVEL%
:missing
>&2 echo Bundled Python is missing. Extract the entire Windows bundle.
exit /b 2
