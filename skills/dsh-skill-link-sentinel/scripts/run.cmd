@echo off
rem Launch dsh-skill-link-sentinel's scanner with a working Python 3.10+.
rem Usage: scripts\run.ps1 --json out.json .\some-skill-repo
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" %*
exit /b %ERRORLEVEL%
