@echo off
setlocal
if not exist "%~dp0ClaudeNetworkMonitor.exe" (
  echo Extract the complete Windows release to a local folder first.
  pause
  exit /b 1
)
start "" /wait "%~dp0ClaudeNetworkMonitor.exe" --rollback
exit /b %errorlevel%
