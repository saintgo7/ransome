@echo off
setlocal
rem RANSOME quick check. Looks only, changes nothing.
rem Drop a folder or drive on this file, or double-click and type a drive letter.
set "RG_T=%~1"
if not defined RG_T set /p "RG_T=Drive letter to check (example: E): "
if not defined RG_T goto :eof
set "RG_T=%RG_T:"=%"
if "%RG_T:~1%"=="" set "RG_T=%RG_T%:"
pushd "%~dp0"
start "" rgagent.exe --check "%RG_T%\."
popd
endlocal
