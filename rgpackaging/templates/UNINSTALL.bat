@echo off
setlocal
rem RANSOME uninstaller. Windows asks for permission once.
pushd "%~dp0"
start "" rgagent.exe --uninstall %*
popd
endlocal
