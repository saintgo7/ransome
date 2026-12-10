@echo off
setlocal
rem RANSOME installer. Windows asks for permission once.
rem Write the contact name and phone number in rg.ini before installing.
pushd "%~dp0"
start "" rgagent.exe --install %*
popd
endlocal
