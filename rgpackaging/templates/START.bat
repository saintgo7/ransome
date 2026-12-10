@echo off
setlocal
rem RANSOME portable starter. No special rights are needed.
set "RG_DOC="
set "RG_DESK="
for /f "tokens=2,*" %%A in ('reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v Personal 2^>nul') do call set "RG_DOC=%%B"
for /f "tokens=2,*" %%A in ('reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v Desktop 2^>nul') do call set "RG_DESK=%%B"
if not defined RG_DOC set "RG_DOC=%USERPROFILE%\Documents"
if not exist "%RG_DOC%" if exist "%USERPROFILE%\My Documents" set "RG_DOC=%USERPROFILE%\My Documents"
if not defined RG_DESK set "RG_DESK=%USERPROFILE%\Desktop"
pushd "%~dp0"
start "" rgagent.exe --portable "%RG_DOC%" "%RG_DESK%" %*
popd
endlocal