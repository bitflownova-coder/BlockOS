@echo off
REM NovaEditor 1.2.0 demo installer - BlockOS demonstration artefact (harmless)
set APPDIR=%ProgramData%\BlockOS\demo-apps\NovaEditor
if not exist "%APPDIR%" mkdir "%APPDIR%"
echo 1.2.0> "%APPDIR%\version.txt"
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\NovaEditor" /v DisplayName /t REG_SZ /d "NovaEditor" /f >nul
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\NovaEditor" /v DisplayVersion /t REG_SZ /d "1.2.0" /f >nul
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\NovaEditor" /v Publisher /t REG_SZ /d "NovaSoft Demo Ltd" /f >nul
echo NovaEditor 1.2.0 installed.
exit /b 0
