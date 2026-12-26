@echo off
REM Qodora Cyber Defense Lab - one-click Windows installer (winget)
REM Installs only missing runtimes: Python, Node.js, Ruby, Rust, .NET SDK
title Qodora Cyber Defense Lab Installer
echo ============================================
echo  QODORA CYBER DEFENSE LAB - INSTALLER
echo  Designed and developed by Shiboshree Roy
echo ============================================
where winget >nul 2>nul
if errorlevel 1 (
  echo winget not found. Install "App Installer" from Microsoft Store, then re-run.
  pause & exit /b 1
)
where python >nul 2>nul || winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements
where node   >nul 2>nul || winget install -e --id OpenJS.NodeJS.LTS --accept-source-agreements --accept-package-agreements
where ruby   >nul 2>nul || winget install -e --id RubyInstallerTeam.Ruby.3.3 --accept-source-agreements --accept-package-agreements
where cargo  >nul 2>nul || winget install -e --id Rustlang.Rustup --accept-source-agreements --accept-package-agreements
where dotnet >nul 2>nul || winget install -e --id Microsoft.DotNet.SDK.8 --accept-source-agreements --accept-package-agreements
echo.
echo Done. CLOSE this window, open a NEW terminal, then double-click run.bat
echo No pip / npm / gem / cargo packages are needed - everything is stdlib only.
pause
