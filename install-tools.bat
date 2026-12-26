@echo off
REM Qodora Cyber Defense Lab v2.0.0 - ONE-CLICK install ALL defense tools
REM Official winget package IDs only. Already-installed tools are skipped by winget.
REM Windows may show UAC prompts - approve them. This can take a while.
title Qodora Defense Tools Arsenal Installer
echo ============================================
echo  QODORA DEFENSE TOOLS ARSENAL - INSTALL ALL
echo  Designed and developed by Shiboshree Roy
echo ============================================
where winget >nul 2>nul
if errorlevel 1 (
  echo winget not found. Install "App Installer" from Microsoft Store, then re-run.
  pause & exit /b 1
)
for %%P in (
  WiresharkFoundation.Wireshark
  Insecure.Nmap
  ZAP.ZAP
  PortSwigger.BurpSuite.Community
  Microsoft.Sysinternals.Suite
  Cisco.ClamAV
  VirusTotal.YARA-X
  Mandiant.FLOSS
  WireGuard.WireGuard
  DominikReichl.KeePass
  ShiningLight.OpenSSL.Light
  PuTTY.PuTTY
  Docker.DockerDesktop
  Git.Git
  Microsoft.VisualStudioCode
  Python.Python.3.12
  OpenJS.NodeJS.LTS
  RubyInstallerTeam.Ruby.3.3
  Rustlang.Rustup
  Microsoft.DotNet.SDK.8
) do (
  echo.
  echo === Installing %%P ===
  winget install -e --id %%P --silent --accept-package-agreements --accept-source-agreements
)
echo.
echo DONE. Close this window, open a NEW terminal, run run.bat and check Tools Arsenal.
pause
