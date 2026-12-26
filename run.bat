@echo off
title Qodora Cyber Defense Lab SOC
cd /d %~dp0
echo Starting Hollywood SOC terminal at http://127.0.0.1:7331
start "" http://127.0.0.1:7331
node js\server.js
pause
