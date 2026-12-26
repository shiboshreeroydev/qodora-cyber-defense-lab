#!/usr/bin/env bash
# Qodora Cyber Defense Lab - Linux/macOS installer (only missing runtimes)
set -e
echo "QODORA CYBER DEFENSE LAB - INSTALLER"
check() { command -v "$1" >/dev/null 2>&1 && echo "OK  $1 $($1 --version 2>/dev/null | head -1)" || echo "MISSING $1"; }
check python3; check node; check ruby; check cargo; check dotnet
if command -v apt-get >/dev/null 2>&1; then
  MISSING=""
  command -v python3 >/dev/null || MISSING="$MISSING python3"
  command -v node >/dev/null || MISSING="$MISSING nodejs"
  command -v ruby >/dev/null || MISSING="$MISSING ruby"
  command -v cargo >/dev/null || MISSING="$MISSING cargo rustc"
  if [ -n "$MISSING" ]; then echo "Installing:$MISSING"; sudo apt-get update && sudo apt-get install -y $MISSING; fi
  command -v dotnet >/dev/null || echo "Optional: install .NET SDK 8 from https://dotnet.microsoft.com/download for the C# audit module."
elif command -v brew >/dev/null 2>&1; then
  command -v python3 >/dev/null || brew install python
  command -v node >/dev/null || brew install node
  command -v ruby >/dev/null || brew install ruby
  command -v cargo >/dev/null || brew install rust
  command -v dotnet >/dev/null || brew install --cask dotnet-sdk || true
fi
echo "Done. Run: ./run.sh   (no pip/npm/gem/cargo packages needed - stdlib only)"
