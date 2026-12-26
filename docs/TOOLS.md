# Defense Tools Arsenal (v2.0.0)

All 20 tools are in `config/tools.json` with verified official winget IDs.
The SOC dashboard detects what is installed on your machine; missing tools
install with one click (INSTALL button / INSTALL ALL / `install-tools.bat`).
Install is allowlist-only — no arbitrary commands.

Network: Wireshark, Nmap, WireGuard, PuTTY
Web security (authorized targets only): OWASP ZAP, Burp Suite Community
Windows forensics: Sysinternals Suite
Antimalware / malware research: ClamAV, YARA-X, FLOSS
Crypto/passwords: OpenSSL, KeePass
Lab/dev: Docker Desktop, Git, VS Code
Runtimes: Python 3.12, Node.js LTS, Ruby 3.3, Rust, .NET SDK 8

Rule: every tool is for systems you own or have written permission to test.
Windows may show UAC prompts during install — approve them.
After installing, restart the lab so PATH refreshes, then re-check the arsenal.
