"""Defense tools arsenal manager: detect installed tools, one-click install
missing ones via winget (Windows) / apt (Linux) / brew (macOS).
Allowlist-only: install commands are built ONLY from config/tools.json IDs.
No arbitrary commands, no shell. Designed and developed by Shiboshree Roy.
"""
from __future__ import annotations
import json, os, platform, shutil, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def load_tools() -> list[dict]:
    return json.loads((ROOT / "config" / "tools.json").read_text())["tools"]

WINDOWS_PATHS = {
    "wireshark": [r"C:\Program Files\Wireshark\Wireshark.exe"],
    "nmap": [r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"],
    "zap": [r"C:\Program Files\ZAP\Zed Attack Proxy\ZAP.exe"],
    "burp": [r"C:\Program Files\BurpSuiteCommunity\BurpSuiteCommunity.exe"],
    "clamav": [r"C:\Program Files\ClamAV\clamscan.exe"],
    "keepass": [r"C:\Program Files\KeePass Password Safe 2\KeePass.exe"],
    "putty": [r"C:\Program Files\PuTTY\putty.exe"],
    "docker": [r"C:\Program Files\Docker\Docker\Docker Desktop.exe"],
    "wireguard": [r"C:\Program Files\WireGuard\wireguard.exe"],
}

def is_installed(tool: dict) -> bool:
    check = tool.get("check", "")
    if check and shutil.which(check):
        return True
    if check and shutil.which(check + ".exe"):
        return True
    for p in WINDOWS_PATHS.get(tool["id"], []):
        if os.path.exists(p):
            return True
    return False

def tools_status() -> dict:
    tools = []
    for t in load_tools():
        tools.append({**t, "installed": is_installed(t)})
    installed = sum(1 for t in tools if t["installed"])
    return {"platform": platform.system(), "total": len(tools),
            "installed": installed, "missing": len(tools) - installed, "tools": tools}

def install_command(tool_id: str) -> list[str] | None:
    """Build install command for an allowlisted tool ID, or None if unknown.
    Returns argv list (never a shell string)."""
    tool = next((t for t in load_tools() if t["id"] == tool_id), None)
    if tool is None:
        return None
    system = platform.system()
    if system == "Windows" and tool.get("winget"):
        return ["winget", "install", "-e", "--id", tool["winget"], "--silent",
                "--accept-package-agreements", "--accept-source-agreements"]
    if system == "Darwin" and tool.get("brew"):
        return ["brew", "install", tool["brew"]]
    if system == "Linux" and tool.get("apt"):
        return ["sudo", "apt-get", "install", "-y", tool["apt"]]
    return None

def install_tool(tool_id: str, timeout: int = 900) -> dict:
    cmd = install_command(tool_id)
    if cmd is None:
        return {"id": tool_id, "ok": False,
                "error": "Unknown tool ID or no installer for this platform (allowlist only)."}
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        tool = next(t for t in load_tools() if t["id"] == tool_id)
        return {"id": tool_id, "ok": proc.returncode == 0, "exit_code": proc.returncode,
                "command": " ".join(cmd),
                "installed_now": is_installed(tool),
                "output_tail": (proc.stdout + proc.stderr)[-1500:],
                "note": "If installed_now is false, close/reopen terminal (PATH refresh) or restart, then re-check."}
    except FileNotFoundError:
        return {"id": tool_id, "ok": False,
                "error": f"{cmd[0]} not found. On Windows install 'App Installer' from Microsoft Store (provides winget)."}
    except subprocess.TimeoutExpired:
        return {"id": tool_id, "ok": False, "error": "Install timed out - check the installer window / UAC prompt."}
