#!/usr/bin/env python3
"""Qodora Cyber Defense Lab CLI - real defensive checks, scope-locked.

Only localhost / private lab IPs / targets listed in config/scope.json
with "authorized": true may be scanned. Public targets not in scope are refused.
"""
from __future__ import annotations
import argparse, hashlib, ipaddress, json, os, platform, re, socket, ssl, subprocess, sys, time
import urllib.request, urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from defense_core import (shannon_entropy, chi_square_uniform, BloomFilter,
    typosquat_check, merkle_root, NaiveBayes, TRAINING_SAMPLES,
    propagate_risk, password_strength, extract_iocs, analyze_log_lines)

COMMON_PORTS = {21:"ftp",22:"ssh",23:"telnet",25:"smtp",53:"dns",80:"http",110:"pop3",
 143:"imap",443:"https",445:"smb",3306:"mysql",3389:"rdp",5432:"postgres",
 6379:"redis",8080:"http-alt",8443:"https-alt",27017:"mongodb"}
RISKY_PORTS = {21:"FTP sends credentials in clear text",23:"Telnet is clear text - disable it",
 445:"SMB exposed - restrict to LAN/VPN",3389:"RDP exposed - put behind VPN + MFA",
 6379:"Redis exposed - bind localhost + require auth",27017:"MongoDB exposed - enable auth + firewall"}

def load_scope() -> dict:
    p = ROOT / "config" / "scope.json"
    return json.loads(p.read_text()) if p.exists() else {"authorized_targets": []}

LAB_NETWORKS = [ipaddress.ip_network(n) for n in
                ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128")]
def _is_lab_ip(ip) -> bool:
    return any(ip in net for net in LAB_NETWORKS)

def target_allowed(host: str) -> tuple[bool, str]:
    if host in ("localhost", "127.0.0.1", "::1"):
        return True, "localhost lab target"
    # Literal lab IP (RFC1918 / loopback only - not Python's broad is_private,
    # which also covers benchmarking/documentation/CGNAT ranges).
    try:
        ip = ipaddress.ip_address(host)
        if _is_lab_ip(ip):
            return True, f"private/lab IP {ip}"
        # literal public IP: fall through to scope check
    except ValueError:
        # Hostname: only local-network names resolving to a lab IP.
        # A public hostname resolving to a private address (DNS rebinding /
        # special ranges) must NOT bypass the scope lock.
        if host.endswith((".local", ".lan", ".home", ".internal")):
            try:
                ip = ipaddress.ip_address(socket.gethostbyname(host))
                if _is_lab_ip(ip):
                    return True, f"local hostname {host} -> {ip}"
            except Exception:
                pass
    for entry in load_scope().get("authorized_targets", []):
        if entry.get("host") == host and entry.get("authorized") is True:
            return True, "listed in config/scope.json as authorized"
    return False, ("REFUSED: target is not localhost/private and not listed as authorized "
                   "in config/scope.json. Only scan systems you own or have written permission to test.")

def scan_host(host: str, ports: list[int] | None = None, timeout: float = 0.6) -> dict:
    ok, reason = target_allowed(host)
    if not ok:
        return {"host": host, "allowed": False, "reason": reason, "open_ports": []}
    ports = ports or sorted(COMMON_PORTS)
    open_ports, findings = [], []
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                open_ports.append({"port": port, "service": COMMON_PORTS.get(port, "unknown")})
                if port in RISKY_PORTS:
                    findings.append({"severity": "high", "port": port, "issue": RISKY_PORTS[port]})
        except OSError:
            pass
    score = max(0, 100 - len(findings) * 20 - max(0, len(open_ports) - 4) * 3)
    return {"host": host, "allowed": True, "scope": reason, "open_ports": open_ports,
            "findings": findings, "hardening_score": score,
            "checked_at": time.strftime("%Y-%m-%d %H:%M:%S")}

def check_http_headers(url: str) -> dict:
    host = urllib.request.urlparse(url).hostname or ""
    ok, reason = target_allowed(host)
    if not ok:
        return {"url": url, "allowed": False, "reason": reason}
    wanted = ["strict-transport-security", "content-security-policy", "x-frame-options",
              "x-content-type-options", "referrer-policy", "permissions-policy"]
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "QodoraDefenseLab/2.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            status = resp.status
    except urllib.error.HTTPError as e:
        headers = {k.lower(): v for k, v in e.headers.items()}; status = e.code
    except Exception as e:
        return {"url": url, "allowed": True, "error": str(e)}
    missing = [h for h in wanted if h not in headers]
    return {"url": url, "allowed": True, "status": status,
            "present": {h: headers[h] for h in wanted if h in headers},
            "missing": missing, "score": round(100 * (len(wanted)-len(missing))/len(wanted))}

def check_tls(host: str, port: int = 443) -> dict:
    ok, reason = target_allowed(host)
    if not ok:
        return {"host": host, "allowed": False, "reason": reason}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                return {"host": host, "allowed": True, "tls_version": ss.version(),
                        "cipher": ss.cipher()[0], "subject": dict(x[0] for x in cert.get("subject", [])),
                        "issuer": dict(x[0] for x in cert.get("issuer", [])),
                        "not_after": cert.get("notAfter")}
    except Exception as e:
        return {"host": host, "allowed": True, "error": str(e)}

SUSPICIOUS_STRINGS = [b"powershell -enc", b"cmd.exe /c", b"mimikatz", b"rundll32",
                      b"VirtualAlloc", b"CreateRemoteThread", b"http://", b"https://"]
def scan_file(path: str) -> dict:
    p = Path(path); data = p.read_bytes()
    ent = shannon_entropy(data)
    hits = [s.decode(errors="ignore") for s in SUSPICIOUS_STRINGS if s.lower() in data.lower()]
    verdict = "review"
    if ent > 7.5 and hits: verdict = "suspicious - high entropy + indicator strings, do NOT run, check on VirusTotal"
    elif ent > 7.5: verdict = "packed/encrypted-looking (high entropy) - verify source"
    elif hits: verdict = "contains indicator strings - review manually"
    else: verdict = "no obvious indicators (not a guarantee of safety)"
    return {"file": str(p), "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "md5": hashlib.md5(data).hexdigest(),
            "entropy": round(ent, 3), "chi_square": round(chi_square_uniform(data), 1),
            "indicator_strings": hits, "verdict": verdict}

def integrity_tree(folder: str) -> dict:
    base = Path(folder); files = []
    for p in sorted(base.rglob("*")):
        if p.is_file():
            files.append({"path": str(p.relative_to(base)),
                          "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})
    return {"folder": str(base), "file_count": len(files),
            "merkle_root": merkle_root([f["sha256"] for f in files]), "files": files}

def demo() -> dict:
    """Real local checks + labelled sample log. Writes data/report.json for the UI."""
    host = scan_host("127.0.0.1")
    sample_log = (ROOT / "samples" / "auth.log").read_text().splitlines()
    log_result = analyze_log_lines(sample_log)
    classifier = NaiveBayes().train(TRAINING_SAMPLES)
    messages = [
        "URGENT verify your account password immediately click this link",
        "Weekly report attached please review project update",
        "Download free crack keygen disable antivirus now",
    ]
    bloom = BloomFilter()
    for ioc in ["evil-login.example.test", "185.220.10.5", "free-prize.example.test"]:
        bloom.add(ioc)
    domain = typosquat_check("paypa1.com", ["paypal.com", "google.com", "qodora-software-solution-service.xyz"])
    risk = propagate_risk(
        ["internet", "web-server", "app-server", "database", "admin-pc"],
        [("internet","web-server",1.0),("web-server","app-server",0.8),
         ("app-server","database",0.9),("admin-pc","database",0.5),("admin-pc","app-server",0.4)],
        {"internet": 90, "web-server": 55, "app-server": 30, "database": 15, "admin-pc": 40})
    findings = len(host.get("findings", [])) + len(log_result["alerts"])
    score = max(0, min(100, host.get("hardening_score", 80) - len(log_result["alerts"]) * 10))
    report = {
        "lab": "Qodora Cyber Defense Lab v2.0.0",
        "identity": "Designed and developed by Shiboshree Roy",
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "defense_score": score, "total_findings": findings,
        "host_scan": host, "log_analysis": log_result,
        "message_classifier": [{"message": m, **classifier.predict(m)} for m in messages],
        "typosquat": domain,
        "ioc_bloom_filter": {"known_iocs": bloom.count, "bits": bloom.m, "hash_functions": bloom.k,
                             "check_evil_login": "evil-login.example.test" in bloom,
                             "check_clean": "wikipedia.org" in bloom},
        "risk_propagation": risk,
        "algorithms_used": ["Shannon entropy", "chi-square randomness", "Bloom filter (double hashing)",
            "EWMA + z-score anomaly detection", "sliding-window brute-force detection",
            "Levenshtein + homoglyph typosquat detection", "Merkle tree integrity",
            "Naive Bayes threat classification", "damped risk-propagation graph"],
        "note": "Host scan is a REAL scan of 127.0.0.1 on this machine. Log/message/domain data is labelled sample lab data.",
    }
    out = ROOT / "data" / "report.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(report, indent=2))
    return report

def system_audit() -> dict:
    """Real local audit: OS, listening TCP ports (netstat/ss), Python version."""
    listening = []
    try:
        if platform.system() == "Windows":
            out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=15).stdout
            for line in out.splitlines():
                if "LISTENING" in line:
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+|\[::\]|::):(\d+)", line)
                    if m:
                        listening.append({"address": m.group(1), "port": int(m.group(2)),
                                          "exposed": m.group(1) in ("0.0.0.0", "[::]", "::")})
        else:
            out = subprocess.run(["ss", "-tln"], capture_output=True, text=True, timeout=15).stdout
            for line in out.splitlines()[1:]:
                m = re.search(r"(\S+):(\d+)\s", line)
                if m:
                    listening.append({"address": m.group(1), "port": int(m.group(2)),
                                      "exposed": m.group(1) in ("0.0.0.0", "*", "[::]")})
    except Exception as e:
        return {"error": str(e)}
    seen, uniq = set(), []
    for item in sorted(listening, key=lambda x: x["port"]):
        key = (item["address"], item["port"])
        if key not in seen:
            seen.add(key); uniq.append(item)
    exposed = [i for i in uniq if i["exposed"]]
    return {"os": platform.platform(), "hostname": socket.gethostname(),
            "python": platform.python_version(), "listening_count": len(uniq),
            "listening": uniq, "exposed_on_all_interfaces": exposed,
            "advice": "Ports on 0.0.0.0 are reachable from your LAN. Firewall/VPN-restrict SMB(445), RDP(3389), databases(3306/5432/6379/27017)."}

def main():
    ap = argparse.ArgumentParser(description="Qodora Cyber Defense Lab (defensive, scope-locked)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan-host"); s.add_argument("host"); s.add_argument("--ports", default="")
    s = sub.add_parser("headers"); s.add_argument("url")
    s = sub.add_parser("tls"); s.add_argument("host")
    s = sub.add_parser("file-scan"); s.add_argument("path")
    s = sub.add_parser("integrity"); s.add_argument("folder")
    s = sub.add_parser("log-scan"); s.add_argument("path")
    s = sub.add_parser("domain"); s.add_argument("domain")
    s = sub.add_parser("classify"); s.add_argument("text")
    s = sub.add_parser("ioc"); s.add_argument("text")
    sub.add_parser("demo")
    sub.add_parser("system")
    sub.add_parser("tools")
    s = sub.add_parser("tool-install"); s.add_argument("tool_id")
    args = ap.parse_args()
    if args.cmd == "scan-host":
        ports = [int(p) for p in args.ports.split(",") if p.strip()] or None
        result = scan_host(args.host, ports)
    elif args.cmd == "headers": result = check_http_headers(args.url)
    elif args.cmd == "tls": result = check_tls(args.host)
    elif args.cmd == "file-scan": result = scan_file(args.path)
    elif args.cmd == "integrity": result = integrity_tree(args.folder)
    elif args.cmd == "log-scan": result = analyze_log_lines(Path(args.path).read_text(errors="ignore").splitlines())
    elif args.cmd == "domain":
        trusted = load_scope().get("trusted_domains", ["paypal.com", "google.com"])
        result = typosquat_check(args.domain, trusted)
    elif args.cmd == "classify": result = NaiveBayes().train(TRAINING_SAMPLES).predict(args.text)
    elif args.cmd == "ioc": result = extract_iocs(args.text)
    elif args.cmd == "system": result = system_audit()
    elif args.cmd == "tools":
        from tools_manager import tools_status; result = tools_status()
    elif args.cmd == "tool-install":
        from tools_manager import install_tool; result = install_tool(args.tool_id)
    else: result = demo()
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
