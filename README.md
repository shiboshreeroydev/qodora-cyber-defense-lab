# Qodora Cyber Defense Lab v2.0.0

**Black-hat theme, white-hat defense. Professional SOC terminal, real defensive scans, real complex algorithms, real tools arsenal with one-click install.**
Rust + Python + C# + JavaScript + Ruby — every module is standard-library only,
so there is **no pip / npm / gem / cargo / NuGet install** to break.

Designed and developed by **Shiboshree Roy**.

![Real output v2.0.0 — black-hat theme SOC, tools arsenal, terminal](docs/output.png)

## Quick start (Windows)
1. Double-click `install.bat` — installs only missing runtimes via winget
   (Python 3.12, Node.js LTS, Ruby 3.3, Rust, .NET SDK 8).
2. Close that window, open a new terminal / folder.
3. Double-click `run.bat` — browser opens the SOC terminal at
   `http://127.0.0.1:7331`
4. Click **RUN DEFENSE SCAN**.
5. **Tools Arsenal**: every defense tool is detected on your machine;
   missing tools have a one-click **INSTALL** button, or use
   **INSTALL ALL MISSING TOOLS** / `install-tools.bat` (winget, official IDs;
   Windows may show UAC prompts).
6. **Terminal**: type `help` — `scan`, `system`, `tools`, `install nmap`,
   `classify ...`, `domain paypa1.com`, `ioc ...`, `headers <url>`,
   `tls <host>`, `scan-host <host>`.

Linux/macOS: `./install.sh` then `./run.sh`

## What is real here
| Module | Language | Real work |
|---|---|---|
| `python/lab.py` | Python | TCP connect scan of localhost/LAN/authorized targets, HTTP security-header audit, TLS certificate check, file hash/entropy scan, Merkle integrity tree, log brute-force detection |
| `python/defense_core.py` | Python | Shannon entropy, chi-square randomness, Bloom filter (double hashing), EWMA + z-score anomaly detection, sliding-window brute-force, Levenshtein + homoglyph typosquat detection, Merkle proofs, Naive Bayes threat classifier, damped risk-propagation graph, password entropy, IOC extraction |
| `js/server.js` + `js/public/index.html` | JavaScript | Hollywood matrix SOC dashboard, live scan API, phishing-message checker (localhost only) |
| `rust/src/main.rs` | Rust | Fast file analyzer: entropy, chi-square, histogram, indicator strings |
| `csharp/Program.cs` | C# | System audit: listening TCP ports, process count, flagged remote-access processes, SHA-256 |
| `ruby/report.rb` | Ruby | Rule engine: weighted findings → priority actions → executive report |
| `config/tools.json` + `python/tools_manager.py` | Python | 20-tool defense arsenal: detect installed/missing, allowlist-only one-click install (winget/apt/brew) |
| `install-tools.bat` | Windows | One-click install of the full tools arsenal via winget |
| `docker-compose.yml` | Docker | Optional intentionally-vulnerable practice targets (DVWA + Juice Shop), bound to 127.0.0.1 only |

## CLI examples
```bash
python python/lab.py demo
python python/lab.py scan-host 127.0.0.1
python python/lab.py headers http://127.0.0.1:7331
python python/lab.py file-scan samples/auth.log
python python/lab.py log-scan samples/auth.log
python python/lab.py domain paypa1-login.example.test
python python/lab.py classify "verify your password immediately click this link"
python python/lab.py integrity python
cargo run --release --manifest-path rust/Cargo.toml -- samples/auth.log
dotnet run --project csharp
ruby ruby/report.rb
```

## Scope lock (important)
This is a **defense** lab. Scanning is refused unless the target is:
- `localhost` / `127.0.0.1`, or
- a private LAN IP (your own lab network), or
- listed in `config/scope.json` with `"authorized": true` — only add systems
  you own or have **written permission** to test.

No exploitation, no credential attacks, no malware, no hack-back.
Detection, hardening, integrity, and reporting only.

## Practice targets (optional, Docker)
```bash
docker compose up -d     # DVWA :8081, Juice Shop :3000 — localhost only
docker compose down
```
Never expose intentionally-vulnerable apps to the internet.

## Tests
```bash
python -m unittest discover -s tests -v   # or test.bat on Windows
```

## Honest limits
- Port scan is a TCP connect scan of common ports, not a full Nmap replacement.
- File scan is heuristic (entropy + indicators), not an antivirus.
- Naive Bayes is trained on a small labelled sample set — a teaching-grade
  classifier, not a production spam/phishing filter.
- Rust/C#/Ruby modules need their runtimes installed (install.bat does this);
  the Python + JS core works without them.
