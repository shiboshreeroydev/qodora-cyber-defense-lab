"""Qodora Cyber Defense Lab - core algorithms (pure Python stdlib).

Defensive only: detection, analysis, integrity, risk scoring.
No exploitation, no credential attacks, no malware behaviour.
Designed and developed by Shiboshree Roy.
"""
from __future__ import annotations
import hashlib, math, re
from collections import Counter, defaultdict, deque

# ---------- Shannon entropy / randomness ----------
def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c/n) * math.log2(c/n) for c in counts.values())

def chi_square_uniform(data: bytes) -> float:
    """Chi-square vs uniform byte distribution. Low = looks random/encrypted."""
    if not data:
        return 0.0
    counts = Counter(data)
    expected = len(data) / 256.0
    return sum((counts.get(i, 0) - expected) ** 2 / expected for i in range(256))

# ---------- Bloom filter (IOC membership, double hashing) ----------
class BloomFilter:
    def __init__(self, capacity: int = 10000, fp_rate: float = 0.01):
        self.m = max(64, int(-capacity * math.log(fp_rate) / (math.log(2) ** 2)))
        self.k = max(1, int((self.m / capacity) * math.log(2)))
        self.bits = bytearray((self.m + 7) // 8)
        self.count = 0
    def _positions(self, item: str):
        h = hashlib.sha256(item.encode()).digest()
        h1 = int.from_bytes(h[:8], "little"); h2 = int.from_bytes(h[8:16], "little") or 1
        return [(h1 + i * h2) % self.m for i in range(self.k)]
    def add(self, item: str):
        for p in self._positions(item.lower()):
            self.bits[p // 8] |= (1 << (p % 8))
        self.count += 1
    def __contains__(self, item: str) -> bool:
        return all(self.bits[p // 8] & (1 << (p % 8)) for p in self._positions(item.lower()))

# ---------- EWMA + z-score anomaly detector (streaming) ----------
class AnomalyDetector:
    def __init__(self, alpha: float = 0.2, warmup: int = 8, z_threshold: float = 3.0):
        self.alpha, self.warmup, self.z_threshold = alpha, warmup, z_threshold
        self.mean = None; self.var = 0.0; self.n = 0
    def update(self, x: float) -> dict:
        self.n += 1
        if self.mean is None:
            self.mean = x
            return {"value": x, "z": 0.0, "anomaly": False, "mean": self.mean}
        diff = x - self.mean
        std = math.sqrt(self.var) if self.var > 0 else 0.0
        z = (diff / std) if std > 1e-9 else (0.0 if abs(diff) < 1e-9 else 999.0)
        anomaly = self.n > self.warmup and abs(z) >= self.z_threshold
        # EWMA mean/variance update (Welford-style exponential weighting)
        self.mean += self.alpha * diff
        self.var = (1 - self.alpha) * (self.var + self.alpha * diff * diff)
        return {"value": x, "z": round(z, 3), "anomaly": anomaly, "mean": round(self.mean, 3)}

# ---------- Levenshtein / typosquat detection ----------
def levenshtein(a: str, b: str) -> int:
    if a == b: return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j-1] + 1, prev[j-1] + (ca != cb)))
        prev = cur
    return prev[-1]

HOMOGLYPHS = {"0": "o", "1": "l", "3": "e", "5": "s", "rn": "m", "vv": "w"}
def normalize_domain(d: str) -> str:
    d = d.lower().strip()
    for k, v in HOMOGLYPHS.items():
        d = d.replace(k, v)
    return d

def typosquat_check(domain: str, trusted: list[str]) -> dict:
    base = domain.lower().split(".")[0]
    best = None
    for t in trusted:
        tb = t.lower().split(".")[0]
        dist = levenshtein(normalize_domain(base), normalize_domain(tb))
        if best is None or dist < best["distance"]:
            best = {"trusted": t, "distance": dist}
    risk = "low"
    if best and domain.lower() not in [t.lower() for t in trusted]:
        if best["distance"] <= 1: risk = "critical"
        elif best["distance"] <= 2: risk = "high"
        elif best["distance"] <= 3: risk = "medium"
    return {"domain": domain, "closest": best, "risk": risk}

# ---------- Merkle tree (file integrity) ----------
def merkle_root(leaf_hashes: list[str]) -> str:
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()
    level = [bytes.fromhex(h) for h in leaf_hashes]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]; right = level[i+1] if i+1 < len(level) else left
            nxt.append(hashlib.sha256(left + right).digest())
        level = nxt
    return level[0].hex()

def merkle_proof(leaf_hashes: list[str], index: int) -> list[dict]:
    proof, level, idx = [], [bytes.fromhex(h) for h in leaf_hashes], index
    while len(level) > 1:
        sib = idx ^ 1
        if sib < len(level):
            proof.append({"hash": level[sib].hex(), "side": "right" if sib > idx else "left"})
        else:
            proof.append({"hash": level[idx].hex(), "side": "right"})
        level = [hashlib.sha256(level[i] + (level[i+1] if i+1 < len(level) else level[i])).digest()
                 for i in range(0, len(level), 2)]
        idx //= 2
    return proof

def verify_merkle_proof(leaf_hash: str, proof: list[dict], root: str) -> bool:
    cur = bytes.fromhex(leaf_hash)
    for step in proof:
        sib = bytes.fromhex(step["hash"])
        cur = hashlib.sha256(cur + sib).digest() if step["side"] == "right" else hashlib.sha256(sib + cur).digest()
    return cur.hex() == root

# ---------- Naive Bayes threat-text classifier ----------
class NaiveBayes:
    def __init__(self):
        self.class_counts = Counter(); self.word_counts = defaultdict(Counter); self.vocab = set()
    @staticmethod
    def tokens(text: str): return re.findall(r"[a-z0-9']+", text.lower())
    def train(self, samples: list[tuple[str, str]]):
        for text, label in samples:
            self.class_counts[label] += 1
            for tok in self.tokens(text):
                self.word_counts[label][tok] += 1; self.vocab.add(tok)
        return self
    def predict(self, text: str) -> dict:
        total = sum(self.class_counts.values()); scores = {}
        for label, cc in self.class_counts.items():
            score = math.log(cc / total)
            denom = sum(self.word_counts[label].values()) + len(self.vocab)
            for tok in self.tokens(text):
                score += math.log((self.word_counts[label][tok] + 1) / denom)
            scores[label] = score
        # softmax to probabilities
        mx = max(scores.values()); exps = {k: math.exp(v - mx) for k, v in scores.items()}
        s = sum(exps.values()); probs = {k: round(v / s, 4) for k, v in exps.items()}
        label = max(probs, key=probs.get)
        return {"label": label, "confidence": probs[label], "probabilities": probs}

TRAINING_SAMPLES = [
    ("verify your account password immediately click this link urgent", "phishing"),
    ("your bank account suspended confirm identity now login here", "phishing"),
    ("winner prize claim gift card send payment details", "phishing"),
    ("password expires today reset using attached form", "phishing"),
    ("meeting moved to tomorrow please review attached agenda", "safe"),
    ("your invoice receipt payment confirmed thank you order", "safe"),
    ("weekly report attached please review project update", "safe"),
    ("lunch tomorrow team meeting calendar invite", "safe"),
    ("download free crack keygen bypass antivirus disable", "malware-lure"),
    ("run this exe to unlock premium free download now", "malware-lure"),
    ("enable macros document invoice payment urgent download", "malware-lure"),
]

# ---------- Risk propagation graph (damped iteration, PageRank-style) ----------
def propagate_risk(nodes: list[str], edges: list[tuple[str, str, float]],
                   initial: dict[str, float], damping: float = 0.85, iterations: int = 50) -> dict:
    risk = {n: float(initial.get(n, 0.0)) for n in nodes}
    outgoing = defaultdict(list)
    for a, b, w in edges:
        if a in risk and b in risk:
            outgoing[a].append((b, w))
    for _ in range(iterations):
        new = {n: (1 - damping) * float(initial.get(n, 0.0)) for n in nodes}
        for a, outs in outgoing.items():
            total_w = sum(w for _, w in outs) or 1.0
            for b, w in outs:
                new[b] += damping * risk[a] * (w / total_w)
        if max(abs(new[n] - risk[n]) for n in nodes) < 1e-9:
            risk = new; break
        risk = new
    return {n: round(min(100.0, v), 2) for n, v in sorted(risk.items(), key=lambda kv: -kv[1])}

# ---------- Password strength (local estimate only, never stored/sent) ----------
def password_strength(pw: str) -> dict:
    pool = 0
    if re.search(r"[a-z]", pw): pool += 26
    if re.search(r"[A-Z]", pw): pool += 26
    if re.search(r"[0-9]", pw): pool += 10
    if re.search(r"[^A-Za-z0-9]", pw): pool += 32
    entropy = len(pw) * math.log2(pool) if pool else 0.0
    penalties = []
    if re.search(r"(.)\1\1", pw): entropy -= 10; penalties.append("repeated characters")
    if pw.lower() in {"password", "12345678", "qwerty123", "admin123", "letmein123"}:
        entropy = min(entropy, 10); penalties.append("common password")
    if re.search(r"(012|123|234|345|456|567|678|789|abc|qwerty)", pw.lower()):
        entropy -= 8; penalties.append("sequence pattern")
    entropy = max(0.0, entropy)
    label = ("very weak" if entropy < 28 else "weak" if entropy < 45 else
             "fair" if entropy < 65 else "strong" if entropy < 90 else "excellent")
    return {"length": len(pw), "entropy_bits": round(entropy, 1), "label": label, "penalties": penalties}

# ---------- IOC extraction ----------
IOC_PATTERNS = {
    "ipv4": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "url": r"https?://[^\s\"'<>]+",
    "domain": r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|xyz|top|info|bd|gov|edu)\b",
    "sha256": r"\b[a-f0-9]{64}\b",
    "md5": r"\b[a-f0-9]{32}\b",
    "email": r"\b[\w.+-]+@[\w-]+\.[\w.]+\b",
}
def extract_iocs(text: str) -> dict:
    out = {}
    for name, pat in IOC_PATTERNS.items():
        found = sorted(set(re.findall(pat, text.lower())))
        if name == "ipv4":
            found = [ip for ip in found if all(int(o) <= 255 for o in ip.split("."))]
        out[name] = found
    return out

# ---------- Log analysis: brute-force sliding window + anomaly ----------
def analyze_log_lines(lines: list[str], window_seconds: int = 300, threshold: int = 5) -> dict:
    failed = defaultdict(list)   # ip -> [epoch-ish seconds]
    events = Counter(); detector = AnomalyDetector()
    anomalies = []
    per_minute = Counter()
    for line in lines:
        low = line.lower()
        m_ip = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
        ip = m_ip.group(0) if m_ip else "unknown"
        m_time = re.search(r"(\d{2}):(\d{2}):(\d{2})", line)
        t = (int(m_time.group(1))*3600 + int(m_time.group(2))*60 + int(m_time.group(3))) if m_time else 0
        if "failed" in low or "failure" in low or "invalid user" in low:
            events["failed_login"] += 1; failed[ip].append(t); per_minute[t // 60] += 1
        elif "accepted" in low or "success" in low:
            events["successful_login"] += 1
        elif "port scan" in low or "syn scan" in low:
            events["port_scan_hint"] += 1
        elif "error" in low:
            events["error"] += 1
        else:
            events["other"] += 1
    alerts = []
    for ip, times in failed.items():
        times.sort(); window = deque()
        for t in times:
            window.append(t)
            while window and t - window[0] > window_seconds:
                window.popleft()
            if len(window) >= threshold:
                alerts.append({"type": "possible_brute_force", "source_ip": ip,
                               "failed_in_window": len(window), "window_seconds": window_seconds,
                               "severity": "high" if len(window) >= threshold * 2 else "medium",
                               "action": "Block/rate-limit this IP at firewall, enforce MFA, review account lockout."})
                break
    for minute in sorted(per_minute):
        r = detector.update(float(per_minute[minute]))
        if r["anomaly"]:
            anomalies.append({"minute_bucket": minute, **r})
    return {"total_lines": len(lines), "events": dict(events),
            "failed_by_ip": {ip: len(v) for ip, v in sorted(failed.items(), key=lambda kv: -len(kv[1]))},
            "alerts": alerts, "anomalies": anomalies}
