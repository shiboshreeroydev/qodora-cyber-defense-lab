import sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))
from defense_core import *
from lab import scan_host, target_allowed, scan_file, demo

class TestAlgorithms(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertLess(shannon_entropy(b"aaaa"), 0.1)
        self.assertGreater(shannon_entropy(bytes(range(256))), 7.9)
    def test_bloom(self):
        b = BloomFilter(1000)
        b.add("evil.example.test")
        self.assertIn("evil.example.test", b)
        self.assertNotIn("clean.example.test", b)
    def test_anomaly(self):
        d = AnomalyDetector()
        for v in [10,11,9,10,11,10,9,10,11,10]:
            d.update(v)
        self.assertTrue(d.update(500)["anomaly"])
    def test_levenshtein_typosquat(self):
        self.assertEqual(levenshtein("paypal", "paypa1"), 1)
        self.assertEqual(typosquat_check("paypa1.com", ["paypal.com"])["risk"], "critical")
        self.assertEqual(typosquat_check("paypal.com", ["paypal.com"])["risk"], "low")
    def test_merkle(self):
        import hashlib
        leaves = [hashlib.sha256(bytes([i])).hexdigest() for i in range(5)]
        root = merkle_root(leaves)
        for i, leaf in enumerate(leaves):
            self.assertTrue(verify_merkle_proof(leaf, merkle_proof(leaves, i), root))
        self.assertFalse(verify_merkle_proof(leaves[0], merkle_proof(leaves, 1), root))
    def test_naive_bayes(self):
        c = NaiveBayes().train(TRAINING_SAMPLES)
        self.assertEqual(c.predict("verify password immediately click link urgent")["label"], "phishing")
        self.assertEqual(c.predict("weekly report meeting agenda review")["label"], "safe")
    def test_risk_propagation(self):
        r = propagate_risk(["a","b"], [("a","b",1.0)], {"a":100,"b":0})
        self.assertGreater(r["b"], 10)
        self.assertLessEqual(max(r.values()), 100)
    def test_password(self):
        self.assertEqual(password_strength("password")["label"], "very weak")
        self.assertIn(password_strength("Xk9#mQ2$vL8!pR4&")["label"], ("strong","excellent"))
    def test_ioc(self):
        i = extract_iocs("from 185.220.10.5 visit https://evil.example.test/login mail a@b.com")
        self.assertIn("185.220.10.5", i["ipv4"])
        self.assertTrue(i["url"])
    def test_log_bruteforce(self):
        lines = (ROOT / "samples" / "auth.log").read_text().splitlines()
        r = analyze_log_lines(lines)
        self.assertEqual(r["events"]["failed_login"], 11)
        self.assertTrue(any(a["type"] == "possible_brute_force" for a in r["alerts"]))

class TestScopeLock(unittest.TestCase):
    def test_localhost_allowed(self):
        self.assertTrue(target_allowed("127.0.0.1")[0])
    def test_public_refused(self):
        ok, reason = target_allowed("scanme.example.org")
        self.assertFalse(ok)
        self.assertIn("REFUSED", reason)
    def test_scan_localhost_real(self):
        r = scan_host("127.0.0.1", ports=[7331, 9])
        self.assertTrue(r["allowed"])
        self.assertIn("hardening_score", r)
    def test_file_scan(self):
        r = scan_file(str(ROOT / "samples" / "auth.log"))
        self.assertEqual(len(r["sha256"]), 64)
    def test_demo_report(self):
        r = demo()
        self.assertIn("defense_score", r)
        self.assertTrue((ROOT / "data" / "report.json").exists())
        self.assertTrue(r["ioc_bloom_filter"]["check_evil_login"])
        self.assertFalse(r["ioc_bloom_filter"]["check_clean"])

if __name__ == "__main__":
    unittest.main()

class TestToolsArsenal(unittest.TestCase):
    def test_registry(self):
        from tools_manager import load_tools, tools_status
        tools = load_tools()
        self.assertGreaterEqual(len(tools), 18)
        self.assertTrue(all(t.get("winget") for t in tools))
        status = tools_status()
        self.assertEqual(status["installed"] + status["missing"], status["total"])
    def test_install_command_allowlist(self):
        from tools_manager import install_command
        self.assertIsNone(install_command("rm -rf /"))
        self.assertIsNone(install_command("not-a-tool"))
        cmd = install_command("nmap")
        if cmd:  # platform dependent
            self.assertIsInstance(cmd, list)
            self.assertNotIn(";", " ".join(cmd))
    def test_system_audit(self):
        from lab import system_audit
        r = system_audit()
        self.assertIn("listening", r)
