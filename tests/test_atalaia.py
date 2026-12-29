import json
import tempfile
import unittest
from pathlib import Path

from atalaia import checks, report
from atalaia.__main__ import scan
from atalaia.demo import DemoNetwork
from atalaia.net import Network, RateLimiter
from atalaia.scope import Scope
from atalaia.store import Store

SCOPE = Scope("t", ("example.com", "*.example.com"), ("status.example.com",))


class ScopeTests(unittest.TestCase):
    def test_boundaries(self):
        self.assertTrue(SCOPE.allows("API.example.com."))
        for host in ("evil-example.com", "example.com.evil.net", "status.example.com", "a/b.example.com"):
            self.assertFalse(SCOPE.allows(host), host)

    def test_rejects_broad_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "s.json")
            path.write_text(json.dumps({"program": "x", "include": ["*"]}))
            with self.assertRaises(ValueError):
                Scope.load(path)

    def test_fetch_guards(self):
        net = Network(SCOPE)
        with self.assertRaises(PermissionError):
            net.fetch("other.org", "93.184.215.14")
        with self.assertRaises(PermissionError):
            net.fetch("api.example.com", "169.254.169.254")


class PipelineTests(unittest.TestCase):
    def test_end_to_end(self):
        store = Store(":memory:")
        run = scan(SCOPE, DemoNetwork(), store, log=lambda *_: None)
        hosts = [a[0] for a in store.assets(run)]
        self.assertNotIn("status.example.com", hosts)
        self.assertNotIn("evil-example.com", hosts)
        names = {f[2] for f in store.findings(run)}
        self.assertLessEqual({"subdomain-takeover", "dangling-cname", "cookie-flags"}, names)
        self.assertEqual(store.new_hosts(run), [])

    def test_report_escapes(self):
        html = report.render("<script>", [], [("info", "h", "c", "<img onerror=x>")], [])
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img", html)

    def test_cookie_value_not_stored(self):
        found = list(checks.http_checks("h", {"headers": {}, "cookies": ["sid=SECRET"]}))
        self.assertFalse(any("SECRET" in f.evidence for f in found))

    def test_rate_limiter(self):
        slept = []
        limiter = RateLimiter(2, clock=lambda: 100.0, sleep=slept.append)
        limiter.wait()
        limiter.wait()
        self.assertEqual(slept, [0.5])


if __name__ == "__main__":
    unittest.main()


class V2Tests(unittest.TestCase):
    def test_paths_opt_in_finds_exposed_git(self):
        store = Store(":memory:")
        run = scan(SCOPE, DemoNetwork(), store, log=lambda *_: None, probe_paths=True)
        names = {f[2] for f in store.findings(run)}
        self.assertIn("exposed-git", names)
        self.assertIn("cors-null-origin", names)
        self.assertIn("tls-expiring", names)
        self.assertIn("missing-dmarc", names)

    def test_priority_score_and_fingerprint(self):
        store = Store(":memory:")
        run = scan(SCOPE, DemoNetwork(), store, log=lambda *_: None, probe_paths=True)
        assets = store.assets(run)
        self.assertEqual(assets[0][0], "blog.example.com")  # takeover (90) tops the matrix
        api = next(a for a in assets if a[0] == "api.example.com")
        self.assertIn("Swagger/OpenAPI", api[5])

    def test_finding_diff(self):
        store = Store(":memory:")
        first = scan(SCOPE, DemoNetwork(), store, log=lambda *_: None)
        second = scan(SCOPE, DemoNetwork(), store, log=lambda *_: None, probe_paths=True)
        new = {f[2] for f in store.new_findings(second)}
        self.assertIn("exposed-git", new)
        self.assertEqual(store.new_findings(first), [])

    def test_exports(self):
        store = Store(":memory:")
        run = scan(SCOPE, DemoNetwork(), store, log=lambda *_: None)
        data = json.loads(report.render_json("t", store.assets(run), store.findings(run), []))
        self.assertTrue(data["assets"])
        self.assertIn("severity,host,check,evidence", report.render_csv(store.findings(run)))
        self.assertIn("Priority queue", report.render_markdown(
            "t", store.assets(run), store.findings(run), []))

    def test_dns_and_takeover_expanded(self):
        found = {f.check for f in checks.dns_checks(
            "example.com", {"MX": ["10 mail"], "TXT": ["v=spf1 +all"], "DMARC": [], "CAA": []})}
        self.assertLessEqual({"weak-spf", "missing-dmarc", "missing-caa"}, found)
        hit = list(checks.takeover("x.example.com", ["x.azurewebsites.net"],
                                   "404 Web Site not found", 0))
        self.assertEqual(hit[0].check, "subdomain-takeover")


class V3Tests(unittest.TestCase):
    def test_fuzz_finds_lfi_and_reflection(self):
        store = Store(":memory:")
        run = scan(SCOPE, DemoNetwork(), store, log=lambda *_: None, do_fuzz=True)
        names = {f[2] for f in store.findings(run)}
        self.assertIn("lfi", names)
        self.assertIn("xss-reflection", names)

    def test_soft404_and_wordlist(self):
        from atalaia import fuzz
        baseline = {"status": 200, "body": "not found atalaia-zz9"}
        same = {"status": 200, "body": "not found atalaia-zz9"}
        real = {"status": 200, "body": "x" * 500}
        self.assertTrue(fuzz.is_soft404(same, baseline))
        self.assertFalse(fuzz.is_soft404(real, baseline))
        paths = fuzz.prioritised_paths(["WordPress"], ["/custom"], 10)
        self.assertEqual(paths[0], "/wp-json/wp/v2/users")
        self.assertIn("/custom", paths)

    def test_takeover_confidence_and_versions(self):
        hit = list(checks.takeover("x.example.com", ["x.herokuapp.com"], "No such app", 0, 404))
        self.assertIn("confidence=critical", hit[0].evidence)
        cand = list(checks.takeover("x.example.com", ["x.herokuapp.com"], "other", 0, 404))
        self.assertEqual(cand[0].check, "takeover-candidate")
        tech = checks.fingerprint({"server": "nginx/1.24.0"}, "jquery-3.7.1.min.js")
        self.assertIn("nginx 1.24.0", tech)
        self.assertIn("jQuery 3.7.1", tech)

    def test_nuclei_import_scope_filtered(self):
        from atalaia import hooks
        rows = "\n".join([
            json.dumps({"template-id": "cve-x", "matched-at": "https://api.example.com/",
                        "info": {"name": "X", "severity": "high"}}),
            json.dumps({"template-id": "cve-y", "matched-at": "https://other.org/",
                        "info": {"name": "Y", "severity": "high"}}),
        ])
        found = hooks.parse_nuclei_jsonl(rows, SCOPE)
        self.assertEqual([f.host for f in found], ["api.example.com"])

    def test_score_matrix(self):
        env = [checks.Finding("a.example.com", "exposed-env", "high", "")]
        self.assertEqual(checks.score_asset("a.example.com", env, 200), 100)
        jenkins = checks.score_asset("ci.example.com", [], 200, ["Jenkins"])
        self.assertGreater(jenkins, checks.score_asset("ci.example.com", [], 200, []))
