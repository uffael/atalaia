"""Optional chaining with external recon tools. Everything is scope-filtered
before use, and nothing runs unless the operator asks for it."""
import json
import shutil
import subprocess
import urllib.parse

from .checks import Finding


def run_subfinder(root, timeout=300):
    """Passive subdomain enumeration via subfinder, if installed."""
    if not shutil.which("subfinder"):
        raise RuntimeError("subfinder not found in PATH")
    proc = subprocess.run(["subfinder", "-d", root, "-silent"],
                          capture_output=True, text=True, timeout=timeout, check=False)
    return {line.strip().lower() for line in proc.stdout.splitlines() if line.strip()}


def parse_nuclei_jsonl(text, scope):
    """Import nuclei JSONL results as findings; out-of-scope hosts are dropped."""
    findings = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        host = urllib.parse.urlparse(row.get("matched-at", "")).hostname or row.get("host", "")
        host = host.lower().rstrip(".")
        if not host or not scope.allows(host):
            continue
        info = row.get("info", {})
        severity = str(info.get("severity", "info")).lower()
        if severity not in ("high", "medium", "low", "info"):
            severity = "info"
        findings.append(Finding(host, f"nuclei:{row.get('template-id', 'unknown')}",
                                severity, str(info.get("name", ""))[:160]))
    return findings


def run_nuclei(targets_file, scope, timeout=1800):
    """Run nuclei against the in-scope targets file, rate-limited to the scope budget."""
    if not shutil.which("nuclei"):
        raise RuntimeError("nuclei not found in PATH")
    proc = subprocess.run(
        ["nuclei", "-l", str(targets_file), "-jsonl", "-silent",
         "-severity", "medium,high,critical",
         "-rate-limit", str(max(1, int(scope.rate_limit)))],
        capture_output=True, text=True, timeout=timeout, check=False)
    return parse_nuclei_jsonl(proc.stdout, scope)
