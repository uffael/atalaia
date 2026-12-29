import argparse
import http.client
import json
import os
import ssl
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import checks, fuzz, hooks, report
from .demo import DemoNetwork
from .net import COMMON_PREFIXES, Network
from .scope import Scope, is_public_ip
from .store import Store

ERRORS = (OSError, ValueError, http.client.HTTPException)


def probe(net, host, ip, path="/"):
    """Return (response, extra_findings)."""
    try:
        return net.fetch(host, ip, path=path), []
    except ssl.SSLCertVerificationError as exc:
        finding = checks.Finding(host, "invalid-tls", "info", exc.verify_message)
        try:
            return net.fetch(host, ip, verify=False, path=path), [finding]
        except ERRORS:
            return None, [finding]
    except ERRORS:
        return None, []


def process_host(scope, net, host, roots, probe_paths=False, do_fuzz=False,
                 external_paths=(), paths_limit=100, callback_url=None):
    """Collect one asset + its findings. Pure collection; storage stays on the main thread."""
    findings, logs = [], []
    try:
        cnames, ips, dns_status = net.resolve(host)
    except ERRORS as exc:
        return None, findings, [f"[!] {host}: DNS error: {exc}"]
    status, body, title, tech = None, "", "", []
    ip = next((i for i in ips if is_public_ip(i)), None)
    if ip:
        resp, extra = probe(net, host, ip)
        findings += extra
        if resp:
            status, body = resp["status"], resp["body"]
            title = checks.title_of(body)
            tech = checks.fingerprint(resp["headers"], body)
            findings += checks.http_checks(host, resp)
            if probe_paths or do_fuzz:
                baseline, _ = probe(net, host, ip, path="/atalaia-nonexistent-zz9")
            if probe_paths:
                wanted = list(checks.SENSITIVE_PATHS) + [
                    pth for pth in fuzz.prioritised_paths(tech, external_paths, paths_limit)
                    if pth not in checks.SENSITIVE_PATHS]
                for path in wanted[:paths_limit + len(checks.SENSITIVE_PATHS)]:
                    path_resp, _ = probe(net, host, ip, path=path)
                    if path in checks.SENSITIVE_PATHS:
                        found = checks.path_finding(host, path, path_resp)
                        if found:
                            findings.append(found)
                    elif path_resp and path_resp["status"] == 200 \
                            and not fuzz.is_soft404(path_resp, baseline):
                        severity = "low" if any(k in path for k in
                                                ("admin", "config", "backup", "debug", "log")) else "info"
                        findings.append(checks.Finding(
                            host, "exposed-path", severity, f"GET {path} -> 200 (not soft-404)"))
            if do_fuzz:
                params = fuzz.extract_params(body)
                for probe_path, kind, marker in fuzz.build_probes(params, callback_url)[:30]:
                    fuzz_resp, _ = probe(net, host, ip, path=probe_path)
                    found = fuzz.evaluate_probe(host, probe_path, kind, marker, fuzz_resp)
                    if found:
                        findings.append(found)
    findings += checks.takeover(host, cnames, body, dns_status, status)
    if host in roots and hasattr(net, "records"):
        try:
            findings += checks.dns_checks(host, net.records(host))
        except ERRORS as exc:
            logs.append(f"[!] {host}: DNS records error: {exc}")
    score = checks.score_asset(host, findings, status, tech)
    asset = (host, ", ".join(ips), ", ".join(cnames), status, title, ", ".join(tech), score)
    logs.append(f"[+] {host} {status or '-'} score={score}")
    return asset, findings, logs


def scan(scope, net, store, limit=200, log=print, extra_hosts=(), wordlist=False,
         probe_paths=False, workers=4, do_fuzz=False, external_paths=(),
         paths_limit=100, callback_url=None, use_subfinder=False):
    run = store.new_run(scope.program)
    roots = scope.roots()
    hosts = set(roots) | {h.strip().lower().rstrip(".") for h in extra_hosts if h.strip()}
    for root in roots:
        try:
            hosts |= net.ct_subdomains(root)
        except ERRORS as exc:
            log(f"[!] discovery failed for {root}: {exc}")
        if wordlist:  # opt-in: common prefixes, still scope-filtered and rate-limited
            hosts |= {f"{prefix}.{root}" for prefix in COMMON_PREFIXES}
        if use_subfinder:
            try:
                hosts |= hooks.run_subfinder(root)
            except Exception as exc:
                log(f"[!] subfinder failed for {root}: {exc}")
    targets = sorted(h for h in hosts if scope.allows(h))
    if len(targets) > limit:
        log(f"[!] {len(targets)} hosts in scope; scanning the first {limit} (--limit)")
        targets = targets[:limit]
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        results = pool.map(lambda h: process_host(scope, net, h, roots, probe_paths, do_fuzz,
                                                  external_paths, paths_limit, callback_url), targets)
        for asset, findings, logs in results:
            for line in logs:
                log(line)
            if asset:
                store.add_asset(run, *asset)
            for finding in findings:
                store.add_finding(run, finding)
    return run


def send_webhook(url, program, new_hosts, new_findings):
    """Discord/Slack-compatible alert; only called when something is new."""
    if not url.startswith("https://"):
        raise ValueError("webhook must be https")
    lines = [f"Atalaia [{program}]: {len(new_hosts)} new host(s), "
             f"{len(new_findings)} new finding(s)"]
    lines += [f"host: {h}" for h in new_hosts[:10]]
    lines += [f"{s} {h} {c}" for s, h, c, _ in new_findings[:10]]
    text = "\n".join(lines)
    req = urllib.request.Request(url, data=json.dumps(
        {"content": text, "text": text}).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status


def run_once(scope, args, store, extra, external_paths):
    run = scan(scope, DemoNetwork() if args.demo else Network(scope), store, args.limit,
               extra_hosts=extra, wordlist=args.wordlist, probe_paths=args.paths,
               workers=args.workers, do_fuzz=args.fuzz, external_paths=external_paths,
               paths_limit=args.paths_limit, callback_url=args.callback,
               use_subfinder=args.subfinder)
    if args.targets_out:
        targets = [f"https://{a[0]}" for a in store.assets(run) if a[3]]
        Path(args.targets_out).write_text("\n".join(targets) + "\n", encoding="utf-8")
        print(f"Targets (httpx/nuclei input): {args.targets_out}")
    if args.nuclei_results:
        for finding in hooks.parse_nuclei_jsonl(
                Path(args.nuclei_results).read_text(encoding="utf-8"), scope):
            store.add_finding(run, finding)
    if args.nuclei and args.targets_out:
        for finding in hooks.run_nuclei(args.targets_out, scope):
            store.add_finding(run, finding)
    assets, findings = store.assets(run), store.findings(run)
    new_hosts = store.new_hosts(run)
    new_findings, resolved = store.new_findings(run), store.resolved_findings(run)
    Path(args.out).write_text(
        report.render(scope.program, assets, findings, new_hosts, new_findings, resolved),
        encoding="utf-8")
    print(f"Report: {args.out}")
    if args.json:
        Path(args.json).write_text(report.render_json(
            scope.program, assets, findings, new_hosts, new_findings, resolved), encoding="utf-8")
        print(f"JSON: {args.json}")
    if args.csv:
        Path(args.csv).write_text(report.render_csv(findings), encoding="utf-8")
        print(f"CSV: {args.csv}")
    if args.md:
        Path(args.md).write_text(report.render_markdown(
            scope.program, assets, findings, new_hosts, new_findings, resolved), encoding="utf-8")
        print(f"Markdown: {args.md}")
    if new_hosts or new_findings:
        print(f"New since earlier runs: {len(new_hosts)} host(s), {len(new_findings)} finding(s)")
        webhook = args.webhook or os.environ.get("ATALAIA_WEBHOOK")
        if webhook:
            send_webhook(webhook, scope.program, new_hosts, new_findings)
            print("Webhook alert sent")
    return run


def main(argv=None):
    parser = argparse.ArgumentParser(prog="atalaia", description="Scope-safe attack surface monitor")
    parser.add_argument("scope", help="scope JSON file")
    parser.add_argument("--db", default="atalaia.db")
    parser.add_argument("--out", default="report.html")
    parser.add_argument("--json", help="also write JSON export to this path")
    parser.add_argument("--csv", help="also write findings CSV to this path")
    parser.add_argument("--md", help="also write Markdown summary to this path")
    parser.add_argument("--hosts", help="file with extra hostnames, one per line (e.g. subfinder output)")
    parser.add_argument("--wordlist", action="store_true",
                        help="also try common subdomain prefixes (DNS only, rate-limited)")
    parser.add_argument("--paths", action="store_true",
                        help="probe sensitive + tech-prioritised paths (GET only, soft-404 aware)")
    parser.add_argument("--paths-file", help="external path wordlist (SecLists/Assetnote style)")
    parser.add_argument("--paths-limit", type=int, default=100, help="max wordlist paths per host")
    parser.add_argument("--fuzz", action="store_true",
                        help="benign parameter probes (reflection/LFI/SQLi/redirect) on authorised scope")
    parser.add_argument("--callback", help="your own callback URL for SSRF probes (requires --fuzz)")
    parser.add_argument("--subfinder", action="store_true", help="also enumerate with subfinder if installed")
    parser.add_argument("--targets-out", help="write live https targets here (httpx/nuclei input)")
    parser.add_argument("--nuclei", action="store_true", help="run nuclei on --targets-out if installed")
    parser.add_argument("--nuclei-results", help="import nuclei JSONL results as findings")
    parser.add_argument("--watch-hours", type=float, default=0,
                        help="repeat the scan every N hours (continuous monitoring)")
    parser.add_argument("--watch-runs", type=int, default=0, help="stop after N watch runs (0 = forever)")
    parser.add_argument("--webhook", help="Discord/Slack webhook for new hosts/findings (or ATALAIA_WEBHOOK)")
    parser.add_argument("--workers", type=int, default=4,
                        help="parallel workers; the global rate limit still applies")
    parser.add_argument("--limit", type=int, default=200)
    parser.add_argument("--demo", action="store_true", help="offline run with fictitious data")
    parser.add_argument("--i-am-authorized", action="store_true",
                        help="confirm the program's rules allow automated testing of this scope")
    args = parser.parse_args(argv)
    if not (args.demo or args.i_am_authorized):
        parser.error("live scans require --i-am-authorized")
    if args.callback and not args.fuzz:
        parser.error("--callback requires --fuzz")
    scope = Scope.load(args.scope)
    extra = Path(args.hosts).read_text(encoding="utf-8").splitlines() if args.hosts else ()
    external_paths = fuzz.load_wordlist(args.paths_file, args.paths_limit) if args.paths_file else ()
    store = Store(args.db)
    runs = 0
    while True:
        run_once(scope, args, store, extra, external_paths)
        runs += 1
        if not args.watch_hours or (args.watch_runs and runs >= args.watch_runs):
            break
        print(f"Watch: next run in {args.watch_hours}h (Ctrl+C to stop)")
        time.sleep(args.watch_hours * 3600)


if __name__ == "__main__":
    main()
