"""Non-intrusive detections. Each finding is a lead to verify by hand, not a proven bug."""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    host: str
    check: str
    severity: str
    evidence: str


# CNAME suffix -> body marker shown when the third-party resource is unclaimed.
TAKEOVER = {
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "No such app",
    "s3.amazonaws.com": "NoSuchBucket",
    "surge.sh": "project not found",
    "azurewebsites.net": "404 Web Site not found",
    "cloudapp.net": "404 Web Site not found",
    "trafficmanager.net": "404 Web Site not found",
    "myshopify.com": "Sorry, this shop is currently unavailable",
    "fastly.net": "Fastly error: unknown domain",
    "pantheonsite.io": "404 error unknown site",
    "tumblr.com": "There's nothing here",
    "wordpress.com": "Do you want to register",
    "ghost.io": "The thing you were looking for is no longer here",
    "bitbucket.io": "Repository not found",
    "gitlab.io": "The page you're looking for could not be found",
    "netlify.app": "Not Found - Request ID",
    "vercel.app": "The deployment could not be found",
    "readthedocs.io": "unknown to Read the Docs",
    "zendesk.com": "Help Center Closed",
    "freshdesk.com": "There is no helpdesk here",
    "uservoice.com": "This UserVoice subdomain is currently available",
    "helpscoutdocs.com": "No settings were found for this company",
    "strikingly.com": "page not found",
    "webflow.io": "The page you are looking for doesn't exist",
}
HEADERS = {
    "strict-transport-security": ("missing-hsts", "info"),
    "content-security-policy": ("missing-csp", "info"),
    "x-content-type-options": ("missing-nosniff", "info"),
    "x-frame-options": ("missing-clickjacking", "low"),
    "referrer-policy": ("missing-referrer-policy", "info"),
}
# Opt-in sensitive-path probes: GET only, tiny list, marker must match (no soft-404 noise).
SENSITIVE_PATHS = {
    "/.git/HEAD": ("ref:", "high", "exposed-git"),
    "/.env": ("=", "high", "exposed-env"),
    "/.svn/entries": ("dir", "medium", "exposed-svn"),
    "/server-status": ("Apache Server Status", "medium", "server-status"),
    "/actuator/health": ('"status"', "low", "spring-actuator"),
    "/swagger-ui.html": ("swagger", "info", "swagger-ui"),
    "/.well-known/security.txt": ("Contact:", "info", "security-txt"),
}
INTERESTING = ("admin", "api", "dev", "staging", "stage", "test", "vpn", "jenkins",
               "grafana", "kibana", "gitlab", "jira", "internal", "backup", "old",
               "beta", "sandbox", "portal", "auth", "sso", "db", "mysql", "redis")
SEVERITY_WEIGHT = {"high": 40, "medium": 20, "low": 8, "info": 2}


def takeover(host, cnames, body, dns_status, status=None):
    """DNS-to-service correlation: CNAME + unclaimed marker (+404) = critical lead."""
    for cname in cnames:
        for suffix, marker in TAKEOVER.items():
            if cname == suffix or cname.endswith("." + suffix):
                if marker.lower() in (body or "").lower():
                    confidence = "critical" if status == 404 else "high"
                    yield Finding(host, "subdomain-takeover", "high",
                                  f"confidence={confidence}; CNAME {cname}; marker '{marker}'; HTTP {status}")
                    return
                if status == 404:
                    yield Finding(host, "takeover-candidate", "medium",
                                  f"CNAME {cname} to {suffix} but HTTP 404; verify if resource is unclaimed")
                    return
    if cnames and dns_status == 3:  # NXDOMAIN behind a CNAME
        yield Finding(host, "dangling-cname", "medium", f"CNAME {cnames[-1]} does not resolve")


def title_of(body):
    match = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.I | re.S)
    return re.sub(r"\s+", " ", match.group(1)).strip()[:120] if match else ""


def fingerprint(headers, body):
    """Cheap tech hints from headers/body — leads for manual review, not proof."""
    hay = " ".join(f"{k}: {v}" for k, v in headers.items()).lower()
    text = (body or "").lower()
    rules = [
        ("WordPress", "wp-content" in text or "wp-json" in text),
        ("Drupal", "drupal" in hay or "/sites/default/files" in text),
        ("Joomla", "joomla" in hay or "/media/jui/" in text),
        ("Laravel", "laravel_session" in hay),
        ("Django", "csrftoken" in hay),
        ("Rails", "x-runtime" in hay),
        ("Next.js", "_next/static" in text),
        ("Angular", "ng-version" in text),
        ("Vue", "__vue__" in text or "vue.js" in text),
        ("jQuery", "jquery" in text),
        ("Cloudflare", "cloudflare" in hay),
        ("nginx", "nginx" in hay),
        ("Apache", "apache" in hay),
        ("IIS", "microsoft-iis" in hay),
        ("PHP", ".php" in text or "php" in hay),
        ("ASP.NET", "asp.net" in hay or "__viewstate" in text),
        ("Jenkins", "jenkins" in hay or "jenkins" in text),
        ("Grafana", "grafana" in text),
        ("Swagger/OpenAPI", "swagger" in text or "openapi" in text),
        ("GraphQL", "graphql" in text),
    ]
    found = [name for name, hit in rules if hit]
    # deep fingerprint: attach versions when the target discloses them
    version_rules = [
        ("nginx", r"nginx/(\d+\.\d+\.\d+)"),
        ("Apache", r"apache/(\d+\.\d+\.\d+)"),
        ("PHP", r"php/(\d+\.\d+\.\d+)"),
        ("WordPress", r"wordpress\s+(\d+\.\d+(?:\.\d+)?)"),
        ("jQuery", r"jquery[-/]?(\d+\.\d+\.\d+)"),
        ("Next.js", r"next(?:\.js)?[/\s]+v?(\d+\.\d+\.\d+)"),
        ("Django", r"django[/\s]+(\d+\.\d+(?:\.\d+)?)"),
        ("Laravel", r"laravel[/\s]+v?(\d+\.\d+(?:\.\d+)?)"),
    ]
    for name, pattern in version_rules:
        match = re.search(pattern, hay + " " + text)
        if match:
            label = f"{name} {match.group(1)}"
            found = [label if item == name else item for item in found]
            if label not in found:
                found.append(label)
    return found


def http_checks(host, resp):
    headers = resp["headers"]
    body = resp.get("body", "")
    for name, (check, severity) in HEADERS.items():
        if name == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""):
            continue
        if name not in headers:
            yield Finding(host, check, severity, f"header {name} absent on /")
    acao = headers.get("access-control-allow-origin", "")
    creds = headers.get("access-control-allow-credentials", "").lower() == "true"
    if acao == "null" and creds:
        yield Finding(host, "cors-null-origin", "medium", "ACAO null with credentials")
    elif acao == "*" and creds:
        yield Finding(host, "cors-wildcard-credentials", "medium", "ACAO * with credentials")
    elif acao and acao != "*" and creds:
        yield Finding(host, "cors-credentialed-origin", "info",
                      f"credentialed CORS for {acao}; test reflection manually")
    for cookie in resp["cookies"]:
        name = cookie.split("=", 1)[0].strip()
        attrs = {}
        for part in cookie.split(";")[1:]:
            if "=" in part:
                k, v = part.split("=", 1)
                attrs[k.strip().lower()] = v.strip().lower()
            else:
                attrs[part.strip().lower()] = ""
        missing = [f for f in ("secure", "httponly") if f not in attrs]
        if "samesite" not in attrs:
            missing.append("samesite")
        if attrs.get("samesite") == "none" and "secure" not in attrs:
            yield Finding(host, "cookie-samesite-none-insecure", "low",
                          f"cookie {name} SameSite=None without Secure")
        if missing:  # the cookie value is never stored
            yield Finding(host, "cookie-flags", "low", f"cookie {name} lacks {', '.join(missing)}")
    for header in ("server", "x-powered-by", "x-aspnet-version"):
        value = headers.get(header, "")
        if value and any(ch.isdigit() for ch in value):
            yield Finding(host, "version-disclosure", "info", f"{header}: {value}")
    location = headers.get("location", "")
    if resp.get("status") in (301, 302, 307, 308) and location:
        yield Finding(host, "redirect", "info", f"{resp['status']} -> {location[:160]} (not followed)")
    if re.search(r"(index of /|parent directory)", body, re.I):
        yield Finding(host, "directory-listing", "medium", "directory listing markers in body")
    if re.search(r"(stack trace|traceback \(most recent call last\)|fatal error:)", body, re.I):
        yield Finding(host, "error-disclosure", "low", "stack-trace markers in body")
    tls = resp.get("tls") or {}
    days = tls.get("days_left")
    if isinstance(days, int):
        if days < 0:
            yield Finding(host, "tls-expired", "medium", f"certificate expired {-days} day(s) ago")
        elif days <= 30:
            yield Finding(host, "tls-expiring", "low", f"certificate expires in {days} day(s)")


def dns_checks(host, records):
    """Email-auth posture (records: type -> [values], DMARC keyed separately)."""
    txt = " ".join(records.get("TXT", [])).lower()
    dmarc = " ".join(records.get("DMARC", [])).lower()
    if records.get("MX") and "v=spf1" not in txt:
        yield Finding(host, "missing-spf", "low", "MX present but no SPF record")
    if "v=spf1" in txt and ("+all" in txt or "?all" in txt):
        yield Finding(host, "weak-spf", "medium", "SPF ends with +all/?all")
    if not dmarc:
        yield Finding(host, "missing-dmarc", "low", "no DMARC record at _dmarc")
    elif "p=none" in dmarc:
        yield Finding(host, "dmarc-monitor-only", "info", "DMARC p=none (monitor only)")
    if not records.get("CAA"):
        yield Finding(host, "missing-caa", "info", "no CAA record restricting certificate issuers")


def path_finding(host, path, resp):
    marker, severity, check = SENSITIVE_PATHS[path]
    if resp and resp.get("status") == 200 and marker.lower() in resp.get("body", "").lower():
        return Finding(host, check, severity, f"GET {path} -> 200 with expected marker")
    return None


CHECK_WEIGHT = {
    "exposed-env": 100, "lfi": 95, "subdomain-takeover": 90, "exposed-git": 80,
    "takeover-candidate": 70, "xss-reflection": 65, "sqli-error": 65,
    "dangling-cname": 60, "open-redirect": 50, "directory-listing": 40,
    "cors-null-origin": 35, "cors-wildcard-credentials": 35, "exposed-svn": 45,
    "server-status": 40, "invalid-tls": 25, "tls-expired": 30,
}
CRITICAL_TECH = ("Jenkins", "Grafana", "Kibana", "GitLab")


def score_asset(host, findings, status, tech=()):
    """Risk matrix: strongest finding dominates; the rest adds a little."""
    if findings:
        weights = sorted((CHECK_WEIGHT.get(f.check, SEVERITY_WEIGHT.get(f.severity, 0))
                          for f in findings), reverse=True)
        score = weights[0] + min(15, sum(weights[1:]) // 8)
    else:
        score = 0
    labels = host.split(".")
    score += 8 * sum(1 for word in INTERESTING if word in labels)
    if any(any(crit in item for crit in CRITICAL_TECH) for item in tech):
        score += 10
    if status and status < 400:
        score += 5
    return min(score, 100)
