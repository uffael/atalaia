"""Opt-in, scope-guarded parameter fuzzing with benign canaries.

Only runs with --fuzz on an authorised scope. Payloads are detection probes,
not exploitation: a unique reflection canary, an LFI read marker, a quote for
SQL error disclosure, an open-redirect check, and SSRF only toward a callback
URL the operator owns (never internal/metadata addresses).
"""
import hashlib
import re
import secrets
import urllib.parse

from .checks import Finding

FILE_PARAMS = {"file", "path", "page", "template", "include", "lang", "doc", "download", "read"}
URL_PARAMS = {"url", "uri", "link", "src", "source", "fetch", "proxy", "callback", "webhook", "image"}
REDIRECT_PARAMS = {"redirect", "next", "return", "returnurl", "continue", "dest", "destination", "goto"}
ID_PARAMS = {"id", "user", "userid", "account", "order", "item", "product", "cat", "category"}
TEXT_PARAMS = {"q", "query", "search", "keyword", "name", "title", "comment", "input", "term"}
SQL_ERRORS = ("sql syntax", "mysql_fetch", "ora-0", "postgresql query failed",
              "sqlite3.operationalerror", "unclosed quotation mark", "syntax error at or near")

TECH_PATHS = {
    "WordPress": ["/wp-json/wp/v2/users", "/wp-admin/", "/wp-login.php", "/xmlrpc.php",
                  "/wp-config.php.bak", "/wp-content/debug.log"],
    "Next.js": ["/_next/static/", "/api/", "/.next/BUILD_ID"],
    "Laravel": ["/.env", "/storage/logs/laravel.log", "/telescope", "/horizon"],
    "Django": ["/admin/", "/static/admin/", "/api/docs/"],
    "Rails": ["/rails/info/routes", "/sidekiq", "/admin/"],
    "Jenkins": ["/login", "/script", "/manage", "/asynchPeople/"],
    "Grafana": ["/login", "/api/health", "/api/datasources"],
    "Swagger/OpenAPI": ["/swagger-ui.html", "/v2/api-docs", "/openapi.json", "/api/docs"],
    "GraphQL": ["/graphql", "/graphiql", "/api/graphql"],
    "PHP": ["/phpinfo.php", "/info.php", "/config.php.bak"],
    "ASP.NET": ["/web.config", "/elmah.axd", "/trace.axd"],
}
GENERIC_PATHS = ["/admin", "/admin/", "/login", "/api/", "/api/docs", "/backup.zip",
                 "/backup.sql", "/config.json", "/.DS_Store", "/robots.txt", "/sitemap.xml"]


def extract_params(body):
    """Parameter names seen in links/forms on the homepage."""
    params = set()
    for url in re.findall(r"""(?:href|action|src)\s*=\s*["']([^"']+)["']""", body or "", re.I):
        query = urllib.parse.urlparse(url).query
        params.update(k.lower() for k, _ in urllib.parse.parse_qsl(query))
    params.update(m.lower() for m in re.findall(
        r"""<input[^>]+name\s*=\s*["']([\w-]+)["']""", body or "", re.I))
    return sorted(params)


def signature(resp):
    body = re.sub(r"atalaia-[a-z0-9]+", "atalaia-X", resp.get("body", ""))
    return (resp.get("status"), len(body), hashlib.sha256(body.encode()).hexdigest())


def is_soft404(resp, baseline):
    """True when a 200 looks like the site's catch-all error page."""
    if not resp or not baseline or resp.get("status") != 200:
        return False
    sig, base = signature(resp), signature(baseline)
    if sig[2] == base[2]:
        return True
    # same template, slightly different length (path echoed back)
    return base[0] == 200 and abs(sig[1] - base[1]) <= 64 and sig[1] > 0


def load_wordlist(path, limit=100):
    """External path wordlist (SecLists/Assetnote style), sanitised and capped."""
    out = []
    for line in open(path, encoding="utf-8", errors="replace"):
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        if not entry.startswith("/"):
            entry = "/" + entry
        if ".." in entry or " " in entry or len(entry) > 200:
            continue
        if entry not in out:
            out.append(entry)
        if len(out) >= limit:
            break
    return out


def prioritised_paths(tech, external=(), limit=100):
    paths = []
    for name in tech:
        paths += TECH_PATHS.get(name, [])
    paths += list(external) + GENERIC_PATHS
    seen, out = set(), []
    for path in paths:
        if path not in seen:
            seen.add(path)
            out.append(path)
    return out[:limit]


def build_probes(params, callback_url=None, canary=None):
    """(path, kind, marker) probes for the parameters found. Capped by caller."""
    canary = canary or secrets.token_hex(4)
    probes = []
    for param in params:
        q = urllib.parse.quote
        if param in TEXT_PARAMS or param in ID_PARAMS:
            marker = f"at{canary}<x>"
            probes.append((f"/?{param}={q(marker)}", "xss-reflection", marker))
        if param in ID_PARAMS:
            probes.append((f"/?{param}=1'", "sqli-error", ""))
        if param in FILE_PARAMS:
            probes.append((f"/?{param}={q('../../../../etc/passwd')}", "lfi", "root:"))
            probes.append((f"/?{param}={q('....//....//....//etc/passwd')}", "lfi", "root:"))
        if param in REDIRECT_PARAMS:
            probes.append((f"/?{param}={q('//example.com/atalaia')}", "open-redirect", ""))
        if param in URL_PARAMS and callback_url:
            token = f"atalaia-{canary}"
            sep = "&" if "?" in callback_url else "?"
            probes.append((f"/?{param}={q(callback_url + sep + 'at=' + token)}",
                           "ssrf-probe", token))
    return probes


def evaluate_probe(host, param_path, kind, marker, resp):
    if not resp:
        return None
    body = resp.get("body", "")
    if kind == "xss-reflection" and marker in body:
        return Finding(host, "xss-reflection", "medium",
                       f"canary reflected unescaped via {param_path.split('=')[0]}=; verify context manually")
    if kind == "lfi" and re.search(r"root:.*:0:0:", body):
        return Finding(host, "lfi", "high", f"/etc/passwd marker via {param_path.split('=')[0]}=")
    if kind == "sqli-error" and any(err in body.lower() for err in SQL_ERRORS):
        return Finding(host, "sqli-error", "medium",
                       f"SQL error disclosed via {param_path.split('=')[0]}='")
    if kind == "open-redirect":
        location = resp.get("headers", {}).get("location", "")
        if urllib.parse.urlparse(location).netloc == "example.com":
            return Finding(host, "open-redirect", "medium",
                           f"redirects to external host via {param_path.split('=')[0]}=")
    if kind == "ssrf-probe":
        return Finding(host, "ssrf-probe-sent", "info",
                       f"callback probe sent via {param_path.split('=')[0]}=; check your callback logs for {marker}")
    return None
