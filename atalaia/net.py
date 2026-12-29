"""Rate-limited, read-only network access (stdlib only)."""
import datetime
import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
import urllib.parse
import urllib.request

from .scope import is_public_ip

COMMON_PREFIXES = (
    "www", "api", "app", "admin", "dev", "staging", "stage", "test", "beta",
    "portal", "auth", "sso", "vpn", "mail", "webmail", "ftp", "git", "gitlab",
    "jenkins", "grafana", "kibana", "jira", "confluence", "internal", "backup",
    "old", "new", "m", "mobile", "cdn", "static", "assets", "img", "docs",
    "support", "help", "status", "monitor", "db", "mysql", "redis", "search",
    "shop", "store", "blog", "forum", "wiki", "remote", "gateway", "proxy",
)


class RateLimiter:
    """Global, thread-safe: workers share one polite request budget."""

    def __init__(self, per_second, clock=time.monotonic, sleep=time.sleep):
        self.interval = 1.0 / per_second
        self.clock, self.sleep, self.next_at = clock, sleep, 0.0
        self._lock = threading.Lock()

    def wait(self):
        with self._lock:
            now = self.clock()
            if now < self.next_at:
                self.sleep(self.next_at - now)
                now = self.clock()
            self.next_at = max(now, self.next_at) + self.interval


def _get_json(url, headers):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


class Network:
    def __init__(self, scope):
        self.scope = scope
        self.limiter = RateLimiter(scope.rate_limit)

    def ct_subdomains(self, root):
        """Passive discovery through Certificate Transparency logs (crt.sh)."""
        query = urllib.parse.urlencode({"q": f"%.{root}", "output": "json"})
        self.limiter.wait()
        rows = _get_json(f"https://crt.sh/?{query}", {"User-Agent": self.scope.user_agent})
        return {name.strip().lower().removeprefix("*.")
                for row in rows for name in row.get("name_value", "").split("\n")}

    def _doh(self, name, rtype):
        query = urllib.parse.urlencode({"name": name, "type": rtype})
        self.limiter.wait()
        return _get_json(f"https://cloudflare-dns.com/dns-query?{query}",
                         {"Accept": "application/dns-json"})

    def resolve(self, host):
        """Return (cname_chain, ip_list, dns_status) via DNS-over-HTTPS (A + AAAA)."""
        cnames, ips, status = [], [], -1
        for rtype, code in (("A", 1), ("AAAA", 28)):
            data = self._doh(host, rtype)
            status = data.get("Status", -1)
            for answer in data.get("Answer", []):
                if answer["type"] == 5:
                    cname = answer["data"].rstrip(".").lower()
                    if cname not in cnames:
                        cnames.append(cname)
                elif answer["type"] == code:
                    ips.append(answer["data"])
        return cnames, ips, status

    def records(self, host):
        """MX/TXT/CAA for the host plus DMARC at _dmarc.<host> (email posture)."""
        out = {}
        for rtype, code in (("MX", 15), ("TXT", 16), ("CAA", 257)):
            data = self._doh(host, rtype)
            out[rtype] = [a["data"].strip('"') for a in data.get("Answer", []) if a["type"] == code]
        data = self._doh(f"_dmarc.{host}", "TXT")
        out["DMARC"] = [a["data"].strip('"') for a in data.get("Answer", []) if a["type"] == 16]
        return out

    def fetch(self, host, ip, verify=True, path="/"):
        """GET path over HTTPS. No redirects; connection pinned to a vetted public IP."""
        if not self.scope.allows(host):
            raise PermissionError(f"out of scope: {host}")
        if not is_public_ip(ip):
            raise PermissionError(f"refusing non-public address: {ip}")
        if not path.startswith("/") or ".." in path:
            raise PermissionError(f"refusing path: {path}")
        self.limiter.wait()
        context = ssl.create_default_context()
        if not verify:  # only to read the error page of hosts with a broken certificate
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        family = socket.AF_INET6 if ipaddress.ip_address(ip).version == 6 else socket.AF_INET
        conn = http.client.HTTPSConnection(host, timeout=10, context=context)
        try:
            raw = socket.socket(family, socket.SOCK_STREAM)
            raw.settimeout(10)
            raw.connect((ip, 443))
            conn.sock = context.wrap_socket(raw, server_hostname=host)
            tls = {}
            try:
                cert = conn.sock.getpeercert()
                expires = datetime.datetime.strptime(
                    cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
                tls = {"days_left": (expires - datetime.datetime.now(datetime.timezone.utc)).days,
                       "issuer": str(cert.get("issuer", ""))[:120]}
            except Exception:
                tls = {}
            conn.request("GET", path, headers={"User-Agent": self.scope.user_agent,
                                               "Accept": "text/html,*/*;q=0.8"})
            resp = conn.getresponse()
            headers, cookies = {}, []
            for key, value in resp.getheaders():
                if key.lower() == "set-cookie":
                    cookies.append(value)
                else:
                    headers[key.lower()] = value
            body = resp.read(262144).decode("utf-8", "replace")
            return {"status": resp.status, "headers": headers, "cookies": cookies,
                    "body": body, "tls": tls}
        finally:
            conn.close()
