"""Offline fake network with fictitious data: try the tool without touching anyone."""

HOSTS = {
    "example.com": ([], ["93.184.215.14"], 0),
    "api.example.com": ([], ["93.184.215.15"], 0),
    "admin.example.com": ([], ["93.184.215.17"], 0),
    "blog.example.com": (["oldblog.github.io"], ["185.199.108.153"], 0),
    "legacy.example.com": (["gone.herokuapp.com"], [], 3),
    "internal.example.com": ([], ["10.0.0.5"], 0),
    "status.example.com": ([], ["93.184.215.16"], 0),  # excluded in scope
}
RECORDS = {"MX": ["10 mail.example.com"], "TXT": ["v=spf1 -all"], "CAA": [], "DMARC": []}
PATHS = {("admin.example.com", "/.git/HEAD"): "ref: refs/heads/main"}


class DemoNetwork:
    def ct_subdomains(self, root):
        return set(HOSTS) | {"evil-example.com"}

    def resolve(self, host):
        return HOSTS.get(host, ([], [], 3))

    def records(self, host):
        return RECORDS

    def fetch(self, host, ip, verify=True, path="/"):
        cookies, body = [], "<title>Example</title> ok"
        headers = {"server": "nginx/1.18.0"}
        if "file=" in path and "passwd" in path:
            return {"status": 200, "headers": headers, "cookies": [],
                    "body": "root:x:0:0:root:/root:/bin/bash", "tls": {"days_left": 90}}
        if "q=at" in path:
            import urllib.parse as _u
            reflected = _u.unquote(path.split("q=", 1)[1].split("&")[0])
            return {"status": 200, "headers": headers, "cookies": [],
                    "body": f"<title>Search</title> results for {reflected}", "tls": {"days_left": 90}}
        if path != "/":
            if (host, path) in PATHS:
                return {"status": 200, "headers": headers, "cookies": [],
                        "body": PATHS[(host, path)], "tls": {"days_left": 90}}
            return {"status": 404, "headers": headers, "cookies": [], "body": "not found",
                    "tls": {"days_left": 90}}
        if host == "blog.example.com":
            body = "There isn't a GitHub Pages site here."
        if host == "api.example.com":
            cookies = ["session=demo; Path=/"]
            headers["access-control-allow-origin"] = "null"
            headers["access-control-allow-credentials"] = "true"
            body = '<title>API</title> swagger graphql <a href="/?file=home&q=test&id=1&next=/home">x</a>'
        if host == "admin.example.com":
            body = "<title>Admin Login</title> wp-content"
        return {"status": 200, "headers": headers, "cookies": cookies, "body": body,
                "tls": {"days_left": 12 if host == "api.example.com" else 90}}
