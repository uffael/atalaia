"""Scope enforcement: nothing is touched unless it is explicitly authorised."""
import fnmatch
import ipaddress
import json
import re
from dataclasses import dataclass

HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


@dataclass(frozen=True)
class Scope:
    program: str
    include: tuple
    exclude: tuple = ()
    rate_limit: float = 2.0
    user_agent: str = "Atalaia/1.0 (authorised bug bounty research)"

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        include = tuple(p.lower().rstrip(".") for p in raw["include"])
        if not include:
            raise ValueError("scope 'include' is empty")
        for pattern in include:
            base = pattern[2:] if pattern.startswith("*.") else pattern
            if not HOST_RE.match(base):
                raise ValueError(f"invalid or overly broad scope pattern: {pattern}")
        rate = float(raw.get("rate_limit", 2.0))
        if not 0 < rate <= 10:
            raise ValueError("rate_limit must be above 0 and at most 10 requests/second")
        return cls(
            program=raw["program"],
            include=include,
            exclude=tuple(p.lower().rstrip(".") for p in raw.get("exclude", [])),
            rate_limit=rate,
            user_agent=raw.get("user_agent", cls.user_agent),
        )

    def allows(self, host):
        host = host.lower().rstrip(".")
        if not HOST_RE.match(host):
            return False
        # Exclusions always win.
        if any(fnmatch.fnmatchcase(host, p) for p in self.exclude):
            return False
        return any(fnmatch.fnmatchcase(host, p) for p in self.include)

    def roots(self):
        return sorted({p[2:] if p.startswith("*.") else p for p in self.include})


def is_public_ip(value):
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False
