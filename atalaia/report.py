"""Self-contained HTML dashboard + JSON/CSV/Markdown exports. External data is escaped."""
import csv
import io
import json
from collections import Counter
from html import escape

COLORS = {"high": "#ff5c6c", "medium": "#ffab40", "low": "#ffd740", "info": "#64b5f6"}


def _table(headers, rows):
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{escape(str(c if c not in (None, '') else '-'))}</td>" for c in row) + "</tr>"
        for row in rows)
    return f"<div class=w><table><tr>{head}</tr>{body}</table></div>"


def _asset_row(asset):
    # v2 assets: host, ip, cname, status, title, tech, score (tolerate shorter rows)
    row = list(asset) + [""] * (7 - len(asset))
    host, ip, cname, status, title, tech, score = row[:7]
    return [score, host, status, title, tech, ip, cname]


def render(program, assets, findings, new_hosts, new_findings=(), resolved=()):
    count = Counter(f[0] for f in findings)
    peak = max(count.values(), default=1)
    cards = "".join(
        f"<div class=c><b>{value}</b>{label}</div>"
        for label, value in (("assets", len(assets)), ("new hosts", len(new_hosts)),
                             ("findings", len(findings)), ("new findings", len(new_findings))))
    bars = "".join(
        f"<p><span>{s}</span><i style='width:{count[s] / peak * 60}%;background:{c}'></i> {count[s]}</p>"
        for s, c in COLORS.items())
    diff = ""
    if new_findings:
        diff += f"<h2>New findings since earlier runs</h2>{_table(['severity','host','check','evidence'], new_findings)}"
    if resolved:
        diff += f"<h2>Resolved since earlier runs</h2>{_table(['severity','host','check','evidence'], resolved)}"
    return f"""<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Atalaia - {escape(program)}</title>
<style>body{{background:#0b0f17;color:#e6edf3;font:15px system-ui;max-width:1100px;margin:auto;padding:24px}}
.c{{display:inline-block;background:#151c2a;border-radius:10px;padding:14px 26px;margin:0 8px 8px 0}}b{{display:block;font-size:30px}}
span{{display:inline-block;width:70px}}i{{display:inline-block;height:12px;border-radius:4px}}.w{{overflow-x:auto}}
table{{width:100%;border-collapse:collapse}}td,th{{text-align:left;padding:8px;border-bottom:1px solid #263047}}</style>
<h1>Atalaia &middot; {escape(program)}</h1>{cards}<h2>Severity</h2>{bars}
<h2>New hosts since earlier runs</h2>{_table(["host"], [[h] for h in new_hosts])}{diff}
<h2>Leads (verify manually)</h2>{_table(["severity", "host", "check", "evidence"], findings)}
<h2>Assets by priority score</h2>{_table(["score", "host", "status", "title", "tech", "ip", "cname"],
                                          [_asset_row(a) for a in assets])}</html>"""


def render_json(program, assets, findings, new_hosts, new_findings=(), resolved=()):
    def finding_rows(rows):
        return [{"severity": s, "host": h, "check": c, "evidence": e} for s, h, c, e in rows]
    return json.dumps({
        "program": program,
        "new_hosts": list(new_hosts),
        "assets": [{"host": a[0], "ip": a[1], "cname": a[2], "status": a[3],
                    "title": a[4] if len(a) > 4 else "", "tech": a[5] if len(a) > 5 else "",
                    "score": a[6] if len(a) > 6 else 0} for a in assets],
        "findings": finding_rows(findings),
        "new_findings": finding_rows(new_findings),
        "resolved_findings": finding_rows(resolved),
    }, indent=2, ensure_ascii=False)


def render_csv(findings):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["severity", "host", "check", "evidence"])
    writer.writerows(findings)
    return out.getvalue()


def render_markdown(program, assets, findings, new_hosts, new_findings=(), resolved=()):
    lines = [f"# Atalaia — {program}", "",
             f"- Assets: {len(assets)} · New hosts: {len(new_hosts)} · Findings: {len(findings)}",
             "", "## Priority queue (score)", ""]
    for asset in assets[:20]:
        row = _asset_row(asset)
        lines.append(f"- [{row[0]}] {row[1]} ({row[2] or '-'}) {row[3]} {row[4]}".rstrip())
    lines += ["", "## Leads (verify manually)", ""]
    for severity, host, check, evidence in findings:
        lines.append(f"- **{severity}** `{host}` {check} — {evidence}")
    if new_hosts:
        lines += ["", "## New hosts", ""] + [f"- {h}" for h in new_hosts]
    if new_findings:
        lines += ["", "## New findings", ""] + \
                 [f"- **{s}** `{h}` {c}" for s, h, c, _ in new_findings]
    if resolved:
        lines += ["", "## Resolved", ""] + [f"- `{h}` {c}" for _, h, c, _ in resolved]
    return "\n".join(lines) + "\n"
