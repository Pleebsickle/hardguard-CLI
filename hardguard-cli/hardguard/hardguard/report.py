"""JSON and Markdown report generation."""
import json
import platform
import socket
import time
from collections import Counter

from . import __version__
from .models import compute_score


def _os_name(ctx):
    data = ctx.read("/etc/os-release") or ""
    for line in data.splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip('"')
    return platform.system()


def build(ctx, results):
    counts = Counter(r.status for r in results)
    return {
        "tool": "HardGuard-CLI", "version": __version__,
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "host": socket.gethostname(), "os": _os_name(ctx), "root": str(ctx.root),
        "score": compute_score(results),
        "summary": {s: counts.get(s, 0) for s in ("PASS", "FAIL", "WARN", "SKIP")},
        "results": [r.to_dict() for r in results],
    }


def to_json(report):
    return json.dumps(report, indent=2)


def to_markdown(report):
    s = report["summary"]
    lines = [
        f"# HardGuard Audit Report", "",
        f"- **Host:** {report['host']} ({report['os']})",
        f"- **Generated:** {report['generated']}",
        f"- **Tool version:** {report['version']}",
        f"- **Security score:** **{report['score']} / 100**", "",
        "| PASS | FAIL | WARN | SKIP |", "|---|---|---|---|",
        f"| {s['PASS']} | {s['FAIL']} | {s['WARN']} | {s['SKIP']} |", "",
        "## Findings", "",
        "| Status | ID | Severity | Check | Detail |", "|---|---|---|---|---|",
    ]
    for r in report["results"]:
        lines.append(f"| {r['status']} | {r['id']} | {r['severity']} | {r['title']} | {r['detail']} |")
    todo = [r for r in report["results"] if r["status"] in ("FAIL", "WARN")]
    if todo:
        lines += ["", "## Recommended remediation", ""]
        for r in todo:
            auto = " *(auto-fix available: `hardguard fix`)*" if r["fixable"] else ""
            lines.append(f"- **{r['id']}** {r['title']}: {r['advice']}{auto}")
    return "\n".join(lines) + "\n"
