"""Command line interface: audit | fix | rollback."""
import argparse
import os
import sys
import time
from pathlib import Path

from . import __version__, report as rpt
from .checks import run_all
from .context import Context
from .models import compute_score
from .remediate import FIXES, Backup, list_backups, rollback

COLORS = {"PASS": "32", "FAIL": "31", "WARN": "33", "SKIP": "90"}


def paint(text, status):
    if sys.stdout.isatty():
        return f"\033[{COLORS.get(status, '0')}m{text}\033[0m"
    return text


def audit_results(ctx):
    results = run_all(ctx)
    for r in results:
        r.fixable = r.id in FIXES
    return results


def print_results(results):
    for r in results:
        print(f"{paint(f'[{r.status}]'.ljust(7), r.status)} {r.id:<9} {r.title}")
        if r.detail:
            print(f"{'':<18}{r.detail}")
    print(f"\nSecurity score: {compute_score(results)} / 100")


def cmd_audit(args):
    ctx = Context(args.root, args.backup_dir)
    results = audit_results(ctx)
    print(f"HardGuard-CLI {__version__} - auditing {ctx.root}\n")
    print_results(results)
    report = rpt.build(ctx, results)
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"hardguard-{report['host']}-{time.strftime('%Y%m%d-%H%M%S')}"
    for fmt in args.format:
        path = out / f"{stem}.{'json' if fmt == 'json' else 'md'}"
        path.write_text(rpt.to_json(report) if fmt == "json" else rpt.to_markdown(report))
        print(f"Report written: {path}")
    if args.strict and any(r.status == "FAIL" and r.severity == "high" for r in results):
        return 1
    return 0


def cmd_fix(args):
    ctx = Context(args.root, args.backup_dir)
    before = audit_results(ctx)
    todo = [r for r in before if r.status in ("FAIL", "WARN") and r.id in FIXES]
    if args.only:
        todo = [r for r in todo if r.id in args.only]
    if not todo:
        print("Nothing to fix.")
        return 0
    if not args.apply:
        print("DRY RUN - nothing will be changed. Use --apply to make changes.\n")
    bk = Backup(ctx) if args.apply else None
    applied = 0
    for r in todo:
        fx = FIXES[r.id]
        if fx.risky and not args.include_risky:
            print(f"[SKIP ] {r.id}: {fx.description}  (risky - add --include-risky)")
        elif not args.apply:
            print(f"[PLAN ] {r.id}: {fx.description}")
        else:
            try:
                print(f"[FIXED] {r.id}: {fx.fn(ctx, bk)}")
                applied += 1
            except Exception as exc:
                print(f"[ERROR] {r.id}: {exc}")
    if args.apply and applied:
        after = run_all(ctx)
        print(f"\nBackup id: {bk.id}  (undo with: hardguard rollback --id {bk.id})")
        print(f"Score: {compute_score(before)} -> {compute_score(after)}")
    return 0


def cmd_rollback(args):
    ctx = Context(args.root, args.backup_dir)
    if args.list:
        for b in list_backups(ctx) or ["(no backups)"]:
            print(b)
        return 0
    try:
        bid, restored = rollback(ctx, args.id)
    except RuntimeError as exc:
        print(f"error: {exc}")
        return 1
    print(f"Rolled back backup {bid}:")
    for p in restored:
        print(f"  restored {p}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="hardguard", description="Linux hardening audit & reversible remediation")
    parser.add_argument("--version", action="version", version=__version__)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", default="/", help="filesystem root to audit (default: /)")
    common.add_argument("--backup-dir", help="override backup location")
    sub = parser.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("audit", parents=[common], help="run all checks and write reports")
    a.add_argument("--format", nargs="+", choices=["json", "md"], default=["json", "md"])
    a.add_argument("--output-dir", default="reports")
    a.add_argument("--strict", action="store_true", help="exit 1 if any high-severity check fails")
    a.set_defaults(fn=cmd_audit)

    f = sub.add_parser("fix", parents=[common], help="apply remediations (dry run unless --apply)")
    f.add_argument("--apply", action="store_true")
    f.add_argument("--include-risky", action="store_true", help="also apply fixes that may cause lock-out/outage")
    f.add_argument("--only", nargs="+", metavar="ID", help="only fix these check IDs")
    f.set_defaults(fn=cmd_fix)

    r = sub.add_parser("rollback", parents=[common], help="restore files from a backup")
    r.add_argument("--id", help="backup id (default: latest)")
    r.add_argument("--list", action="store_true", help="list backups")
    r.set_defaults(fn=cmd_rollback)

    args = parser.parse_args(argv)
    return args.fn(args)
