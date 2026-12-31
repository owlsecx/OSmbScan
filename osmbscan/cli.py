from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .compare import CHANGE_FORMATS, ReportError, compare_scans, load_reports, render_changes
from .config import CONFIG
from .export import FORMATS
from .findings import _SEV_RANK
from .identity import __version__
from .modules import module_selftest
from .render import render_host_report, render_summary
from .scan import scan_targets
from .targets import TargetError, expand_targets, parse_ports, read_targets

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OSmbScan --target 192.168.1.10
  OSmbScan --target 192.168.1.0/24 --threads 64 -o monday.json
  OSmbScan --file servers.txt --baseline monday.json -o changes.html
  OSmbScan --compare monday.json friday.json
  OSmbScan --target fileserver.local --ports 445 --json -o report.json
  OSmbScan --target 10.0.0.5 --netbios --null-session
  OSmbScan --target 127.0.0.1 --timeout 1 --fail-on high
  OSmbScan --selftest
  OSmbScan --version

exit status: 0 = done, 1 = error, 2 = --fail-on matched or wrong use,
             3 = a comparison found changes, 130 = interrupted
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _format_of(args: argparse.Namespace) -> str:
    """--format, else the ending of the output file, else text."""
    ending = Path(args.output or "").suffix.lower()[1:]
    return "json" if args.json else args.format or (ending if ending in FORMATS else "txt")


def _finish_comparison(old, new, args: argparse.Namespace) -> int:
    rows = compare_scans(old, new)
    fmt = _format_of(args)
    if args.output or fmt != "txt":
        if _emit(CHANGE_FORMATS[fmt](rows), args.output):
            return 1
    else:
        render_changes(rows)
    return 3 if rows else 0

def _fail_on_hit(reports: List[Dict[str, Any]], threshold: str) -> bool:
    """Return True if any finding is at or above the given severity."""
    rank = _SEV_RANK.get(threshold.lower(), 9)
    for r in reports:
        for x in r.get("findings") or []:
            if _SEV_RANK.get(x.get("severity", "info"), 9) <= rank:
                if x.get("severity") in ("pass", "info") and threshold.lower() in ("info",):
                    continue
                if x.get("severity") in ("critical", "high", "medium", "low"):
                    if _SEV_RANK.get(x["severity"], 9) <= rank:
                        return True
    return False

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="OSmbScan",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "OSmbScan — SMB / NetBIOS exposure scanner "
            "(safe enumeration, no exploitation). AUTHORIZED USE ONLY."
        ),
    )
    parser.add_argument("--target", "-t", metavar="HOST/CIDR",
                        help="target host, IP, or CIDR (max /24)")
    parser.add_argument("--file", "-f", metavar="FILE",
                        help="read targets from a text file, one per line")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="scan, then show what changed since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"),
                        help="compare two saved reports without scanning")
    parser.add_argument("--ports", "-p", default=None,
                        help="ports to check (default: 139,445)")
    parser.add_argument("--netbios", action="store_true",
                        help="force NetBIOS node-status query (on by default)")
    parser.add_argument("--no-netbios", action="store_true",
                        help="skip NetBIOS UDP 137 query")
    parser.add_argument("--null-session", action="store_true",
                        help="force anonymous session hint (on by default)")
    parser.add_argument("--no-null-session", action="store_true",
                        help="skip anonymous session probe")
    parser.add_argument("--no-smb1", action="store_true",
                        help="skip SMBv1 negotiate probe")
    parser.add_argument("--no-smb2", action="store_true",
                        help="skip SMB2/3 negotiate probe")
    parser.add_argument("--timeout", type=float, default=None,
                        help="per-socket timeout in seconds (default: 3)")
    parser.add_argument("--threads", type=int, default=None,
                        help="max concurrent hosts (default: 32)")
    parser.add_argument("--json", action="store_true",
                        help="emit JSON (same as --format json)")
    parser.add_argument("--format", choices=list(FORMATS),
                        help="report format (default: by the ending of -o, else txt)")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write report to FILE")
    parser.add_argument("--fail-on", metavar="SEV",
                        choices=["critical", "high", "medium", "low"],
                        help="exit 2 if any finding ≥ SEV (CI gate)")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="suppress progress / pass findings")
    parser.add_argument("--selftest", action="store_true",
                        help="run offline packet builder/parser self-test")
    parser.add_argument("--version", action="version",
                        version=f"OSmbScan {__version__} — Professional Edition")
    return parser

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.selftest:
        # Run self-test without interactive pause noise
        return 0 if module_selftest() else 1
    if args.compare:
        try:
            return _finish_comparison(load_reports(args.compare[0]), load_reports(args.compare[1]), args)
        except ReportError as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1

    if args.timeout is not None:
        if not 0.5 <= args.timeout <= 60:
            parser.error("--timeout must be between 0.5 and 60")
        CONFIG["timeout"] = float(args.timeout)
    if args.threads is not None:
        if not 1 <= args.threads <= 256:
            parser.error("--threads must be between 1 and 256")
        CONFIG["threads"] = int(args.threads)

    if bool(args.target) == bool(args.file):
        parser.error("give either --target or --file")

    try:
        ports = parse_ports(args.ports or str(CONFIG.get("ports", "139,445")))
    except TargetError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1

    guard = int(CONFIG.get("max_cidr", 24))
    problems: List[str] = []
    try:
        if args.file:
            hosts, problems = read_targets(args.file, guard)
        else:
            hosts = expand_targets(args.target, max_prefix=guard)
        baseline = load_reports(args.baseline) if args.baseline else None
    except (TargetError, ReportError) as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1

    do_netbios = (not args.no_netbios) and (args.netbios or CONFIG.get("netbios", True))
    do_null = (not args.no_null_session) and (args.null_session or CONFIG.get("null_session", True))
    do_smb1 = not args.no_smb1
    do_smb2 = not args.no_smb2

    fmt = _format_of(args)
    live = sys.stdout.isatty() and not args.quiet and fmt == "txt" and not args.output
    for p in problems:
        print(f"[!] skipped: {p}", file=sys.stderr)

    if not args.quiet:
        print(
            f"[*] OSmbScan v{__version__} — AUTHORIZED USE ONLY",
            file=sys.stderr,
        )
        print(
            f"[*] targets={len(hosts)} ports={ports} timeout={CONFIG['timeout']}s "
            f"threads={CONFIG['threads']}",
            file=sys.stderr,
        )

    try:
        reports = scan_targets(
            hosts, ports=ports, timeout=CONFIG["timeout"], threads=CONFIG["threads"],
            do_smb1=do_smb1, do_smb2=do_smb2, do_netbios=do_netbios, do_null=do_null,
            live=live,
        )
    except KeyboardInterrupt:
        print("\n[!] Interrupted.", file=sys.stderr)
        return 130

    rc = 0
    if baseline is not None:
        rc = _finish_comparison(baseline, reports, args)
    elif args.output or fmt != "txt":
        rc = _emit(FORMATS[fmt](reports), args.output)
    else:
        if len(reports) == 1:
            render_host_report(reports[0], verbose=not args.quiet, show_pass=not args.quiet)
        else:
            render_summary(reports)
            for r in reports:
                if r.get("reachable"):
                    render_host_report(r, verbose=False, show_pass=False)

    if args.fail_on and _fail_on_hit(reports, args.fail_on):
        print(
            f"[FAIL] findings at or above '{args.fail_on}' severity",
            file=sys.stderr,
        )
        return 2
    return rc
