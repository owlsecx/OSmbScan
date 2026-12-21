from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import CONFIG
from .export import report_to_csv, report_to_json, report_to_txt
from .findings import _SEV_RANK
from .identity import __version__
from .modules import module_selftest
from .render import render_host_report, render_summary
from .scan import scan_targets
from .targets import TargetError, expand_targets, parse_ports

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OSmbScan --target 192.168.1.10
  OSmbScan --target 192.168.1.0/24 --threads 64
  OSmbScan --target fileserver.local --ports 445 --json -o report.json
  OSmbScan --target 10.0.0.5 --netbios --null-session
  OSmbScan --target 127.0.0.1 --timeout 1 --fail-on high
  OSmbScan --selftest
  OSmbScan --version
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

def _fmt(reports: List[Dict[str, Any]], fmt: str) -> str:
    return {"json": report_to_json, "csv": report_to_csv}.get(fmt, report_to_txt)(reports)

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
    parser.add_argument("--format", choices=["txt", "csv", "json"],
                        help="report format for stdout / -o")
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
        module_selftest()
        return 0

    if args.timeout is not None:
        if not 0.5 <= args.timeout <= 60:
            parser.error("--timeout must be between 0.5 and 60")
        CONFIG["timeout"] = float(args.timeout)
    if args.threads is not None:
        if not 1 <= args.threads <= 256:
            parser.error("--threads must be between 1 and 256")
        CONFIG["threads"] = int(args.threads)

    if not args.target:
        parser.print_help()
        return 0

    try:
        ports = parse_ports(args.ports or str(CONFIG.get("ports", "139,445")))
    except TargetError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1

    try:
        hosts = expand_targets(args.target, max_prefix=int(CONFIG.get("max_cidr", 24)))
    except TargetError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1

    do_netbios = (not args.no_netbios) and (args.netbios or CONFIG.get("netbios", True))
    do_null = (not args.no_null_session) and (args.null_session or CONFIG.get("null_session", True))
    do_smb1 = not args.no_smb1
    do_smb2 = not args.no_smb2

    fmt = "json" if args.json else (args.format or ("txt" if not args.output else "txt"))
    live = sys.stderr.isatty() and not args.quiet and fmt == "txt" and not args.output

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
    if args.output or fmt != "txt" or args.json:
        rc = _emit(_fmt(reports, fmt), args.output)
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
