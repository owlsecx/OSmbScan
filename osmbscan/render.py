from __future__ import annotations

from typing import Any, Dict, List

from .colours import C, color
from .findings import CATEGORIES, SEVERITIES, _SEV_RANK, max_severity, sev_label
from .ui import err, info, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# REPORT RENDERING
# ═══════════════════════════════════════════════════════════════

def render_findings(findings: List[Dict[str, str]], show_pass: bool = True,
                    verbose: bool = True) -> None:
    if not findings:
        info("No findings.")
        return
    order = _SEV_RANK
    items = list(findings)
    if not show_pass:
        items = [x for x in items if x["severity"] not in ("pass",)]
    items.sort(key=lambda x: order.get(x["severity"], 9))
    by_cat: Dict[str, List[Dict[str, str]]] = {}
    for x in items:
        by_cat.setdefault(x["category"], []).append(x)
    for cat, group in by_cat.items():
        section(CATEGORIES.get(cat, cat))
        for x in group:
            print(f"  │ {sev_label(x['severity'])} {color(x['title'], C.WHITE)}")
            if verbose and x.get("detail") and x["severity"] not in ("pass",):
                wrap_print(x["detail"], indent=8, clr=C.DIM)
            if verbose and x.get("fix") and x["severity"] in ("critical", "high", "medium", "low"):
                wrap_print("fix: " + x["fix"], indent=8, clr=C.CYAN)

def render_host_report(report: Dict[str, Any], verbose: bool = True,
                       show_pass: bool = True) -> None:
    host = report.get("host", "?")
    print_header(f"Host — {host}")
    if report.get("error"):
        err(report["error"])
    ports = report.get("ports") or {}
    if ports:
        section("Ports")
        rows = [[str(p), color(s, C.GREEN if s == "open" else C.DIM)]
                for p, s in ports.items()]
        table(["Port", "State"], rows)
    else:
        info("No port results.")

    smb2 = report.get("smb2") or {}
    smb1 = report.get("smb1") or {}
    if smb2 or smb1:
        section("SMB Protocol")
        if smb2.get("ok"):
            print(f"  │ Dialect     : {color(str(smb2.get('dialect_name')), C.CYAN)}")
            print(f"  │ Max version : {smb2.get('max_version')}")
            sig = ("REQUIRED" if smb2.get("signing_required")
                   else "ENABLED" if smb2.get("signing_enabled") else "DISABLED")
            sig_c = C.GREEN if smb2.get("signing_required") else (
                C.ORANGE if smb2.get("signing_enabled") else C.RED)
            print(f"  │ Signing     : {color(sig, sig_c)}")
            if smb2.get("server_guid"):
                print(f"  │ Server GUID : {smb2.get('server_guid')}")
        elif smb2.get("error"):
            print(f"  │ SMB2        : {color(smb2['error'], C.DIM)}")
        if smb1.get("ok"):
            smbv1 = "YES" if smb1.get("smbv1_selected") else "no"
            smbv1_c = C.RED + C.BOLD if smb1.get("smbv1_selected") else C.GREEN
            print(f"  │ SMBv1       : {color(smbv1, smbv1_c)}"
                  f"  (dialect={smb1.get('dialect_name') or 'n/a'})")
        elif smb1.get("error"):
            print(f"  │ SMB1        : {color(smb1['error'], C.DIM)}")

    nulls = report.get("null_session") or {}
    if nulls:
        section("Null / Guest Session")
        if nulls.get("anonymous_accepted") or nulls.get("guest_session"):
            warn("Anonymous / guest session ACCEPTED")
            if nulls.get("ipc_connected"):
                warn("Anonymous IPC$ tree connect succeeded")
            else:
                info(f"IPC$: {nulls.get('ipc', {}).get('error') or 'not connected'}")
        elif nulls.get("auth_required"):
            ok("Authentication required (anonymous rejected)")
        else:
            info(f"Not determined: {nulls.get('error') or 'no answer'}")

    nb = report.get("netbios") or {}
    if nb.get("ok"):
        section("NetBIOS")
        print(f"  │ Server    : {color(nb.get('server_name') or '?', C.CYAN)}")
        print(f"  │ Workgroup : {nb.get('workgroup') or '?'}")
        print(f"  │ MAC       : {nb.get('mac') or 'n/a'}")
        names = nb.get("names") or []
        if names and verbose:
            rows = [[n.get("label", ""), "group" if n.get("group") else "unique",
                     n.get("suffix_name", "")] for n in names[:16]]
            table(["Name", "Type", "Service"], rows)
    elif nb.get("error") and verbose:
        section("NetBIOS")
        info(nb["error"])

    findings = report.get("findings") or []
    if findings:
        section(f"Findings — {len(findings)}")
        render_findings(findings, show_pass=show_pass, verbose=verbose)
    # Summary counts
    counts = {s: sum(1 for x in findings if x["severity"] == s) for s in SEVERITIES}
    actionable = sum(counts[s] for s in ("critical", "high", "medium", "low"))
    print()
    info(f"Severity tally  crit={counts['critical']} high={counts['high']} "
         f"med={counts['medium']} low={counts['low']}  actionable={actionable}")

def render_summary(reports: List[Dict[str, Any]]) -> None:
    print_header("Scan Summary")
    rows = []
    for r in reports:
        ports = ",".join(str(p) for p in r.get("open_ports") or []) or "-"
        smb2 = r.get("smb2") or {}
        dialect = smb2.get("dialect_name") or "-"
        if (r.get("smb1") or {}).get("smbv1_selected"):
            dialect = "SMBv1!"
        sev = max_severity(r.get("findings") or [])
        reach = "yes" if r.get("reachable") else "no"
        rows.append([
            r.get("host", "?"),
            color(reach, C.GREEN if reach == "yes" else C.DIM),
            ports,
            dialect,
            sev_label(sev) if r.get("reachable") else color("n/a", C.DIM),
        ])
    table(["Host", "Reachable", "Ports", "Dialect", "Max Sev"], rows)
    reachable = sum(1 for r in reports if r.get("reachable"))
    crit = sum(1 for r in reports
               for x in (r.get("findings") or []) if x["severity"] == "critical")
    high = sum(1 for r in reports
               for x in (r.get("findings") or []) if x["severity"] == "high")
    print()
    info(f"Hosts={len(reports)}  reachable={reachable}  critical={crit}  high={high}")
