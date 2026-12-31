from __future__ import annotations

import csv
import html
import io
import json
import re
import subprocess
import sys
import textwrap
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from .colours import C, color
from .config import CONFIG, _APP_DIR
from .findings import CATEGORIES, max_severity
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .identity import __author__, __version__, __website__
from .ui import err, info, ok, stamp, warn

# ═══════════════════════════════════════════════════════════════
# EXPORT — TXT / CSV / JSON / HTML
# ═══════════════════════════════════════════════════════════════

def signing_state(smb2: Dict[str, Any]) -> str:
    if not smb2.get("ok"):
        return ""
    return "required" if smb2.get("signing_required") else "enabled" if smb2.get("signing_enabled") else "disabled"


def session_state(nulls: Dict[str, Any]) -> str:
    """Answer to the anonymous user; "" when the check did not get that far."""
    if not nulls.get("ok"):
        return ""
    if nulls.get("anonymous_accepted"):
        return "accepted as guest" if nulls.get("guest_session") else "accepted"
    return "refused"


def csv_safe(value: Any) -> Any:
    """A spreadsheet must not run a text as a formula."""
    return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@") else value


def report_to_txt(reports: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    buf.write(f"OSmbScan v{__version__} — SMB / NetBIOS Exposure Report\n")
    buf.write(f"Generated: {stamp()}  |  {__website__}\n")
    buf.write("AUTHORIZED USE ONLY — safe enumeration, no exploitation\n")
    buf.write("=" * 72 + "\n")
    for r in reports:
        buf.write(f"\nHost       : {r.get('host')}\n")
        buf.write(f"Scanned at : {r.get('scanned_at', '')}\n")
        if r.get("error"):
            buf.write(f"ERROR      : {r['error']}\n")
        buf.write(f"Open ports : {', '.join(str(p) for p in r.get('open_ports') or []) or 'none'}\n")
        ports = r.get("ports") or {}
        if ports:
            buf.write("Port states:\n")
            for p, s in ports.items():
                buf.write(f"  {p:>5}  {s}\n")
        smb2 = r.get("smb2") or {}
        smb1 = r.get("smb1") or {}
        if smb2.get("ok"):
            buf.write(f"SMB2 dialect     : {smb2.get('dialect_name')}\n")
            buf.write(f"Signing          : "
                      f"{'REQUIRED' if smb2.get('signing_required') else 'ENABLED' if smb2.get('signing_enabled') else 'DISABLED'}\n")
            buf.write(f"Server GUID      : {smb2.get('server_guid')}\n")
        if smb1.get("ok"):
            buf.write(f"SMBv1 selected   : {bool(smb1.get('smbv1_selected'))}"
                      f" ({smb1.get('dialect_name')})\n")
        nulls = r.get("null_session") or {}
        if nulls:
            buf.write(f"Null session     : "
                      f"{(session_state(nulls) or 'not determined').upper()}\n")
            buf.write(f"IPC$ anonymous   : "
                      f"{'yes' if nulls.get('ipc_connected') else 'no'}\n")
        nb = r.get("netbios") or {}
        if nb.get("ok"):
            buf.write(f"NetBIOS server   : {nb.get('server_name')}\n")
            buf.write(f"Workgroup/Domain : {nb.get('workgroup')}\n")
            buf.write(f"MAC              : {nb.get('mac')}\n")
            for n in nb.get("names") or []:
                buf.write(f"  name: {n.get('label')}  "
                          f"{'group' if n.get('group') else 'unique'}  "
                          f"{n.get('suffix_name')}\n")
        buf.write("-" * 72 + "\nFindings\n")
        for x in r.get("findings") or []:
            cat = CATEGORIES.get(x["category"], x["category"])
            buf.write(f"  [{x['severity'].upper():<8}] {cat:<22} {x['title']}\n")
            if x.get("detail") and x["severity"] != "pass":
                for ln in textwrap.wrap(x["detail"], 60):
                    buf.write(f"{'':34}{ln}\n")
            if x.get("fix") and x["severity"] in ("critical", "high", "medium", "low"):
                buf.write(f"{'':34}fix: {x['fix']}\n")
        buf.write("=" * 72 + "\n")
    return buf.getvalue()

def report_to_csv(reports: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow([
        "host", "reachable", "open_ports", "smb2_dialect", "signing",
        "smbv1", "null_session", "ipc_anonymous", "netbios_server",
        "workgroup", "mac", "severity", "category", "check", "title",
        "detail", "fix",
    ])
    for r in reports:
        smb2 = r.get("smb2") or {}
        smb1 = r.get("smb1") or {}
        nulls = r.get("null_session") or {}
        nb = r.get("netbios") or {}
        base = [
            r.get("host", ""),
            "yes" if r.get("reachable") else "no",
            ";".join(str(p) for p in r.get("open_ports") or []),
            smb2.get("dialect_name", ""),
            signing_state(smb2),
            "yes" if smb1.get("smbv1_selected") else ("no" if smb1.get("ok") else ""),
            "yes" if nulls.get("anonymous_accepted") else ("no" if nulls.get("ok") else ""),
            "yes" if nulls.get("ipc_connected") else "",
            csv_safe(nb.get("server_name", "")),
            csv_safe(nb.get("workgroup", "")),
            nb.get("mac", ""),
        ]
        findings = r.get("findings") or []
        if not findings:
            wr.writerow(base + ["", "", "", "", "", ""])
            continue
        for x in findings:
            wr.writerow(base + [
                x.get("severity", ""), x.get("category", ""), x.get("check", ""),
                x.get("title", ""), x.get("detail", ""), x.get("fix", ""),
            ])
    return buf.getvalue()

def _jsonable_host(report: Dict[str, Any]) -> Dict[str, Any]:
    """Return a JSON-serialisable copy (strip oversized raw blobs)."""
    r = dict(report)
    for key in ("smb1", "smb2", "null_session", "netbios"):
        if isinstance(r.get(key), dict):
            sub = dict(r[key])
            sub.pop("raw", None)
            if key == "null_session":
                for nested in ("negotiate", "session", "ipc"):
                    if isinstance(sub.get(nested), dict):
                        sub[nested] = {kk: vv for kk, vv in sub[nested].items()
                                       if kk != "raw"}
            r[key] = sub
    return r

def report_to_json(reports: List[Dict[str, Any]]) -> str:
    data = [_jsonable_host(r) for r in reports]
    payload: Any
    if len(data) == 1:
        payload = {
            "tool": "OSmbScan", "version": __version__,
            "generated": stamp(), "host_report": data[0],
        }
    else:
        payload = {
            "tool": "OSmbScan", "version": __version__,
            "generated": stamp(), "count": len(data), "reports": data,
        }
    return json.dumps(payload, indent=2, default=str, ensure_ascii=False)

def report_to_html(reports: List[Dict[str, Any]]) -> str:
    worst = [max_severity(r.get("findings") or []) for r in reports]
    body = html_tiles([
        ("Hosts", len(reports), "scanned"),
        ("Reachable", sum(bool(r.get("reachable")) for r in reports), "SMB port open"),
        ("SMBv1", sum(bool((r.get("smb1") or {}).get("smbv1_selected")) for r in reports), "hosts accept it"),
        ("Critical / high", sum(w in ("critical", "high") for w in worst), "hosts")])
    rows = []
    for r, w in zip(reports, worst):
        if not r.get("reachable") and not (r.get("netbios") or {}).get("ok"):
            continue
        smb1, smb2, nulls, nb = (r.get(k) or {} for k in ("smb1", "smb2", "null_session", "netbios"))
        rows.append([(html.escape(r["host"]), "n"), (html_chip(w, "good" if w == "pass" else w), "n"),
                     ", ".join(map(str, r.get("open_ports") or [])), smb2.get("dialect_name", ""),
                     signing_state(smb2) or "-", "yes" if smb1.get("smbv1_selected") else "no" if smb1.get("ok") or smb1.get("error") and smb2.get("ok") else "-",
                     session_state(nulls) or "-", nb.get("server_name", ""), nb.get("workgroup", ""), nb.get("mac", "")])
    if rows:
        body += "<h2>Hosts</h2>" + html_search("Filter hosts and findings…") + html_table(
            ["Host", "Worst", "Ports", "Dialect", "Signing", "SMBv1", "Null session", "NetBIOS name",
             "Workgroup", "MAC"], rows, find=True)
    order = ("critical", "high", "medium", "low", "info", "pass")
    found = [(r["host"], x) for r in reports if r.get("reachable") or (r.get("netbios") or {}).get("ok")
             for x in r.get("findings") or []]
    if found:
        body += "<h2>Findings</h2>" + html_table(["Severity", "Host", "Category", "Finding", "Detail", "Fix"], [
            [(html_chip(x["severity"], "good" if x["severity"] == "pass" else x["severity"]), "n"), (html.escape(h), "n"),
             CATEGORIES.get(x["category"], x["category"]), x["title"], x.get("detail", ""),
             "" if x["severity"] in ("pass", "info") else x.get("fix", "")]
            for h, x in sorted(found, key=lambda f: order.index(f[1]["severity"]))], find=True)
    return html_page("OSmbScan", __version__, f"{__author__} · {__website__}", "SMB / NetBIOS exposure",
                     [("Generated", stamp())], body, "safe enumeration, no exploitation")


FORMATS = {"txt": report_to_txt, "csv": report_to_csv, "json": report_to_json, "html": report_to_html}


def _safe_name(host: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", host or "report")[:60]

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        try:
            save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        except EOFError:
            return
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    try:
        loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    except EOFError:
        loc_ch = "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        try:
            custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        except EOFError:
            custom = ""
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    try:
        fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    except EOFError:
        fname_r = ""
    fname  = fname_r if fname_r else default_name
    target = base_dir / fname
    if target.exists():
        try:
            ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        except EOFError:
            ow = "n"
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def offer_export(reports: List[Dict[str, Any]], label: str = "", formats=None) -> None:
    """Ask for a format and a place; also used for comparisons."""
    formats = formats or FORMATS
    if not reports:
        return
    print()
    try:
        if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
            return
        print()
        kinds = list(formats)
        for i, kind in enumerate(kinds, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {kind.upper()}")
        choice = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    except EOFError:
        return
    if choice not in ("1", "2", "3", "4"):
        err("Invalid choice.")
        return
    kind = kinds[int(choice) - 1]
    data = formats[kind](reports)
    base = f"osmbscan-{_safe_name(label or 'scan')}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    offer_save(data, f"{base}.{kind}", ask_first=False)
    if kind != "html":
        offer_clipboard(data)


def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    try:
        cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    except EOFError:
        return
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")
