from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, List

from .colours import C, color
from .export import csv_safe, signing_state, session_state
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .identity import __author__, __version__, __website__
from .ui import ok, print_header, stamp, table

# ═══════════════════════════════════════════════════════════════
# COMPARISON OF TWO SCANS
# ═══════════════════════════════════════════════════════════════

class ReportError(ValueError):
    """Raised when a file is no OSmbScan JSON report."""


def load_reports(path: str) -> List[Dict[str, Any]]:
    """Host reports of a saved JSON file."""
    try:
        doc = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except OSError as e:
        raise ReportError(f"cannot read {path}: {e.strerror or e}") from e
    except ValueError as e:
        raise ReportError(f"{path}: not valid JSON") from e
    if isinstance(doc, dict) and doc.get("tool") == "OSmbScan":
        reports = [doc["host_report"]] if "host_report" in doc else doc.get("reports")
        if isinstance(reports, list) and all(isinstance(r, dict) and r.get("host") for r in reports):
            return reports
    raise ReportError(f"{path}: not an OSmbScan JSON report")


def _facts(r: Dict[str, Any]) -> Dict[str, str]:
    """What is compared of one host; "" means it was not determined."""
    smb1, smb2, nb = (r.get(k) or {} for k in ("smb1", "smb2", "netbios"))
    return {
        "open ports": ", ".join(map(str, r.get("open_ports") or [])),
        "SMB dialect": smb2.get("dialect_name", "") if smb2.get("ok") else "",
        "signing": signing_state(smb2),
        "SMBv1": "accepted" if smb1.get("smbv1_selected") else "refused" if smb1.get("ok") or smb2.get("ok") and smb1.get("error") else "",
        "null session": session_state(r.get("null_session") or {}),
        "server name": nb.get("server_name", "") if nb.get("ok") else "",
        "MAC": nb.get("mac", "") if nb.get("ok") else "",
    }


def compare_scans(old: List[Dict[str, Any]], new: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """New, gone and changed hosts. Hosts that only one scan looked at are left
    out, unless they are reachable in the new one."""
    before, rows = {r["host"]: r for r in old}, []

    def add(host, change, what="", a="", b=""):
        rows.append({"host": host, "change": change, "what": what, "old": a, "new": b})

    for r in new:
        prev = before.get(r["host"])
        was, now = bool(prev and prev.get("reachable")), bool(r.get("reachable"))
        facts = _facts(r)
        if now and not was:
            add(r["host"], "new", "open ports", "", facts["open ports"])
        elif was and not now:
            add(r["host"], "gone", "open ports", _facts(prev)["open ports"], "")
        elif was:
            earlier = _facts(prev)
            for what, value in facts.items():
                if earlier[what] and value and earlier[what] != value:
                    add(r["host"], "changed", what, earlier[what], value)
    return rows


# ═══════════════════════════════════════════════════════════════
# OUTPUT OF A COMPARISON
# ═══════════════════════════════════════════════════════════════

_CHANGE_COLOR = {"new": C.ORANGE, "gone": C.BLUE, "changed": C.YELLOW}


def render_changes(rows: List[Dict[str, str]]) -> None:
    print_header("Changes since the earlier scan")
    if not rows:
        ok("No differences.")
        return
    table(["Host", "Change", "What", "Old", "New"],
          [[r["host"], color(r["change"], _CHANGE_COLOR[r["change"]]), r["what"], r["old"] or "-", r["new"] or "-"]
           for r in rows])


def changes_to_txt(rows: List[Dict[str, str]]) -> str:
    lines = [f"OSmbScan v{__version__} — comparison of two scans", f"Generated: {stamp()}  |  {__website__}", "=" * 72]
    lines += [f"{r['host']:<16} {r['change']:<8} {r['what']:<13} {r['old'] or '-'} -> {r['new'] or '-'}"
              for r in rows] or ["No differences."]
    return "\n".join(lines) + "\n"


def changes_to_json(rows: List[Dict[str, str]]) -> str:
    return json.dumps({"tool": "OSmbScan", "version": __version__, "generated": stamp(),
                       "changes": rows}, indent=2, ensure_ascii=False) + "\n"


def changes_to_csv(rows: List[Dict[str, str]]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["host", "change", "what", "old", "new"])
    for r in rows:
        wr.writerow([csv_safe(r[k]) for k in ("host", "change", "what", "old", "new")])
    return buf.getvalue()


def changes_to_html(rows: List[Dict[str, str]]) -> str:
    count = lambda kind: sum(r["change"] == kind for r in rows)
    body = html_tiles([("New hosts", count("new"), ""), ("Gone hosts", count("gone"), ""),
                       ("Changed values", count("changed"), "")])
    severity = {"new": "medium", "gone": "info", "changed": "low"}
    if rows:
        body += "<h2>Changes</h2>" + html_search("Filter…") + html_table(
            ["Host", "Change", "What", "Old", "New"],
            [[r["host"], (html_chip(r["change"], severity[r["change"]]), "n"), r["what"], r["old"], r["new"]]
             for r in rows], find=True)
    else:
        body += "<h2>No differences</h2>"
    return html_page("OSmbScan", __version__, f"{__author__} · {__website__}", "comparison of two scans",
                     [("Generated", stamp())], body)


CHANGE_FORMATS = {"txt": changes_to_txt, "csv": changes_to_csv, "json": changes_to_json, "html": changes_to_html}
