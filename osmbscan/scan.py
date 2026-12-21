from __future__ import annotations

import concurrent.futures as cf
import sys
from typing import Any, Dict, List, Optional, Sequence

from .analyze import analyze_host
from .config import CONFIG
from .discovery import discover_ports
from .findings import finding
from .netbios_status import query_netbios_status
from .probes import probe_null_session, probe_smb1, probe_smb2
from .targets import parse_ports
from .ui import progress_bar, stamp

def empty_host_report(host: str) -> Dict[str, Any]:
    return {
        "host": host,
        "ports": {},
        "open_ports": [],
        "reachable": False,
        "smb1": {},
        "smb2": {},
        "null_session": {},
        "netbios": {},
        "findings": [],
        "scanned_at": stamp(),
        "error": "",
    }


def scan_host(host: str, ports: Optional[Sequence[int]] = None,
              timeout: Optional[float] = None, do_smb1: bool = True,
              do_smb2: bool = True, do_netbios: bool = True,
              do_null: bool = True) -> Dict[str, Any]:
    """
    Full safe enumeration of one host. Never raises.
    """
    timeout = float(timeout if timeout is not None else CONFIG["timeout"])
    ports = list(ports) if ports is not None else parse_ports(str(CONFIG.get("ports", "139,445")))
    report = empty_host_report(host)
    report["scanned_at"] = stamp()
    try:
        port_map = discover_ports(host, ports, timeout=timeout, threads=min(8, len(ports) or 1))
        report["ports"] = {str(k): v for k, v in sorted(port_map.items())}
        report["open_ports"] = sorted(p for p, s in port_map.items() if s == "open")
        report["reachable"] = bool(report["open_ports"])

        # Prefer 445 for SMB probes; fall back to 139
        smb_port = 445 if 445 in report["open_ports"] else (
            139 if 139 in report["open_ports"] else None)

        if smb_port is not None:
            if do_smb2 and CONFIG.get("smb2_probe", True):
                report["smb2"] = probe_smb2(host, smb_port, timeout=timeout)
            if do_smb1 and CONFIG.get("smb1_probe", True):
                report["smb1"] = probe_smb1(host, smb_port, timeout=timeout)
            if do_null and CONFIG.get("null_session", True):
                report["null_session"] = probe_null_session(
                    host, smb_port, timeout=timeout, try_ipc=True)
        else:
            report["smb1"] = {"ok": False, "error": "no SMB port open"}
            report["smb2"] = {"ok": False, "error": "no SMB port open"}
            report["null_session"] = {"ok": False, "error": "no SMB port open"}

        if do_netbios and CONFIG.get("netbios", True):
            # NetBIOS is useful even when 445 is closed (legacy hosts)
            report["netbios"] = query_netbios_status(host, timeout=timeout)

        report["findings"] = analyze_host(report)
    except Exception as e:
        report["error"] = f"scan_host failed: {e}"
        report["findings"] = [finding(
            "discovery", "scan_error", "info",
            "Host scan error", detail=str(e),
        )]
    return report


def scan_targets(targets: Sequence[str], ports: Optional[Sequence[int]] = None,
                 timeout: Optional[float] = None, threads: Optional[int] = None,
                 do_smb1: bool = True, do_smb2: bool = True,
                 do_netbios: bool = True, do_null: bool = True,
                 live: bool = True) -> List[Dict[str, Any]]:
    """Scan many hosts concurrently. Returns list of host reports."""
    timeout = float(timeout if timeout is not None else CONFIG["timeout"])
    threads = int(threads if threads is not None else CONFIG["threads"])
    ports = list(ports) if ports is not None else parse_ports(str(CONFIG.get("ports", "139,445")))
    hosts = list(targets)
    total = len(hosts)
    results: List[Dict[str, Any]] = []
    if not hosts:
        return results
    done = 0
    lock = __import__("threading").Lock()
    workers = max(1, min(threads, total, 64))

    def _one(h: str) -> Dict[str, Any]:
        return scan_host(h, ports=ports, timeout=timeout, do_smb1=do_smb1,
                         do_smb2=do_smb2, do_netbios=do_netbios, do_null=do_null)

    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_one, h): h for h in hosts}
        for fut in cf.as_completed(futs):
            try:
                rep = fut.result()
            except Exception as e:
                rep = empty_host_report(futs[fut])
                rep["error"] = str(e)
            results.append(rep)
            with lock:
                done += 1
                if live and (done % 2 == 0 or done == total):
                    open_n = sum(1 for r in results if r.get("reachable"))
                    sys.stdout.write(
                        "\r" + progress_bar(done, total,
                                            label=f"{done}/{total}  reachable={open_n}")
                    )
                    sys.stdout.flush()
    if live and total:
        print()
    results.sort(key=lambda r: tuple(int(x) for x in r["host"].split(".")
                                     if x.isdigit()) or (r["host"],))
    return results
