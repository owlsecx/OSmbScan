from __future__ import annotations

import struct
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from .analyze import analyze_host
from .colours import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .discovery import discover_hosts
from .export import _safe_name, offer_export
from .findings import CATEGORIES, sev_label
from .compare import CHANGE_FORMATS, ReportError, compare_scans, load_reports, render_changes
from .identity import __author__, __version__, __website__
from .netbios_proto import decode_netbios_name, encode_netbios_name, nbs_unwrap, nbs_wrap
from .netbios_status import build_netbios_node_status, parse_netbios_node_status, query_netbios_status
from .render import render_host_report, render_summary
from .scan import empty_host_report, scan_targets
from .smb import _smb1_header, build_smb1_negotiate, build_smb2_header, build_smb2_negotiate, parse_smb1_negotiate_response, parse_smb2_negotiate_response
from .smb_const import _SMB1_PROTOCOL, _SMB2_DIALECTS, _SMB2_NEGOTIATE, _SMB2_PROTOCOL, _SMB_COM_NEGOTIATE, _SMB_FLAGS2_NT_STATUS
from .targets import TargetError, expand_targets, parse_ports, read_targets
from .ui import ask, confirm, err, hint, info, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

def _prompt_target() -> Optional[List[str]]:
    print()
    hint("Enter a host, IP, or CIDR (max /24). Authorized targets only.")
    raw = ask("Target (host / CIDR)")
    if not raw:
        err("No target entered."); return None
    try:
        hosts = expand_targets(raw, max_prefix=int(CONFIG.get("max_cidr", 24)))
    except TargetError as e:
        err(str(e)); return None
    if len(hosts) > 1:
        info(f"Expanded to {len(hosts)} hosts")
        if len(hosts) > 32 and not confirm(f"Scan all {len(hosts)} hosts?", default=False):
            info("Cancelled."); return None
    return hosts

def _prompt_ports() -> List[int]:
    raw = ask("Ports", str(CONFIG.get("ports", "139,445")))
    try:
        return parse_ports(raw)
    except TargetError as e:
        warn(f"{e} — using 139,445")
        return [139, 445]

def _run_and_present(hosts: List[str], ports: List[int],
                     do_smb1: bool = True, do_smb2: bool = True,
                     do_netbios: bool = True, do_null: bool = True) -> List[Dict[str, Any]]:
    warn("AUTHORIZED USE ONLY — ensure you have permission to scan these hosts.")
    info(f"Scanning {len(hosts)} host(s)  ports={ports}  timeout={CONFIG['timeout']}s  "
         f"threads={CONFIG['threads']}")
    t0 = time.monotonic()
    reports = scan_targets(
        hosts, ports=ports, timeout=CONFIG["timeout"], threads=CONFIG["threads"],
        do_smb1=do_smb1, do_smb2=do_smb2, do_netbios=do_netbios, do_null=do_null,
        live=True,
    )
    elapsed = time.monotonic() - t0
    ok(f"Completed in {elapsed:.1f}s")
    if len(reports) == 1:
        render_host_report(reports[0], verbose=True, show_pass=True)
    else:
        render_summary(reports)
        print()
        if confirm("Show per-host details?", default=True):
            for r in reports:
                if r.get("reachable") or r.get("findings"):
                    render_host_report(r, verbose=True, show_pass=False)
    offer_export(reports, label=_safe_name(hosts[0]) if hosts else "scan")
    return reports

def module_full_scan() -> None:
    print_header("Full SMB / NetBIOS Scan")
    hosts = _prompt_target()
    if not hosts:
        return
    ports = _prompt_ports()
    _run_and_present(hosts, ports, do_smb1=True, do_smb2=True,
                     do_netbios=True, do_null=True)

def module_quick_discover() -> None:
    print_header("Quick Discovery — Port Check Only")
    hosts = _prompt_target()
    if not hosts:
        return
    ports = _prompt_ports()
    warn("AUTHORIZED USE ONLY.")
    info(f"Checking {len(hosts)} host(s) on ports {ports}")
    t0 = time.monotonic()
    results = discover_hosts(hosts, ports, timeout=CONFIG["timeout"],
                             threads=CONFIG["threads"], live=True)
    ok(f"Done in {time.monotonic() - t0:.1f}s")
    rows = []
    for r in results:
        state = "REACHABLE" if r["reachable"] else "silent"
        rows.append([
            r["host"],
            color(state, C.GREEN if r["reachable"] else C.DIM),
            ",".join(str(p) for p in r["open_ports"]) or "-",
        ])
    section("Results")
    table(["Host", "Status", "Open Ports"], rows)
    reachable = [r for r in results if r["reachable"]]
    info(f"Reachable: {len(reachable)} / {len(results)}")
    if reachable and confirm("Run full SMB probe on reachable hosts?", default=True):
        _run_and_present([r["host"] for r in reachable], ports)

def module_smb_probe() -> None:
    print_header("SMB Protocol Probe (Negotiate Only)")
    hosts = _prompt_target()
    if not hosts:
        return
    ports = _prompt_ports()
    _run_and_present(hosts, ports, do_smb1=True, do_smb2=True,
                     do_netbios=False, do_null=False)

def module_netbios() -> None:
    print_header("NetBIOS Node-Status Query")
    hosts = _prompt_target()
    if not hosts:
        return
    warn("AUTHORIZED USE ONLY — UDP 137 queries.")
    reports: List[Dict[str, Any]] = []
    for h in hosts:
        nb = query_netbios_status(h, timeout=CONFIG["timeout"])
        rep = empty_host_report(h)
        rep["netbios"] = nb
        rep["findings"] = analyze_host(rep)
        # Mark as having attempted discovery
        reports.append(rep)
        section(h)
        if nb.get("ok"):
            ok(f"Server={nb.get('server_name')}  WG={nb.get('workgroup')}  MAC={nb.get('mac')}")
            names = nb.get("names") or []
            if names:
                table(["Name", "Type", "Service"],
                      [[n.get("label", ""), "group" if n.get("group") else "unique",
                        n.get("suffix_name", "")] for n in names])
        else:
            info(nb.get("error") or "no response")
    offer_export(reports, label="netbios")

def module_null_session() -> None:
    print_header("Null / Guest Session Hint")
    hint("Logs in as the anonymous user — no name, no password, no brute force.")
    warn("AUTHORIZED USE ONLY.")
    hosts = _prompt_target()
    if not hosts:
        return
    ports = _prompt_ports()
    _run_and_present(hosts, ports, do_smb1=False, do_smb2=True,
                     do_netbios=False, do_null=True)

def module_vuln_hints() -> None:
    print_header("Vulnerability Hints")
    hint("SMBv1 / signing / null-session hints only — no exploit code.")
    hosts = _prompt_target()
    if not hosts:
        return
    ports = _prompt_ports()
    reports = _run_and_present(hosts, ports, do_smb1=True, do_smb2=True,
                               do_netbios=True, do_null=True)
    # Extra focus view
    section("Actionable Vulnerability Hints")
    any_hit = False
    for r in reports:
        hits = [x for x in (r.get("findings") or [])
                if x["severity"] in ("critical", "high", "medium")]
        if not hits:
            continue
        any_hit = True
        print(color(f"  ▸ {r['host']}", C.BOLD + C.CYAN))
        for x in hits:
            print(f"    {sev_label(x['severity'])} {x['title']}")
            if x.get("fix"):
                wrap_print("fix: " + x["fix"], indent=10, clr=C.CYAN)
    if not any_hit:
        ok("No critical/high/medium vulnerability hints on scanned hosts.")

def module_single_host_detail() -> None:
    print_header("Single-Host Deep Dive")
    raw = ask("Host / IP")
    if not raw:
        err("No host entered."); return
    try:
        hosts = expand_targets(raw, max_prefix=32)
    except TargetError as e:
        err(str(e)); return
    if len(hosts) != 1:
        err("Deep dive expects a single host."); return
    ports = _prompt_ports()
    _run_and_present(hosts, ports)

def module_cidr_scan() -> None:
    print_header("CIDR Range Scan")
    hint(f"Safety guard: maximum prefix /{CONFIG.get('max_cidr', 24)}")
    raw = ask("CIDR (e.g. 192.168.1.0/24)")
    if not raw:
        err("No CIDR entered."); return
    if "/" not in raw:
        err("Please supply a CIDR with prefix (e.g. 10.0.0.0/24)."); return
    try:
        hosts = expand_targets(raw, max_prefix=int(CONFIG.get("max_cidr", 24)))
    except TargetError as e:
        err(str(e)); return
    info(f"{len(hosts)} hosts in range")
    ports = _prompt_ports()
    # First discover, then deep-scan reachable
    warn("AUTHORIZED USE ONLY.")
    disc = discover_hosts(hosts, ports, timeout=CONFIG["timeout"],
                          threads=CONFIG["threads"], live=True)
    reachable = [d["host"] for d in disc if d["reachable"]]
    ok(f"Reachable SMB hosts: {len(reachable)} / {len(hosts)}")
    if not reachable:
        info("Nothing further to probe.")
        return
    if confirm(f"Probe SMB on {len(reachable)} reachable host(s)?", default=True):
        _run_and_present(reachable, ports)

def module_targets_file() -> None:
    print_header("Scan Targets From a File")
    hint("One host, IP or CIDR per line; # starts a comment. Authorized targets only.")
    path = ask("File").strip("'\"")
    if not path:
        err("No file entered."); return
    try:
        hosts, problems = read_targets(path, int(CONFIG.get("max_cidr", 24)))
    except TargetError as e:
        err(str(e)); return
    for p in problems:
        warn(f"skipped: {p}")
    info(f"{len(hosts)} hosts")
    if len(hosts) > 32 and not confirm(f"Scan all {len(hosts)} hosts?", default=False):
        info("Cancelled."); return
    _run_and_present(hosts, _prompt_ports())


def module_compare() -> None:
    print_header("Compare Two Scans")
    hint("Both files are JSON reports saved by OSmbScan.")
    old, new = (ask(f"{name} report").strip("'\"") for name in ("Older", "Newer"))
    try:
        rows = compare_scans(load_reports(old), load_reports(new))
    except ReportError as e:
        err(str(e)); return
    render_changes(rows)
    offer_export(rows, "comparison", CHANGE_FORMATS)

def module_settings() -> None:
    print_header("Settings")
    while True:
        print()
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<14} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(dict(_DEFAULT_CONFIG))
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 0.5 <= nv <= 60:
                        raise ValueError("timeout must be 0.5–60s")
                elif isinstance(cur, int):
                    nv = int(v)
                    if k == "threads" and not 1 <= nv <= 256:
                        raise ValueError("threads must be 1–256")
                    if k == "max_cidr" and not 16 <= nv <= 32:
                        raise ValueError("max_cidr must be 16–32 (/16 widest allowed in settings)")
                else:
                    nv = v
                    if k == "ports":
                        parse_ports(str(nv))  # validate
                CONFIG[k] = nv
            except (ValueError, TargetError) as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OSmbScan")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Python  : {sys.version.split()[0]}")
    print()
    section("What OSmbScan does")
    for line in (
        "• Discover SMB-related TCP ports (139 / 445) with timed connects",
        "• Probe SMBv1 and SMB2/3 negotiate (pure stdlib sockets + struct)",
        "• Detect SMBv1, dialects, signing required/enabled, server GUID",
        "• Query NetBIOS node status (UDP 137) for names / workgroup / MAC",
        "• Anonymous session check (no brute force, no file download)",
        "• Vulnerability HINTS only — EternalBlue note, relay risk, guest",
        "• Compare with an earlier scan; export TXT / CSV / JSON / HTML reports",
    ):
        print(color(f"  {line}", C.WHITE))
    print()
    section("What OSmbScan does NOT do")
    for line in (
        "• No exploitation, no shellcode, no EternalBlue exploit",
        "• No password spraying / brute force",
        "• No file read / write / download from shares",
        "• No CIDR wider than the configured guard (default /24)",
    ):
        print(color(f"  {line}", C.ORANGE))
    print()
    warn("AUTHORIZED USE ONLY — scan only systems you own or have permission to test.")
    hint("Built for Owl OS  ·  owlsec.org")
    print()
    section("Finding categories")
    for cat, name in CATEGORIES.items():
        print(f"  │ {color(cat, C.CYAN):<22} {name}")

def module_selftest() -> bool:
    """Unit-test packet builders / parsers with crafted buffers (offline)."""
    print_header("Self-Test — Packet Builders & Parsers")
    passed = 0
    failed = 0

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if cond:
            ok(name + (f" — {detail}" if detail else ""))
            passed += 1
        else:
            err(name + (f" — {detail}" if detail else ""))
            failed += 1

    # SMB2 negotiate builder
    pkt = build_smb2_negotiate()
    check("SMB2 negotiate length", len(pkt) >= 64 + 36,
          f"len={len(pkt)}")
    check("SMB2 protocol magic", pkt[0:4] == _SMB2_PROTOCOL)
    check("SMB2 command = NEGOTIATE",
          struct.unpack_from("<H", pkt, 12)[0] == _SMB2_NEGOTIATE)
    dialect_count = struct.unpack_from("<H", pkt, 64 + 2)[0]
    check("SMB2 dialect count", dialect_count == len(_SMB2_DIALECTS),
          f"count={dialect_count}")

    context_at, contexts = struct.unpack_from("<IH", pkt, 64 + 28)
    check("SMB 3.1.1 integrity context", contexts == 2 and context_at % 8 == 0
          and pkt[context_at:context_at + 2] == b"\x01\x00")

    # Craft a minimal SMB2 negotiate response and parse it
    # Header (64) + body with StructureSize=65, SecurityMode=0x0003 (enabled+required),
    # Dialect=0x0311, GUID, caps, sizes, times.
    hdr = bytearray(build_smb2_header(_SMB2_NEGOTIATE, message_id=0, flags=1))  # RESPONSE flag
    struct.pack_into("<I", hdr, 8, 0)  # status success
    body = bytearray()
    body += struct.pack("<HHH", 65, 0x0003, 0x0311)  # size, secmode, dialect
    body += struct.pack("<H", 0)  # NegotiateContextCount / Reserved
    guid = uuid.UUID("12345678-1234-5678-1234-567812345678").bytes_le
    body += guid
    body += struct.pack("<I", 0x00000040)  # Capabilities (ENCRYPTION)
    body += struct.pack("<III", 8388608, 8388608, 8388608)  # max sizes
    body += struct.pack("<QQ", 0, 0)  # times
    body += struct.pack("<HH", 0, 0)  # SecBufOffset / Length (pad to ≥65)
    # Ensure body at least 65 bytes (StructureSize claims 65)
    if len(body) < 65:
        body += b"\x00" * (65 - len(body))
    sample = bytes(hdr) + bytes(body)
    parsed = parse_smb2_negotiate_response(sample)
    check("Parse crafted SMB2 response ok", parsed.get("ok") is True,
          parsed.get("error", ""))
    check("Dialect 3.1.1", parsed.get("dialect") == 0x0311,
          parsed.get("dialect_name", ""))
    check("Signing required", parsed.get("signing_required") is True)
    check("Signing enabled", parsed.get("signing_enabled") is True)
    check("Server GUID round-trip",
          parsed.get("server_guid") == "12345678-1234-5678-1234-567812345678")
    check("Max version label", parsed.get("max_version") == "SMB 3.1.1")

    # SMB1 negotiate builder
    s1 = build_smb1_negotiate()
    check("SMB1 negotiate magic", s1[0:4] == _SMB1_PROTOCOL)
    check("SMB1 command NEGOTIATE", s1[4] == _SMB_COM_NEGOTIATE)
    check("SMB1 contains NT LM 0.12", b"NT LM 0.12\x00" in s1)

    # SMB1 answer as a server sends it: NT LM 0.12 (index 5), signing required,
    # 17 words, then the server GUID (CAP_EXTENDED_SECURITY)
    h1 = _smb1_header(_SMB_COM_NEGOTIATE, flags2=_SMB_FLAGS2_NT_STATUS)
    check("SMB1 header layout", h1[9:12] == b"\x18\x00\x40" and h1[30:32] == b"\x01\x00")
    words = struct.pack("<HBHHIIIIQHB", 5, 0x0F, 50, 1, 16644, 65536, 0, 0x80000000, 0, 0, 0)
    blob = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").bytes_le + b"\x00" * 8
    sample1 = h1 + bytes([len(words) // 2]) + words + struct.pack("<H", len(blob)) + blob
    p1 = parse_smb1_negotiate_response(sample1)
    check("Parse crafted SMB1 response ok", p1.get("ok") is True, p1.get("error", ""))
    check("SMB1 dialect NT LM 0.12", p1.get("dialect_name") == "NT LM 0.12")
    check("SMB1 smbv1_selected", p1.get("smbv1_selected") is True)
    check("SMB1 signing required", p1.get("signing_required") is True)
    check("SMB1 server GUID", p1.get("server_guid") == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")

    # NetBIOS encode / decode round-trip
    enc = encode_netbios_name("FILESERVER", 0x20)
    check("NetBIOS encode length", len(enc) == 33, f"len={len(enc)}")
    name, suf = decode_netbios_name(enc[:32])
    check("NetBIOS decode name", name == "FILESERVER", name)
    check("NetBIOS decode suffix", suf == 0x20, f"0x{suf:02x}")

    # Node-status packet builder
    nbq = build_netbios_node_status("*")
    check("NBNS query min length", len(nbq) >= 50, f"len={len(nbq)}")
    check("NBNS qtype NBSTAT", b"\x00\x21\x00\x01" in nbq)

    # Craft a tiny NBSTAT response
    # header + pointer-compressed answer name + RDATA with 1 name + MAC
    txn = struct.pack(">HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0)
    # Answer name as compression pointer to offset 12 (fake) — use literal instead
    aname = b"\x20" + encode_netbios_name("*", 0x00)
    rr = aname + struct.pack(">HHIH", 0x0021, 0x0001, 0, 1 + 18 + 6)
    name_entry = (b"TESTHOST" + b" " * 7 + bytes([0x20]) +
                  struct.pack(">H", 0x0400))  # 15-char name + suffix + flags
    mac = bytes.fromhex("001122334455")
    rdata = bytes([1]) + name_entry + mac
    # Fix rdlength
    rr = aname + struct.pack(">HHIH", 0x0021, 0x0001, 0, len(rdata)) + rdata
    nb_sample = txn + rr
    nbp = parse_netbios_node_status(nb_sample)
    check("NBNS parse ok", nbp.get("ok") is True, nbp.get("error", ""))
    check("NBNS server name", nbp.get("server_name") == "TESTHOST",
          nbp.get("server_name", ""))
    check("NBNS MAC", nbp.get("mac") == "00:11:22:33:44:55", nbp.get("mac", ""))

    # NBS wrap / unwrap
    wrapped = nbs_wrap(b"\xfeSMB" + b"\x00" * 60)
    mt, body = nbs_unwrap(wrapped)
    check("NBS wrap/unwrap", mt == 0 and body[:4] == _SMB2_PROTOCOL)

    # expand_targets /24 guard
    try:
        expand_targets("10.0.0.0/16", max_prefix=24)
        check("/16 rejected by guard", False)
    except TargetError:
        check("/16 rejected by guard", True)
    try:
        hs = expand_targets("127.0.0.1")
        check("single host expand", hs == ["127.0.0.1"])
    except TargetError as e:
        check("single host expand", False, str(e))

    # analyze_host produces SMBv1 critical finding
    fake = empty_host_report("192.0.2.1")
    fake["open_ports"] = [445]
    fake["ports"] = {"445": "open"}
    fake["smb1"] = {"ok": True, "smbv1_selected": True, "dialect_name": "NT LM 0.12",
                    "dialect_index": 5, "signing_enabled": False, "signing_required": False}
    fake["smb2"] = {"ok": False, "error": "skipped"}
    ff = analyze_host(fake)
    check("SMBv1 → critical finding",
          any(x["severity"] == "critical" and x["check"] == "smbv1_enabled" for x in ff))
    check("MS17-010 hint present",
          any(x["check"] == "ms17_010_hint" for x in ff))

    print()
    section("Self-test summary")
    if failed == 0:
        ok(f"All {passed} checks passed")
    else:
        err(f"{failed} failed, {passed} passed")
    return failed == 0
