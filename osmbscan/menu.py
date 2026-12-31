from __future__ import annotations

import os
import sys
import time
import traceback

from .colours import C, clear, color, no_color, pause, terminal_width
from .identity import __website__
from .modules import module_about, module_cidr_scan, module_compare, module_full_scan, module_netbios, module_null_session, module_quick_discover, module_selftest, module_settings, module_single_host_detail, module_smb_probe, module_targets_file, module_vuln_hints
from .ui import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Scan",            "ports + SMB1/2 + NetBIOS + null-session"),
    ("2",  C.GREEN,   "Quick Discovery",      "TCP 139/445 open-check only"),
    ("3",  C.CYAN,    "SMB Protocol Probe",   "negotiate dialects / signing / GUID"),
    ("4",  C.CYAN,    "NetBIOS Query",        "UDP 137 node-status names + MAC"),
    ("5",  C.CYAN,    "Null-Session Hint",    "anonymous SESSION_SETUP (no brute force)"),
    ("6",  C.MAGENTA, "Vulnerability Hints",  "SMBv1 / signing / guest exposure notes"),
    ("7",  C.MAGENTA, "Single-Host Deep Dive","verbose report for one target"),
    ("8",  C.MAGENTA, "CIDR Range Scan",      "discover then probe (max /24)"),
    ("F",  C.MAGENTA, "Targets From File",    "one host / CIDR per line"),
    ("C",  C.MAGENTA, "Compare Scans",        "what changed between two JSON reports"),
    ("9",  C.BLUE,    "Self-Test",            "offline packet builder / parser checks"),
    ("S",  C.YELLOW,  "Settings",             "timeout, threads, ports, save dir ..."),
    ("A",  C.YELLOW,  "About",                "version, scope, authorized-use notice"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1":  module_full_scan,
    "2":  module_quick_discover,
    "3":  module_smb_probe,
    "4":  module_netbios,
    "5":  module_null_session,
    "6":  module_vuln_hints,
    "7":  module_single_host_detail,
    "8":  module_cidr_scan,
    "F":  module_targets_file,
    "C":  module_compare,
    "9":  module_selftest,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('[' + key + ']', clr):<{14 if no_color() else 23}}"
                  f"{color(f'{label:<22}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print()
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:
                err(f"Module error: {e}")
                if os.environ.get("OSMBSCAN_DEBUG"):
                    traceback.print_exc()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
