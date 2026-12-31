from __future__ import annotations

import textwrap
from typing import Dict

from .colours import C, color
from .export import offer_clipboard
from .menu import _DISPATCH, _MENU_ITEMS
from .ui import menu_choice, print_header, section

# ═══════════════════════════════════════════════════════════════
# REMEDIATION CHEATSHEET (displayed from About / vuln module)
# ═══════════════════════════════════════════════════════════════

_REMEDIATION: Dict[str, str] = {
    "smbv1": textwrap.dedent("""\
        Windows (PowerShell as admin):
          Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
          Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force

        Samba (smb.conf):
          [global]
          min protocol = SMB2
          # or: server min protocol = SMB2_02
    """),
    "signing": textwrap.dedent("""\
        Windows:
          Set-SmbServerConfiguration -RequireSecuritySignature $true -Force
          # GPO: Microsoft network server: Digitally sign communications (always) = Enabled

        Samba (smb.conf):
          [global]
          server signing = mandatory
    """),
    "null_session": textwrap.dedent("""\
        Windows:
          # Restrict null / anonymous access
          # HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RestrictAnonymous = 1
          # HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\RestrictNullSessAccess = 1

        Samba (smb.conf):
          [global]
          map to guest = never
          restrict anonymous = 2
    """),
    "netbios": textwrap.dedent("""\
        Block UDP/TCP 137-139 at perimeter firewalls when NetBIOS
        is not required across subnets. Prefer DNS + SMB over 445/TCP.
    """),
}

def remediation_text(topic: str) -> str:
    return _REMEDIATION.get(topic, "No cheatsheet for that topic.")

def module_remediation() -> None:
    print_header("Remediation Cheatsheets")
    opts = {
        "1": "Disable SMBv1",
        "2": "Require SMB signing",
        "3": "Restrict null / guest sessions",
        "4": "NetBIOS exposure",
        "B": "Back",
    }
    ch = menu_choice(opts)
    if not ch or ch == "B":
        return
    key = {"1": "smbv1", "2": "signing", "3": "null_session", "4": "netbios"}[ch]
    section(opts[ch])
    print(color(remediation_text(key), C.WHITE))
    offer_clipboard(remediation_text(key))

# Wire remediation into the menu dispatch (optional entry)
_DISPATCH["R"] = module_remediation
_MENU_ITEMS.insert(-3, ("R", C.BLUE, "Remediation", "SMBv1 / signing / null-session fixes"))
