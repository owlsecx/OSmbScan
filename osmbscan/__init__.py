# OSmbScan — SMB / NetBIOS Exposure Scanner
# Pure-stdlib SMB/NetBIOS exposure scanner: threaded TCP discovery on 139/445,
# hand-built SMB1/SMB2 negotiate probes (dialects, signing, SMBv1, server GUID),
# NetBIOS UDP 137 node-status, anonymous/null-session hints, vulnerability hints
# with remediation, per-host reports and TXT/CSV/JSON export. Safe enumeration,
# no exploitation. Authorized use only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"

# Register the optional "Remediation" menu entry (bare module-level wiring).
from . import remediation  # noqa: E402,F401
