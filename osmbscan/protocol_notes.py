from __future__ import annotations

# ═══════════════════════════════════════════════════════════════
# REFERENCE — PROTOCOL NOTES (stdlib documentation aid)
# ═══════════════════════════════════════════════════════════════

_PROTOCOL_NOTES = """
OSmbScan protocol implementation notes
──────────────────────────────────────
All packets are hand-built with the Python stdlib ``struct`` module.
No third-party SMB libraries (impacket, smbprotocol, pysmb) are used.

SMB1 (MS-CIFS / MS-SMB)
  • Header is 32 bytes starting with 0xFF 'S' 'M' 'B'
  • SMB_COM_NEGOTIATE (0x72) carries a dialect list; each entry is
    0x02 + ASCII dialect string + NUL
  • Response DialectIndex selects from our advertised list; index of
    "NT LM 0.12" (or earlier) means SMBv1 was chosen
  • SecurityMode bits: 0x04 signatures enabled, 0x08 signatures required
  • SMB2 dialect strings are not offered: a server with both versions would
    answer with SMB2 and hide its SMBv1
  • CAP_EXTENDED_SECURITY (0x80000000) → ServerGUID in byte payload

SMB2 / SMB3 (MS-SMB2)
  • Header is 64 bytes starting with 0xFE 'S' 'M' 'B'
  • NEGOTIATE (0x0000) StructureSize=36; dialects as USHORT array
  • Response SecurityMode: bit0 = SIGNING_ENABLED, bit1 = SIGNING_REQUIRED
  • Dialect revision values: 0x0202, 0x0210, 0x0300, 0x0302, 0x0311
  • SMB 3.1.1 is offered with its preauth-integrity context, as required
  • SESSION_SETUP (0x0001) as the anonymous user: NTLMSSP type-1, then an
    empty type-3 (no name, no password); the second answer decides
  • TREE_CONNECT (0x0003) to \\\\host\\IPC$ is attempted only after
    an anonymous session is accepted; no file ops follow

NetBIOS Session Service (TCP 139 / framing on 445)
  • 4-byte header: type (1) + length (3, big-endian 24-bit)
  • Type 0x00 = session message (SMB PDU follows)
  • Port 139 needs a session request (0x81) for "*SMBSERVER" first

NetBIOS Name Service (UDP 137)
  • NODE STATUS (NBSTAT, type 0x0021) returns registered names + MAC
  • Names are 15 chars + suffix; group bit in name flags 0x8000

Safety guarantees
  • Every socket call uses settimeout / deadline math
  • CIDR expansion rejects prefixes wider than max_cidr (default /24)
  • No authentication brute force, no share file listing beyond IPC$
    tree-connect boolean, no exploit payloads of any kind
"""

def protocol_notes() -> str:
    return _PROTOCOL_NOTES
