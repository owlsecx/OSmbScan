from __future__ import annotations

import struct
from typing import Tuple

from .smb_const import _NBS_SESSION_MESSAGE

# ═══════════════════════════════════════════════════════════════
# NETBIOS SESSION FRAMING
# ═══════════════════════════════════════════════════════════════

def nbs_wrap(payload: bytes, msg_type: int = _NBS_SESSION_MESSAGE) -> bytes:
    """Wrap an SMB PDU in a NetBIOS Session Service header (4 bytes)."""
    length = len(payload)
    if length > 0xFFFFFF:
        raise ValueError("SMB payload too large for NetBIOS framing")
    return struct.pack(">B", msg_type) + struct.pack(">I", length)[1:] + payload

def nbs_unwrap(data: bytes) -> Tuple[int, bytes]:
    """
    Parse a NetBIOS Session Service header. Returns (msg_type, payload).
    Raises ValueError on truncated / malformed input.
    """
    if len(data) < 4:
        raise ValueError("NetBIOS header truncated")
    msg_type = data[0]
    length = (data[1] << 16) | (data[2] << 8) | data[3]
    if len(data) < 4 + length:
        raise ValueError(f"NetBIOS payload truncated (need {length}, have {len(data) - 4})")
    return msg_type, data[4:4 + length]

def encode_netbios_name(name: str, suffix: int = 0x20) -> bytes:
    """Encode a NetBIOS name into the 32-byte first-level encoding + nul."""
    name = (name.upper() + " " * 15)[:15]
    raw = (name + chr(suffix)).encode("ascii", errors="replace")
    out = bytearray()
    for b in raw:
        out.append(0x41 + ((b >> 4) & 0x0F))
        out.append(0x41 + (b & 0x0F))
    return bytes(out) + b"\x00"

def decode_netbios_name(encoded: bytes) -> Tuple[str, int]:
    """Decode a 32-byte first-level-encoded NetBIOS name. Returns (name, suffix)."""
    if len(encoded) < 32:
        return "", 0
    raw = bytearray()
    for i in range(0, 32, 2):
        hi = encoded[i] - 0x41
        lo = encoded[i + 1] - 0x41
        raw.append(((hi & 0x0F) << 4) | (lo & 0x0F))
    name = bytes(raw[:15]).decode("ascii", errors="replace").rstrip(" ")
    return name, raw[15]
