from __future__ import annotations

import random
import socket
import struct
from typing import Any, Dict, List, Optional

from .netbios_proto import encode_netbios_name

# ═══════════════════════════════════════════════════════════════
# NETBIOS NAME SERVICE (UDP 137) — NODE STATUS
# ═══════════════════════════════════════════════════════════════

# NetBIOS name types (suffix) → friendly label
_NB_SUFFIX_NAMES: Dict[int, str] = {
    0x00: "Workstation / Domain",
    0x01: "Messenger",
    0x03: "Messenger Service",
    0x06: "RAS Server",
    0x1B: "Domain Master Browser",
    0x1C: "Domain Controllers",
    0x1D: "Master Browser",
    0x1E: "Browser Service Elections",
    0x1F: "NetDDE",
    0x20: "File Server Service",
    0x21: "RAS Client",
    0x22: "Microsoft Exchange Interchange",
    0x23: "Microsoft Exchange Store",
    0x24: "Microsoft Exchange Directory",
    0x2B: "Lotus Notes Server",
    0x2F: "Lotus Notes",
    0x33: "Lotus Notes",
    0x87: "Microsoft Exchange MTA",
    0x6A: "Microsoft Exchange IMC",
    0xBE: "Network Monitor Agent",
    0xBF: "Network Monitor Application",
}

def build_netbios_node_status(name: str = "*") -> bytes:
    """
    Build a NetBIOS Name Service NODE STATUS REQUEST (UDP 137).
    Query type = NBSTAT (0x0021), class = IN (0x0001).
    """
    txn_id = random.randint(0, 0xFFFF)
    # Header: ID Flags QDCOUNT ANCOUNT NSCOUNT ARCOUNT
    # Flags = 0x0000 (query, recursion desired off for NBSTAT)
    header = struct.pack(">HHHHHH", txn_id, 0x0000, 1, 0, 0, 0)
    # Question: encoded name + QTYPE + QCLASS
    # Name is length-prefixed label + encoded 32-byte name + 0x00
    encoded = encode_netbios_name(name, suffix=0x00)
    question = bytes([len(encoded) - 1]) + encoded  # length of label (32) + encoded + nul already
    # encode_netbios_name already returns 32 bytes + nul = 33; the NBNS wire form is:
    #   [0x20] [32 encoded chars] [0x00]
    question = b"\x20" + encoded  # encoded includes trailing nul
    question += struct.pack(">HH", 0x0021, 0x0001)  # NBSTAT, IN
    return header + question

def parse_netbios_node_status(data: bytes) -> Dict[str, Any]:
    """
    Parse a NetBIOS NODE STATUS RESPONSE into names + MAC.
    Each name entry is 18 bytes: 15-char name + suffix + 2-byte flags.
    Trailer: 6-byte unit ID (MAC) + 40-byte stats (ignored).
    """
    result: Dict[str, Any] = {
        "ok": False, "error": "", "names": [], "workgroup": "",
        "server_name": "", "mac": "", "raw_len": len(data),
    }
    try:
        if len(data) < 12:
            result["error"] = "NBNS response too short"
            return result
        txn_id, flags, qd, an, ns, ar = struct.unpack_from(">HHHHHH", data, 0)
        result["txn_id"] = txn_id
        result["flags"] = flags
        if (flags & 0x8000) == 0:
            result["error"] = "not a response"
            return result
        # Skip question section if present
        off = 12
        for _ in range(qd):
            off = _skip_nbns_name(data, off)
            off += 4  # QTYPE + QCLASS
        if an < 1:
            result["error"] = "no answers"
            return result
        # Answer name
        off = _skip_nbns_name(data, off)
        if off + 10 > len(data):
            result["error"] = "answer header truncated"
            return result
        rtype, rclass, ttl, rdlength = struct.unpack_from(">HHIH", data, off)
        off += 10
        if rtype != 0x0021:
            result["error"] = f"unexpected type 0x{rtype:04x}"
            return result
        if off + rdlength > len(data):
            result["error"] = "RDATA truncated"
            return result
        rdata = data[off:off + rdlength]
        if not rdata:
            result["error"] = "empty RDATA"
            return result
        num_names = rdata[0]
        pos = 1
        names: List[Dict[str, Any]] = []
        for _ in range(num_names):
            if pos + 18 > len(rdata):
                break
            raw_name = rdata[pos:pos + 15]
            suffix = rdata[pos + 15]
            name_flags = struct.unpack_from(">H", rdata, pos + 16)[0]
            pos += 18
            name = "".join(c if c.isprintable() else "." for c in
                           raw_name.decode("latin-1").rstrip(" \x00"))
            is_group = bool(name_flags & 0x8000)
            entry = {
                "name": name,
                "suffix": suffix,
                "suffix_name": _NB_SUFFIX_NAMES.get(suffix, f"0x{suffix:02X}"),
                "flags": name_flags,
                "group": is_group,
                "label": f"{name}<{suffix:02X}>",
            }
            names.append(entry)
            if not is_group and suffix == 0x20 and not result["server_name"]:
                result["server_name"] = name
            if not is_group and suffix == 0x00 and not result["server_name"]:
                result["server_name"] = name
            if is_group and suffix in (0x00, 0x1E) and not result["workgroup"]:
                result["workgroup"] = name
            if is_group and suffix == 0x1C:
                result["workgroup"] = name
        result["names"] = names
        # MAC follows the name list
        if pos + 6 <= len(rdata):
            mac_bytes = rdata[pos:pos + 6]
            result["mac"] = ":".join(f"{b:02x}" for b in mac_bytes)
        result["ok"] = True
    except Exception as e:
        result["error"] = f"parse error: {e}"
    return result

def _skip_nbns_name(data: bytes, off: int) -> int:
    """Advance offset past a (possibly compressed) NBNS name."""
    if off >= len(data):
        return off
    # Compression pointer?
    if data[off] & 0xC0 == 0xC0:
        return off + 2
    while off < len(data):
        length = data[off]
        off += 1
        if length == 0:
            return off
        if length & 0xC0 == 0xC0:
            return off + 1
        off += length
    return off

def query_netbios_status(host: str, timeout: float = 3.0,
                         port: int = 137) -> Dict[str, Any]:
    """
    Send a UDP 137 NODE STATUS request and parse the response.
    Never raises; returns a result dict with ok=False on failure.
    """
    result: Dict[str, Any] = {
        "ok": False, "error": "", "host": host, "port": port,
        "names": [], "workgroup": "", "server_name": "", "mac": "",
    }
    sock: Optional[socket.socket] = None
    try:
        packet = build_netbios_node_status("*")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(float(timeout))
        sock.sendto(packet, (host, int(port)))
        data, addr = sock.recvfrom(4096)
        parsed = parse_netbios_node_status(data)
        result.update(parsed)
        result["peer"] = f"{addr[0]}:{addr[1]}"
    except socket.timeout:
        result["error"] = "UDP 137 timed out (no NetBIOS response)"
    except ConnectionRefusedError:
        result["error"] = "UDP 137 connection refused"
    except OSError as e:
        result["error"] = f"UDP 137 error: {getattr(e, 'strerror', e)}"
    except Exception as e:
        result["error"] = f"NetBIOS query failed: {e}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return result
