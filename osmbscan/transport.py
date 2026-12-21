from __future__ import annotations

import socket
import time
from typing import List, Sequence

from .netbios_proto import nbs_wrap
from .smb_const import _NBS_POSITIVE_RESPONSE, _NBS_SESSION_MESSAGE

# ═══════════════════════════════════════════════════════════════
# SOCKET HELPERS (SMB TRANSPORT)
# ═══════════════════════════════════════════════════════════════

def _recv_exact(sock: socket.socket, n: int, deadline: float) -> bytes:
    """Receive exactly n bytes or raise socket.timeout / ConnectionError."""
    buf = bytearray()
    while len(buf) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("recv deadline exceeded")
        sock.settimeout(remaining)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by peer")
        buf.extend(chunk)
    return bytes(buf)

def smb_transact(host: str, port: int, payload: bytes, timeout: float = 3.0,
                 expect_nbs: bool = True) -> bytes:
    """
    Connect to host:port, send a NetBIOS-framed SMB PDU, read one response.
    Returns the raw SMB PDU bytes (NetBIOS header stripped when present).
    Raises on timeout / connection failure. Caller must handle exceptions.
    """
    deadline = time.monotonic() + float(timeout)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(float(timeout))
        sock.connect((host, int(port)))
        framed = nbs_wrap(payload) if expect_nbs else payload
        sock.sendall(framed)
        # Read NetBIOS header (4 bytes) then payload
        hdr = _recv_exact(sock, 4, deadline)
        msg_type = hdr[0]
        length = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3]
        if length > 1024 * 1024:
            raise ValueError(f"implausible NetBIOS length {length}")
        body = _recv_exact(sock, length, deadline) if length else b""
        if msg_type not in (_NBS_SESSION_MESSAGE, _NBS_POSITIVE_RESPONSE):
            # Still return body so callers can inspect
            return body
        return body
    finally:
        try:
            sock.close()
        except OSError:
            pass

def smb_transact_multi(host: str, port: int, payloads: Sequence[bytes],
                       timeout: float = 3.0) -> List[bytes]:
    """
    Open one TCP connection and exchange a sequence of NetBIOS-framed SMB PDUs.
    Returns a list of response bodies (one per request that got a reply).
    Useful for NEGOTIATE → SESSION_SETUP → TREE_CONNECT.
    """
    deadline = time.monotonic() + float(timeout)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    replies: List[bytes] = []
    try:
        sock.settimeout(float(timeout))
        sock.connect((host, int(port)))
        for payload in payloads:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            sock.sendall(nbs_wrap(payload))
            hdr = _recv_exact(sock, 4, deadline)
            length = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3]
            if length > 1024 * 1024:
                raise ValueError(f"implausible NetBIOS length {length}")
            body = _recv_exact(sock, length, deadline) if length else b""
            replies.append(body)
        return replies
    finally:
        try:
            sock.close()
        except OSError:
            pass
