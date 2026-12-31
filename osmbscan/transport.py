from __future__ import annotations

import socket
import time
from typing import Tuple

from .netbios_proto import encode_netbios_name, nbs_wrap
from .smb_const import _NBS_KEEP_ALIVE, _NBS_POSITIVE_RESPONSE, _NBS_SESSION_MESSAGE, _NBS_SESSION_REQUEST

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

def _recv_frame(sock: socket.socket, deadline: float) -> Tuple[int, bytes]:
    """One NetBIOS frame: (message type, content)."""
    while True:
        hdr = _recv_exact(sock, 4, deadline)
        length = int.from_bytes(hdr[1:], "big")
        if length > 1024 * 1024:
            raise ValueError(f"implausible NetBIOS length {length}")
        body = _recv_exact(sock, length, deadline) if length else b""
        if hdr[0] != _NBS_KEEP_ALIVE:
            return hdr[0], body


def smb_connect(host: str, port: int, timeout: float) -> socket.socket:
    """
    TCP connection ready for SMB. Port 139 expects a NetBIOS session request
    first (RFC 1002 4.3.2); "*SMBSERVER" names whatever server runs there.
    """
    sock = socket.create_connection((host, int(port)), timeout=float(timeout))
    try:
        if int(port) == 139:
            names = b"\x20" + encode_netbios_name("*SMBSERVER", 0x20) + b"\x20" + encode_netbios_name("OSMBSCAN", 0x00)
            sock.sendall(nbs_wrap(names, _NBS_SESSION_REQUEST))
            kind, body = _recv_frame(sock, time.monotonic() + float(timeout))
            if kind != _NBS_POSITIVE_RESPONSE:
                raise ConnectionError(f"NetBIOS session refused (0x{(body or b'?')[0]:02x})")
        return sock
    except BaseException:
        sock.close()
        raise


def smb_exchange(sock: socket.socket, payload: bytes, timeout: float) -> bytes:
    """Send one SMB message and return the answer."""
    deadline = time.monotonic() + float(timeout)
    sock.settimeout(float(timeout))
    sock.sendall(nbs_wrap(payload))
    while True:
        kind, body = _recv_frame(sock, deadline)
        if kind != _NBS_SESSION_MESSAGE:
            raise ConnectionError(f"unexpected NetBIOS message 0x{kind:02x}")
        # an SMB2 server may first say STATUS_PENDING
        if body[:4] == b"\xfeSMB" and body[8:12] == b"\x03\x01\x00\x00":
            continue
        return body


def smb_transact(host: str, port: int, payload: bytes, timeout: float = 3.0) -> bytes:
    """One message on a connection of its own. Raises on timeout / connection failure."""
    with smb_connect(host, port, timeout) as sock:
        return smb_exchange(sock, payload, timeout)
