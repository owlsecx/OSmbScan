from __future__ import annotations

import struct
import uuid
from typing import Any, Dict, Optional, Sequence

from .smb_const import _SMB1_DIALECTS, _SMB1_PROTOCOL, _SMB2_DIALECTS, _SMB2_DIALECT_NAMES, _SMB2_NEGOTIATE, _SMB2_NEGOTIATE_SIGNING_ENABLED, _SMB2_NEGOTIATE_SIGNING_REQUIRED, _SMB2_PROTOCOL, _SMB2_SESSION_SETUP, _SMB2_TREE_CONNECT, _SMB_COM_NEGOTIATE, _SMB_FLAGS2_EXT_SEC, _SMB_FLAGS2_LONG_NAMES, _SMB_FLAGS2_NT_STATUS, _SMB_FLAGS2_UNICODE, _STATUS_ACCESS_DENIED, _STATUS_ACCOUNT_DISABLED, _STATUS_BAD_NETWORK_NAME, _STATUS_INVALID_PARAMETER, _STATUS_LOGON_FAILURE, _STATUS_MORE_PROCESSING_REQUIRED, _STATUS_SUCCESS, _STATUS_USER_SESSION_DELETED, status_name

# ═══════════════════════════════════════════════════════════════
# SMB1 PACKET BUILDER / PARSER
# ═══════════════════════════════════════════════════════════════

def build_smb1_header(command: int, flags: int = 0x18, flags2: int = 0xC853,
                      mid: int = 1, uid: int = 0, tid: int = 0,
                      pid: int = 0xFEFF, status: int = 0) -> bytes:
    """
    Build a 32-byte SMB1 header (MS-CIFS wire layout):
      0  Protocol (4)   4 Command (1)   5 Flags (1)   6 Flags2 (2)
      8  PIDHigh (2)   10 SecurityFeatures (8)  [Status in first 4 when NT_STATUS]
     18  Reserved (2)  20 TID (2)  22 PID (2)  24 UID (2)  26 MID (2)
    """
    buf = bytearray(32)
    buf[0:4] = _SMB1_PROTOCOL
    buf[4] = command & 0xFF
    buf[5] = flags & 0xFF
    struct.pack_into("<H", buf, 6, flags2 & 0xFFFF)
    struct.pack_into("<H", buf, 8, 0)  # PIDHigh
    if flags2 & _SMB_FLAGS2_NT_STATUS:
        struct.pack_into("<I", buf, 10, status & 0xFFFFFFFF)
    struct.pack_into("<H", buf, 18, 0)            # Reserved
    struct.pack_into("<H", buf, 20, tid & 0xFFFF)
    struct.pack_into("<H", buf, 22, pid & 0xFFFF)
    struct.pack_into("<H", buf, 24, uid & 0xFFFF)
    struct.pack_into("<H", buf, 26, mid & 0xFFFF)
    return bytes(buf)

# Alias used by self-test / internal callers
_smb1_header = build_smb1_header

def build_smb1_negotiate(dialects: Optional[Sequence[str]] = None,
                         mid: int = 1) -> bytes:
    """
    Build an SMB_COM_NEGOTIATE request advertising the given dialects.
    Dialects are encoded as a buffer of (0x02 + ascii + NUL) entries.
    """
    dialects = list(dialects) if dialects is not None else list(_SMB1_DIALECTS)
    dialect_buf = bytearray()
    for d in dialects:
        dialect_buf.append(0x02)  # dialect buffer format
        dialect_buf.extend(d.encode("ascii", errors="replace"))
        dialect_buf.append(0x00)
    header = _smb1_header(
        _SMB_COM_NEGOTIATE,
        flags=0x18,
        flags2=_SMB_FLAGS2_UNICODE | _SMB_FLAGS2_NT_STATUS |
               _SMB_FLAGS2_EXT_SEC | _SMB_FLAGS2_LONG_NAMES | 0x0002,
        mid=mid,
    )
    # WordCount = 0 for negotiate request; ByteCount = len(dialect_buf)
    body = struct.pack("<BH", 0, len(dialect_buf)) + bytes(dialect_buf)
    return header + body

def parse_smb1_header(data: bytes) -> Dict[str, Any]:
    """Parse a 32-byte SMB1 header into a dict. Raises ValueError if not SMB1."""
    if len(data) < 32:
        raise ValueError("SMB1 header truncated")
    if data[0:4] != _SMB1_PROTOCOL:
        raise ValueError("not an SMB1 PDU")
    flags2 = struct.unpack_from("<H", data, 6)[0]
    status = struct.unpack_from("<I", data, 10)[0]
    return {
        "protocol": "SMB1",
        "command": data[4],
        "flags": data[5],
        "flags2": flags2,
        "status": status,
        "status_name": status_name(status),
        "tid": struct.unpack_from("<H", data, 20)[0],
        "pid": struct.unpack_from("<H", data, 22)[0],
        "uid": struct.unpack_from("<H", data, 24)[0],
        "mid": struct.unpack_from("<H", data, 26)[0],
    }

def parse_smb1_negotiate_response(data: bytes) -> Dict[str, Any]:
    """
    Parse an SMB_COM_NEGOTIATE response.
    Distinguishes SMBv1 dialect selection from SMB2 wildcard upgrade.
    """
    result: Dict[str, Any] = {
        "ok": False, "protocol": "SMB1", "error": "",
        "dialect_index": -1, "dialect_name": "",
        "smbv1_selected": False, "smb2_upgrade": False,
        "security_mode": 0, "signing_enabled": False, "signing_required": False,
        "max_buffer": 0, "max_mpx": 0, "vc_number": 0,
        "session_key": 0, "capabilities": 0, "system_time": 0,
        "server_guid": "", "raw": data[:64].hex() if data else "",
    }
    try:
        if not data:
            result["error"] = "empty response"
            return result
        # Could be SMB2 if server upgraded
        if data[0:4] == _SMB2_PROTOCOL:
            result["protocol"] = "SMB2"
            result["smb2_upgrade"] = True
            result["ok"] = True
            # Hand off to SMB2 parser
            smb2 = parse_smb2_negotiate_response(data)
            result.update({k: v for k, v in smb2.items()
                           if k not in ("ok", "error", "raw")})
            result["ok"] = smb2.get("ok", False)
            result["error"] = smb2.get("error", "")
            return result
        hdr = parse_smb1_header(data)
        result["status"] = hdr["status"]
        result["status_name"] = hdr["status_name"]
        if hdr["command"] != _SMB_COM_NEGOTIATE:
            result["error"] = f"unexpected SMB1 command 0x{hdr['command']:02x}"
            return result
        if len(data) < 33:
            result["error"] = "negotiate response truncated"
            return result
        word_count = data[32]
        # DialectIndex is Word[0]
        if word_count < 1 or len(data) < 35:
            result["error"] = "missing DialectIndex"
            return result
        dialect_index = struct.unpack_from("<H", data, 33)[0]
        result["dialect_index"] = dialect_index
        if dialect_index == 0xFFFF:
            result["error"] = "no mutually supported dialect"
            return result
        if dialect_index < len(_SMB1_DIALECTS):
            dname = _SMB1_DIALECTS[dialect_index]
            result["dialect_name"] = dname
            if dname.startswith("SMB 2"):
                result["smb2_upgrade"] = True
                result["smbv1_selected"] = False
            else:
                result["smbv1_selected"] = True
        else:
            result["dialect_name"] = f"index={dialect_index}"
            result["smbv1_selected"] = dialect_index <= 5
        # Extended response (NT LM 0.12 style) has WordCount = 17
        if word_count >= 13 and len(data) >= 33 + 2 * word_count:
            # Words: DialectIndex(1), SecurityMode(1), MaxMpxCount, MaxNumberVCs,
            #        MaxBufferSize(2 words), MaxRawSize(2), SessionKey(2),
            #        Capabilities(2), SystemTime(4), ServerTimeZone(1), ChallengeLength(1)
            off = 33
            # DialectIndex already read
            off += 2
            security_mode = struct.unpack_from("<H", data, off)[0]; off += 2
            result["security_mode"] = security_mode
            # SecurityMode bits: 0x01 = user-level, 0x02 = encrypt passwords,
            #   0x04 = security signatures enabled, 0x08 = signatures required
            result["signing_enabled"] = bool(security_mode & 0x04)
            result["signing_required"] = bool(security_mode & 0x08)
            if word_count >= 17:
                result["max_mpx"] = struct.unpack_from("<H", data, off)[0]; off += 2
                result["vc_number"] = struct.unpack_from("<H", data, off)[0]; off += 2
                result["max_buffer"] = struct.unpack_from("<I", data, off)[0]; off += 4
                off += 4  # MaxRawSize
                result["session_key"] = struct.unpack_from("<I", data, off)[0]; off += 4
                result["capabilities"] = struct.unpack_from("<I", data, off)[0]; off += 4
                if off + 8 <= 33 + 2 * word_count:
                    result["system_time"] = struct.unpack_from("<Q", data, off)[0]
            # ByteCount + optional ServerGUID (16) when CAP_EXTENDED_SECURITY
            bc_off = 33 + 2 * word_count
            if len(data) >= bc_off + 2:
                byte_count = struct.unpack_from("<H", data, bc_off)[0]
                blob = data[bc_off + 2: bc_off + 2 + byte_count]
                if (result["capabilities"] & 0x80000000) and len(blob) >= 16:
                    result["server_guid"] = str(uuid.UUID(bytes_le=blob[:16]))
        result["ok"] = True
    except Exception as e:
        result["error"] = f"parse error: {e}"
    return result

# ═══════════════════════════════════════════════════════════════
# SMB2 PACKET BUILDER / PARSER
# ═══════════════════════════════════════════════════════════════

def build_smb2_header(command: int, message_id: int = 1, session_id: int = 0,
                      tree_id: int = 0, credit_charge: int = 1,
                      credits_requested: int = 1, flags: int = 0,
                      status: int = 0) -> bytes:
    """
    Build a 64-byte SMB2 header (MS-SMB2 §2.2.1.2).
      ProtocolId(4) StructureSize(2)=64 HeaderLength
      CreditCharge(2) Status(4) Command(2) CreditRequest(2)
      Flags(4) NextCommand(4) MessageId(8) ProcessId/Reserved(4)
      TreeId(4) SessionId(8) Signature(16)
    """
    buf = bytearray(64)
    buf[0:4] = _SMB2_PROTOCOL
    struct.pack_into("<H", buf, 4, 64)                          # StructureSize
    struct.pack_into("<H", buf, 6, credit_charge & 0xFFFF)
    struct.pack_into("<I", buf, 8, status & 0xFFFFFFFF)
    struct.pack_into("<H", buf, 12, command & 0xFFFF)
    struct.pack_into("<H", buf, 14, credits_requested & 0xFFFF)
    struct.pack_into("<I", buf, 16, flags & 0xFFFFFFFF)
    struct.pack_into("<I", buf, 20, 0)                          # NextCommand
    struct.pack_into("<Q", buf, 24, message_id & 0xFFFFFFFFFFFFFFFF)
    struct.pack_into("<I", buf, 32, 0xFEFF)                     # ProcessId (AsyncId low)
    struct.pack_into("<I", buf, 36, tree_id & 0xFFFFFFFF)
    struct.pack_into("<Q", buf, 40, session_id & 0xFFFFFFFFFFFFFFFF)
    # Signature[16] left zero
    return bytes(buf)

def parse_smb2_header(data: bytes) -> Dict[str, Any]:
    """Parse a 64-byte SMB2 header. Raises ValueError if not SMB2."""
    if len(data) < 64:
        raise ValueError("SMB2 header truncated")
    if data[0:4] != _SMB2_PROTOCOL:
        raise ValueError("not an SMB2 PDU")
    return {
        "protocol": "SMB2",
        "structure_size": struct.unpack_from("<H", data, 4)[0],
        "credit_charge": struct.unpack_from("<H", data, 6)[0],
        "status": struct.unpack_from("<I", data, 8)[0],
        "status_name": status_name(struct.unpack_from("<I", data, 8)[0]),
        "command": struct.unpack_from("<H", data, 12)[0],
        "credits": struct.unpack_from("<H", data, 14)[0],
        "flags": struct.unpack_from("<I", data, 16)[0],
        "next_command": struct.unpack_from("<I", data, 20)[0],
        "message_id": struct.unpack_from("<Q", data, 24)[0],
        "tree_id": struct.unpack_from("<I", data, 36)[0],
        "session_id": struct.unpack_from("<Q", data, 40)[0],
        "signature": data[48:64].hex(),
    }

def build_smb2_negotiate(dialects: Optional[Sequence[int]] = None,
                         message_id: int = 0,
                         signing_enabled: bool = True) -> bytes:
    """
    Build an SMB2 NEGOTIATE request (MS-SMB2 §2.2.3).
    StructureSize = 36; Dialects is an array of USHORT following the fixed body.
    """
    dialects = list(dialects) if dialects is not None else [d for d, _ in _SMB2_DIALECTS]
    header = build_smb2_header(_SMB2_NEGOTIATE, message_id=message_id)
    # Negotiate request body (36 bytes fixed + 2*N dialects)
    # StructureSize(2)=36 DialectCount(2) SecurityMode(2) Reserved(2)
    # Capabilities(4) ClientGuid(16) NegotiateContextOffset/ClientStartTime(8)
    client_guid = uuid.uuid4().bytes  # random per probe
    security_mode = _SMB2_NEGOTIATE_SIGNING_ENABLED if signing_enabled else 0
    body = struct.pack(
        "<HHHHI",
        36,                     # StructureSize
        len(dialects),          # DialectCount
        security_mode,          # SecurityMode
        0,                      # Reserved
        0,                      # Capabilities (no DFS / leasing advertised)
    )
    body += client_guid
    body += struct.pack("<Q", 0)  # NegotiateContextOffset / ClientStartTime
    for d in dialects:
        body += struct.pack("<H", d & 0xFFFF)
    return header + body

def parse_smb2_negotiate_response(data: bytes) -> Dict[str, Any]:
    """
    Parse an SMB2 NEGOTIATE response (MS-SMB2 §2.2.4).
    Extracts dialect, security mode (signing), server GUID, capabilities,
    max sizes, and system time.
    """
    result: Dict[str, Any] = {
        "ok": False, "protocol": "SMB2", "error": "",
        "dialect": 0, "dialect_name": "",
        "security_mode": 0,
        "signing_enabled": False, "signing_required": False,
        "server_guid": "", "capabilities": 0,
        "max_transact": 0, "max_read": 0, "max_write": 0,
        "system_time": 0, "server_start_time": 0,
        "max_version": "", "raw": data[:80].hex() if data else "",
    }
    try:
        if not data:
            result["error"] = "empty response"
            return result
        if data[0:4] == _SMB1_PROTOCOL:
            # Server answered with SMB1 — rare for an SMB2-only probe
            result["protocol"] = "SMB1"
            return parse_smb1_negotiate_response(data)
        hdr = parse_smb2_header(data)
        result["status"] = hdr["status"]
        result["status_name"] = hdr["status_name"]
        result["session_id"] = hdr["session_id"]
        if hdr["command"] != _SMB2_NEGOTIATE:
            result["error"] = f"unexpected SMB2 command 0x{hdr['command']:04x}"
            return result
        if hdr["status"] not in (0, _STATUS_SUCCESS):
            # Some stacks still return body on error; keep parsing if possible
            if len(data) < 64 + 64:
                result["error"] = f"negotiate failed: {hdr['status_name']}"
                return result
        if len(data) < 64 + 64:
            result["error"] = "SMB2 negotiate response truncated"
            return result
        body = data[64:]
        structure_size = struct.unpack_from("<H", body, 0)[0]
        if structure_size < 65:
            # StructureSize is 65 for negotiate response (odd on purpose)
            pass
        security_mode = struct.unpack_from("<H", body, 2)[0]
        dialect = struct.unpack_from("<H", body, 4)[0]
        # NegotiateContextCount at offset 6 (USHORT) for 3.1.1
        # ServerGuid at offset 8 (16 bytes)
        # Capabilities at offset 24 (UINT32)
        # MaxTransactSize 28, MaxReadSize 32, MaxWriteSize 36
        # SystemTime 40 (UINT64), ServerStartTime 48 (UINT64)
        result["security_mode"] = security_mode
        result["signing_enabled"] = bool(security_mode & _SMB2_NEGOTIATE_SIGNING_ENABLED)
        result["signing_required"] = bool(security_mode & _SMB2_NEGOTIATE_SIGNING_REQUIRED)
        result["dialect"] = dialect
        result["dialect_name"] = _SMB2_DIALECT_NAMES.get(dialect, f"0x{dialect:04X}")
        if len(body) >= 8 + 16:
            result["server_guid"] = str(uuid.UUID(bytes_le=body[8:24]))
        if len(body) >= 28:
            result["capabilities"] = struct.unpack_from("<I", body, 24)[0]
        if len(body) >= 40:
            result["max_transact"] = struct.unpack_from("<I", body, 28)[0]
            result["max_read"] = struct.unpack_from("<I", body, 32)[0]
            result["max_write"] = struct.unpack_from("<I", body, 36)[0]
        if len(body) >= 56:
            result["system_time"] = struct.unpack_from("<Q", body, 40)[0]
            result["server_start_time"] = struct.unpack_from("<Q", body, 48)[0]
        # Derive a friendly max-version label
        if dialect >= 0x0311:
            result["max_version"] = "SMB 3.1.1"
        elif dialect >= 0x0302:
            result["max_version"] = "SMB 3.0.2"
        elif dialect >= 0x0300:
            result["max_version"] = "SMB 3.0"
        elif dialect >= 0x0210:
            result["max_version"] = "SMB 2.1"
        elif dialect >= 0x0202:
            result["max_version"] = "SMB 2.0.2"
        else:
            result["max_version"] = result["dialect_name"]
        result["ok"] = True
    except Exception as e:
        result["error"] = f"parse error: {e}"
    return result

def build_smb2_session_setup_anonymous(session_id: int = 0,
                                       message_id: int = 1,
                                       security_blob: Optional[bytes] = None) -> bytes:
    """
    Build an SMB2 SESSION_SETUP request with an empty / anonymous security
    buffer. This is a *hint* probe only — we never supply credentials and
    never attempt password guessing.
    """
    header = build_smb2_header(_SMB2_SESSION_SETUP, message_id=message_id,
                               session_id=session_id)
    # Prefer a minimal NTLMSSP NEGOTIATE message (anonymous) so the server
    # has something to chew on; fall back to empty blob.
    if security_blob is None:
        security_blob = _ntlmssp_negotiate_anonymous()
    # SESSION_SETUP request body (MS-SMB2 §2.2.5):
    # StructureSize(2)=25 Flags(1) SecurityMode(1) Capabilities(4)
    # Channel(4) SecurityBufferOffset(2) SecurityBufferLength(2)
    # PreviousSessionId(8) + SecurityBuffer
    # SecurityBufferOffset is from the start of the SMB2 header.
    sec_offset = 64 + 24  # header + fixed body
    body = struct.pack(
        "<HBBIIHHQ",
        25,                                         # StructureSize
        0,                                          # Flags
        _SMB2_NEGOTIATE_SIGNING_ENABLED,            # SecurityMode
        0,                                          # Capabilities
        0,                                          # Channel
        sec_offset,                                 # SecurityBufferOffset
        len(security_blob),                         # SecurityBufferLength
        0,                                          # PreviousSessionId
    )
    return header + body + security_blob

def _ntlmssp_negotiate_anonymous() -> bytes:
    """
    Minimal NTLMSSP NEGOTIATE message (type 1) with no credentials —
    flags request Unicode, NTLM, Target Name. Used only as an anonymous
    session-setup hint; never carries a password.
    """
    signature = b"NTLMSSP\x00"
    msg_type = struct.pack("<I", 1)  # Negotiate
    # Flags: UNICODE | OEM | REQUEST_TARGET | NTLM | ALWAYS_SIGN | NEG_128 | NEG_56
    flags = 0x00000001 | 0x00000002 | 0x00000004 | 0x00000200 | 0x00008000 | 0x20000000 | 0x80000000
    # DomainNameFields + WorkstationFields (empty) — 8+8 bytes of zeros after flags
    return signature + msg_type + struct.pack("<I", flags) + (b"\x00" * 16)

def parse_smb2_session_setup_response(data: bytes) -> Dict[str, Any]:
    """Parse SMB2 SESSION_SETUP response; classify anonymous acceptance."""
    result: Dict[str, Any] = {
        "ok": False, "error": "", "status": 0, "status_name": "",
        "session_id": 0, "session_flags": 0,
        "anonymous_accepted": False, "guest_session": False,
        "more_processing": False, "auth_required": False,
        "raw": data[:64].hex() if data else "",
    }
    try:
        if not data or len(data) < 64:
            result["error"] = "session setup response truncated"
            return result
        if data[0:4] != _SMB2_PROTOCOL:
            result["error"] = "not SMB2"
            return result
        hdr = parse_smb2_header(data)
        result["status"] = hdr["status"]
        result["status_name"] = hdr["status_name"]
        result["session_id"] = hdr["session_id"]
        st = hdr["status"] & 0xFFFFFFFF
        if st == _STATUS_SUCCESS:
            result["ok"] = True
            result["anonymous_accepted"] = True
            if len(data) >= 64 + 8:
                # StructureSize(2) SessionFlags(2) ...
                result["session_flags"] = struct.unpack_from("<H", data, 64 + 2)[0]
                # SMB2_SESSION_FLAG_IS_GUEST = 0x0001, IS_NULL = 0x0002
                result["guest_session"] = bool(result["session_flags"] & 0x0001)
                if result["session_flags"] & 0x0002:
                    result["anonymous_accepted"] = True
        elif st == _STATUS_MORE_PROCESSING_REQUIRED:
            result["ok"] = True
            result["more_processing"] = True
            # Server wants a type-3; we stop here (no credential supply)
            result["auth_required"] = True
        elif st in (_STATUS_LOGON_FAILURE, _STATUS_ACCESS_DENIED,
                    _STATUS_ACCOUNT_DISABLED, _STATUS_INVALID_PARAMETER):
            result["ok"] = True
            result["auth_required"] = True
            result["anonymous_accepted"] = False
        else:
            result["ok"] = True
            result["auth_required"] = True
            result["error"] = f"session setup status {result['status_name']}"
    except Exception as e:
        result["error"] = f"parse error: {e}"
    return result

def build_smb2_tree_connect(path: str, session_id: int, message_id: int = 2) -> bytes:
    """Build an SMB2 TREE_CONNECT request for the given UNC path (e.g. \\\\host\\IPC$)."""
    header = build_smb2_header(_SMB2_TREE_CONNECT, message_id=message_id,
                               session_id=session_id)
    path_bytes = path.encode("utf-16le", errors="replace")
    # StructureSize(2)=9 Reserved/Flags(2) PathOffset(2) PathLength(2) + Path
    path_offset = 64 + 8
    body = struct.pack("<HHHH", 9, 0, path_offset, len(path_bytes))
    return header + body + path_bytes

def parse_smb2_tree_connect_response(data: bytes) -> Dict[str, Any]:
    """Parse SMB2 TREE_CONNECT response."""
    result: Dict[str, Any] = {
        "ok": False, "error": "", "status": 0, "status_name": "",
        "tree_id": 0, "share_type": 0, "share_flags": 0,
        "connected": False,
    }
    try:
        if not data or len(data) < 64:
            result["error"] = "tree connect truncated"
            return result
        hdr = parse_smb2_header(data)
        result["status"] = hdr["status"]
        result["status_name"] = hdr["status_name"]
        result["tree_id"] = hdr["tree_id"]
        st = hdr["status"] & 0xFFFFFFFF
        if st == _STATUS_SUCCESS:
            result["ok"] = True
            result["connected"] = True
            if len(data) >= 64 + 16:
                result["share_type"] = struct.unpack_from("<B", data, 64 + 2)[0]
                result["share_flags"] = struct.unpack_from("<I", data, 64 + 4)[0]
        elif st in (_STATUS_ACCESS_DENIED, _STATUS_BAD_NETWORK_NAME,
                    _STATUS_LOGON_FAILURE, _STATUS_USER_SESSION_DELETED):
            result["ok"] = True
            result["connected"] = False
            result["error"] = result["status_name"]
        else:
            result["ok"] = True
            result["connected"] = False
            result["error"] = result["status_name"]
    except Exception as e:
        result["error"] = f"parse error: {e}"
    return result
