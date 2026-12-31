from __future__ import annotations

import socket
from typing import Any, Dict

from .smb import build_smb1_negotiate, build_smb2_negotiate, build_smb2_session_setup_anonymous, build_smb2_tree_connect, ntlmssp_anonymous_authenticate, parse_smb1_negotiate_response, parse_smb2_negotiate_response, parse_smb2_session_setup_response, parse_smb2_tree_connect_response
from .transport import smb_connect, smb_exchange, smb_transact

# ═══════════════════════════════════════════════════════════════
# HIGH-LEVEL SMB PROBES
# ═══════════════════════════════════════════════════════════════

def probe_smb1(host: str, port: int = 445, timeout: float = 3.0) -> Dict[str, Any]:
    """Send SMB1 NEGOTIATE and parse the response. Safe, read-only."""
    result: Dict[str, Any] = {
        "ok": False, "error": "", "host": host, "port": port, "probe": "smb1",
    }
    try:
        req = build_smb1_negotiate()
        resp = smb_transact(host, port, req, timeout=timeout)
        parsed = parse_smb1_negotiate_response(resp)
        result.update(parsed)
        result["host"] = host
        result["port"] = port
        result["probe"] = "smb1"
    except socket.timeout:
        result["error"] = "SMB1 negotiate timed out"
    except (ConnectionRefusedError, ConnectionResetError, ConnectionError) as e:
        result["error"] = f"connection failed: {e}"
    except OSError as e:
        result["error"] = f"socket error: {getattr(e, 'strerror', e)}"
    except Exception as e:
        result["error"] = f"SMB1 probe failed: {e}"
    return result

def probe_smb2(host: str, port: int = 445, timeout: float = 3.0) -> Dict[str, Any]:
    """Send SMB2 NEGOTIATE and parse the response. Safe, read-only."""
    result: Dict[str, Any] = {
        "ok": False, "error": "", "host": host, "port": port, "probe": "smb2",
    }
    try:
        req = build_smb2_negotiate()
        resp = smb_transact(host, port, req, timeout=timeout)
        parsed = parse_smb2_negotiate_response(resp)
        result.update(parsed)
        result["host"] = host
        result["port"] = port
        result["probe"] = "smb2"
    except socket.timeout:
        result["error"] = "SMB2 negotiate timed out"
    except (ConnectionRefusedError, ConnectionResetError, ConnectionError) as e:
        result["error"] = f"connection failed: {e}"
    except OSError as e:
        result["error"] = f"socket error: {getattr(e, 'strerror', e)}"
    except Exception as e:
        result["error"] = f"SMB2 probe failed: {e}"
    return result

def probe_null_session(host: str, port: int = 445, timeout: float = 3.0,
                       try_ipc: bool = True) -> Dict[str, Any]:
    """
    Anonymous session check on one connection:
      1. SMB2 NEGOTIATE
      2. SMB2 SESSION_SETUP as the anonymous user (no name, no password)
      3. TREE_CONNECT to \\\\host\\IPC$ if the server lets that user in
    Does NOT brute-force, does NOT list or open files, does NOT download anything.
    """
    result: Dict[str, Any] = {
        "ok": False, "error": "", "host": host, "port": port,
        "probe": "null_session",
        "negotiate": {}, "session": {}, "ipc": {},
        "anonymous_accepted": False, "guest_session": False,
        "ipc_connected": False, "auth_required": False,
    }
    try:
        with smb_connect(host, port, timeout) as sock:
            # up to SMB 3.0.2: nothing here depends on the newest dialect
            neg = parse_smb2_negotiate_response(smb_exchange(
                sock, build_smb2_negotiate([0x0202, 0x0210, 0x0300, 0x0302], message_id=0), timeout))
            result["negotiate"] = {key: neg.get(key) for key in
                                   ("ok", "dialect_name", "signing_required", "server_guid", "error")}
            if not neg.get("ok"):
                result["error"] = neg.get("error") or "negotiate failed"
                return result
            sess = parse_smb2_session_setup_response(smb_exchange(
                sock, build_smb2_session_setup_anonymous(message_id=1), timeout))
            challenged = bool(sess.get("more_processing"))
            if challenged:
                # The challenge says nothing yet; the answer to it does
                sess = parse_smb2_session_setup_response(smb_exchange(
                    sock, build_smb2_session_setup_anonymous(
                        int(sess["session_id"]), 2, ntlmssp_anonymous_authenticate()), timeout))
            result["session"] = {key: sess.get(key) for key in
                                 ("ok", "status_name", "anonymous_accepted", "guest_session",
                                  "auth_required", "session_id", "error")}
            result["session"]["more_processing"] = challenged and not sess.get("anonymous_accepted")
            if not sess.get("ok"):
                result["error"] = sess.get("error") or "session setup failed"
                return result
            result["anonymous_accepted"] = bool(sess.get("anonymous_accepted"))
            result["guest_session"] = bool(sess.get("guest_session"))
            result["auth_required"] = not result["anonymous_accepted"]
            result["ok"] = True
            if try_ipc and result["anonymous_accepted"]:
                result["ipc"] = _ipc_tree_connect(sock, host, int(sess["session_id"]),
                                                  3 if challenged else 2, timeout)
                result["ipc_connected"] = bool(result["ipc"].get("connected"))
    except socket.timeout:
        result["error"] = "null-session probe timed out"
    except ConnectionError as e:
        result["error"] = f"connection failed: {e}"
    except OSError as e:
        result["error"] = f"socket error: {getattr(e, 'strerror', e)}"
    except Exception as e:
        result["error"] = f"null-session probe failed: {e}"
    return result


def _ipc_tree_connect(sock: socket.socket, host: str, session_id: int, message_id: int,
                      timeout: float) -> Dict[str, Any]:
    """TREE_CONNECT to IPC$ in an open session; a refusal is a result, not an error."""
    out: Dict[str, Any] = {"ok": False, "connected": False, "error": "", "status_name": "", "share": "IPC$"}
    try:
        tree = parse_smb2_tree_connect_response(smb_exchange(
            sock, build_smb2_tree_connect(f"\\\\{host}\\IPC$", session_id, message_id), timeout))
        out.update({key: tree.get(key) for key in ("ok", "connected", "error", "status_name", "tree_id")})
    except (OSError, ValueError) as e:
        out["error"] = str(e) or "no answer"
    return out
