from __future__ import annotations

import socket
import time
from typing import Any, Dict, List

from .netbios_proto import nbs_wrap
from .smb import build_smb1_negotiate, build_smb2_negotiate, build_smb2_session_setup_anonymous, build_smb2_tree_connect, parse_smb1_negotiate_response, parse_smb2_negotiate_response, parse_smb2_session_setup_response, parse_smb2_tree_connect_response
from .transport import _recv_exact, smb_transact, smb_transact_multi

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
    Authorized-use anonymous session hint:
      1. SMB2 NEGOTIATE
      2. SMB2 SESSION_SETUP with anonymous NTLMSSP NEGOTIATE (no password)
      3. Optionally TREE_CONNECT to \\\\host\\IPC$ if session looks open
    Does NOT brute-force, does NOT list files beyond the tree-connect result,
    does NOT download anything.
    """
    result: Dict[str, Any] = {
        "ok": False, "error": "", "host": host, "port": port,
        "probe": "null_session",
        "negotiate": {}, "session": {}, "ipc": {},
        "anonymous_accepted": False, "guest_session": False,
        "ipc_connected": False, "auth_required": True,
    }
    try:
        neg_req = build_smb2_negotiate(message_id=0)
        # First get negotiate alone so we have a clean dialect / GUID
        neg_resp = smb_transact(host, port, neg_req, timeout=timeout)
        neg = parse_smb2_negotiate_response(neg_resp)
        result["negotiate"] = {
            "ok": neg.get("ok"), "dialect_name": neg.get("dialect_name"),
            "signing_required": neg.get("signing_required"),
            "server_guid": neg.get("server_guid"),
            "error": neg.get("error", ""),
        }
        if not neg.get("ok"):
            result["error"] = neg.get("error") or "negotiate failed"
            return result

        # Multi-step on a fresh connection: NEGOTIATE → SESSION_SETUP → [TREE]
        payloads: List[bytes] = [
            build_smb2_negotiate(message_id=0),
            build_smb2_session_setup_anonymous(session_id=0, message_id=1),
        ]
        replies = smb_transact_multi(host, port, payloads, timeout=timeout)
        if len(replies) < 2:
            result["error"] = "incomplete session-setup exchange"
            return result
        neg2 = parse_smb2_negotiate_response(replies[0])
        sess = parse_smb2_session_setup_response(replies[1])
        result["session"] = {
            "ok": sess.get("ok"), "status_name": sess.get("status_name"),
            "anonymous_accepted": sess.get("anonymous_accepted"),
            "guest_session": sess.get("guest_session"),
            "more_processing": sess.get("more_processing"),
            "auth_required": sess.get("auth_required"),
            "session_id": sess.get("session_id"),
            "error": sess.get("error", ""),
        }
        result["anonymous_accepted"] = bool(sess.get("anonymous_accepted"))
        result["guest_session"] = bool(sess.get("guest_session"))
        result["auth_required"] = bool(sess.get("auth_required")) and not result["anonymous_accepted"]
        result["ok"] = True

        # Best-effort IPC$ tree connect only when anonymous session looks open
        if try_ipc and result["anonymous_accepted"] and sess.get("session_id"):
            try:
                unc = f"\\\\{host}\\IPC$"
                # Re-do negotiate+session+tree on one connection
                payloads3 = [
                    build_smb2_negotiate(message_id=0),
                    build_smb2_session_setup_anonymous(session_id=0, message_id=1),
                ]
                # We need the session_id from the setup response mid-stream;
                # use a dedicated helper that chains with the observed id.
                ipc = _ipc_tree_connect_anonymous(host, port, timeout)
                result["ipc"] = ipc
                result["ipc_connected"] = bool(ipc.get("connected"))
            except Exception as e:
                result["ipc"] = {"ok": False, "error": str(e), "connected": False}
    except socket.timeout:
        result["error"] = "null-session probe timed out"
    except (ConnectionRefusedError, ConnectionResetError, ConnectionError) as e:
        result["error"] = f"connection failed: {e}"
    except OSError as e:
        result["error"] = f"socket error: {getattr(e, 'strerror', e)}"
    except Exception as e:
        result["error"] = f"null-session probe failed: {e}"
    return result

def _ipc_tree_connect_anonymous(host: str, port: int, timeout: float) -> Dict[str, Any]:
    """
    Single-connection NEGOTIATE → anonymous SESSION_SETUP → TREE_CONNECT IPC$.
    Returns a small dict; never raises past the socket layer.
    """
    out: Dict[str, Any] = {"ok": False, "connected": False, "error": "", "status_name": ""}
    deadline = time.monotonic() + float(timeout)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(float(timeout))
        sock.connect((host, int(port)))

        def _roundtrip(payload: bytes) -> bytes:
            sock.sendall(nbs_wrap(payload))
            hdr = _recv_exact(sock, 4, deadline)
            length = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3]
            return _recv_exact(sock, length, deadline) if length else b""

        _roundtrip(build_smb2_negotiate(message_id=0))
        sess_resp = _roundtrip(build_smb2_session_setup_anonymous(session_id=0, message_id=1))
        sess = parse_smb2_session_setup_response(sess_resp)
        if not sess.get("anonymous_accepted"):
            out["error"] = "anonymous session not accepted"
            out["status_name"] = sess.get("status_name", "")
            return out
        sid = int(sess.get("session_id") or 0)
        unc = f"\\\\{host}\\IPC$"
        tree_resp = _roundtrip(build_smb2_tree_connect(unc, session_id=sid, message_id=2))
        tree = parse_smb2_tree_connect_response(tree_resp)
        out["ok"] = True
        out["connected"] = bool(tree.get("connected"))
        out["status_name"] = tree.get("status_name", "")
        out["error"] = tree.get("error", "")
        out["tree_id"] = tree.get("tree_id", 0)
        out["share"] = "IPC$"
        return out
    except Exception as e:
        out["error"] = str(e)
        return out
    finally:
        try:
            sock.close()
        except OSError:
            pass
