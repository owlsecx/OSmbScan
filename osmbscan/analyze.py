from __future__ import annotations

from typing import Any, Dict, List

from .findings import finding

# ═══════════════════════════════════════════════════════════════
# VULNERABILITY HINTS / FINDINGS GENERATOR
# ═══════════════════════════════════════════════════════════════

def analyze_host(host_report: Dict[str, Any]) -> List[Dict[str, str]]:
    """
    Turn raw probe results for one host into severity-tagged findings
    with remediation text. Hint-only — no exploitation.
    """
    findings: List[Dict[str, str]] = []
    host = host_report.get("host", "?")
    ports = host_report.get("ports", {})
    open_ports = host_report.get("open_ports", [])

    # ── Discovery ──
    if ports and not open_ports:
        findings.append(finding(
            "discovery", "ports_closed", "info",
            "No SMB ports open",
            detail=f"TCP {'/'.join(ports)} closed or filtered on {host}.",
            fix="No action required if SMB is intentionally disabled.",
        ))

    for p in open_ports:
        findings.append(finding(
            "discovery", f"port_{p}_open", "info",
            f"TCP {p} open",
            detail=f"SMB-related port {p} accepts TCP connections on {host}.",
            evidence=f"connect_ex({host},{p})=0",
        ))

    smb1 = host_report.get("smb1") or {}
    smb2 = host_report.get("smb2") or {}
    nulls = host_report.get("null_session") or {}
    nb = host_report.get("netbios") or {}

    # ── SMBv1 ──
    if smb1.get("ok") and smb1.get("smbv1_selected"):
        findings.append(finding(
            "smbv1", "smbv1_enabled", "critical",
            "SMBv1 dialect accepted",
            detail=(
                f"Server selected legacy dialect '{smb1.get('dialect_name', 'NT LM 0.12')}'. "
                "SMBv1 is obsolete and historically associated with wormable flaws "
                "(e.g. MS17-010 / EternalBlue). This is a HINT only — OSmbScan does "
                "not exploit or verify the vulnerability."
            ),
            fix=(
                "Disable SMBv1 on Windows (Remove-WindowsFeature FS-SMB1 / "
                "Set-SmbServerConfiguration -EnableSMB1Protocol $false) and on Samba "
                "(min protocol = SMB2). Patch to current security baselines."
            ),
            evidence=f"dialect_index={smb1.get('dialect_index')}",
        ))
        findings.append(finding(
            "vuln", "ms17_010_hint", "high",
            "EternalBlue / MS17-010 exposure hint",
            detail=(
                "Because SMBv1 is enabled, this host MAY be in scope for historical "
                "remote-code-execution issues such as MS17-010 if unpatched. "
                "OSmbScan does not send exploit probes — verify patch level separately "
                "with an authorized vulnerability scanner."
            ),
            fix="Apply MS17-010 (KB4012212 et al.) or later cumulative updates; disable SMBv1.",
        ))
    elif smb1.get("ok") and smb1.get("smb2_upgrade"):
        findings.append(finding(
            "smbv1", "smb2_upgrade", "pass",
            "SMB1 negotiate upgraded to SMB2+",
            detail="Server responded to SMB1 negotiate with an SMB2+ dialect — SMBv1 data plane not selected.",
        ))
    elif smb1.get("ok"):
        findings.append(finding(
            "smbv1", "smb1_negotiate_ok", "info",
            "SMB1 negotiate answered",
            detail=f"Dialect: {smb1.get('dialect_name') or 'unknown'}",
        ))
    elif open_ports and smb1.get("error") and "timed out" in smb1["error"] and not smb2.get("ok"):
        findings.append(finding(
            "smbv1", "smb1_unknown", "info",
            "SMBv1 not determined",
            detail="Neither version of the protocol was answered in time.",
        ))
    elif open_ports and smb1.get("error"):
        findings.append(finding(
            "smbv1", "smb1_no_response", "pass",
            "SMB1 negotiate not answered",
            detail=smb1.get("error", "no response"),
            fix="Good if SMBv1 is intentionally disabled.",
        ))

    # ── SMB2/3 dialect & signing ──
    if smb2.get("ok"):
        findings.append(finding(
            "protocol", "smb2_negotiate", "info",
            f"SMB2/3 dialect: {smb2.get('dialect_name') or smb2.get('max_version')}",
            detail=(
                f"Server GUID={smb2.get('server_guid') or 'n/a'}; "
                f"max_read={smb2.get('max_read')}; caps=0x{int(smb2.get('capabilities') or 0):08x}"
            ),
            evidence=f"dialect=0x{int(smb2.get('dialect') or 0):04X}",
        ))
        if smb2.get("signing_required"):
            findings.append(finding(
                "signing", "signing_required", "pass",
                "SMB signing required",
                detail="SecurityMode indicates signing is required — NTLM relay risk is reduced.",
            ))
        elif smb2.get("signing_enabled"):
            findings.append(finding(
                "signing", "signing_optional", "medium",
                "SMB signing enabled but not required",
                detail=(
                    "Clients may connect without signing. An attacker who can coerce "
                    "authentication may relay NTLM to this server."
                ),
                fix=(
                    "Require signing: Set-SmbServerConfiguration -RequireSecuritySignature $true "
                    "(Windows) or 'server signing = mandatory' (Samba)."
                ),
            ))
        else:
            findings.append(finding(
                "signing", "signing_disabled", "high",
                "SMB signing disabled",
                detail=(
                    "Neither SIGNING_ENABLED nor SIGNING_REQUIRED is set. "
                    "This significantly increases NTLM relay / man-in-the-middle risk."
                ),
                fix=(
                    "Enable and require SMB signing on the server and domain policy "
                    "(Microsoft network server: Digitally sign communications — always)."
                ),
            ))
        dialect = int(smb2.get("dialect") or 0)
        if 0 < dialect < 0x0300:
            findings.append(finding(
                "protocol", "old_smb2", "low",
                f"Older SMB2 dialect in use ({smb2.get('dialect_name')})",
                detail="Prefer SMB 3.0+ for encryption and improved signing.",
                fix="Raise minimum dialect to SMB 3.0 where clients allow.",
            ))
    elif open_ports and smb2.get("error"):
        findings.append(finding(
            "protocol", "smb2_failed", "info",
            "SMB2 negotiate failed",
            detail=smb2.get("error", ""),
        ))

    # Signing from SMB1 security mode if SMB2 absent
    if not smb2.get("ok") and smb1.get("ok") and smb1.get("smbv1_selected"):
        if smb1.get("signing_required"):
            findings.append(finding(
                "signing", "smb1_signing_required", "pass",
                "SMB1 signing required",
            ))
        elif not smb1.get("signing_enabled"):
            findings.append(finding(
                "signing", "smb1_signing_disabled", "high",
                "SMB1 signing disabled",
                detail="Legacy SMB1 security mode has neither signatures enabled nor required.",
                fix="Disable SMBv1; if it must remain, enable security signatures.",
            ))

    # ── Null / guest session ──
    if nulls.get("ok"):
        if nulls.get("anonymous_accepted") or nulls.get("guest_session"):
            label = "Guest session" if nulls.get("guest_session") else "Anonymous / null session"
            findings.append(finding(
                "session", "null_session_accepted", "high",
                f"{label} accepted",
                detail=(
                    "Server accepted an unauthenticated SMB2 SESSION_SETUP. "
                    "This may allow IPC$ enumeration or information disclosure. "
                    "Probe is authorized-use only and does not list files."
                ),
                fix=(
                    "Disable guest / anonymous access. On Windows: restrict null sessions "
                    "via RestrictNullSessAccess / RestrictAnonymous. On Samba: "
                    "'map to guest = never' and remove guest ok."
                ),
                evidence=nulls.get("session", {}).get("status_name", ""),
            ))
            if nulls.get("ipc_connected"):
                findings.append(finding(
                    "shares", "ipc_anonymous", "high",
                    "Anonymous TREE_CONNECT to IPC$ succeeded",
                    detail=(
                        "Unauthenticated tree connect to IPC$ was accepted. "
                        "OSmbScan stops here — no pipe enumeration or file access is performed."
                    ),
                    fix="Deny anonymous IPC$ access; require authenticated sessions.",
                ))
            else:
                findings.append(finding(
                    "shares", "ipc_denied", "info",
                    "IPC$ not reachable anonymously",
                    detail=nulls.get("ipc", {}).get("error") or "auth required / tree connect failed",
                ))
        elif nulls.get("auth_required"):
            findings.append(finding(
                "session", "auth_required", "pass",
                "Authentication required for SMB session",
                detail=(
                    f"Anonymous SESSION_SETUP rejected "
                    f"({nulls.get('session', {}).get('status_name', 'auth required')})."
                ),
            ))
            findings.append(finding(
                "shares", "auth_required", "pass",
                "Share access requires authentication",
                detail="No anonymous tree connect attempted / accepted.",
            ))
        if nulls.get("session", {}).get("more_processing"):
            findings.append(finding(
                "session", "ntlm_challenge", "info",
                "Server issued an NTLM challenge and refused the anonymous answer",
                detail="Normal for secured hosts. No credentials were supplied.",
            ))
    elif open_ports and nulls.get("error"):
        findings.append(finding(
            "session", "null_probe_error", "info",
            "Null-session probe incomplete",
            detail=nulls.get("error", ""),
        ))

    # ── NetBIOS ──
    if nb.get("ok"):
        names = nb.get("names") or []
        findings.append(finding(
            "netbios", "node_status", "info",
            f"NetBIOS names returned ({len(names)})",
            detail=(
                f"Server={nb.get('server_name') or '?'}; "
                f"Workgroup/Domain={nb.get('workgroup') or '?'}; "
                f"MAC={nb.get('mac') or 'n/a'}"
            ),
            evidence=", ".join(n.get("label", "") for n in names[:8]),
        ))
        if nb.get("mac") and nb.get("mac") != "00:00:00:00:00:00":
            findings.append(finding(
                "netbios", "mac_disclosed", "low",
                "Adapter MAC address disclosed via NBNS",
                detail=f"MAC {nb.get('mac')} returned in node-status trailer.",
                fix="Block UDP 137 at the perimeter; NetBIOS is rarely needed across subnets.",
            ))
    elif nb.get("error") and open_ports:
        findings.append(finding(
            "netbios", "no_response", "pass",
            "No NetBIOS node-status response",
            detail=nb.get("error", ""),
            fix="Good if NetBIOS name service is intentionally disabled.",
        ))

    return findings
