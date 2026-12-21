from __future__ import annotations

import ipaddress
import socket
from typing import List, Optional

# ═══════════════════════════════════════════════════════════════
# TARGET / PORT HELPERS
# ═══════════════════════════════════════════════════════════════

class TargetError(ValueError):
    """Raised for invalid or oversized scan targets."""

def parse_ports(spec: str) -> List[int]:
    """Parse '139,445' or '139-445' style port lists into a sorted unique list."""
    ports: set = set()
    raw = (spec or "").replace(" ", "")
    if not raw:
        return [139, 445]
    for chunk in raw.split(","):
        if not chunk:
            continue
        if "-" in chunk:
            a, b = chunk.split("-", 1)
            try:
                lo, hi = int(a), int(b)
            except ValueError as e:
                raise TargetError(f"invalid port range '{chunk}'") from e
            if lo > hi:
                lo, hi = hi, lo
            if not (1 <= lo <= 65535 and 1 <= hi <= 65535):
                raise TargetError(f"port out of range in '{chunk}'")
            for p in range(lo, hi + 1):
                ports.add(p)
        else:
            try:
                p = int(chunk)
            except ValueError as e:
                raise TargetError(f"invalid port '{chunk}'") from e
            if not 1 <= p <= 65535:
                raise TargetError(f"port out of range: {p}")
            ports.add(p)
    return sorted(ports)

def resolve_host(target: str) -> Optional[str]:
    """Resolve a hostname to an IPv4 address, or None on failure."""
    try:
        return socket.gethostbyname(target.strip())
    except (socket.gaierror, OSError, UnicodeError):
        return None

def expand_targets(spec: str, max_prefix: int = 24) -> List[str]:
    """
    Expand a host, hostname, or CIDR into a list of IPv4 addresses.
    Enforces a minimum prefix length (default /24) so large ranges
    cannot be accidentally requested. Hostnames are resolved first.
    """
    spec = (spec or "").strip().strip("'\"")
    if not spec:
        raise TargetError("empty target")
    # CIDR?
    if "/" in spec:
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except ValueError as e:
            raise TargetError(f"invalid CIDR '{spec}': {e}") from e
        if net.version != 4:
            raise TargetError("only IPv4 CIDR is supported")
        if net.prefixlen < max_prefix:
            raise TargetError(
                f"CIDR /{net.prefixlen} is wider than the /{max_prefix} safety guard "
                f"({net.num_addresses} hosts). Narrow the range or raise max_cidr in settings."
            )
        hosts = [str(h) for h in net.hosts()]
        if not hosts and net.num_addresses == 1:
            hosts = [str(net.network_address)]
        return hosts
    # Bare IP?
    try:
        ip = ipaddress.ip_address(spec)
        if ip.version != 4:
            raise TargetError("only IPv4 addresses are supported")
        return [str(ip)]
    except ValueError:
        pass
    # Hostname
    ip_s = resolve_host(spec)
    if not ip_s:
        raise TargetError(f"could not resolve host '{spec}'")
    return [ip_s]

def is_private_or_loopback(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return bool(addr.is_private or addr.is_loopback or addr.is_link_local)
    except ValueError:
        return False
