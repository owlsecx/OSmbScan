from __future__ import annotations

import concurrent.futures as cf
import socket
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .ui import progress_bar

# ═══════════════════════════════════════════════════════════════
# TCP PORT DISCOVERY
# ═══════════════════════════════════════════════════════════════

def check_tcp_port(host: str, port: int, timeout: float = 3.0) -> Tuple[int, str]:
    """
    Attempt a TCP connect to host:port. Returns (port, state) where
    state is 'open', 'closed', 'filtered', or 'error'.
    Never raises; always returns within ~timeout seconds.
    """
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(float(timeout))
        rc = sock.connect_ex((host, int(port)))
        if rc == 0:
            return port, "open"
        # Common errno values: ECONNREFUSED=111 (Linux), 10061 (Windows)
        if rc in (111, 10061, 61):
            return port, "closed"
        return port, "filtered"
    except socket.timeout:
        return port, "filtered"
    except (ConnectionRefusedError, ConnectionResetError):
        return port, "closed"
    except OSError:
        return port, "error"
    except Exception:
        return port, "error"
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

def finished(pool, jobs):
    """Jobs as they finish; Ctrl+C drops those that have not started."""
    try:
        yield from cf.as_completed(jobs)
    except BaseException:
        pool.shutdown(wait=False, cancel_futures=True)
        raise


def discover_ports(host: str, ports: Sequence[int], timeout: float = 3.0,
                   threads: int = 32) -> Dict[int, str]:
    """Threaded TCP port check. Returns {port: state}."""
    results: Dict[int, str] = {}
    ports = list(ports)
    if not ports:
        return results
    workers = max(1, min(int(threads), len(ports), 128))
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(check_tcp_port, host, p, timeout): p for p in ports}
        for fut in cf.as_completed(futs):
            try:
                port, state = fut.result()
            except Exception:
                port, state = futs[fut], "error"
            results[port] = state
    return results

def discover_hosts(hosts: Sequence[str], ports: Sequence[int], timeout: float = 3.0,
                   threads: int = 32, live: bool = True) -> List[Dict[str, Any]]:
    """
    For each host, check the given ports. Returns a list of host dicts
    with 'host', 'ports' ({port: state}), 'open_ports' (list), 'reachable'.
    """
    out: List[Dict[str, Any]] = []
    total = len(hosts)
    done = 0

    def _one(h: str) -> Dict[str, Any]:
        port_map = discover_ports(h, ports, timeout=timeout, threads=min(8, len(ports) or 1))
        open_ports = sorted(p for p, s in port_map.items() if s == "open")
        return {
            "host": h,
            "ports": {str(k): v for k, v in sorted(port_map.items())},
            "open_ports": open_ports,
            "reachable": bool(open_ports),
        }

    workers = max(1, min(int(threads), total or 1))
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_one, h): h for h in hosts}
        for fut in finished(ex, futs):
            try:
                entry = fut.result()
            except Exception as e:
                entry = {
                    "host": futs[fut], "ports": {}, "open_ports": [],
                    "reachable": False, "error": str(e),
                }
            out.append(entry)
            done += 1
            if live and (done % 5 == 0 or done == total):
                sys.stdout.write("\r" + progress_bar(done, total, label=f"{done}/{total} hosts"))
                sys.stdout.flush()
    if live and total:
        print()
    out.sort(key=lambda e: tuple(int(x) for x in e["host"].split(".")))
    return out
