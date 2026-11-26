"""Tor Directory Authority reachability and latency prober.

Performs direct TCP connect timing checks against Tor Directory Authorities'
ORPort and DirPort endpoints to detect network-level IP/port filtering.
"""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import config


def probe_tcp_port(
    ip: str,
    port: int,
    timeout: float = config.TCP_PROBE_TIMEOUT,
) -> dict[str, Any]:
    """Measure TCP handshake reachability and latency (ms) to `ip:port`."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    started = time.perf_counter()
    try:
        sock.connect((ip, port))
        latency_ms = round((time.perf_counter() - started) * 1000, 1)
        return {
            "port": port,
            "reachable": True,
            "latency_ms": latency_ms,
            "error": None,
        }
    except socket.timeout:
        return {
            "port": port,
            "reachable": False,
            "latency_ms": None,
            "error": "timeout",
        }
    except ConnectionRefusedError:
        return {
            "port": port,
            "reachable": False,
            "latency_ms": None,
            "error": "refused",
        }
    except OSError:
        return {
            "port": port,
            "reachable": False,
            "latency_ms": None,
            "error": "unreachable",
        }
    finally:
        sock.close()


def probe_authority(
    authority: dict[str, Any],
    timeout: float = config.TCP_PROBE_TIMEOUT,
) -> dict[str, Any]:
    """Probe both ORPort and DirPort for a single Tor Directory Authority."""
    ip = str(authority["ip"])
    or_port = int(authority["or_port"])
    dir_port = int(authority["dir_port"])

    with ThreadPoolExecutor(max_workers=2) as executor:
        or_future = executor.submit(probe_tcp_port, ip, or_port, timeout)
        dir_future = executor.submit(probe_tcp_port, ip, dir_port, timeout)
        or_res = or_future.result()
        dir_res = dir_future.result()

    if or_res["reachable"] and dir_res["reachable"]:
        status = "reachable"
    elif or_res["reachable"] or dir_res["reachable"]:
        status = "partial"
    else:
        status = "blocked"

    return {
        "name": authority["name"],
        "role": authority.get("role", "v3 Directory Authority"),
        "ip": ip,
        "region": authority.get("region", ""),
        "status": status,
        "or_port": or_res,
        "dir_port": dir_res,
    }


def probe_directory_authorities(
    authorities: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Probe all configured Tor Directory Authorities concurrently."""
    targets = (
        authorities if authorities is not None else config.TOR_DIRECTORY_AUTHORITIES
    )
    if not targets:
        return {
            "summary": {
                "total": 0,
                "reachable": 0,
                "partial": 0,
                "blocked": 0,
                "reachability_pct": 0.0,
                "avg_or_latency_ms": None,
                "assessment": "No Directory Authorities configured.",
            },
            "authorities": [],
        }

    max_workers = min(len(targets), 10)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = list(executor.map(probe_authority, targets))

    total = len(results)
    reachable_count = sum(1 for r in results if r["status"] == "reachable")
    partial_count = sum(1 for r in results if r["status"] == "partial")
    blocked_count = sum(1 for r in results if r["status"] == "blocked")

    or_latencies = [
        r["or_port"]["latency_ms"]
        for r in results
        if r["or_port"]["reachable"] and r["or_port"]["latency_ms"] is not None
    ]
    avg_or_latency = (
        round(sum(or_latencies) / len(or_latencies), 1) if or_latencies else None
    )

    accessible_count = reachable_count + partial_count
    reachability_pct = round((accessible_count / total) * 100, 1)

    if accessible_count == 0:
        assessment = (
            "All Tor Directory Authorities timed out or were unreachable. "
            "Direct Tor connections appear blocked; Bridges/Pluggable Transports may be required."
        )
    elif blocked_count > 0:
        assessment = (
            f"{accessible_count}/{total} authorities accessible ({blocked_count} blocked). "
            "Partial filtering or transient network interference detected."
        )
    else:
        assessment = (
            f"All {total} Tor Directory Authorities are reachable on TCP."
        )

    return {
        "summary": {
            "total": total,
            "reachable": reachable_count,
            "partial": partial_count,
            "blocked": blocked_count,
            "reachability_pct": reachability_pct,
            "avg_or_latency_ms": avg_or_latency,
            "assessment": assessment,
        },
        "authorities": results,
    }
