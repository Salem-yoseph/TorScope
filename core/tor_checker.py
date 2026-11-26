"""Tor SOCKS5 proxy and circuit verification module.

Verifies whether local Tor SOCKS5 proxies (ports 9050 / 9150) are listening
and actively routing traffic through Tor by querying check.torproject.org/api/ip
strictly over socks5h:// (so DNS resolution also happens over Tor).

Privacy invariant:
- Never makes a direct/unproxied request to any IP-echo endpoint.
- Never stores, logs, or returns an IP address unless the Tor Project API
  explicitly confirms `IsTor: true` (meaning the IP belongs to a public Tor
  exit relay, not the user).
"""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import requests

import config


def is_local_port_open(
    port: int,
    host: str = "127.0.0.1",
    timeout: float = config.TOR_SOCKS_CONNECT_TIMEOUT,
) -> bool:
    """Return True if a local TCP service is accepting connections on `port`."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def verify_socks_circuit(
    port: int,
    label: str,
    check_url: str = config.TOR_CHECK_API_URL,
    timeout: float = config.TOR_CHECK_TIMEOUT,
) -> dict[str, Any]:
    """Verify an individual local SOCKS5 port for an active Tor circuit.

    Only returns `exit_node_ip` when `IsTor` is strictly True. If a non-Tor
    proxy happens to listen on the port, any returned IP is suppressed to
    guarantee the user's real public IP is never exposed.
    """
    base_result: dict[str, Any] = {
        "port": port,
        "label": label,
        "port_open": False,
        "is_tor": False,
        "status": "inactive",
        "exit_node_ip": None,
        "latency_ms": None,
        "message": f"No SOCKS5 listener detected on 127.0.0.1:{port}.",
    }

    if not is_local_port_open(port):
        return base_result

    base_result["port_open"] = True
    proxy_uri = f"socks5h://127.0.0.1:{port}"
    proxies = {"http": proxy_uri, "https": proxy_uri}

    session = requests.Session()
    # Ignore OS proxy environment variables to ensure strict local SOCKS5 routing.
    session.trust_env = False
    started = time.perf_counter()

    try:
        response = session.get(
            check_url,
            proxies=proxies,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "TorScope/1.0"},
        )
        latency_ms = round((time.perf_counter() - started) * 1000, 1)
        response.raise_for_status()
        payload = response.json()
    except requests.exceptions.Timeout:
        base_result["status"] = "timeout"
        base_result["message"] = (
            f"Port {port} is open, but Tor circuit verification timed out."
        )
        return base_result
    except requests.exceptions.RequestException:
        base_result["status"] = "error"
        base_result["message"] = (
            f"Port {port} is open, but failed to complete a Tor SOCKS5 circuit."
        )
        return base_result
    except ValueError:
        base_result["status"] = "error"
        base_result["message"] = (
            f"Port {port} returned an unreadable response from Tor check API."
        )
        return base_result
    finally:
        session.close()

    is_tor = payload.get("IsTor") is True
    base_result["latency_ms"] = latency_ms
    base_result["is_tor"] = is_tor

    if is_tor:
        # Safe to surface: `IsTor: true` confirms this is a Tor exit relay IP.
        exit_ip = payload.get("IP")
        base_result["status"] = "active"
        base_result["exit_node_ip"] = str(exit_ip) if exit_ip else None
        base_result["message"] = (
            f"Active Tor circuit verified via SOCKS5h on port {port}."
        )
    else:
        # Privacy guard: discard payload["IP"] because non-Tor traffic reveals user IP.
        base_result["status"] = "not_tor"
        base_result["exit_node_ip"] = None
        base_result["message"] = (
            f"Port {port} responded, but traffic is not exiting through Tor. "
            "IP redacted for privacy."
        )

    return base_result


def check_tor_circuits(
    ports: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Probe all configured Tor SOCKS5 ports concurrently and summarize status."""
    targets = ports if ports is not None else config.TOR_SOCKS_PORTS
    if not targets:
        return {
            "tor_active": False,
            "active_ports": [],
            "open_ports": [],
            "circuits": [],
            "summary": "No Tor SOCKS5 ports configured.",
        }

    max_workers = min(len(targets), 4)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        circuits = list(
            executor.map(
                lambda item: verify_socks_circuit(
                    port=int(item["port"]),
                    label=str(item.get("label", f"SOCKS5 {item['port']}")),
                ),
                targets,
            )
        )

    active_ports = [c["port"] for c in circuits if c["is_tor"]]
    open_ports = [c["port"] for c in circuits if c["port_open"]]
    tor_active = len(active_ports) > 0

    if tor_active:
        port_list = ", ".join(str(p) for p in active_ports)
        summary = f"Tor circuit verified on SOCKS5 port(s): {port_list}."
    elif open_ports:
        summary = (
            "A local proxy port is open, but no active Tor circuit could be verified."
        )
    else:
        summary = (
            "No active Tor proxy detected on ports 9050 or 9150. "
            "Start Tor Browser or the Tor service to verify circuits."
        )

    return {
        "tor_active": tor_active,
        "active_ports": active_ports,
        "open_ports": open_ports,
        "circuits": circuits,
        "summary": summary,
    }
