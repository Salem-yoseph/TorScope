"""DNS tampering and censorship analysis module.

Compares local ISP/system DNS resolution against encrypted DNS-over-HTTPS
(Cloudflare 1.1.1.1) without ever querying or exposing the user's real IP.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from typing import Any

import requests

import config

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DISALLOWED_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home", ".arpa")


def validate_domain(raw_domain: str) -> str:
    """Validate and normalize a domain name for safe DNS diagnostics.

    Rejects URLs with schemes/paths, raw IP addresses, localhost, and invalid
    RFC 1035/1123 hostnames.
    """
    if not isinstance(raw_domain, str):
        raise ValueError("Domain must be a string.")

    domain = raw_domain.strip().lower().rstrip(".")
    if not domain or len(domain) > 253:
        raise ValueError("Domain must be between 1 and 253 characters.")

    if any(ch in domain for ch in ("/", "\\", ":", "@", "?", "#", " ")):
        raise ValueError(
            f"Invalid domain '{raw_domain}': enter a bare hostname without scheme, port, or path."
        )

    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError(f"'{raw_domain}' is an IP address; provide a domain name.")

    if domain == "localhost" or domain.endswith(_DISALLOWED_SUFFIXES):
        raise ValueError(f"Internal/local hostname '{raw_domain}' is not allowed.")

    labels = domain.split(".")
    if len(labels) < 2:
        raise ValueError(f"Domain '{raw_domain}' must include a valid top-level domain.")

    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise ValueError(f"Invalid hostname label '{label}' in '{raw_domain}'.")

    return domain


def _is_bogon_or_private(ip_str: str) -> bool:
    """Return True if an IPv4 address is non-routable, loopback, private, or unspecified."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _prefix_16(ip_str: str) -> str | None:
    """Return the /16 network prefix of an IPv4 address for CDN variance comparison."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return None
    octets = str(addr).split(".")
    return f"{octets[0]}.{octets[1]}"


def _lookup_system_ipv4(domain: str) -> list[str]:
    """Perform a synchronous system IPv4 DNS lookup via getaddrinfo."""
    infos = socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos if info[4]})


def resolve_local_dns(
    domain: str,
    timeout: float = config.LOCAL_DNS_TIMEOUT,
) -> dict[str, Any]:
    """Resolve `domain` using the OS / local ISP DNS resolver with bounded timeout."""
    started = time.perf_counter()
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(_lookup_system_ipv4, domain)
    try:
        ips = future.result(timeout=timeout)
        latency_ms = round((time.perf_counter() - started) * 1000, 1)
        if not ips:
            return {
                "status": "empty",
                "ips": [],
                "latency_ms": latency_ms,
                "error": "No A records returned by local resolver.",
            }
        return {
            "status": "ok",
            "ips": ips,
            "latency_ms": latency_ms,
            "error": None,
        }
    except FutureTimeoutError:
        return {
            "status": "timeout",
            "ips": [],
            "latency_ms": round(timeout * 1000, 1),
            "error": "Local DNS lookup timed out.",
        }
    except socket.gaierror as exc:
        latency_ms = round((time.perf_counter() - started) * 1000, 1)
        return {
            "status": "failed",
            "ips": [],
            "latency_ms": latency_ms,
            "error": f"Resolution failed ({exc.strerror or 'NXDOMAIN/SERVFAIL'}).",
        }
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def resolve_doh(
    domain: str,
    endpoint: str = config.DOH_ENDPOINT,
    timeout: float = config.DOH_TIMEOUT,
) -> dict[str, Any]:
    """Resolve `domain` A records over encrypted DNS-over-HTTPS (Cloudflare 1.1.1.1)."""
    session = requests.Session()
    session.trust_env = False
    started = time.perf_counter()
    try:
        response = session.get(
            endpoint,
            params={"name": domain, "type": "A"},
            headers={"Accept": "application/dns-json", "User-Agent": "TorScope/1.0"},
            timeout=timeout,
        )
        latency_ms = round((time.perf_counter() - started) * 1000, 1)
        response.raise_for_status()
        data = response.json()
    except requests.exceptions.Timeout:
        return {
            "status": "timeout",
            "dns_rcode": None,
            "ips": [],
            "latency_ms": round(timeout * 1000, 1),
            "error": "DoH request to 1.1.1.1 timed out.",
        }
    except requests.exceptions.RequestException:
        return {
            "status": "error",
            "dns_rcode": None,
            "ips": [],
            "latency_ms": None,
            "error": "Encrypted DoH resolver (1.1.1.1) unreachable.",
        }
    except ValueError:
        return {
            "status": "error",
            "dns_rcode": None,
            "ips": [],
            "latency_ms": None,
            "error": "Invalid JSON returned by DoH resolver.",
        }
    finally:
        session.close()

    rcode = data.get("Status")
    answers = data.get("Answer") or []
    ips = sorted(
        {
            str(record.get("data")).strip()
            for record in answers
            if record.get("type") == 1 and record.get("data")
        }
    )

    if rcode != 0:
        return {
            "status": "failed",
            "dns_rcode": rcode,
            "ips": ips,
            "latency_ms": latency_ms,
            "error": f"DoH returned DNS status code {rcode}.",
        }

    return {
        "status": "ok" if ips else "empty",
        "dns_rcode": rcode,
        "ips": ips,
        "latency_ms": latency_ms,
        "error": None if ips else "No A records returned by DoH.",
    }


def classify_dns_comparison(
    local_res: dict[str, Any],
    doh_res: dict[str, Any],
) -> dict[str, str]:
    """Compare local DNS and DoH answers to classify potential tampering."""
    local_ips = set(local_res.get("ips", []))
    doh_ips = set(doh_res.get("ips", []))

    if doh_res.get("status") in ("timeout", "error"):
        return {
            "verdict": "doh_unreachable",
            "severity": "warn",
            "detail": (
                "Could not reach Cloudflare 1.1.1.1 DoH to verify local DNS integrity."
            ),
        }

    if local_res.get("status") != "ok" and doh_res.get("status") == "ok":
        return {
            "verdict": "blocked_or_nxdomain",
            "severity": "danger",
            "detail": (
                "Local DNS failed to resolve while encrypted DoH succeeded — "
                "strong indicator of ISP DNS blocking."
            ),
        }

    if local_res.get("status") != "ok" and doh_res.get("status") != "ok":
        return {
            "verdict": "unresolved",
            "severity": "neutral",
            "detail": "Neither local DNS nor DoH returned A records for this domain.",
        }

    bogon_local = [ip for ip in local_ips if _is_bogon_or_private(ip)]
    bogon_doh = [ip for ip in doh_ips if _is_bogon_or_private(ip)]
    if bogon_local and not bogon_doh:
        return {
            "verdict": "tampered_sinkhole",
            "severity": "danger",
            "detail": (
                "Local DNS returned a non-routable/sinkhole IP while DoH returned "
                "public endpoints — likely DNS sinkholing or blockpage injection."
            ),
        }

    if local_ips == doh_ips or (local_ips & doh_ips):
        return {
            "verdict": "consistent",
            "severity": "ok",
            "detail": "Local DNS matches encrypted DoH resolution.",
        }

    local_prefixes = {_prefix_16(ip) for ip in local_ips} - {None}
    doh_prefixes = {_prefix_16(ip) for ip in doh_ips} - {None}
    if local_prefixes & doh_prefixes:
        return {
            "verdict": "consistent_cdn",
            "severity": "ok",
            "detail": (
                "IPs differ within the same /16 network block (typical GeoDNS/CDN rotation)."
            ),
        }

    return {
        "verdict": "mismatch",
        "severity": "warn",
        "detail": (
            "Local DNS returned completely different IP space than DoH. "
            "Could indicate DNS hijacking or regional CDN routing."
        ),
    }


def _analyze_single_domain(domain: str) -> dict[str, Any]:
    """Run local DNS and DoH concurrently for one domain and classify results."""
    with ThreadPoolExecutor(max_workers=2) as executor:
        local_future = executor.submit(resolve_local_dns, domain)
        doh_future = executor.submit(resolve_doh, domain)
        local_res = local_future.result()
        doh_res = doh_future.result()

    assessment = classify_dns_comparison(local_res, doh_res)
    return {
        "domain": domain,
        "local": local_res,
        "doh": doh_res,
        "verdict": assessment["verdict"],
        "severity": assessment["severity"],
        "detail": assessment["detail"],
    }


def analyze_dns(domains: list[str] | None = None) -> dict[str, Any]:
    """Analyze a list of domains for DNS tampering by comparing local DNS vs DoH."""
    raw_list = domains if domains is not None else config.DEFAULT_TARGET_DOMAINS
    if len(raw_list) > config.MAX_DOMAINS_PER_SCAN:
        raise ValueError(
            f"Too many domains requested (max {config.MAX_DOMAINS_PER_SCAN})."
        )

    validated: list[str] = []
    seen: set[str] = set()
    for item in raw_list:
        normalized = validate_domain(item)
        if normalized not in seen:
            seen.add(normalized)
            validated.append(normalized)

    if not validated:
        raise ValueError("Provide at least one valid domain to analyze.")

    max_workers = min(len(validated), 6)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = list(executor.map(_analyze_single_domain, validated))

    counts = {
        "total": len(results),
        "consistent": sum(1 for r in results if r["severity"] == "ok"),
        "warnings": sum(1 for r in results if r["severity"] == "warn"),
        "tampered_or_blocked": sum(1 for r in results if r["severity"] == "danger"),
    }

    return {
        "doh_provider": config.DOH_PROVIDER_NAME,
        "summary": counts,
        "results": results,
    }
