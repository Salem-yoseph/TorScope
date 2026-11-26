"""Central configuration for TorScope.

All diagnostic defaults, proxy ports, DoH resolver settings, and Tor
Directory Authority endpoints live here. No user-identifying information or
persistent logging configuration is permitted.
"""

from __future__ import annotations

APP_NAME = "TorScope"
APP_VERSION = "1.0.0"

# Bind strictly to loopback so diagnostics remain local-only.
HOST = "127.0.0.1"
PORT = 5000

# Standard Tor SOCKS5 proxy ports on localhost.
TOR_SOCKS_PORTS: list[dict[str, object]] = [
    {"port": 9050, "label": "Tor System Daemon"},
    {"port": 9150, "label": "Tor Browser"},
]

# Official Tor check endpoint (queried ONLY over Tor SOCKS5h, never directly).
TOR_CHECK_API_URL = "https://check.torproject.org/api/ip"

# Encrypted DNS-over-HTTPS provider (direct IP avoids local DNS tampering).
DOH_PROVIDER_NAME = "Cloudflare 1.1.1.1"
DOH_ENDPOINT = "https://1.1.1.1/dns-query"

# Curated baseline domains commonly tested for DNS tampering or censorship.
DEFAULT_TARGET_DOMAINS: list[str] = [
    "torproject.org",
    "bridges.torproject.org",
    "check.torproject.org",
    "wikipedia.org",
    "eff.org",
    "signal.org",
    "duckduckgo.com",
    "github.com",
]

MAX_DOMAINS_PER_SCAN = 20

# Timeouts (seconds) tuned for responsive local diagnostics.
TOR_SOCKS_CONNECT_TIMEOUT = 1.5
TOR_CHECK_TIMEOUT = 12.0
LOCAL_DNS_TIMEOUT = 4.0
DOH_TIMEOUT = 6.0
TCP_PROBE_TIMEOUT = 3.0

# Current Tor Directory Authorities (verified against Onionoo Authority flags).
TOR_DIRECTORY_AUTHORITIES: list[dict[str, object]] = [
    {
        "name": "moria1",
        "role": "v3 Directory Authority",
        "ip": "128.31.0.39",
        "or_port": 9201,
        "dir_port": 9231,
        "region": "USA (MIT)",
    },
    {
        "name": "tor26",
        "role": "v3 Directory Authority",
        "ip": "217.196.147.77",
        "or_port": 443,
        "dir_port": 80,
        "region": "Austria",
    },
    {
        "name": "dizum",
        "role": "v3 Directory Authority",
        "ip": "45.66.35.11",
        "or_port": 443,
        "dir_port": 80,
        "region": "Netherlands",
    },
    {
        "name": "gabelmoo",
        "role": "v3 Directory Authority",
        "ip": "131.188.40.189",
        "or_port": 443,
        "dir_port": 80,
        "region": "Germany",
    },
    {
        "name": "dannenberg",
        "role": "v3 Directory Authority",
        "ip": "193.23.244.244",
        "or_port": 443,
        "dir_port": 80,
        "region": "Germany",
    },
    {
        "name": "maatuska",
        "role": "v3 Directory Authority",
        "ip": "91.223.231.13",
        "or_port": 80,
        "dir_port": 443,
        "region": "Sweden",
    },
    {
        "name": "longclaw",
        "role": "v3 Directory Authority",
        "ip": "199.58.81.140",
        "or_port": 443,
        "dir_port": 80,
        "region": "Canada",
    },
    {
        "name": "sekhmet",
        "role": "v3 Directory Authority",
        "ip": "204.13.164.118",
        "or_port": 443,
        "dir_port": 80,
        "region": "USA",
    },
    {
        "name": "faravahar",
        "role": "v3 Directory Authority",
        "ip": "216.218.219.41",
        "or_port": 443,
        "dir_port": 80,
        "region": "USA",
    },
    {
        "name": "Serge",
        "role": "Bridge Authority",
        "ip": "66.111.2.131",
        "or_port": 9001,
        "dir_port": 9030,
        "region": "USA",
    },
]
