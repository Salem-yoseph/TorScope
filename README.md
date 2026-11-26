# TorScope

**TorScope** is a local-only, zero-logging network censorship, DNS tampering, and Tor circuit diagnostic dashboard built with Python (Flask) and vanilla HTML/CSS/JavaScript. It runs exclusively on `127.0.0.1:5000` with no external domain, database, or email server required.

---

## Architecture & Directory Layout

```text
TorScope/
├── app.py                     # Flask entry point and zero-logging REST API routes
├── config.py                  # Ports (9050, 9150), target domains, and Tor Directory Authorities
├── requirements.txt           # Flask, requests[socks], PySocks
├── README.md                  # Architecture, privacy policy, and setup guide
├── core/
│   ├── __init__.py
│   ├── tor_checker.py         # Verifies active Tor SOCKS5h proxy circuits via check.torproject.org/api/ip
│   ├── dns_analyzer.py        # Compares local ISP DNS resolution against Encrypted DoH (Cloudflare 1.1.1.1)
│   └── node_prober.py         # Measures TCP reachability and latency to Tor Directory Authorities
├── templates/
│   └── index.html             # Semantic, accessible dashboard UI
└── static/
    ├── css/
    │   └── style.css          # Dark-mode responsive styling (container queries, no external assets)
    └── js/
        └── app.js             # Async fetch orchestration and live DOM rendering
```

### Diagnostic Modules

1. **Tor SOCKS5 Circuit Verification (`core/tor_checker.py`)**
   - Probes local ports `9050` (Tor system daemon) and `9150` (Tor Browser).
   - Routes requests strictly over `socks5h://127.0.0.1:<port>` (forcing remote DNS resolution inside Tor) to `https://check.torproject.org/api/ip`.
   - Reports circuit status, latency, and Tor exit relay IP **only** when `IsTor` is `true`.

2. **DNS Tampering Analyzer (`core/dns_analyzer.py`)**
   - Validates hostnames against RFC 1035/1123 rules and rejects raw IPs, URLs, or internal suffixes.
   - Resolves `A` records concurrently via the OS/ISP resolver (`socket.getaddrinfo`) and encrypted DNS-over-HTTPS (`https://1.1.1.1/dns-query`).
   - Classifies results as `consistent`, `consistent_cdn` (same `/16` prefix), `mismatch`, `blocked_or_nxdomain`, `tampered_sinkhole` (non-routable/bogon local IP), or `doh_unreachable`.

3. **Tor Directory Authority Prober (`core/node_prober.py`)**
   - Measures TCP connect reachability and handshake latency to Tor's live v3 Directory Authorities and Bridge Authority (`ORPort` and `DirPort`) to identify IP or port-level censorship.

---

## Strict Zero-Logging Privacy Policy

TorScope is engineered so that user-identifying network data is never recorded, leaked, or exposed:

- **Never Queries or Displays Your Real Public IP:** TorScope never makes direct, unproxied requests to IP-echo APIs. If a local SOCKS5 port responds with `IsTor: false`, the returned `IP` field is immediately discarded (`exit_node_ip = None`).
- **Remote DNS Resolution Over Tor:** Circuit checks use `socks5h://`, ensuring hostname resolution happens through the Tor circuit rather than the local ISP resolver.
- **Zero Server Logging:** `SilentRequestHandler` and disabled Flask/Werkzeug loggers prevent HTTP requests, client addresses, or queried domains from appearing in stdout or log files.
- **Zero Persistence & Strict Caching Headers:** No database, cookies, Flask sessions, `localStorage`, or `sessionStorage` are used. All HTTP responses set `Cache-Control: no-store, no-cache, must-revalidate, max-age=0` and `Referrer-Policy: no-referrer`.
- **Self-Contained Frontend:** All styles, scripts, and SVG icons are served locally from `127.0.0.1:5000` with a strict `Content-Security-Policy` (`default-src 'self'`).

---

## Setup & Running Locally

### Prerequisites

- Python 3.10+
- Optional: [Tor Browser](https://www.torproject.org/download/) (SOCKS5 port `9150`) or the Tor daemon (SOCKS5 port `9050`) if you want to verify active Tor circuits.

### Installation

```bash
pip install -r requirements.txt
```

### Start TorScope

```bash
python app.py
```

Open your browser to:

```text
http://127.0.0.1:5000
```

### REST API Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Returns local service and zero-logging status |
| `GET` | `/api/tor-check` | Verifies SOCKS5h Tor circuits on ports 9050 and 9150 |
| `GET` / `POST` | `/api/dns-check` | Compares local DNS vs Cloudflare 1.1.1.1 DoH (`{"domains": [...]}`) |
| `GET` | `/api/node-probe` | Probes TCP reachability to Tor Directory Authorities |
| `GET` / `POST` | `/api/scan-all` | Runs all three diagnostic checks concurrently |
