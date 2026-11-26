"""TorScope Flask application and zero-logging REST API.

Runs strictly on loopback (127.0.0.1:5000). Disables HTTP access logging,
sessions, cookies, and response caching so no IP addresses or diagnostic
queries are ever recorded to disk or stdout.
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from flask import Flask, Response, jsonify, render_template, request
from werkzeug.serving import WSGIRequestHandler

import config
from core import analyze_dns, check_tor_circuits, probe_directory_authorities


class SilentRequestHandler(WSGIRequestHandler):
    """WSGI request handler that suppresses all HTTP access logs."""

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        return

    def log_message(self, format: str, *args: Any) -> None:
        return

    def log_error(self, format: str, *args: Any) -> None:
        return


def _configure_zero_logging(app: Flask) -> None:
    """Disable Flask and Werkzeug loggers to guarantee zero-logging operation."""
    werkzeug_logger = logging.getLogger("werkzeug")
    werkzeug_logger.disabled = True
    app.logger.disabled = True


def create_app() -> Flask:
    """Application factory for TorScope."""
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False
    _configure_zero_logging(app)

    @app.after_request
    def apply_privacy_and_security_headers(response: Response) -> Response:
        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate, max-age=0"
        )
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self'; "
            "script-src 'self'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'"
        )
        return response

    @app.route("/", methods=["GET"])
    def index() -> str:
        return render_template(
            "index.html",
            app_name=config.APP_NAME,
            app_version=config.APP_VERSION,
            default_domains=config.DEFAULT_TARGET_DOMAINS,
            socks_ports=config.TOR_SOCKS_PORTS,
            authorities_count=len(config.TOR_DIRECTORY_AUTHORITIES),
            doh_provider=config.DOH_PROVIDER_NAME,
        )

    @app.route("/api/health", methods=["GET"])
    def api_health() -> Response:
        return jsonify(
            {
                "status": "ok",
                "app": config.APP_NAME,
                "version": config.APP_VERSION,
                "zero_logging": True,
                "local_only": True,
            }
        )

    @app.route("/api/tor-check", methods=["GET"])
    def api_tor_check() -> Response:
        result = check_tor_circuits()
        return jsonify(result)

    @app.route("/api/dns-check", methods=["GET", "POST"])
    def api_dns_check() -> tuple[Response, int] | Response:
        domains: list[str] | None = None
        if request.method == "POST":
            payload = request.get_json(silent=True) or {}
            raw_domains = payload.get("domains")
            if raw_domains is not None:
                if not isinstance(raw_domains, list):
                    return (
                        jsonify({"error": "Field 'domains' must be a list of strings."}),
                        400,
                    )
                cleaned = [str(d).strip() for d in raw_domains if str(d).strip()]
                if cleaned:
                    domains = cleaned

        try:
            result = analyze_dns(domains=domains)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        return jsonify(result)

    @app.route("/api/node-probe", methods=["GET"])
    def api_node_probe() -> Response:
        result = probe_directory_authorities()
        return jsonify(result)

    @app.route("/api/scan-all", methods=["GET", "POST"])
    def api_scan_all() -> tuple[Response, int] | Response:
        domains: list[str] | None = None
        if request.method == "POST":
            payload = request.get_json(silent=True) or {}
            raw_domains = payload.get("domains")
            if raw_domains is not None:
                if not isinstance(raw_domains, list):
                    return (
                        jsonify({"error": "Field 'domains' must be a list of strings."}),
                        400,
                    )
                cleaned = [str(d).strip() for d in raw_domains if str(d).strip()]
                if cleaned:
                    domains = cleaned

        try:
            with ThreadPoolExecutor(max_workers=3) as executor:
                tor_future = executor.submit(check_tor_circuits)
                dns_future = executor.submit(analyze_dns, domains)
                node_future = executor.submit(probe_directory_authorities)

                tor_result = tor_future.result()
                dns_result = dns_future.result()
                node_result = node_future.result()
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        return jsonify(
            {
                "tor": tor_result,
                "dns": dns_result,
                "nodes": node_result,
            }
        )

    return app


app = create_app()

if __name__ == "__main__":
    print(f"{config.APP_NAME} running locally at http://{config.HOST}:{config.PORT}")
    print("Zero-logging mode active: HTTP requests and IP data are never logged.")
    app.run(
        host=config.HOST,
        port=config.PORT,
        debug=False,
        use_reloader=False,
        request_handler=SilentRequestHandler,
    )
