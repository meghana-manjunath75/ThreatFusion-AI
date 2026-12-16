"""Security middleware for ThreatFusion AI: API-key auth, HTTPS checks, rate limiting, CORS, and headers."""

from __future__ import annotations

import hmac
import os
import time
from collections import defaultdict, deque
from threading import Lock
from typing import Deque, Dict, List, Set

from flask import Flask, Response, jsonify, request

_RATE_LOCK = Lock()
_RATE_BUCKETS: Dict[str, Deque[float]] = defaultdict(deque)
_WEAK_API_KEYS = {"changeme", "secret", "password", "test", "your-api-key", "api-key", "dev"}
_LOOPBACK_ADDRS = {"127.0.0.1", "::1"}


def is_production_mode() -> bool:
    """Return True when ThreatFusion AI is running in production mode."""
    return (
        os.environ.get("THREATFUSION_ENV", "").strip().lower() == "production"
        or os.environ.get("FLASK_ENV", "").strip().lower() == "production"
    )


def _is_truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def get_allowed_cors_origins() -> List[str]:
    raw = os.environ.get(
        "THREATFUSION_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:5000,http://127.0.0.1:5000",
    )
    return [o.strip() for o in raw.split(",") if o.strip()]


def get_allowed_extension_ids() -> Set[str]:
    raw = os.environ.get("THREATFUSION_ALLOWED_EXTENSION_IDS", "")
    return {eid.strip() for eid in raw.split(",") if eid.strip()}


def validate_production_security_config() -> None:
    """Fail closed at startup if production mode is enabled with insecure defaults."""
    if not is_production_mode():
        return

    api_key = os.environ.get("THREATFUSION_API_KEY", "").strip()
    if len(api_key) < 16 or api_key.lower() in _WEAK_API_KEYS:
        raise RuntimeError(
            "Production mode requires THREATFUSION_API_KEY (>= 16 chars, non-placeholder)."
        )

    origins = get_allowed_cors_origins()
    if "*" in origins:
        raise RuntimeError("Wildcard CORS origin '*' is forbidden in production mode.")

    try:
        rate_limit = int(os.environ.get("THREATFUSION_RATE_LIMIT_PER_MIN", "180"))
    except ValueError as exc:
        raise RuntimeError("THREATFUSION_RATE_LIMIT_PER_MIN must be a positive integer.") from exc
    if rate_limit <= 0:
        raise RuntimeError("Rate limiting (THREATFUSION_RATE_LIMIT_PER_MIN > 0) is required in production mode.")


def _is_https_or_loopback() -> bool:
    trust_proxy = _is_truthy(os.environ.get("THREATFUSION_TRUST_PROXY"))
    forwarded_proto = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
    if request.is_secure or (trust_proxy and forwarded_proto == "https"):
        return True

    remote_addr = (request.remote_addr or "").strip()
    host_only = (request.host or "").split(":")[0].strip().lower()
    return remote_addr in _LOOPBACK_ADDRS and host_only in {"127.0.0.1", "localhost", "::1", "[::1]"}


def _get_rate_limit_client_ip() -> str:
    if _is_truthy(os.environ.get("THREATFUSION_TRUST_PROXY")):
        forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        if forwarded:
            return forwarded
    return request.remote_addr or "local"


def _prune_rate_buckets(now: float) -> None:
    if len(_RATE_BUCKETS) <= 1024:
        return
    stale_keys = [
        ip for ip, dq in _RATE_BUCKETS.items() if not dq or (now - dq[-1] > 60.0)
    ]
    for k in stale_keys:
        _RATE_BUCKETS.pop(k, None)


def register_security_controls(app: Flask) -> None:
    """Attach fail-closed production checks, HTTPS enforcement, API-key auth, rate limiting, CORS, and headers."""
    if not app.config.get("TESTING", False):
        validate_production_security_config()

    @app.before_request
    def enforce_api_security():
        path = request.path or ""
        if not path.startswith("/api/"):
            return None

        if request.method == "OPTIONS":
            return Response(status=204)

        require_https = is_production_mode() or _is_truthy(os.environ.get("THREATFUSION_REQUIRE_HTTPS"))
        if require_https and not app.config.get("TESTING", False):
            if not _is_https_or_loopback():
                return jsonify(
                    {"status": "error", "error": "HTTPS is required for non-localhost requests."}
                ), 403

        # API-key authentication (enabled when THREATFUSION_API_KEY is set or in production mode)
        configured_key = os.environ.get("THREATFUSION_API_KEY", "").strip()
        require_auth = bool(configured_key) or is_production_mode()
        is_health = path == "/api/health" or path.endswith("/health")
        if require_auth and not is_health:
            if not configured_key:
                return jsonify({"status": "error", "error": "Server API key is not configured."}), 503
            provided = request.headers.get("X-API-Key", "").strip()
            if not provided:
                auth_hdr = request.headers.get("Authorization", "")
                if auth_hdr.lower().startswith("bearer "):
                    provided = auth_hdr[7:].strip()
            if not provided or not hmac.compare_digest(provided, configured_key):
                return jsonify({"status": "error", "error": "Unauthorized: invalid or missing API key."}), 401

        # Sliding-window rate limiting (disabled during pytest TESTING mode unless explicitly enabled)
        if not app.config.get("TESTING", False) or _is_truthy(os.environ.get("THREATFUSION_TEST_RATE_LIMIT")):
            limit = int(os.environ.get("THREATFUSION_RATE_LIMIT_PER_MIN", "180"))
            if limit > 0:
                client_ip = _get_rate_limit_client_ip()
                now = time.monotonic()
                with _RATE_LOCK:
                    _prune_rate_buckets(now)
                    q = _RATE_BUCKETS[client_ip]
                    while q and now - q[0] > 60.0:
                        q.popleft()
                    if len(q) >= limit:
                        return jsonify({"status": "error", "error": "Rate limit exceeded. Try again shortly."}), 429
                    q.append(now)
        return None

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")

        trust_proxy = _is_truthy(os.environ.get("THREATFUSION_TRUST_PROXY"))
        forwarded_proto = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
        if request.is_secure or (trust_proxy and forwarded_proto == "https"):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

        origin = request.headers.get("Origin", "")
        allowed = get_allowed_cors_origins()
        allowed_ext_ids = get_allowed_extension_ids()

        is_ext_origin = False
        if origin.startswith("chrome-extension://"):
            ext_id = origin[len("chrome-extension://"):].split("/", 1)[0].strip()
            if allowed_ext_ids:
                is_ext_origin = ext_id in allowed_ext_ids
            elif not is_production_mode():
                is_ext_origin = True

        allow_wildcard = ("*" in allowed) and not is_production_mode()
        if origin and (origin in allowed or allow_wildcard or is_ext_origin):
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-API-Key"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"

        if (request.path or "").startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
