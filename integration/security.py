"""Security middleware for ThreatFusion AI: API-key auth, HTTPS checks, rate limiting, CORS, and headers."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from collections import defaultdict, deque
from threading import Lock
from typing import Deque, Dict, List, Optional, Set, Tuple

from flask import Flask, Response, jsonify, request

_RATE_LOCK = Lock()
_RATE_BUCKETS: Dict[str, Deque[float]] = defaultdict(deque)
_SESSION_LOCK = Lock()
_REVOKED_SESSIONS: Dict[str, int] = {}
_EPHEMERAL_SESSION_SECRET = secrets.token_bytes(32)
_SESSION_COOKIE_NAME = "threatfusion_session"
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


def _session_ttl_seconds() -> int:
    try:
        ttl = int(os.environ.get("THREATFUSION_SESSION_TTL_SEC", "28800"))
        return max(300, min(ttl, 86400))
    except ValueError:
        return 28800


def _session_signing_key(configured_api_key: str) -> bytes:
    env_secret = os.environ.get("THREATFUSION_SESSION_SECRET", "").strip().encode("utf-8")
    root = env_secret if env_secret else _EPHEMERAL_SESSION_SECRET
    # Bind session signatures to configured API key digest so rotating API key invalidates sessions
    # without storing the raw API key inside the cookie.
    return hashlib.sha256(root + b":" + hashlib.sha256(configured_api_key.encode("utf-8")).digest()).digest()


def issue_session_token(configured_api_key: str) -> str:
    now = int(time.time())
    exp = now + _session_ttl_seconds()
    nonce = secrets.token_hex(16)
    payload = f"{now}.{exp}.{nonce}"
    sig = hmac.new(_session_signing_key(configured_api_key), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _prune_revoked_sessions(now: int) -> None:
    if len(_REVOKED_SESSIONS) <= 2048:
        expired = [k for k, exp in _REVOKED_SESSIONS.items() if exp < now]
    else:
        expired = [k for k, exp in _REVOKED_SESSIONS.items() if exp < now]
    for k in expired:
        _REVOKED_SESSIONS.pop(k, None)


def revoke_session_token(token: Optional[str]) -> None:
    """Server-side revoke a session cookie nonce so replay after logout or rotation is rejected."""
    if not token or not isinstance(token, str):
        return
    parts = token.split(".")
    if len(parts) != 4:
        return
    _, exp_s, nonce, _ = parts
    if not (exp_s.isdigit() and len(nonce) == 32):
        return
    now = int(time.time())
    exp = max(now, int(exp_s))
    with _SESSION_LOCK:
        _prune_revoked_sessions(now)
        _REVOKED_SESSIONS[nonce] = exp


def verify_session_token(token: Optional[str], configured_api_key: str) -> bool:
    if not token or not configured_api_key:
        return False
    parts = token.split(".")
    if len(parts) != 4:
        return False
    issued_s, exp_s, nonce, sig = parts
    if not (issued_s.isdigit() and exp_s.isdigit() and len(nonce) == 32 and len(sig) == 64):
        return False
    payload = f"{issued_s}.{exp_s}.{nonce}"
    expected = hmac.new(_session_signing_key(configured_api_key), payload.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return False
    now = int(time.time())
    if not (int(issued_s) <= now + 30 and now <= int(exp_s)):
        return False
    with _SESSION_LOCK:
        _prune_revoked_sessions(now)
        if nonce in _REVOKED_SESSIONS:
            return False
    return True


def _extract_request_api_key(explicit_key: Optional[str] = None) -> str:
    if explicit_key and isinstance(explicit_key, str) and explicit_key.strip():
        return explicit_key.strip()
    provided = request.headers.get("X-API-Key", "").strip()
    if not provided:
        auth_hdr = request.headers.get("Authorization", "")
        if auth_hdr.lower().startswith("bearer "):
            provided = auth_hdr[7:].strip()
    return provided


def evaluate_request_auth(explicit_key: Optional[str] = None) -> Tuple[bool, str, bool]:
    """Return (authenticated, method, auth_required)."""
    configured_key = os.environ.get("THREATFUSION_API_KEY", "").strip()
    require_auth = bool(configured_key) or is_production_mode()
    if not require_auth:
        return True, "none", False
    if not configured_key:
        return False, "misconfigured", True

    provided = _extract_request_api_key(explicit_key)
    if provided and hmac.compare_digest(provided, configured_key):
        return True, "api_key", True

    cookie_token = request.cookies.get(_SESSION_COOKIE_NAME)
    if verify_session_token(cookie_token, configured_key):
        return True, "session", True

    return False, "none", True


def _is_https_request() -> bool:
    trust_proxy = _is_truthy(os.environ.get("THREATFUSION_TRUST_PROXY"))
    forwarded_proto = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
    return bool(request.is_secure or (trust_proxy and forwarded_proto == "https"))


def _is_https_or_loopback() -> bool:
    if _is_https_request():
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

        # API-key or HttpOnly session cookie authentication
        is_health = path == "/api/health" or path.endswith("/health")
        is_auth_route = path in {"/api/auth/status", "/api/auth/session", "/api/auth/logout"}
        if not is_health and not is_auth_route:
            authed, method, require_auth = evaluate_request_auth()
            if require_auth and not authed:
                if method == "misconfigured":
                    return jsonify({"status": "error", "error": "Server API key is not configured."}), 503
                return jsonify({"status": "error", "error": "Unauthorized: invalid or missing API key."}), 401
            # Require X-Requested-With custom header for cookie-authenticated state-changing requests (CSRF guard)
            if authed and method == "session" and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                if request.headers.get("X-Requested-With", "").strip() != "ThreatFusion":
                    return jsonify({"status": "error", "error": "Missing CSRF protection header."}), 403
        elif path == "/api/auth/logout" and request.method == "POST":
            if request.cookies.get(_SESSION_COOKIE_NAME) and not _extract_request_api_key():
                if request.headers.get("X-Requested-With", "").strip() != "ThreatFusion":
                    return jsonify({"status": "error", "error": "Missing CSRF protection header."}), 403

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
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-API-Key, X-Requested-With"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            if not allow_wildcard:
                response.headers["Access-Control-Allow-Credentials"] = "true"

        if (request.path or "").startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.route("/api/auth/status", methods=["GET"])
    def auth_status():
        """Report whether authentication is required and whether current request is authenticated."""
        authed, method, require_auth = evaluate_request_auth()
        return jsonify({
            "auth_required": require_auth,
            "authenticated": authed,
            "method": method if authed else "none",
        }), 200

    @app.route("/api/auth/session", methods=["POST"])
    def create_auth_session():
        """Exchange a valid API key for an HttpOnly SameSite=Lax session cookie (never persisted in JS storage)."""
        configured_key = os.environ.get("THREATFUSION_API_KEY", "").strip()
        require_auth = bool(configured_key) or is_production_mode()
        if not require_auth:
            return jsonify({"status": "ok", "auth_required": False, "authenticated": True}), 200
        if not configured_key:
            return jsonify({"status": "error", "error": "Server API key is not configured."}), 503

        payload = request.get_json(silent=True) or {}
        body_key = payload.get("api_key") if isinstance(payload, dict) else None
        provided = _extract_request_api_key(body_key)
        if not provided or not hmac.compare_digest(provided, configured_key):
            return jsonify({"status": "error", "error": "Unauthorized: invalid or missing API key."}), 401

        # Rotate / revoke any prior session cookie to prevent session fixation
        prior_token = request.cookies.get(_SESSION_COOKIE_NAME)
        if prior_token:
            revoke_session_token(prior_token)

        ttl = _session_ttl_seconds()
        token = issue_session_token(configured_key)
        resp = jsonify({
            "status": "ok",
            "auth_required": True,
            "authenticated": True,
            "method": "session",
            "expires_in": ttl,
        })
        resp.set_cookie(
            _SESSION_COOKIE_NAME,
            token,
            max_age=ttl,
            httponly=True,
            secure=_is_https_request(),
            samesite="Lax",
            path="/",
        )
        return resp, 200

    @app.route("/api/auth/logout", methods=["POST"])
    def clear_auth_session():
        """Revoke and clear the HttpOnly dashboard session cookie."""
        revoke_session_token(request.cookies.get(_SESSION_COOKIE_NAME))
        resp = jsonify({"status": "ok", "authenticated": False})
        resp.delete_cookie(
            _SESSION_COOKIE_NAME,
            path="/",
            samesite="Lax",
            httponly=True,
            secure=_is_https_request(),
        )
        return resp, 200
