"""Production security hardening tests for ThreatFusion AI backend."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from flask import Flask, jsonify

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.security import register_security_controls, validate_production_security_config


def _make_min_app(testing: bool = False) -> Flask:
    app = Flask(__name__)
    app.config["TESTING"] = testing
    register_security_controls(app)

    @app.route("/api/health")
    def health():
        return jsonify({"status": "healthy"}), 200

    @app.route("/api/intelligence/overview")
    def overview():
        return jsonify({"ok": True}), 200

    return app


def test_production_mode_fails_closed_on_missing_or_weak_api_key(monkeypatch):
    monkeypatch.setenv("THREATFUSION_ENV", "production")
    monkeypatch.delenv("THREATFUSION_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="THREATFUSION_API_KEY"):
        validate_production_security_config()

    monkeypatch.setenv("THREATFUSION_API_KEY", "changeme")
    with pytest.raises(RuntimeError, match="THREATFUSION_API_KEY"):
        validate_production_security_config()

    monkeypatch.setenv("THREATFUSION_API_KEY", "short-key")
    with pytest.raises(RuntimeError, match="THREATFUSION_API_KEY"):
        validate_production_security_config()


def test_production_mode_forbids_wildcard_cors_and_disabled_rate_limit(monkeypatch):
    monkeypatch.setenv("THREATFUSION_ENV", "production")
    monkeypatch.setenv("THREATFUSION_API_KEY", "prod-strong-key-0123456789abcdef")
    monkeypatch.setenv("THREATFUSION_CORS_ORIGINS", "*")
    with pytest.raises(RuntimeError, match="Wildcard CORS"):
        validate_production_security_config()

    monkeypatch.setenv("THREATFUSION_CORS_ORIGINS", "https://soc.example.com")
    monkeypatch.setenv("THREATFUSION_RATE_LIMIT_PER_MIN", "0")
    with pytest.raises(RuntimeError, match="Rate limiting"):
        validate_production_security_config()


def test_production_mode_https_auth_and_extension_cors_allowlist(monkeypatch):
    monkeypatch.setenv("THREATFUSION_ENV", "production")
    monkeypatch.setenv("THREATFUSION_API_KEY", "prod-strong-key-0123456789abcdef")
    monkeypatch.setenv("THREATFUSION_CORS_ORIGINS", "https://soc.example.com")
    monkeypatch.setenv("THREATFUSION_ALLOWED_EXTENSION_IDS", "mcllamlfagbefoolaljhajgoogbnnljd")
    monkeypatch.setenv("THREATFUSION_RATE_LIMIT_PER_MIN", "100")

    app = _make_min_app(testing=False)
    with app.test_client() as client:
        # Non-HTTPS request to non-loopback host is rejected with 403
        r_http = client.get(
            "/api/intelligence/overview",
            base_url="http://soc.example.com",
            headers={"X-API-Key": "prod-strong-key-0123456789abcdef"},
            environ_base={"REMOTE_ADDR": "203.0.113.10"},
        )
        assert r_http.status_code == 403

        # HTTPS request without API key is rejected with 401
        r_no_key = client.get(
            "/api/intelligence/overview",
            base_url="https://soc.example.com",
            environ_base={"REMOTE_ADDR": "203.0.113.10"},
        )
        assert r_no_key.status_code == 401

        # HTTPS request with valid key + allowed extension Origin succeeds with HSTS & CORS
        r_ok = client.get(
            "/api/intelligence/overview",
            base_url="https://soc.example.com",
            headers={
                "X-API-Key": "prod-strong-key-0123456789abcdef",
                "Origin": "chrome-extension://mcllamlfagbefoolaljhajgoogbnnljd",
            },
            environ_base={"REMOTE_ADDR": "203.0.113.10"},
        )
        assert r_ok.status_code == 200
        assert r_ok.headers.get("Access-Control-Allow-Origin") == "chrome-extension://mcllamlfagbefoolaljhajgoogbnnljd"
        assert "max-age=" in (r_ok.headers.get("Strict-Transport-Security") or "")

        # Unlisted extension ID does NOT receive Access-Control-Allow-Origin in production
        r_bad_ext = client.get(
            "/api/intelligence/overview",
            base_url="https://soc.example.com",
            headers={
                "X-API-Key": "prod-strong-key-0123456789abcdef",
                "Origin": "chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            },
            environ_base={"REMOTE_ADDR": "203.0.113.10"},
        )
        assert r_bad_ext.headers.get("Access-Control-Allow-Origin") is None

        # Untrusted proxy cannot spoof X-Forwarded-Proto: https
        monkeypatch.setenv("THREATFUSION_TRUST_PROXY", "false")
        r_spoof_proto = client.get(
            "/api/intelligence/overview",
            base_url="http://soc.example.com",
            headers={
                "X-API-Key": "prod-strong-key-0123456789abcdef",
                "X-Forwarded-Proto": "https",
            },
            environ_base={"REMOTE_ADDR": "203.0.113.10"},
        )
        assert r_spoof_proto.status_code == 403

        # Trusted proxy accepts X-Forwarded-Proto: https and sets HSTS
        monkeypatch.setenv("THREATFUSION_TRUST_PROXY", "true")
        r_trusted_proxy = client.get(
            "/api/intelligence/overview",
            base_url="http://soc.example.com",
            headers={
                "X-API-Key": "prod-strong-key-0123456789abcdef",
                "X-Forwarded-Proto": "https",
            },
            environ_base={"REMOTE_ADDR": "10.0.0.5"},
        )
        assert r_trusted_proxy.status_code == 200
        assert "max-age=" in (r_trusted_proxy.headers.get("Strict-Transport-Security") or "")


def test_rate_limit_cannot_be_bypassed_by_spoofed_xff(monkeypatch):
    monkeypatch.setenv("THREATFUSION_ENV", "development")
    monkeypatch.delenv("THREATFUSION_API_KEY", raising=False)
    monkeypatch.setenv("THREATFUSION_TRUST_PROXY", "false")
    monkeypatch.setenv("THREATFUSION_TEST_RATE_LIMIT", "true")
    monkeypatch.setenv("THREATFUSION_RATE_LIMIT_PER_MIN", "2")

    # Clear buckets cleanly for deterministic count
    from integration import security as sec_mod

    with sec_mod._RATE_LOCK:
        sec_mod._RATE_BUCKETS.clear()

    app = _make_min_app(testing=True)
    with app.test_client() as client:
        assert client.get(
            "/api/health",
            headers={"X-Forwarded-For": "198.51.100.1"},
            environ_base={"REMOTE_ADDR": "192.0.2.50"},
        ).status_code == 200
        assert client.get(
            "/api/health",
            headers={"X-Forwarded-For": "198.51.100.2"},
            environ_base={"REMOTE_ADDR": "192.0.2.50"},
        ).status_code == 200
        # Third request from same REMOTE_ADDR with spoofed X-Forwarded-For must hit 429
        assert client.get(
            "/api/health",
            headers={"X-Forwarded-For": "198.51.100.3"},
            environ_base={"REMOTE_ADDR": "192.0.2.50"},
        ).status_code == 429


def test_websocket_production_async_mode_and_extension_cors(monkeypatch):
    from integration.monitoring import websocket_manager as ws_mod

    monkeypatch.setenv("THREATFUSION_ENV", "production")
    monkeypatch.setenv("THREATFUSION_CORS_ORIGINS", "https://soc.example.com,*")
    monkeypatch.setenv("THREATFUSION_ALLOWED_EXTENSION_IDS", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    monkeypatch.delenv("THREATFUSION_ASYNC_MODE", raising=False)

    origins = ws_mod._cors_origins()
    assert "*" not in origins
    assert "https://soc.example.com" in origins
    assert "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" in origins
    assert ws_mod._resolve_async_mode() == "gevent"

    monkeypatch.setenv("THREATFUSION_ENV", "development")
    assert ws_mod._resolve_async_mode() == "threading"


def test_session_cookie_auth_csrf_and_socketio_rejection(monkeypatch):
    monkeypatch.setenv("THREATFUSION_ENV", "production")
    monkeypatch.setenv("THREATFUSION_API_KEY", "prod-session-key-0123456789abcdef")
    monkeypatch.setenv("THREATFUSION_CORS_ORIGINS", "https://soc.example.com")
    monkeypatch.setenv("THREATFUSION_TRUST_PROXY", "true")

    app = _make_min_app(testing=True)

    @app.route("/api/protected/mutate", methods=["POST"])
    def mutate():
        return jsonify({"mutated": True}), 200

    with app.test_client() as client:
        # Unauthenticated status
        r_status = client.get("/api/auth/status")
        assert r_status.status_code == 200
        assert r_status.get_json() == {"auth_required": True, "authenticated": False, "method": "none"}

        # Wrong API key rejected
        r_bad = client.post(
            "/api/auth/session",
            headers={"X-API-Key": "wrong-key"},
            base_url="https://soc.example.com",
        )
        assert r_bad.status_code == 401

        # Valid API key issues HttpOnly SameSite=Lax Secure session cookie
        r_ok = client.post(
            "/api/auth/session",
            headers={
                "X-API-Key": "prod-session-key-0123456789abcdef",
                "Origin": "https://soc.example.com",
                "X-Forwarded-Proto": "https",
            },
            base_url="https://soc.example.com",
        )
        assert r_ok.status_code == 200
        assert r_ok.get_json()["authenticated"] is True
        set_cookie = r_ok.headers.get("Set-Cookie", "")
        assert "HttpOnly" in set_cookie
        assert "SameSite=Lax" in set_cookie
        assert "prod-session-key-0123456789abcdef" not in set_cookie
        assert r_ok.headers.get("Access-Control-Allow-Credentials") == "true"

        # Protected GET works via session cookie alone
        r_ov = client.get("/api/intelligence/overview", base_url="https://soc.example.com")
        assert r_ov.status_code == 200

        # Cookie-authenticated mutating POST requires X-Requested-With CSRF header
        r_no_csrf = client.post("/api/protected/mutate", base_url="https://soc.example.com")
        assert r_no_csrf.status_code == 403
        r_with_csrf = client.post(
            "/api/protected/mutate",
            headers={"X-Requested-With": "ThreatFusion"},
            base_url="https://soc.example.com",
        )
        assert r_with_csrf.status_code == 200

        # Logout clears session
        r_out = client.post("/api/auth/logout", base_url="https://soc.example.com")
        assert r_out.status_code == 200
        assert client.get("/api/intelligence/overview", base_url="https://soc.example.com").status_code == 401

    # Socket.IO connect guard: reject unauthenticated, accept valid key/session
    from integration.monitoring.websocket_manager import _handle_socketio_connect

    with app.test_request_context("/socket.io/"):
        assert _handle_socketio_connect(None) is False
        assert _handle_socketio_connect({"api_key": "wrong-key"}) is False
        assert _handle_socketio_connect({"api_key": "prod-session-key-0123456789abcdef"}) is True
