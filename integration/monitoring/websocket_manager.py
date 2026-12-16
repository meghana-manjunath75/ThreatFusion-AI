"""Flask-SocketIO WebSocket manager for real-time SOC event broadcasting."""

from __future__ import annotations

import os
from typing import Any, Dict

from flask import Flask
from flask_socketio import SocketIO


def _is_production():
    return (
        os.environ.get("THREATFUSION_ENV", "").strip().lower() == "production"
        or os.environ.get("FLASK_ENV", "").strip().lower() == "production"
    )


def _cors_origins():
    raw = os.environ.get(
        "THREATFUSION_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:5000,http://127.0.0.1:5000",
    )
    origins = [o.strip() for o in raw.split(",") if o.strip()]
    ext_ids = [
        eid.strip()
        for eid in os.environ.get("THREATFUSION_ALLOWED_EXTENSION_IDS", "").split(",")
        if eid.strip()
    ]
    for eid in ext_ids:
        origin = f"chrome-extension://{eid}"
        if origin not in origins:
            origins.append(origin)
    if "*" in origins:
        return [o for o in origins if o != "*"] if _is_production() else "*"
    return origins


def _resolve_async_mode():
    explicit = os.environ.get("THREATFUSION_ASYNC_MODE", "").strip().lower()
    if explicit in {"gevent", "threading"}:
        return explicit
    if _is_production():
        import importlib.util

        if importlib.util.find_spec("geventwebsocket") is not None:
            return "gevent"
    return "threading"


socketio = SocketIO(cors_allowed_origins=_cors_origins(), async_mode=_resolve_async_mode())


def init_socketio(app: Flask) -> SocketIO:
    """Attach SocketIO to the unified Flask app."""
    socketio.init_app(app)
    return socketio


@socketio.on("connect")
def _handle_socketio_connect(auth=None):
    """Require valid session cookie or X-API-Key when backend authentication is enabled."""
    from integration.security import evaluate_request_auth

    explicit_key = auth.get("api_key") if isinstance(auth, dict) else None
    authed, _method, require_auth = evaluate_request_auth(explicit_key=explicit_key)
    if require_auth and not authed:
        return False
    return True


def broadcast_soc_event(event_name: str, payload: Dict[str, Any]) -> None:
    """Safely emit a real-time SOC event to connected dashboard clients."""
    try:
        socketio.emit(event_name, payload)
    except Exception:
        pass
