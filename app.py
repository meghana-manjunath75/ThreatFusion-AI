"""Root entry point for the ThreatFusion AI Unified Flask + SocketIO Backend."""

import os
import signal
import sys


def _is_production():
    return (
        os.environ.get("THREATFUSION_ENV", "").strip().lower() == "production"
        or os.environ.get("FLASK_ENV", "").strip().lower() == "production"
    )


def _wants_gevent():
    explicit = os.environ.get("THREATFUSION_ASYNC_MODE", "").strip().lower()
    if explicit == "threading":
        return False
    if explicit == "gevent":
        return True
    return _is_production()


if __name__ == "__main__" and _wants_gevent():
    try:
        from gevent import monkey

        monkey.patch_all()
    except ImportError:
        pass

from integration.monitoring.websocket_manager import socketio
from integration.unified_api import create_unified_app

app = create_unified_app()


def _install_signal_handlers(server=None):
    def _handle_shutdown(signum, _frame):
        print(f"[ThreatFusion] Received signal {signum}; shutting down gracefully.")
        if server is not None:
            server.stop(timeout=5)
        sys.exit(0)

    signal.signal(signal.SIGINT, _handle_shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_shutdown)


if __name__ == "__main__":
    host = os.environ.get("THREATFUSION_HOST", "127.0.0.1")
    port = int(os.environ.get("THREATFUSION_PORT", "5000"))

    if socketio.async_mode == "gevent":
        from gevent.pywsgi import WSGIServer
        from geventwebsocket.handler import WebSocketHandler

        server = WSGIServer((host, port), app, handler_class=WebSocketHandler)
        _install_signal_handlers(server)
        print(f"[ThreatFusion] Serving production gevent+WebSocket WSGI on {host}:{port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.stop(timeout=5)
    else:
        if _is_production():
            raise RuntimeError(
                "Production mode requires gevent and gevent-websocket instead of Werkzeug."
            )
        _install_signal_handlers()
        socketio.run(app, host=host, port=port, debug=False, allow_unsafe_werkzeug=True)
