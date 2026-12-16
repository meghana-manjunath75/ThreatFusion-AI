"""Root entry point for the ThreatFusion AI Unified Flask + SocketIO Backend."""

import os

from integration.monitoring.websocket_manager import socketio
from integration.unified_api import create_unified_app

app = create_unified_app()

if __name__ == "__main__":
    host = os.environ.get("THREATFUSION_HOST", "127.0.0.1")
    port = int(os.environ.get("THREATFUSION_PORT", "5000"))
    socketio.run(app, host=host, port=port, debug=False, allow_unsafe_werkzeug=True)
