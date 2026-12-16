# ThreatFusion AI — Deployment & Operations Guide

## 1. Python Environment & Root Dependencies
Create an isolated virtual environment and install pinned root dependencies (`scikit-learn==1.8.0` is preserved for pickled model compatibility):
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
On Linux/macOS:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## 2. Environment & Production Security Configuration
1. Copy `.env.example` to `.env` (never commit `.env` with real secrets):
   - `THREATFUSION_ENV`: `development` (default) or `production`.
   - `THREATFUSION_HOST`: Defaults to `127.0.0.1` (loopback-only). Set `0.0.0.0` only behind a TLS reverse proxy.
   - `THREATFUSION_PORT`: Defaults to `5000`.
   - `THREATFUSION_API_KEY`: Shared secret for `/api/*` endpoints (except `/api/health` and `/api/*/health`). **Mandatory (`>= 16` chars, non-placeholder) when `THREATFUSION_ENV=production`**.
   - `THREATFUSION_CORS_ORIGINS`: Comma-separated allowed origins (`*` is rejected in production mode).
   - `THREATFUSION_ALLOWED_EXTENSION_IDS`: Comma-separated Chrome extension IDs permitted for CORS in production mode.
   - `THREATFUSION_TRUST_PROXY`: Set `true` only behind a trusted reverse proxy so `X-Forwarded-For` and `X-Forwarded-Proto` are honored safely.
   - `THREATFUSION_REQUIRE_HTTPS`: Enforce HTTPS for all non-loopback requests (always enabled when `THREATFUSION_ENV=production`).
   - `THREATFUSION_RATE_LIMIT_PER_MIN`: Sliding-window per-IP cap (default `180`, must be `> 0` in production).
   - `THREATFUSION_DB_PATH`: SQLite path (defaults to `integration/data/threatfusion.db`).
   - `THREATFUSION_LLM_API_KEY` / `OPENAI_API_KEY`: Optional external LLM key for AI Copilot; if unset, Copilot uses local grounded fallback mode.

---

## 3. Database Initialization & Persistence
SQLite tables and indexes (`scan_events`, `indicators`, `incidents`, `analyst_feedback`, `tested_samples`) are initialized automatically on startup via `integration.storage.db.init_db()`.
To persist data across container/host restarts, mount or back up `integration/data/` (or set `THREATFUSION_DB_PATH`).

---

## 4. Backend Startup & TLS Reverse-Proxy Deployment
```bash
python app.py
```
- **Development (`THREATFUSION_ENV=development`):** Runs Flask + Flask-SocketIO (`async_mode="threading"`) on `THREATFUSION_HOST:THREATFUSION_PORT` (default `127.0.0.1:5000`).
- **Production (`THREATFUSION_ENV=production`):** Automatically selects `async_mode="gevent"` and serves via `gevent.pywsgi.WSGIServer` + `geventwebsocket.handler.WebSocketHandler` (refuses to start on Werkzeug in production). Terminate TLS at Caddy (`deploy/Caddyfile.example`) or Nginx, and set `THREATFUSION_TRUST_PROXY=true`, `THREATFUSION_REQUIRE_HTTPS=true`, a strong `THREATFUSION_API_KEY` (`>= 16` chars), explicit `THREATFUSION_CORS_ORIGINS`, and `THREATFUSION_ALLOWED_EXTENSION_IDS`.

### Tested Caddy 2 TLS Reverse Proxy (`deploy/Caddyfile.example`)
Live-tested with `caddy.exe` + OpenSSL TLS certificates serving `frontend/dist/` over HTTPS and proxying `/api/*` and `/socket.io/*` (HTTP polling + `wss://` WebSocket upgrade) to `127.0.0.1:5000`. Copy and adapt `deploy/Caddyfile.example` with your domain or certificate paths and run:
```bash
caddy run --config deploy/Caddyfile.example
```

### Documented Nginx TLS Reverse-Proxy Template (Reference Config — Not Live-Tested)
*(Nginx configuration below is a reference template; Caddy 2 was live-tested for TLS termination and WebSocket proxying.)*
```nginx
server {
    listen 443 ssl http2;
    server_name soc.example.com;

    ssl_certificate     /etc/letsencrypt/live/soc.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/soc.example.com/privkey.pem;

    location / {
        root /var/www/threatfusion/frontend/dist;
        try_files $uri /index.html;
    }

    location /api/ {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }

    location /socket.io/ {
        proxy_pass http://127.0.0.1:5000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

---

## 5. Frontend Startup & Production Build
Development server:
```bash
cd frontend
npm install
npm run dev
```
Production static build (outputs to `frontend/dist/`):
```bash
cd frontend
npm ci
npm run build
```

---

## 6. Chrome Extension Installation & Packaging
- **Developer / Unpacked:** Open `chrome://extensions/`, enable **Developer mode**, click **Load unpacked**, and select `chrome_extension/` (or extracted release folder).
- **Store / Enterprise Distribution:** See [docs/CHROME_WEB_STORE_JUSTIFICATION.md](docs/CHROME_WEB_STORE_JUSTIFICATION.md) for Chrome Web Store permission rationales and enterprise `ExtensionInstallForcelist` policy deployment.
- **Release Packaging:** Validate `manifest.json` and build a clean release zip excluding `tests/`, docs, and temporary files:
  ```bash
  python scripts/package_extension.py
  ```
  Outputs `dist/threatfusion-extension-v1.0.0.zip`.
- **Remote Backend Configuration:** In Extension Dashboard → Settings, configure `https://...` for any non-localhost `Backend API URL` (HTTP is permitted only for `127.0.0.1` / `localhost`) and enter your `THREATFUSION_API_KEY`.

---

## 7. Health Checks
- Unified Health: `GET http://127.0.0.1:5000/api/health`
- Module Health: `GET /api/email/health`, `GET /api/url/health`, `GET /api/network/health`
- Expected status: `200 OK` with `"status": "healthy"` and all 3 modules `"available": true`.

---

## 8. Troubleshooting
- **`TypeError: Tree.__cinit__() takes exactly 4 positional arguments`:** Caused by `scikit-learn >= 1.10.0` unpickling models serialized with `1.8.0`. Install from root `requirements.txt` (`scikit-learn==1.8.0`).
- **`ModuleNotFoundError: No module named 'flask_socketio'`:** Ensure `.venv` is activated and `pip install -r requirements.txt` was run.
- **Pipeline tests fail with `FileNotFoundError`:** Raw datasets are gitignored; see [docs/DATASET_RESTORATION.md](docs/DATASET_RESTORATION.md) and run `python scripts/verify_datasets.py`.
- **Remote HTTP backend rejected in extension:** Non-localhost `backendUrl` requires `https://` to protect `X-API-Key` and URL telemetry in transit.
- **Custom blocklist rules not blocking:** Check Extension Dashboard → **Custom Domain Blocklist** (`DNR Verified`) and ensure **Enable Browser Protection** is checked; click **Sync & Verify DNR** if needed.
